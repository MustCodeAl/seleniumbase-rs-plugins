//! Persistent link-graph store, crawl refresh change diffing, and link-ranking metrics.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write as _;
use std::path::Path;

use seleniumbase_rs_plugin::{PluginError, Result};
use serde::{Deserialize, Serialize};

use crate::report::Report;

/// Maximum serialized link-graph store size (16 MiB).
pub const MAX_GRAPH_BYTES: usize = 16 * 1024 * 1024;

/// Persisted metadata for a single URL node in a [`LinkGraphStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct LinkPageRecord {
    /// Canonical URL.
    pub url: String,
    /// Last observed HTTP status (`200` if reachable without explicit error, or recorded status).
    pub status: u16,
    /// Unix epoch seconds when last seen.
    pub last_seen_epoch_s: u64,
    /// Total crawl runs that observed this URL.
    pub run_count: u64,
}

/// Status change for a URL observed across two crawl snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct LinkStatusChange {
    /// Affected URL.
    pub url: String,
    /// Previous HTTP status code.
    pub previous_status: u16,
    /// Current HTTP status code.
    pub current_status: u16,
}

/// Diff between an earlier [`LinkGraphStore`] and a refreshed crawl snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct LinkGraphDiff {
    /// URLs present in the current snapshot but absent in the previous store.
    pub new_pages: Vec<String>,
    /// URLs present in the previous store but absent in the current snapshot.
    pub dropped_pages: Vec<String>,
    /// `(from, to)` edges added in the current snapshot.
    pub new_edges: Vec<(String, String)>,
    /// `(from, to)` edges no longer present in the current snapshot.
    pub dropped_edges: Vec<(String, String)>,
    /// Pages whose observed HTTP status changed between snapshots.
    pub status_changes: Vec<LinkStatusChange>,
}

/// Aggregated inbound/outbound and weighted backlink metrics for a URL.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct PageRankMetric {
    /// Target URL.
    pub url: String,
    /// Number of unique inbound edges pointing to `url`.
    pub inbound: usize,
    /// Number of unique outbound edges leaving `url`.
    pub outbound: usize,
    /// Sum of `1.0 / outbound(source).max(1)` across all referring pages.
    pub backlink_weight: f64,
}

/// Durable, queryable link graph accumulated across one or more [`Crawler`](crate::Crawler) runs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct LinkGraphStore {
    /// Cumulative crawl runs recorded in this graph.
    pub runs: u64,
    /// Known pages keyed by URL.
    pub pages: BTreeMap<String, LinkPageRecord>,
    /// Deduplicated directed edges `(from, to)`.
    pub edges: BTreeSet<(String, String)>,
}

impl LinkGraphStore {
    /// Create an empty [`LinkGraphStore`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a [`Report`] into this store, deduplicating pages and edges across runs.
    ///
    /// `statuses` optionally supplies known HTTP status codes per URL; broken URLs
    /// in `report.broken` always update their recorded status.
    pub fn record_report(
        &mut self,
        report: &Report,
        statuses: &BTreeMap<String, u16>,
        now_epoch_s: u64,
    ) {
        const HTTP_STATUS_OK: u16 = 200;

        self.runs = self.runs.saturating_add(1);
        let mut run_urls = BTreeSet::new();
        for (from, to) in &report.edges {
            self.edges.insert((from.clone(), to.clone()));
            run_urls.insert(from.as_str());
            run_urls.insert(to.as_str());
        }
        for broken in &report.broken {
            let entry = self
                .pages
                .entry(broken.url.clone())
                .or_insert_with(|| LinkPageRecord {
                    url: broken.url.clone(),
                    status: broken.status,
                    last_seen_epoch_s: now_epoch_s,
                    run_count: 0,
                });
            entry.status = broken.status;
            entry.last_seen_epoch_s = now_epoch_s;
            entry.run_count = entry.run_count.saturating_add(1);
            if let Some(from) = &broken.from {
                self.edges.insert((from.clone(), broken.url.clone()));
            }
        }
        for url in run_urls {
            let status = statuses.get(url).copied().unwrap_or(HTTP_STATUS_OK);
            let entry = self
                .pages
                .entry(url.to_owned())
                .or_insert_with(|| LinkPageRecord {
                    url: url.to_owned(),
                    status,
                    last_seen_epoch_s: now_epoch_s,
                    run_count: 0,
                });
            if !report.broken.iter().any(|b| b.url == url) {
                entry.status = status;
                entry.last_seen_epoch_s = now_epoch_s;
                entry.run_count = entry.run_count.saturating_add(1);
            }
        }
    }

    /// Return all unique source pages pointing to `target` (backlinks / referrers).
    #[must_use]
    pub fn backlinks_of(&self, target: &str) -> Vec<&str> {
        self.edges
            .iter()
            .filter_map(|(from, to)| (to == target).then_some(from.as_str()))
            .collect()
    }

    /// Alias for [`backlinks_of`](Self::backlinks_of): per-page referrer list.
    #[must_use]
    pub fn referrers_of(&self, target: &str) -> Vec<&str> {
        self.backlinks_of(target)
    }

    /// Return all unique outbound targets linked from `source`.
    #[must_use]
    pub fn outbound_links(&self, source: &str) -> Vec<&str> {
        self.edges
            .iter()
            .filter_map(|(from, to)| (from == source).then_some(to.as_str()))
            .collect()
    }

    /// Number of unique inbound edges pointing to `url`.
    #[must_use]
    pub fn inbound_count(&self, url: &str) -> usize {
        self.edges.iter().filter(|(_, to)| to == url).count()
    }

    /// Number of unique outbound edges leaving `url`.
    #[must_use]
    pub fn outbound_count(&self, url: &str) -> usize {
        self.edges.iter().filter(|(from, _)| from == url).count()
    }

    /// Diff `current` (a refreshed crawl snapshot) against `self` (the baseline).
    #[must_use]
    pub fn diff(&self, current: &Self) -> LinkGraphDiff {
        let new_pages = current
            .pages
            .keys()
            .filter(|url| !self.pages.contains_key(*url))
            .cloned()
            .collect();
        let dropped_pages = self
            .pages
            .keys()
            .filter(|url| !current.pages.contains_key(*url))
            .cloned()
            .collect();
        let new_edges = current.edges.difference(&self.edges).cloned().collect();
        let dropped_edges = self.edges.difference(&current.edges).cloned().collect();
        let mut status_changes = Vec::new();
        for (url, prev) in &self.pages {
            if let Some(curr) = current.pages.get(url)
                && prev.status != curr.status
            {
                status_changes.push(LinkStatusChange {
                    url: url.clone(),
                    previous_status: prev.status,
                    current_status: curr.status,
                });
            }
        }
        LinkGraphDiff {
            new_pages,
            dropped_pages,
            new_edges,
            dropped_edges,
            status_changes,
        }
    }

    /// Compute inbound, outbound, and normalized backlink-weight metrics for all pages,
    /// sorted by `inbound` descending then `url` ascending.
    #[must_use]
    pub fn rank_metrics(&self) -> Vec<PageRankMetric> {
        let mut outbound_counts: BTreeMap<&str, usize> = BTreeMap::new();
        let mut inbound_sources: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (from, to) in &self.edges {
            *outbound_counts.entry(from.as_str()).or_insert(0) += 1;
            inbound_sources
                .entry(to.as_str())
                .or_default()
                .push(from.as_str());
        }
        let mut all_urls: BTreeSet<&str> = self.pages.keys().map(String::as_str).collect();
        for (from, to) in &self.edges {
            all_urls.insert(from.as_str());
            all_urls.insert(to.as_str());
        }

        let mut metrics: Vec<PageRankMetric> = all_urls
            .into_iter()
            .map(|url| {
                let sources = inbound_sources.get(url);
                let inbound = sources.map_or(0, Vec::len);
                let outbound = outbound_counts.get(url).copied().unwrap_or(0);
                let backlink_weight = sources.map_or(0.0, |srcs| {
                    srcs.iter()
                        .map(|src| {
                            let out = outbound_counts.get(src).copied().unwrap_or(1).max(1);
                            let denom = f64::from(u32::try_from(out).unwrap_or(u32::MAX));
                            1.0 / denom
                        })
                        .sum()
                });
                PageRankMetric {
                    url: url.to_owned(),
                    inbound,
                    outbound,
                    backlink_weight,
                }
            })
            .collect();
        metrics.sort_by(|a, b| b.inbound.cmp(&a.inbound).then_with(|| a.url.cmp(&b.url)));
        metrics
    }

    /// Persist this link graph atomically to `path` with `0600` Unix permissions.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError`] if serialization fails, exceeds [`MAX_GRAPH_BYTES`], or I/O fails.
    pub fn save(&self, path: &Path) -> Result<()> {
        let dir = path.parent().unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(dir)
            .map_err(|e| PluginError::with_source("link graph mkdir failed", e))?;
        let bytes = serde_json::to_vec_pretty(self)
            .map_err(|e| PluginError::with_source("link graph encode failed", e))?;
        if bytes.len() > MAX_GRAPH_BYTES {
            return Err(PluginError::other(format!(
                "link graph exceeds {MAX_GRAPH_BYTES} byte limit ({} bytes)",
                bytes.len()
            )));
        }
        let tmp_path = dir.join(format!(
            ".{}.tmp",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("link_graph")
        ));
        let mut file = fs::File::create(&tmp_path)
            .map_err(|e| PluginError::with_source("link graph write failed", e))?;
        set_mode_0600(&file).map_err(|e| PluginError::with_source("link graph chmod failed", e))?;
        file.write_all(&bytes)
            .and_then(|()| file.sync_all())
            .map_err(|e| PluginError::with_source("link graph flush failed", e))?;
        fs::rename(&tmp_path, path)
            .map_err(|e| PluginError::with_source("link graph commit failed", e))?;
        Ok(())
    }

    /// Load a persisted [`LinkGraphStore`] from `path` (or return empty if missing).
    ///
    /// # Errors
    ///
    /// Returns [`PluginError`] on oversized file, I/O error, or malformed JSON.
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::new());
        }
        let bytes =
            fs::read(path).map_err(|e| PluginError::with_source("link graph read failed", e))?;
        if bytes.len() > MAX_GRAPH_BYTES {
            return Err(PluginError::other(format!(
                "link graph exceeds {MAX_GRAPH_BYTES} byte limit ({} bytes)",
                bytes.len()
            )));
        }
        serde_json::from_slice(&bytes)
            .map_err(|e| PluginError::with_source("link graph parse failed", e))
    }
}

#[cfg(unix)]
fn set_mode_0600(file: &fs::File) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    const OWNER_READ_WRITE_MODE: u32 = 0o600;
    file.set_permissions(fs::Permissions::from_mode(OWNER_READ_WRITE_MODE))
}

#[cfg(not(unix))]
fn set_mode_0600(_file: &fs::File) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::Broken;

    #[test]
    fn persists_queries_diffs_and_ranks_across_crawl_runs() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("graph.json");

        let r1 = Report {
            pages: 2,
            edges: vec![
                ("https://ex.com/".into(), "https://ex.com/a".into()),
                ("https://ex.com/".into(), "https://ex.com/b".into()),
            ],
            ..Report::default()
        };
        let mut g1 = LinkGraphStore::new();
        g1.record_report(&r1, &BTreeMap::new(), 100);
        g1.save(&path).expect("save state or data");

        let loaded = LinkGraphStore::load(&path).expect("load state or data");
        assert_eq!(
            loaded.backlinks_of("https://ex.com/a"),
            vec!["https://ex.com/"]
        );
        assert_eq!(loaded.outbound_count("https://ex.com/"), 2);

        let r2 = Report {
            pages: 3,
            edges: vec![
                ("https://ex.com/".into(), "https://ex.com/a".into()),
                ("https://ex.com/c".into(), "https://ex.com/a".into()),
            ],
            broken: vec![Broken {
                url: "https://ex.com/b".into(),
                from: Some("https://ex.com/".into()),
                status: 404,
            }],
            ..Report::default()
        };
        let mut g2 = LinkGraphStore::new();
        g2.record_report(&r2, &BTreeMap::new(), 200);

        let diff = loaded.diff(&g2);
        assert_eq!(diff.new_pages, vec!["https://ex.com/c"]);
        assert_eq!(
            diff.new_edges,
            vec![("https://ex.com/c".into(), "https://ex.com/a".into())]
        );
        assert_eq!(diff.status_changes.len(), 1);
        assert_eq!(diff.status_changes[0].current_status, 404);

        let ranked = g2.rank_metrics();
        assert_eq!(ranked[0].url, "https://ex.com/a");
        assert_eq!(ranked[0].inbound, 2);
        assert!(ranked[0].backlink_weight > 1.0);
    }
}
