//! Crawlee-inspired crawl request model, URL enqueue strategies, and link filters.

use std::collections::BTreeSet;

use seleniumbase_rs_plugin::{PluginError, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::url::{WebUrl, glob_match, normalise};

/// Default retry budget assigned to a newly constructed [`CrawlRequest`].
pub const DEFAULT_MAX_RETRIES: u32 = 3;

/// A unit of crawl work carrying deduplication identity, routing label,
/// arbitrary user payload, retry tracking, and crawl provenance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CrawlRequest {
    /// Target `http` or `https` URL to visit.
    pub url: String,
    /// Deduplication key (defaults to the normalized form of [`Self::url`]).
    pub unique_key: String,
    /// Optional routing label dispatched by [`crate::CrawlRouter`].
    pub label: Option<String>,
    /// Arbitrary JSON metadata carried alongside the request across retries and hops.
    pub user_data: Value,
    /// Number of failed attempts already recorded for this request.
    pub retry_count: u32,
    /// Maximum number of retries permitted when reclaimed.
    pub max_retries: u32,
    /// Link distance from the crawl seed (`0` for start URLs).
    pub depth: usize,
    /// Optional URL of the page that discovered this request.
    pub referrer: Option<String>,
    /// When `true`, reclaiming this request will never re-enqueue it.
    pub no_retry: bool,
    /// Optional scheduling priority (higher values dequeue first in priority queues).
    pub priority: i32,
}

impl Default for CrawlRequest {
    fn default() -> Self {
        Self {
            url: String::new(),
            unique_key: String::new(),
            label: None,
            user_data: Value::Object(Map::new()),
            retry_count: 0,
            max_retries: DEFAULT_MAX_RETRIES,
            depth: 0,
            referrer: None,
            no_retry: false,
            priority: 0,
        }
    }
}

impl CrawlRequest {
    /// Creates a new [`CrawlRequest`] for `url`, normalizing it to produce the
    /// default [`Self::unique_key`].
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::Config`] if `url` is not a valid `http` or `https` address.
    pub fn new(url: impl Into<String>) -> Result<Self> {
        let raw = url.into();
        let normalized = normalise(&raw).ok_or_else(|| {
            PluginError::Config(format!(
                "crawler: invalid crawl request URL `{raw}` (expected http or https)"
            ))
        })?;
        Ok(Self {
            url: raw,
            unique_key: normalized,
            ..Self::default()
        })
    }

    /// Overrides the deduplication key used by [`crate::RequestQueue`].
    #[must_use]
    pub fn with_unique_key(mut self, unique_key: impl Into<String>) -> Self {
        self.unique_key = unique_key.into();
        self
    }

    /// Attaches a routing label matched by [`crate::CrawlRouter::handler`].
    #[must_use]
    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        self.label = Some(label.into());
        self
    }

    /// Attaches structured JSON payload data to this request.
    #[must_use]
    pub fn with_user_data(mut self, user_data: Value) -> Self {
        self.user_data = user_data;
        self
    }

    /// Sets the maximum retry attempts allowed when reclaimed.
    #[must_use]
    pub const fn with_max_retries(mut self, max_retries: u32) -> Self {
        self.max_retries = max_retries;
        self
    }

    /// Sets the crawl depth from the seed URL.
    #[must_use]
    pub const fn with_depth(mut self, depth: usize) -> Self {
        self.depth = depth;
        self
    }

    /// Records the referring page URL that discovered this request.
    #[must_use]
    pub fn with_referrer(mut self, referrer: impl Into<String>) -> Self {
        self.referrer = Some(referrer.into());
        self
    }

    /// Sets the scheduling priority (higher numbers run earlier in priority queues).
    #[must_use]
    pub const fn with_priority(mut self, priority: i32) -> Self {
        self.priority = priority;
        self
    }

    /// Marks this request as non-retryable (`no_retry = true`).
    #[must_use]
    pub const fn disable_retries(mut self) -> Self {
        self.no_retry = true;
        self
    }

    /// Marks this request as retryable (`no_retry = false`).
    #[must_use]
    pub const fn enable_retries(mut self) -> Self {
        self.no_retry = false;
        self
    }

    /// Returns whether another retry attempt is currently allowed.
    #[must_use]
    pub const fn can_retry(&self) -> bool {
        !self.no_retry && self.retry_count < self.max_retries
    }
}

/// Domain/origin boundary strategy applied when discovering and enqueuing links.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum EnqueueStrategy {
    /// Follow links on the exact same lower-case hostname (any scheme or port).
    #[default]
    SameHostname,
    /// Follow links sharing the same registrable domain (including subdomains).
    SameDomain,
    /// Follow links matching scheme, hostname, and port identically.
    SameOrigin,
    /// Follow any valid `http` or `https` link regardless of host.
    All,
}

impl EnqueueStrategy {
    /// Returns whether `candidate_url` satisfies this strategy relative to `base_url`.
    #[must_use]
    pub fn matches(self, base_url: &str, candidate_url: &str) -> bool {
        let Some(candidate) = WebUrl::parse(candidate_url) else {
            return false;
        };
        if self == Self::All {
            return true;
        }
        let Some(base) = WebUrl::parse(base_url) else {
            return false;
        };
        match self {
            Self::SameHostname => candidate.host() == base.host(),
            Self::SameDomain => candidate.site_name() == base.site_name(),
            Self::SameOrigin => candidate.origin() == base.origin(),
            Self::All => true,
        }
    }
}

/// Link discovery filter pairing an [`EnqueueStrategy`] with include/exclude
/// substring or glob patterns, an optional routing label, batch limit, and depth cap.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EnqueueFilter {
    /// Host/origin boundary strategy.
    pub strategy: EnqueueStrategy,
    /// Patterns a candidate link must match when non-empty. Patterns containing
    /// `*` or `?` are evaluated as globs; all other patterns match as substrings.
    pub include: Vec<String>,
    /// Patterns that reject a candidate link, evaluated like [`Self::include`].
    pub exclude: Vec<String>,
    /// Optional routing label assigned to every newly built [`CrawlRequest`].
    pub label: Option<String>,
    /// Optional cap on how many links [`Self::filter_links`] emits in one batch.
    pub limit: Option<usize>,
    /// Optional maximum depth permitted for discovered child requests.
    pub max_depth: Option<usize>,
}

impl EnqueueFilter {
    /// Creates a default filter using [`EnqueueStrategy::SameHostname`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the link boundary [`EnqueueStrategy`].
    #[must_use]
    pub const fn with_strategy(mut self, strategy: EnqueueStrategy) -> Self {
        self.strategy = strategy;
        self
    }

    /// Adds an include pattern (substring or `*`/`?` glob).
    #[must_use]
    pub fn include(mut self, pattern: impl Into<String>) -> Self {
        self.include.push(pattern.into());
        self
    }

    /// Adds an exclude pattern (substring or `*`/`?` glob).
    #[must_use]
    pub fn exclude(mut self, pattern: impl Into<String>) -> Self {
        self.exclude.push(pattern.into());
        self
    }

    /// Assigns a routing label to requests produced by [`Self::filter_links`].
    #[must_use]
    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        self.label = Some(label.into());
        self
    }

    /// Caps the number of requests produced by one [`Self::filter_links`] call.
    #[must_use]
    pub const fn with_limit(mut self, limit: usize) -> Self {
        self.limit = Some(limit);
        self
    }

    /// Caps the maximum crawl depth permitted for child requests.
    #[must_use]
    pub const fn with_max_depth(mut self, max_depth: usize) -> Self {
        self.max_depth = Some(max_depth);
        self
    }

    /// Returns whether `candidate_url` passes the strategy and include/exclude rules
    /// relative to `base_url`.
    #[must_use]
    pub fn allows(&self, base_url: &str, candidate_url: &str) -> bool {
        if !self.strategy.matches(base_url, candidate_url) {
            return false;
        }
        let Some(parsed) = WebUrl::parse(candidate_url) else {
            return false;
        };
        let normalized = parsed.normalised();
        let path_and_query = parsed.path_and_query();
        let matches_pattern = |pattern: &String| {
            let target = if pattern.starts_with('/') {
                path_and_query.as_str()
            } else {
                normalized.as_str()
            };
            if pattern.contains(['*', '?']) {
                glob_match(pattern, target)
            } else {
                target.contains(pattern.as_str())
            }
        };
        (self.include.is_empty() || self.include.iter().any(matches_pattern))
            && !self.exclude.iter().any(matches_pattern)
    }

    /// Filters raw `links` discovered on `referrer` into deduplicated child
    /// [`CrawlRequest`] values respecting strategy, patterns, `max_depth`, and `limit`.
    #[must_use]
    pub fn filter_links(&self, referrer: &CrawlRequest, links: &[String]) -> Vec<CrawlRequest> {
        let next_depth = referrer.depth.saturating_add(1);
        if self.max_depth.is_some_and(|max| next_depth > max) {
            return Vec::new();
        }
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for link in links {
            if self.limit.is_some_and(|cap| out.len() >= cap) {
                break;
            }
            if !self.allows(&referrer.url, link) {
                continue;
            }
            let mut request = match CrawlRequest::new(link) {
                Ok(request) => request,
                Err(error) => {
                    tracing::debug!(link = %link, %error, "skipping invalid discovered link");
                    continue;
                }
            };
            if !seen.insert(request.unique_key.clone()) {
                continue;
            }
            request.depth = next_depth;
            request.referrer = Some(referrer.url.clone());
            if let Some(label) = &self.label {
                request.label = Some(label.clone());
            }
            out.push(request);
        }
        out
    }
}
