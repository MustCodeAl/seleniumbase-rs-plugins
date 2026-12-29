//! Artifact persistence (JSON report, ISO 28500 WARC archive, and link graph) for [`Crawler`](super::Crawler).

use std::collections::BTreeMap;

use seleniumbase_rs_plugin::{ArtifactWriter, PluginError, Result};

use crate::config::CrawlerConfig;
use crate::graph::LinkGraphStore;
use crate::report::Report;
use crate::warc::WarcWriter;

use super::types::WarcPage;

pub(super) struct ArtifactTargets {
    report: Option<String>,
    warc: Option<String>,
    graph: Option<String>,
}

impl ArtifactTargets {
    pub(super) fn from_config(config: &CrawlerConfig) -> Self {
        Self {
            report: config.report_output.clone(),
            warc: config.warc_output.clone(),
            graph: config.graph_output.clone(),
        }
    }
}

pub(super) fn persist_artifacts(
    targets: &ArtifactTargets,
    writer: &dyn ArtifactWriter,
    report: &Report,
    statuses: &BTreeMap<String, u16>,
    warc_pages: &[WarcPage],
    now_epoch_s: u64,
) -> Result<()> {
    if let Some(report_path) = &targets.report {
        let bytes = serde_json::to_vec_pretty(&report.to_json())
            .map_err(|e| PluginError::with_source("crawler: report encode failed", e))?;
        writer.write(report_path, &bytes)?;
    }
    if let Some(warc_path) = &targets.warc {
        let mut buf = Vec::new();
        let mut warc = WarcWriter::new(&mut buf);
        warc.write_warcinfo(warc_path, "seleniumbase-rs-plugin-crawler", None)
            .map_err(|e| PluginError::with_source("crawler: warc header failed", e))?;
        for page in warc_pages {
            warc.write_request(&page.url, "GET", &[], &[])
                .map_err(|e| PluginError::with_source("crawler: warc request failed", e))?;
            warc.write_response(
                &page.url,
                page.status,
                status_reason(page.status),
                &[(
                    "Content-Type".to_owned(),
                    "text/html; charset=utf-8".to_owned(),
                )],
                page.body.as_bytes(),
            )
            .map_err(|e| PluginError::with_source("crawler: warc response failed", e))?;
        }
        writer.write(warc_path, &buf)?;
    }
    if let Some(graph_path) = &targets.graph {
        let mut graph = LinkGraphStore::new();
        graph.record_report(report, statuses, now_epoch_s);
        let bytes = serde_json::to_vec_pretty(&graph)
            .map_err(|e| PluginError::with_source("crawler: link graph encode failed", e))?;
        writer.write(graph_path, &bytes)?;
    }
    Ok(())
}

const fn status_reason(status: u16) -> &'static str {
    const OK: u16 = 200;
    const MOVED_PERMANENTLY: u16 = 301;
    const FOUND: u16 = 302;
    const FORBIDDEN: u16 = 403;
    const NOT_FOUND: u16 = 404;
    const INTERNAL_ERROR: u16 = 500;
    const BAD_GATEWAY: u16 = 502;
    const SERVICE_UNAVAILABLE: u16 = 503;

    match status {
        OK => "OK",
        MOVED_PERMANENTLY => "Moved Permanently",
        FOUND => "Found",
        FORBIDDEN => "Forbidden",
        NOT_FOUND => "Not Found",
        INTERNAL_ERROR => "Internal Server Error",
        BAD_GATEWAY => "Bad Gateway",
        SERVICE_UNAVAILABLE => "Service Unavailable",
        _ => "HTTP",
    }
}
