//! Report data structures, severity summaries, deduplication, and PTK envelope conversion.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::auditors::sca::DetectedComponent;
use crate::error::Result;
use crate::ptk::{PtkAgentSnapshot, PtkScanResult};
use crate::types::{Finding, OwaspCategory, Severity};

/// Controls whether identical findings are deduplicated when compiling an [`OwaspAuditReport`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DeduplicationMode {
    /// Remove duplicate `(rule_id, location, evidence)` entries.
    #[default]
    Deduplicate,
    /// Retain every raw finding without deduplication.
    KeepAll,
}

impl DeduplicationMode {
    /// Returns `true` when identical findings should be deduplicated.
    #[must_use]
    pub const fn should_deduplicate(self) -> bool {
        matches!(self, Self::Deduplicate)
    }
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for bool {}
    impl Sealed for super::DeduplicationMode {}
}

/// Accepts either [`DeduplicationMode`] or a `bool` (`true` deduplicates identical findings).
pub trait IntoDeduplicationMode: sealed::Sealed {
    /// Converts this value into a [`DeduplicationMode`].
    fn into_deduplication_mode(self) -> DeduplicationMode;
}

impl IntoDeduplicationMode for DeduplicationMode {
    fn into_deduplication_mode(self) -> DeduplicationMode {
        self
    }
}

impl IntoDeduplicationMode for bool {
    fn into_deduplication_mode(self) -> DeduplicationMode {
        if self {
            DeduplicationMode::Deduplicate
        } else {
            DeduplicationMode::KeepAll
        }
    }
}

/// Severity breakdown across an [`OwaspAuditReport`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SeveritySummary {
    /// Total findings.
    pub total: usize,
    /// Critical findings count.
    pub critical: usize,
    /// High findings count.
    pub high: usize,
    /// Medium findings count.
    pub medium: usize,
    /// Low findings count.
    pub low: usize,
    /// Informational findings count.
    pub info: usize,
}

impl SeveritySummary {
    /// Computes severity totals from `findings`.
    #[must_use]
    pub fn from_findings(findings: &[Finding]) -> Self {
        let mut summary = Self {
            total: findings.len(),
            ..Self::default()
        };
        for finding in findings {
            match finding.severity {
                Severity::Critical => summary.critical += 1,
                Severity::High => summary.high += 1,
                Severity::Medium => summary.medium += 1,
                Severity::Low => summary.low += 1,
                Severity::Info => summary.info += 1,
            }
        }
        summary
    }
}

/// Complete defensive OWASP passive security audit report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct OwaspAuditReport {
    /// Primary audited target URL, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_url: Option<String>,
    /// Unix epoch timestamp in milliseconds when the report was compiled.
    pub generated_at_ms: u64,
    /// Severity breakdown across [`Self::findings`].
    pub summary: SeveritySummary,
    /// Counts grouped by OWASP Top 10:2021 category (`A01:2021`..`A10:2021`).
    pub category_counts: BTreeMap<String, usize>,
    /// Sorted (and optionally deduplicated) passive security findings.
    pub findings: Vec<Finding>,
    /// Client-side libraries detected by passive SCA.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub components: Vec<DetectedComponent>,
    /// Number of network responses observed passively by `on_response`.
    pub observed_responses: usize,
    /// Number of passive PTK modules loaded from `modules.json`.
    pub ptk_modules_loaded: usize,
    /// Optional passive metadata observed from `window.PTK_AGENT` on the page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ptk_agent: Option<PtkAgentSnapshot>,
}

impl OwaspAuditReport {
    /// Compiles an [`OwaspAuditReport`] from findings and metadata, sorting findings
    /// deterministically by descending severity, rule ID, and location.
    #[must_use]
    pub fn from_parts(
        target_url: Option<String>,
        mut findings: Vec<Finding>,
        components: Vec<DetectedComponent>,
        observed_responses: usize,
        ptk_modules_loaded: usize,
        ptk_agent: Option<PtkAgentSnapshot>,
        deduplicate: impl IntoDeduplicationMode,
    ) -> Self {
        if deduplicate.into_deduplication_mode().should_deduplicate() {
            deduplicate_findings(&mut findings);
        }
        sort_findings(&mut findings);
        let summary = SeveritySummary::from_findings(&findings);
        let category_counts = build_category_counts(&findings);

        Self {
            target_url,
            generated_at_ms: now_ms(),
            summary,
            category_counts,
            findings,
            components,
            observed_responses,
            ptk_modules_loaded,
            ptk_agent,
        }
    }

    /// Returns unique OWASP WSTG v4.2 references cited across all findings.
    #[must_use]
    pub fn wstg_references(&self) -> Vec<String> {
        let refs: BTreeSet<&str> = self
            .findings
            .iter()
            .filter_map(|finding| finding.wstg.as_deref())
            .collect();
        refs.into_iter().map(str::to_owned).collect()
    }

    /// Returns counts for every OWASP Top 10:2021 category (`A01:2021`..`A10:2021`).
    #[must_use]
    pub fn category_breakdown(&self) -> BTreeMap<OwaspCategory, usize> {
        let mut counts = BTreeMap::new();
        for finding in &self.findings {
            *counts.entry(finding.category).or_insert(0) += 1;
        }
        counts
    }

    /// Returns the highest [`Severity`] present among [`Self::findings`], or `None` when clean.
    #[must_use]
    pub fn highest_severity(&self) -> Option<Severity> {
        self.findings.iter().map(|finding| finding.severity).max()
    }

    /// Returns `true` when any finding has severity greater than or equal to `threshold`.
    #[must_use]
    pub fn exceeds_threshold(&self, threshold: Severity) -> bool {
        self.highest_severity()
            .is_some_and(|highest| highest >= threshold)
    }

    /// Exports all findings as a bidirectional [`PtkScanResult`] envelope.
    #[must_use]
    pub fn to_ptk_scan_result(&self) -> PtkScanResult {
        PtkScanResult::from_findings(self.target_url.clone(), &self.findings)
    }

    /// Serializes findings in PTK passive JSON format.
    ///
    /// # Errors
    ///
    /// Returns [`OwaspError::Json`](crate::OwaspError::Json) if serialization fails.
    pub fn to_ptk_json(&self) -> Result<String> {
        self.to_ptk_scan_result().to_json_string()
    }

    /// Serializes findings in pretty-printed PTK passive JSON format.
    ///
    /// # Errors
    ///
    /// Returns [`OwaspError::Json`](crate::OwaspError::Json) if serialization fails.
    pub fn to_ptk_json_pretty(&self) -> Result<String> {
        self.to_ptk_scan_result().to_json_pretty()
    }
}

fn deduplicate_findings(findings: &mut Vec<Finding>) {
    let mut seen: BTreeSet<(String, Option<String>, Option<String>)> = BTreeSet::new();
    findings.retain(|finding| {
        let key = (
            finding.rule_id.clone(),
            finding.location.clone(),
            finding.evidence.clone(),
        );
        seen.insert(key)
    });
}

fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|left, right| {
        right
            .severity
            .cmp(&left.severity)
            .then_with(|| left.rule_id.cmp(&right.rule_id))
            .then_with(|| left.location.cmp(&right.location))
            .then_with(|| left.evidence.cmp(&right.evidence))
    });
}

fn build_category_counts(findings: &[Finding]) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for finding in findings {
        *counts
            .entry(finding.category.code().to_owned())
            .or_insert(0) += 1;
    }
    counts
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}
