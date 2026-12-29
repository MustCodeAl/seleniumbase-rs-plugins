//! Unified OWASP ZAP alert model and JSON, SARIF 2.1.0, and Markdown exporters.

mod format;

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

pub use seleniumbase_rs_security_common::sarif::SARIF_SCHEMA_URL;
use serde::{Deserialize, Serialize};

use crate::config::ZapScanMode;

/// OWASP ZAP alert risk rating.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum ZapRisk {
    /// Informational finding (ZAP riskId `0`).
    #[default]
    Informational,
    /// Low-risk finding (ZAP riskId `1`).
    Low,
    /// Medium-risk finding (ZAP riskId `2`).
    Medium,
    /// High-risk finding (ZAP riskId `3`).
    High,
}

impl ZapRisk {
    /// Parses ZAP risk labels (`"High"`, `"Medium"`, `"Low"`, `"Informational"`, or numeric `"0"`..`"3"`).
    #[must_use]
    pub fn parse_zap(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "high" | "3" => Self::High,
            "medium" | "2" => Self::Medium,
            "low" | "1" => Self::Low,
            _ => Self::Informational,
        }
    }

    /// ZAP numeric `riskId` query parameter value (`"0"`..`"3"`).
    #[must_use]
    pub const fn risk_id(self) -> &'static str {
        match self {
            Self::Informational => "0",
            Self::Low => "1",
            Self::Medium => "2",
            Self::High => "3",
        }
    }

    /// Lowercase severity label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Informational => "informational",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }

    /// SARIF 2.1.0 reporting level.
    #[must_use]
    pub const fn sarif_level(self) -> &'static str {
        match self {
            Self::High => "error",
            Self::Medium => "warning",
            Self::Low | Self::Informational => "note",
        }
    }

    /// GitHub Code Scanning `security-severity` score string (`0.0`..`10.0`).
    #[must_use]
    pub const fn security_severity_score(self) -> &'static str {
        match self {
            Self::High => "8.0",
            Self::Medium => "5.5",
            Self::Low => "3.0",
            Self::Informational => "1.0",
        }
    }
}

/// OWASP ZAP alert confidence rating.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum ZapConfidence {
    /// Marked false positive.
    FalsePositive,
    /// Low confidence.
    Low,
    /// Medium confidence.
    #[default]
    Medium,
    /// High confidence.
    High,
    /// Confirmed by a security engineer.
    UserConfirmed,
}

impl ZapConfidence {
    /// Parses ZAP confidence strings (`"False Positive"`, `"Low"`, `"Medium"`, `"High"`, `"User Confirmed"`).
    #[must_use]
    pub fn parse_zap(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "false positive" | "false-positive" | "0" => Self::FalsePositive,
            "low" | "1" => Self::Low,
            "high" | "3" => Self::High,
            "user confirmed" | "user-confirmed" | "4" => Self::UserConfirmed,
            _ => Self::Medium,
        }
    }

    /// Lowercase confidence label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FalsePositive => "false-positive",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::UserConfirmed => "user-confirmed",
        }
    }
}

/// One normalized OWASP ZAP alert fetched from `/JSON/alert/view/alerts/`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ZapAlert {
    /// Numeric ZAP rule/plugin ID (for example `"10038"`).
    pub plugin_id: String,
    /// Alert reference identifier (for example `"10038-1"`).
    pub alert_ref: String,
    /// Short alert title.
    pub name: String,
    /// Alert risk severity.
    pub risk: ZapRisk,
    /// Alert confidence rating.
    pub confidence: ZapConfidence,
    /// Target URL where the alert occurred.
    pub url: String,
    /// HTTP method (`GET`, `POST`, etc.).
    pub method: String,
    /// Parameter or header name if reported by ZAP.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub param: String,
    /// Matched evidence excerpt if reported by ZAP.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub evidence: String,
    /// Detailed issue description.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    /// Remediation guidance from ZAP.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub solution: String,
    /// Reference links returned by ZAP.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reference: String,
    /// Optional CWE numeric identifier (`CWE-<n>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwe_id: Option<u32>,
    /// Optional WASC Threat Classification numeric identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wasc_id: Option<u32>,
    /// Optional ZAP alert tags (for example OWASP Top 10 tags).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tags: BTreeMap<String, String>,
}

impl ZapAlert {
    /// Formats [`Self::cwe_id`] as `"CWE-<n>"` when present.
    #[must_use]
    pub fn cwe_code(&self) -> Option<String> {
        self.cwe_id.map(|id| format!("CWE-{id}"))
    }

    /// Stable rule ID used in SARIF output (`ZAP-<plugin_id>` or `ZAP-<alert_ref>`).
    #[must_use]
    pub fn sarif_rule_id(&self) -> String {
        let base = if !self.alert_ref.trim().is_empty() {
            self.alert_ref.trim()
        } else if !self.plugin_id.trim().is_empty() {
            self.plugin_id.trim()
        } else {
            "unknown"
        };
        format!("ZAP-{base}")
    }
}

/// Risk counts across a [`ZapReport`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ZapSeveritySummary {
    /// Total alerts in the report.
    pub total: usize,
    /// High-risk alerts.
    pub high: usize,
    /// Medium-risk alerts.
    pub medium: usize,
    /// Low-risk alerts.
    pub low: usize,
    /// Informational alerts.
    pub informational: usize,
}

impl ZapSeveritySummary {
    /// Counts alerts by risk rating.
    #[must_use]
    pub fn from_alerts(alerts: &[ZapAlert]) -> Self {
        let mut summary = Self {
            total: alerts.len(),
            ..Self::default()
        };
        for alert in alerts {
            match alert.risk {
                ZapRisk::High => summary.high += 1,
                ZapRisk::Medium => summary.medium += 1,
                ZapRisk::Low => summary.low += 1,
                ZapRisk::Informational => summary.informational += 1,
            }
        }
        summary
    }
}

/// Unified OWASP ZAP findings report exportable as JSON, SARIF 2.1.0, and Markdown.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ZapReport {
    /// Base URL filtered for this report, if specified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_url: Option<String>,
    /// Unix epoch timestamp in milliseconds when the report was compiled.
    pub generated_at_ms: u64,
    /// Active scan mode configured during the run.
    pub scan_mode: ZapScanMode,
    /// Severity totals across [`Self::alerts`].
    pub summary: ZapSeveritySummary,
    /// Deterministically ordered ZAP alerts.
    pub alerts: Vec<ZapAlert>,
}

impl ZapReport {
    /// Compiles a deterministically ordered [`ZapReport`] from raw alerts.
    #[must_use]
    pub fn from_alerts(
        target_url: Option<String>,
        scan_mode: ZapScanMode,
        mut alerts: Vec<ZapAlert>,
    ) -> Self {
        alerts.sort_by(|left, right| {
            right
                .risk
                .cmp(&left.risk)
                .then_with(|| left.plugin_id.cmp(&right.plugin_id))
                .then_with(|| left.url.cmp(&right.url))
                .then_with(|| left.param.cmp(&right.param))
                .then_with(|| left.name.cmp(&right.name))
        });
        let summary = ZapSeveritySummary::from_alerts(&alerts);
        Self {
            target_url,
            generated_at_ms: now_epoch_ms(),
            scan_mode,
            summary,
            alerts,
        }
    }
}

fn now_epoch_ms() -> u64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(elapsed) => u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
        Err(_) => 0,
    }
}
