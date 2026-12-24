//! Unified OWASP ZAP alert model and JSON, SARIF 2.1.0, and Markdown exporters.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::config::ZapScanMode;
use crate::error::Result;

/// SARIF v2.1.0 JSON Schema URL.
pub const SARIF_SCHEMA_URL: &str = "https://json.schemastore.org/sarif-2.1.0.json";

const FNV1A_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A_PRIME: u64 = 0x0000_0100_0000_01b3;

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

    /// Serializes the report as compact JSON.
    ///
    /// # Errors
    ///
    /// Returns [`ZapError::Json`](crate::ZapError::Json) if serialization fails.
    pub fn to_json(&self) -> Result<String> {
        Ok(serde_json::to_string(self)?)
    }

    /// Serializes the report as pretty-printed JSON.
    ///
    /// # Errors
    ///
    /// Returns [`ZapError::Json`](crate::ZapError::Json) if serialization fails.
    pub fn to_json_pretty(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    /// Exports the report as a SARIF v2.1.0 JSON [`Value`].
    #[must_use]
    pub fn to_sarif(&self) -> Value {
        let mut rule_indices: BTreeMap<String, usize> = BTreeMap::new();
        let mut rules: Vec<Value> = Vec::new();

        for alert in &self.alerts {
            let rule_id = alert.sarif_rule_id();
            if rule_indices.contains_key(&rule_id) {
                continue;
            }
            let rule_idx = rules.len();
            rule_indices.insert(rule_id.clone(), rule_idx);

            let mut tags = vec![
                "security".to_owned(),
                "owasp-zap".to_owned(),
                self.scan_mode.as_str().to_owned(),
            ];
            if let Some(cwe) = alert.cwe_code() {
                tags.push(cwe);
            }
            for tag_key in alert.tags.keys() {
                if !tags.contains(tag_key) {
                    tags.push(tag_key.clone());
                }
            }
            let full_desc = if alert.description.is_empty() {
                alert.name.clone()
            } else {
                alert.description.clone()
            };
            rules.push(json!({
                "id": rule_id,
                "name": alert.name,
                "shortDescription": { "text": alert.name },
                "fullDescription": { "text": full_desc },
                "help": {
                    "text": alert.solution,
                    "markdown": format!("**Solution:** {}", alert.solution),
                },
                "defaultConfiguration": {
                    "level": alert.risk.sarif_level(),
                },
                "properties": {
                    "tags": tags,
                    "security-severity": alert.risk.security_severity_score(),
                    "cwe": alert.cwe_code(),
                    "wascId": alert.wasc_id,
                    "zapPluginId": alert.plugin_id,
                }
            }));
        }

        let results: Vec<Value> = self
            .alerts
            .iter()
            .map(|alert| {
                let rule_id = alert.sarif_rule_id();
                let rule_index = rule_indices.get(&rule_id).copied().unwrap_or(0);
                let uri = if alert.url.is_empty() {
                    self.target_url.as_deref().unwrap_or("about:blank")
                } else {
                    alert.url.as_str()
                };
                let message = if alert.description.is_empty() {
                    alert.name.clone()
                } else {
                    format!("{}: {}", alert.name, alert.description)
                };
                let fp_seed = format!("{rule_id}|{uri}|{}|{}", alert.param, alert.evidence);
                json!({
                    "ruleId": rule_id,
                    "ruleIndex": rule_index,
                    "level": alert.risk.sarif_level(),
                    "message": { "text": message },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": { "uri": uri }
                        },
                        "logicalLocations": [{
                            "name": uri,
                            "kind": "url"
                        }]
                    }],
                    "partialFingerprints": {
                        "primaryLocationLineHash": fnv1a_hex(&fp_seed)
                    },
                    "properties": {
                        "risk": alert.risk.as_str(),
                        "confidence": alert.confidence.as_str(),
                        "method": alert.method,
                        "param": alert.param,
                        "evidence": alert.evidence,
                        "cwe": alert.cwe_code(),
                    }
                })
            })
            .collect();

        json!({
            "$schema": SARIF_SCHEMA_URL,
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "OWASP ZAP (seleniumbase-rs-plugin-zap)",
                        "version": env!("CARGO_PKG_VERSION"),
                        "informationUri": "https://www.zaproxy.org/",
                        "rules": rules
                    }
                },
                "results": results
            }]
        })
    }

    /// Serializes the SARIF v2.1.0 representation as pretty-printed JSON.
    ///
    /// # Errors
    ///
    /// Returns [`ZapError::Json`](crate::ZapError::Json) if serialization fails.
    pub fn to_sarif_json_pretty(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(&self.to_sarif())?)
    }

    /// Renders a Markdown summary and alert listing.
    #[must_use]
    pub fn to_markdown(&self) -> String {
        let mut out = String::new();
        let target = self.target_url.as_deref().unwrap_or("(all targets)");
        let _ = writeln!(out, "# OWASP ZAP Security Report");
        let _ = writeln!(out);
        let _ = writeln!(out, "- **Target:** `{target}`");
        let _ = writeln!(out, "- **Scan Mode:** `{}`", self.scan_mode.as_str());
        let _ = writeln!(out, "- **Total Alerts:** {}", self.summary.total);
        let _ = writeln!(out);
        let _ = writeln!(out, "## Severity Summary");
        let _ = writeln!(out);
        let _ = writeln!(out, "| High | Medium | Low | Informational | Total |");
        let _ = writeln!(out, "|---:|---:|---:|---:|---:|");
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} |",
            self.summary.high,
            self.summary.medium,
            self.summary.low,
            self.summary.informational,
            self.summary.total
        );
        let _ = writeln!(out);
        let _ = writeln!(out, "## Alerts");
        let _ = writeln!(out);
        if self.alerts.is_empty() {
            let _ = writeln!(out, "No OWASP ZAP alerts were reported.");
            return out;
        }
        for (idx, alert) in self.alerts.iter().enumerate() {
            let _ = writeln!(
                out,
                "### {}. [{}] {} (`{}`)",
                idx + 1,
                alert.risk.as_str().to_ascii_uppercase(),
                alert.name,
                alert.sarif_rule_id()
            );
            let _ = writeln!(out, "- **URL:** `{}` (`{}`)", alert.url, alert.method);
            let _ = writeln!(out, "- **Confidence:** `{}`", alert.confidence.as_str());
            if let Some(cwe) = alert.cwe_code() {
                let _ = writeln!(out, "- **CWE:** {cwe}");
            }
            if !alert.param.is_empty() {
                let _ = writeln!(out, "- **Parameter:** `{}`", alert.param);
            }
            if !alert.evidence.is_empty() {
                let _ = writeln!(out, "- **Evidence:** `{}`", alert.evidence);
            }
            if !alert.description.is_empty() {
                let _ = writeln!(out, "- **Description:** {}", alert.description);
            }
            if !alert.solution.is_empty() {
                let _ = writeln!(out, "- **Solution:** {}", alert.solution);
            }
            let _ = writeln!(out);
        }
        out
    }
}

fn now_epoch_ms() -> u64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(elapsed) => u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
        Err(_) => 0,
    }
}

fn fnv1a_hex(input: &str) -> String {
    let mut hash = FNV1A_OFFSET_BASIS;
    for byte in input.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(FNV1A_PRIME);
    }
    format!("{hash:016x}")
}
