//! Markdown and SARIF v2.1.0 report rendering for [`OwaspAuditReport`].

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde_json::{Value, json};

use crate::error::{OwaspError, Result};

use super::model::OwaspAuditReport;

/// SARIF v2.1.0 JSON Schema URL.
pub const SARIF_SCHEMA_URL: &str = "https://json.schemastore.org/sarif-2.1.0.json";

const FNV1A_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A_PRIME: u64 = 0x0100_0000_01b3;

impl OwaspAuditReport {
    /// Renders a clean Markdown executive summary and findings report.
    #[must_use]
    pub fn to_markdown(&self) -> String {
        let mut md = String::new();
        let target = self.target_url.as_deref().unwrap_or("(unspecified target)");
        let _ = writeln!(md, "# OWASP Passive Security Audit Report");
        let _ = writeln!(md);
        let _ = writeln!(md, "- **Target:** `{target}`");
        let _ = writeln!(md, "- **Observed Responses:** {}", self.observed_responses);
        let _ = writeln!(md, "- **PTK Passive Modules:** {}", self.ptk_modules_loaded);
        let _ = writeln!(md, "- **Total Findings:** {}", self.summary.total);
        let _ = writeln!(md);

        let _ = writeln!(md, "## Severity Summary");
        let _ = writeln!(md);
        let _ = writeln!(md, "| Critical | High | Medium | Low | Info | Total |");
        let _ = writeln!(md, "|---:|---:|---:|---:|---:|---:|");
        let _ = writeln!(
            md,
            "| {} | {} | {} | {} | {} | {} |",
            self.summary.critical,
            self.summary.high,
            self.summary.medium,
            self.summary.low,
            self.summary.info,
            self.summary.total
        );
        let _ = writeln!(md);

        if !self.category_counts.is_empty() {
            let _ = writeln!(md, "## OWASP Top 10:2021 Breakdown");
            let _ = writeln!(md);
            let _ = writeln!(md, "| Category | Findings |");
            let _ = writeln!(md, "|---|---:|");
            for (cat, count) in &self.category_counts {
                let _ = writeln!(md, "| {cat} | {count} |");
            }
            let _ = writeln!(md);
        }

        if !self.components.is_empty() {
            let _ = writeln!(md, "## Client-Side Libraries (SCA)");
            let _ = writeln!(md);
            let _ = writeln!(md, "| Library | Version | Status | Source |");
            let _ = writeln!(md, "|---|---|---|---|");
            for comp in &self.components {
                let _ = writeln!(
                    md,
                    "| {} | {} | {:?} | `{}` |",
                    comp.name, comp.version, comp.status, comp.source
                );
            }
            let _ = writeln!(md);
        }

        let _ = writeln!(md, "## Findings");
        let _ = writeln!(md);
        if self.findings.is_empty() {
            let _ = writeln!(md, "No passive security posture issues were detected.");
            return md;
        }

        for (idx, finding) in self.findings.iter().enumerate() {
            let _ = writeln!(
                md,
                "### {}. [{}] {} (`{}`)",
                idx + 1,
                finding.severity.as_str().to_ascii_uppercase(),
                finding.title,
                finding.rule_id
            );
            let _ = writeln!(md, "- **OWASP Top 10:** {}", finding.category);
            if let Some(cwe) = finding.cwe_code() {
                let _ = writeln!(md, "- **CWE:** {cwe}");
            }
            if let Some(wstg) = &finding.wstg {
                let _ = writeln!(md, "- **WSTG v4.2:** {wstg}");
            }
            if let Some(loc) = &finding.location {
                let _ = writeln!(md, "- **Location:** `{loc}`");
            }
            if let Some(ev) = &finding.evidence {
                let _ = writeln!(md, "- **Evidence:** `{ev}`");
            }
            if !finding.description.is_empty() {
                let _ = writeln!(md, "- **Description:** {}", finding.description);
            }
            if !finding.remediation.is_empty() {
                let _ = writeln!(md, "- **Remediation:** {}", finding.remediation);
            }
            let _ = writeln!(md);
        }
        md
    }

    /// Exports the report as a SARIF v2.1.0 JSON [`Value`].
    #[must_use]
    pub fn to_sarif(&self) -> Value {
        let mut rule_indices: BTreeMap<&str, usize> = BTreeMap::new();
        let mut rules: Vec<Value> = Vec::new();

        for finding in &self.findings {
            if !rule_indices.contains_key(finding.rule_id.as_str()) {
                let idx = rules.len();
                rule_indices.insert(finding.rule_id.as_str(), idx);
                let mut tags = vec![
                    Cow::Borrowed("security"),
                    Cow::Borrowed("passive"),
                    Cow::Borrowed(finding.category.code()),
                ];
                if let Some(cwe) = finding.cwe_code() {
                    tags.push(Cow::Owned(cwe));
                }
                if let Some(wstg) = finding.wstg.as_deref() {
                    tags.push(Cow::Borrowed(wstg));
                }
                for tag in &finding.tags {
                    let borrowed = Cow::Borrowed(tag.as_str());
                    if !tags.contains(&borrowed) {
                        tags.push(borrowed);
                    }
                }
                let full_desc = if finding.description.is_empty() {
                    finding.title.as_str()
                } else {
                    finding.description.as_str()
                };
                rules.push(json!({
                    "id": finding.rule_id,
                    "name": finding.title,
                    "shortDescription": { "text": finding.title },
                    "fullDescription": { "text": full_desc },
                    "help": {
                        "text": finding.remediation,
                        "markdown": format!("**Remediation:** {}", finding.remediation),
                    },
                    "defaultConfiguration": {
                        "level": finding.severity.sarif_level(),
                    },
                    "properties": {
                        "tags": tags,
                        "precision": "high",
                        "security-severity": finding.severity.security_severity_score(),
                        "owasp": finding.category.code(),
                        "cwe": finding.cwe_code(),
                        "wstg": finding.wstg,
                    }
                }));
            }
        }

        let results: Vec<Value> = self
            .findings
            .iter()
            .map(|finding| {
                let rule_index = rule_indices
                    .get(finding.rule_id.as_str())
                    .copied()
                    .unwrap_or(0);
                let uri = finding
                    .location
                    .as_deref()
                    .or(self.target_url.as_deref())
                    .unwrap_or("about:blank");
                let msg = if finding.description.is_empty() {
                    Cow::Borrowed(finding.title.as_str())
                } else {
                    Cow::Owned(format!("{}: {}", finding.title, finding.description))
                };
                let fp_input = format!(
                    "{}|{}|{}",
                    finding.rule_id,
                    uri,
                    finding.evidence.as_deref().unwrap_or("")
                );
                let fingerprint = fnv1a_hex(&fp_input);

                json!({
                    "ruleId": finding.rule_id,
                    "ruleIndex": rule_index,
                    "level": finding.severity.sarif_level(),
                    "message": { "text": msg },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {
                                    "uri": uri,
                                }
                            },
                            "logicalLocations": [
                                {
                                    "name": uri,
                                    "kind": finding.auditor.as_str(),
                                }
                            ]
                        }
                    ],
                    "partialFingerprints": {
                        "primaryLocationLineHash": fingerprint,
                    },
                    "properties": {
                        "severity": finding.severity.as_str(),
                        "auditor": finding.auditor.as_str(),
                        "owasp": finding.category.code(),
                        "cwe": finding.cwe_code(),
                        "wstg": finding.wstg,
                        "evidence": finding.evidence,
                        "remediation": finding.remediation,
                    }
                })
            })
            .collect();

        json!({
            "$schema": SARIF_SCHEMA_URL,
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "seleniumbase-rs-plugin-owasp",
                            "version": env!("CARGO_PKG_VERSION"),
                            "informationUri": "https://github.com/MustCodeAl/seleniumbase-rs-plugins",
                            "rules": rules,
                        }
                    },
                    "invocations": [
                        {
                            "executionSuccessful": true,
                        }
                    ],
                    "results": results,
                }
            ]
        })
    }

    /// Serializes the SARIF v2.1.0 report as compact JSON.
    ///
    /// # Errors
    ///
    /// Returns [`OwaspError::Json`] if serialization fails.
    pub fn to_sarif_json(&self) -> Result<String> {
        serde_json::to_string(&self.to_sarif()).map_err(|source| OwaspError::Json {
            context: "serializing SARIF v2.1.0 report".to_owned(),
            source,
        })
    }

    /// Serializes the SARIF v2.1.0 report as pretty-printed JSON.
    ///
    /// # Errors
    ///
    /// Returns [`OwaspError::Json`] if serialization fails.
    pub fn to_sarif_json_pretty(&self) -> Result<String> {
        serde_json::to_string_pretty(&self.to_sarif()).map_err(|source| OwaspError::Json {
            context: "serializing SARIF v2.1.0 report".to_owned(),
            source,
        })
    }
}

fn fnv1a_hex(input: &str) -> String {
    let mut hash: u64 = FNV1A_OFFSET_BASIS;
    for byte in input.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(FNV1A_PRIME);
    }
    format!("{hash:016x}")
}
