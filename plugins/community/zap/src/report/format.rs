//! SARIF v2.1.0 and Markdown rendering for [`ZapReport`].

use std::collections::BTreeMap;
use std::fmt::Write as _;

use seleniumbase_rs_security_common::sarif::{
    SarifDriver, SarifResultSpec, SarifRuleSpec, build_sarif_report, build_sarif_result,
    build_sarif_rule,
};
use serde_json::{Value, json};

use crate::error::Result;

use super::ZapReport;

impl ZapReport {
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
            rules.push(build_sarif_rule(&SarifRuleSpec {
                id: &rule_id,
                name: &alert.name,
                full_description: &alert.description,
                help_text: &alert.solution,
                help_label: "Solution",
                level: alert.risk.sarif_level(),
                properties: json!({
                    "tags": tags,
                    "security-severity": alert.risk.security_severity_score(),
                    "cwe": alert.cwe_code(),
                    "wascId": alert.wasc_id,
                    "zapPluginId": alert.plugin_id,
                }),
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
                build_sarif_result(&SarifResultSpec {
                    rule_id: &rule_id,
                    rule_index,
                    level: alert.risk.sarif_level(),
                    message: &message,
                    uri,
                    logical_kind: "url",
                    fingerprint_seed: &fp_seed,
                    properties: json!({
                        "risk": alert.risk.as_str(),
                        "confidence": alert.confidence.as_str(),
                        "method": alert.method,
                        "param": alert.param,
                        "evidence": alert.evidence,
                        "cwe": alert.cwe_code(),
                    }),
                })
            })
            .collect();

        build_sarif_report(
            SarifDriver {
                name: "OWASP ZAP (seleniumbase-rs-plugin-zap)",
                version: env!("CARGO_PKG_VERSION"),
                information_uri: "https://www.zaproxy.org/",
                execution_successful: None,
            },
            rules,
            results,
        )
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
