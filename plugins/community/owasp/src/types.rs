//! Core domain types for passive OWASP security auditing.

use serde::{Deserialize, Serialize};

pub use crate::sanitize::{redact_secret, url_host, url_origin};
pub use crate::taxonomy::{AuditorKind, OwaspCategory, Severity};

/// A single defensive passive security audit finding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Finding {
    /// Stable rule identifier (for example `OWASP-HDR-HSTS-MISSING`).
    pub rule_id: String,
    /// Short finding title.
    pub title: String,
    /// Detailed explanation of the observed passive posture weakness.
    pub description: String,
    /// Normalized severity level.
    pub severity: Severity,
    /// Mapped OWASP Top 10:2021 category.
    pub category: OwaspCategory,
    /// Passive auditor that emitted the finding.
    pub auditor: AuditorKind,
    /// Optional MITRE CWE numeric identifier (for example `693` for `CWE-693`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwe: Option<u32>,
    /// Optional OWASP Web Security Testing Guide v4.2 identifier (for example `WSTG-CONF-07`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wstg: Option<String>,
    /// Affected URL, header name, cookie name, storage key, or DOM reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    /// Redacted or structural evidence observed passively.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
    /// Actionable defensive remediation guidance.
    pub remediation: String,
    /// Additional taxonomy or classification tags.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}

impl Finding {
    /// Creates a finding with required metadata and empty optional fields.
    #[must_use]
    pub fn new(
        rule_id: impl Into<String>,
        title: impl Into<String>,
        severity: Severity,
        category: OwaspCategory,
        auditor: AuditorKind,
    ) -> Self {
        Self {
            rule_id: rule_id.into(),
            title: title.into(),
            description: String::new(),
            severity,
            category,
            auditor,
            cwe: None,
            wstg: None,
            location: None,
            evidence: None,
            remediation: String::new(),
            tags: Vec::new(),
        }
    }

    /// Sets the detailed description.
    #[must_use]
    pub fn description(mut self, description: impl Into<String>) -> Self {
        self.description = description.into();
        self
    }

    /// Sets the numeric CWE identifier.
    #[must_use]
    pub fn cwe(mut self, cwe: u32) -> Self {
        self.cwe = Some(cwe);
        self
    }

    /// Sets the OWASP WSTG v4.2 test identifier.
    #[must_use]
    pub fn wstg(mut self, wstg: impl Into<String>) -> Self {
        self.wstg = Some(wstg.into());
        self
    }

    /// Sets the finding location (URL, header, cookie, or DOM path).
    #[must_use]
    pub fn location(mut self, location: impl Into<String>) -> Self {
        self.location = Some(location.into());
        self
    }

    /// Sets the redacted/safe structural evidence snippet.
    #[must_use]
    pub fn evidence(mut self, evidence: impl Into<String>) -> Self {
        self.evidence = Some(evidence.into());
        self
    }

    /// Sets remediation guidance.
    #[must_use]
    pub fn remediation(mut self, remediation: impl Into<String>) -> Self {
        self.remediation = remediation.into();
        self
    }

    /// Appends a classification tag.
    #[must_use]
    pub fn tag(mut self, tag: impl Into<String>) -> Self {
        let tag = tag.into();
        if !self.tags.contains(&tag) {
            self.tags.push(tag);
        }
        self
    }

    /// Formatted `CWE-<id>` string when [`Self::cwe`] is present.
    #[must_use]
    pub fn cwe_code(&self) -> Option<String> {
        self.cwe.map(|id| format!("CWE-{id}"))
    }
}
