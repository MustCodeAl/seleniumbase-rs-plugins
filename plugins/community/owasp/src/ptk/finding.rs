//! OWASP PTK finding model, severity counters, and bidirectional [`Finding`] conversion.

use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::types::{AuditorKind, Finding, OwaspCategory, Severity, redact_secret};

use super::catalog::parse_cwe_number;
use super::types::PtkEngine;

/// Default confidence percentage assigned to deterministic passive findings.
const FULL_CONFIDENCE: u8 = 100;

/// A single finding formatted in the OWASP PTK passive report schema.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct PtkFinding {
    /// Unique finding or rule identifier.
    pub id: String,
    /// PTK engine that emitted or maps to this finding.
    pub engine: PtkEngine,
    /// Finding title/name.
    pub name: String,
    /// Base declared severity.
    pub severity: Severity,
    /// Effective severity after context/confidence evaluation.
    pub effective_severity: Severity,
    /// OWASP Top 10:2021 tag (`A01:2021`..`A10:2021`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owasp: Option<String>,
    /// MITRE CWE reference (for example `CWE-693`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwe: Option<String>,
    /// OWASP WSTG v4.2 identifier (for example `WSTG-CONF-07`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wstg: Option<String>,
    /// Affected URL, header, cookie, or DOM location.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Redacted/structural evidence snippet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
    /// Detailed vulnerability/posture description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Recommended defensive remediation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
    /// Optional PTK module identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module_id: Option<String>,
    /// Optional PTK rule identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    /// Confidence score (0–100) when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<u8>,
}

impl PtkFinding {
    /// Creates a [`PtkFinding`] where `effective_severity` defaults to `severity`.
    #[must_use]
    pub fn new(
        id: impl Into<String>,
        engine: PtkEngine,
        name: impl Into<String>,
        severity: Severity,
    ) -> Self {
        Self {
            id: id.into(),
            engine,
            name: name.into(),
            severity,
            effective_severity: severity,
            owasp: None,
            cwe: None,
            wstg: None,
            url: None,
            evidence: None,
            description: None,
            remediation: None,
            module_id: None,
            rule_id: None,
            confidence: None,
        }
    }

    /// Computes effective severity given base severity and confidence (0–100).
    #[must_use]
    pub fn effective_severity_for(base: Severity, confidence: Option<u8>) -> Severity {
        const LOW_CONFIDENCE_THRESHOLD: u8 = 40;
        match confidence {
            Some(score) if score < LOW_CONFIDENCE_THRESHOLD => match base {
                Severity::Critical => Severity::High,
                Severity::High => Severity::Medium,
                Severity::Medium => Severity::Low,
                Severity::Low | Severity::Info => Severity::Info,
            },
            _ => base,
        }
    }

    /// Converts an internal [`Finding`] into a [`PtkFinding`].
    #[must_use]
    pub fn from_finding(finding: &Finding) -> Self {
        Self::from(finding.clone())
    }

    /// Converts this PTK finding into an internal [`Finding`].
    #[must_use]
    pub fn to_finding(&self) -> Finding {
        let category = self
            .owasp
            .as_deref()
            .and_then(|s| OwaspCategory::from_str(s).ok())
            .unwrap_or(OwaspCategory::A05SecurityMisconfiguration);
        let auditor = match self.engine {
            PtkEngine::Sca => AuditorKind::Sca,
            PtkEngine::IastPassive
            | PtkEngine::SastPassive
            | PtkEngine::DastPassive
            | PtkEngine::Passive => AuditorKind::Ptk,
        };
        let mut out = Finding::new(
            self.rule_id.as_deref().unwrap_or(&self.id),
            self.name.as_str(),
            self.effective_severity,
            category,
            auditor,
        )
        .tag(format!("ptk:{}", self.engine.as_str()));

        if let Some(desc) = self.description.as_deref() {
            out = out.description(desc);
        }
        if let Some(cwe_raw) = self.cwe.as_deref()
            && let Some(cwe_num) = parse_cwe_number(cwe_raw)
        {
            out = out.cwe(cwe_num);
        }
        if let Some(wstg) = self.wstg.as_deref() {
            out = out.wstg(wstg);
        }
        if let Some(url) = self.url.as_deref() {
            out = out.location(url);
        }
        if let Some(evidence) = self.evidence.as_deref() {
            out = out.evidence(redact_potential_jwt(evidence));
        }
        if let Some(remediation) = self.remediation.as_deref() {
            out = out.remediation(remediation);
        }
        out
    }
}

fn engine_for(auditor: AuditorKind) -> PtkEngine {
    match auditor {
        AuditorKind::Headers | AuditorKind::Cookies | AuditorKind::Jwt | AuditorKind::Exposure => {
            PtkEngine::DastPassive
        }
        AuditorKind::Dom => PtkEngine::IastPassive,
        AuditorKind::Sca => PtkEngine::Sca,
        AuditorKind::Ptk => PtkEngine::Passive,
    }
}

impl From<Finding> for PtkFinding {
    fn from(finding: Finding) -> Self {
        let engine = engine_for(finding.auditor);
        let owasp = Some(finding.category.code().to_owned());
        let cwe = finding.cwe_code();
        let module_id = Some(format!("sbrs-owasp-{}", finding.auditor.as_str()));
        Self {
            id: finding.rule_id.clone(),
            engine,
            name: finding.title,
            severity: finding.severity,
            effective_severity: finding.severity,
            owasp,
            cwe,
            wstg: finding.wstg,
            url: finding.location,
            evidence: finding.evidence,
            description: (!finding.description.is_empty()).then_some(finding.description),
            remediation: (!finding.remediation.is_empty()).then_some(finding.remediation),
            module_id,
            rule_id: Some(finding.rule_id),
            confidence: Some(FULL_CONFIDENCE),
        }
    }
}

impl From<&Finding> for PtkFinding {
    fn from(finding: &Finding) -> Self {
        Self::from_finding(finding)
    }
}

fn redact_potential_jwt(text: &str) -> String {
    if text.starts_with("eyJ") && text.matches('.').count() == 2 {
        return redact_secret(text);
    }
    text.to_owned()
}

/// Severity breakdown counters in a PTK scan result.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct PtkStats {
    /// Total findings count.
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

impl PtkStats {
    /// Computes counts using each finding's `effective_severity`.
    #[must_use]
    pub fn from_findings(findings: &[PtkFinding]) -> Self {
        let mut stats = Self {
            total: findings.len(),
            ..Self::default()
        };
        for finding in findings {
            match finding.effective_severity {
                Severity::Critical => stats.critical += 1,
                Severity::High => stats.high += 1,
                Severity::Medium => stats.medium += 1,
                Severity::Low => stats.low += 1,
                Severity::Info => stats.info += 1,
            }
        }
        stats
    }
}
