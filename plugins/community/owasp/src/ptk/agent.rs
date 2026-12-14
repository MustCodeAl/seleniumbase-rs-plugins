//! OWASP PTK passive scan results, finding conversions, and `window.PTK_AGENT` snapshots.

use std::str::FromStr;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{OwaspError, Result};
use crate::types::{AuditorKind, Finding, OwaspCategory, Severity, redact_secret};

use super::catalog::{
    is_passive_entry, normalize_cwe_string, parse_cwe_number, parse_metadata, str_field,
};
use super::types::PtkEngine;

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
        let engine = match finding.auditor {
            AuditorKind::Headers | AuditorKind::Cookies | AuditorKind::Jwt => {
                PtkEngine::DastPassive
            }
            AuditorKind::Dom => PtkEngine::IastPassive,
            AuditorKind::Sca => PtkEngine::Sca,
            AuditorKind::Ptk => PtkEngine::Passive,
        };
        const FULL_CONFIDENCE: u8 = 100;
        Self {
            id: finding.rule_id.clone(),
            engine,
            name: finding.title.clone(),
            severity: finding.severity,
            effective_severity: finding.severity,
            owasp: Some(finding.category.code().to_owned()),
            cwe: finding.cwe_code(),
            wstg: finding.wstg.clone(),
            url: finding.location.clone(),
            evidence: finding.evidence.clone(),
            description: (!finding.description.is_empty()).then(|| finding.description.clone()),
            remediation: (!finding.remediation.is_empty()).then(|| finding.remediation.clone()),
            module_id: Some(format!("sbrs-owasp-{}", finding.auditor.as_str())),
            rule_id: Some(finding.rule_id.clone()),
            confidence: Some(FULL_CONFIDENCE),
        }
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
            PtkEngine::IastPassive | PtkEngine::SastPassive => AuditorKind::Ptk,
            PtkEngine::DastPassive | PtkEngine::Passive => AuditorKind::Ptk,
        };
        let mut out = Finding::new(
            self.rule_id.as_deref().unwrap_or(&self.id),
            self.name.clone(),
            self.effective_severity,
            category,
            auditor,
        )
        .tag(format!("ptk:{}", self.engine.as_str()));

        if let Some(desc) = &self.description {
            out = out.description(desc.clone());
        }
        if let Some(cwe_raw) = &self.cwe
            && let Some(cwe_num) = parse_cwe_number(cwe_raw)
        {
            out = out.cwe(cwe_num);
        }
        if let Some(wstg) = &self.wstg {
            out = out.wstg(wstg.clone());
        }
        if let Some(url) = &self.url {
            out = out.location(url.clone());
        }
        if let Some(evidence) = &self.evidence {
            out = out.evidence(redact_potential_jwt(evidence));
        }
        if let Some(remediation) = &self.remediation {
            out = out.remediation(remediation.clone());
        }
        out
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

/// Bidirectional passive scan envelope matching `DenisPodgurskii/pentestkit` schemas.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct PtkScanResult {
    /// Envelope schema version.
    pub schema_version: String,
    /// Scanner identifier.
    pub scanner: String,
    /// Primary audited target URL, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Primary scan engine.
    pub engine: PtkEngine,
    /// Always `"passive"` for defensive posture audits.
    pub scan_mode: String,
    /// Effective severity counters.
    pub stats: PtkStats,
    /// Normalized findings list.
    pub findings: Vec<PtkFinding>,
}

impl PtkScanResult {
    /// Builds a [`PtkScanResult`] from passive [`Finding`] entries.
    #[must_use]
    pub fn from_findings(target: Option<String>, findings: &[Finding]) -> Self {
        let ptk_findings: Vec<PtkFinding> = findings.iter().map(PtkFinding::from_finding).collect();
        let stats = PtkStats::from_findings(&ptk_findings);
        Self {
            schema_version: "1.0.0".to_owned(),
            scanner: "owasp-ptk-passive".to_owned(),
            target,
            engine: PtkEngine::Passive,
            scan_mode: "passive".to_owned(),
            stats,
            findings: ptk_findings,
        }
    }

    /// Returns the highest `effective_severity` present in the scan, if any.
    #[must_use]
    pub fn effective_severity(&self) -> Option<Severity> {
        self.findings.iter().map(|f| f.effective_severity).max()
    }

    /// Converts all PTK findings back into internal [`Finding`] structs.
    #[must_use]
    pub fn to_findings(&self) -> Vec<Finding> {
        self.findings.iter().map(PtkFinding::to_finding).collect()
    }

    /// Serializes this scan result as compact JSON.
    ///
    /// # Errors
    ///
    /// Returns [`OwaspError::Json`] if serialization fails.
    pub fn to_json_string(&self) -> Result<String> {
        serde_json::to_string(self).map_err(|source| OwaspError::Json {
            context: "serializing PTK scan result".to_owned(),
            source,
        })
    }

    /// Serializes this scan result as pretty-printed JSON.
    ///
    /// # Errors
    ///
    /// Returns [`OwaspError::Json`] if serialization fails.
    pub fn to_json_pretty(&self) -> Result<String> {
        serde_json::to_string_pretty(self).map_err(|source| OwaspError::Json {
            context: "serializing PTK scan result".to_owned(),
            source,
        })
    }

    /// Imports a PTK passive JSON scan result, supporting both canonical `PtkScanResult`
    /// envelopes and upstream PTK extension exports (e.g. `effectiveSeverity`, `items`, `groups`).
    ///
    /// # Errors
    ///
    /// Returns [`OwaspError::Json`] or [`OwaspError::Config`] if the JSON cannot be parsed
    /// or represents an unsupported active-only scan payload.
    pub fn from_json_str(raw: &str) -> Result<Self> {
        let trimmed = raw.strip_prefix('\u{FEFF}').unwrap_or(raw);
        let value: Value = serde_json::from_str(trimmed).map_err(|source| OwaspError::Json {
            context: "parsing PTK scan result".to_owned(),
            source,
        })?;
        if let Ok(direct) = serde_json::from_value::<Self>(value.clone()) {
            let mut normalized = direct;
            normalized.stats = PtkStats::from_findings(&normalized.findings);
            return Ok(normalized);
        }
        parse_external_ptk_export(&value)
    }
}

fn parse_external_ptk_export(value: &Value) -> Result<PtkScanResult> {
    let obj = value.as_object().ok_or_else(|| {
        OwaspError::Config("PTK scan export must be a JSON object or finding array".to_owned())
    })?;

    let target = str_field(obj, "target")
        .or_else(|| str_field(obj, "url"))
        .or_else(|| str_field(obj, "domain"));
    let engine = str_field(obj, "engine")
        .or_else(|| str_field(obj, "scanEngine"))
        .and_then(|s| PtkEngine::from_str(&s).ok())
        .unwrap_or(PtkEngine::Passive);

    let mut findings = Vec::new();
    if let Some(arr) = obj
        .get("findings")
        .or_else(|| obj.get("items"))
        .and_then(Value::as_array)
    {
        for (idx, item) in arr.iter().enumerate() {
            findings.push(parse_external_ptk_finding(item, engine, idx)?);
        }
    } else if let Some(groups) = obj.get("groups").and_then(Value::as_array) {
        for group in groups {
            if let Some(items) = group
                .get("findings")
                .or_else(|| group.get("items"))
                .and_then(Value::as_array)
            {
                for (idx, item) in items.iter().enumerate() {
                    findings.push(parse_external_ptk_finding(item, engine, idx)?);
                }
            }
        }
    } else {
        return Err(OwaspError::Config(
            "PTK scan export does not contain `findings`, `items`, or `groups`".to_owned(),
        ));
    }

    let stats = PtkStats::from_findings(&findings);
    Ok(PtkScanResult {
        schema_version: str_field(obj, "schema_version").unwrap_or_else(|| "1.0.0".to_owned()),
        scanner: str_field(obj, "scanner").unwrap_or_else(|| "owasp-ptk".to_owned()),
        target,
        engine,
        scan_mode: "passive".to_owned(),
        stats,
        findings,
    })
}

fn parse_external_ptk_finding(
    value: &Value,
    default_engine: PtkEngine,
    index: usize,
) -> Result<PtkFinding> {
    let obj = value
        .as_object()
        .ok_or_else(|| OwaspError::Config(format!("PTK finding #{index} must be a JSON object")))?;
    let meta = parse_metadata(obj);
    let id = str_field(obj, "id")
        .or_else(|| str_field(obj, "rule_id"))
        .or_else(|| str_field(obj, "ruleId"))
        .unwrap_or_else(|| format!("ptk-finding-{index}"));
    let name = str_field(obj, "name")
        .or_else(|| str_field(obj, "title"))
        .unwrap_or_else(|| id.clone());
    let engine = str_field(obj, "engine")
        .and_then(|s| PtkEngine::from_str(&s).ok())
        .unwrap_or(default_engine);
    let severity = str_field(obj, "severity")
        .and_then(|s| Severity::from_str(&s).ok())
        .or(meta.severity)
        .unwrap_or(Severity::Info);
    let confidence = obj
        .get("confidence")
        .and_then(Value::as_u64)
        .and_then(|v| u8::try_from(v).ok());
    let effective_severity = str_field(obj, "effective_severity")
        .or_else(|| str_field(obj, "effectiveSeverity"))
        .and_then(|s| Severity::from_str(&s).ok())
        .unwrap_or_else(|| PtkFinding::effective_severity_for(severity, confidence));

    Ok(PtkFinding {
        id: id.clone(),
        engine,
        name,
        severity,
        effective_severity,
        owasp: str_field(obj, "owasp").or(meta.owasp),
        cwe: str_field(obj, "cwe")
            .or_else(|| str_field(obj, "CWE"))
            .map(|s| normalize_cwe_string(&s))
            .or(meta.cwe),
        wstg: str_field(obj, "wstg").or(meta.wstg),
        url: str_field(obj, "url").or_else(|| str_field(obj, "location")),
        evidence: str_field(obj, "evidence"),
        description: str_field(obj, "description").or(meta.description),
        remediation: str_field(obj, "remediation").or(meta.remediation),
        module_id: str_field(obj, "module_id").or_else(|| str_field(obj, "moduleId")),
        rule_id: str_field(obj, "rule_id")
            .or_else(|| str_field(obj, "ruleId"))
            .or(Some(id)),
        confidence,
    })
}

/// Passive snapshot read from `window.PTK_AGENT` (`scanStatus` + `getFindings` responses).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct PtkAgentSnapshot {
    /// Whether `window.PTK_AGENT` was present and returned `ok: true`.
    pub ok: bool,
    /// PTK session identifier, if active or completed.
    pub session_id: Option<String>,
    /// Session status (`none`, `starting`, `running`, `stopping`, `completed`, `error`, `unknown`).
    pub status: Option<String>,
    /// Error code when `ok` is `false` (for example `automation_disabled`).
    pub error_code: Option<String>,
    /// Error message when `ok` is `false`.
    pub error_message: Option<String>,
    /// Whether findings output was truncated by the bridge limit.
    pub truncated: bool,
    /// Passive findings returned by `window.PTK_AGENT`.
    pub findings: Vec<PtkFinding>,
    /// Optional retrieval-plan metadata returned by `window.PTK_AGENT.exportFullReport`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub export_plan: Option<Value>,
}

impl PtkAgentSnapshot {
    /// Parses passive `window.PTK_AGENT` bridge JSON returned from page evaluation.
    ///
    /// # Errors
    ///
    /// Returns [`OwaspError::Config`] if individual finding items are malformed JSON objects.
    pub fn from_value(value: &Value) -> Result<Self> {
        let Some(obj) = value.as_object() else {
            return Ok(Self::default());
        };
        let status_obj = obj
            .get("scanStatus")
            .and_then(Value::as_object)
            .unwrap_or(obj);
        let findings_obj = obj
            .get("findingsResponse")
            .and_then(Value::as_object)
            .unwrap_or(obj);

        let ok = findings_obj
            .get("ok")
            .and_then(Value::as_bool)
            .or_else(|| status_obj.get("ok").and_then(Value::as_bool))
            .unwrap_or(false);
        let error_code = str_field(findings_obj, "code").or_else(|| str_field(status_obj, "code"));
        let error_message =
            str_field(findings_obj, "message").or_else(|| str_field(status_obj, "message"));
        let session_id =
            str_field(status_obj, "sessionId").or_else(|| str_field(status_obj, "session_id"));
        let status = str_field(status_obj, "status");
        let truncated = findings_obj
            .get("truncated")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let mut findings = Vec::new();
        if let Some(arr) = findings_obj.get("findings").and_then(Value::as_array) {
            for (idx, item) in arr.iter().enumerate() {
                if let Some(item_obj) = item.as_object()
                    && !is_passive_entry(item_obj)
                {
                    continue;
                }
                findings.push(parse_external_ptk_finding(item, PtkEngine::Passive, idx)?);
            }
        }

        let export_plan = obj
            .get("exportPlan")
            .or_else(|| obj.get("exportResponse"))
            .filter(|v| !v.is_null())
            .cloned();

        Ok(Self {
            ok,
            session_id,
            status,
            error_code,
            error_message,
            truncated,
            findings,
            export_plan,
        })
    }

    /// Converts all passive bridge findings into internal [`Finding`] items.
    #[must_use]
    pub fn to_findings(&self) -> Vec<Finding> {
        self.findings.iter().map(PtkFinding::to_finding).collect()
    }
}
