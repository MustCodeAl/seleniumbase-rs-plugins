//! Declarative passive rule evaluator for OWASP PTK `modules.json` catalogs.

use std::str::FromStr;

use crate::types::{AuditorKind, Finding, OwaspCategory, Severity};

use super::catalog::{PtkModule, PtkModuleCatalog, PtkRuleDefinition, parse_cwe_number};

impl PtkModuleCatalog {
    /// Evaluates passive catalog rules with configured match predicates against an HTTP response.
    #[must_use]
    pub fn evaluate_response(
        &self,
        url: &str,
        headers: &[(String, String)],
        body: Option<&str>,
    ) -> Vec<Finding> {
        let mut findings = Vec::new();
        let url_lower = url.to_ascii_lowercase();
        let body_lower = body.map(str::to_ascii_lowercase);

        for (module, rule) in self.passive_rules() {
            let matcher = &rule.matcher;
            if !matcher.has_predicates() {
                continue;
            }
            if let Some(url_sub) = &matcher.url_contains
                && !url_lower.contains(&url_sub.to_ascii_lowercase())
            {
                continue;
            }
            if let Some(hdr_name) = &matcher.header_name {
                let matched_hdr = headers.iter().find(|(key, val)| {
                    key.eq_ignore_ascii_case(hdr_name)
                        && matcher.header_contains.as_ref().is_none_or(|sub| {
                            val.to_ascii_lowercase().contains(&sub.to_ascii_lowercase())
                        })
                });
                if matched_hdr.is_none() {
                    continue;
                }
            } else if let Some(hdr_sub) = &matcher.header_contains {
                let needle = hdr_sub.to_ascii_lowercase();
                if !headers
                    .iter()
                    .any(|(_, val)| val.to_ascii_lowercase().contains(&needle))
                {
                    continue;
                }
            }
            if let Some(body_sub) = &matcher.body_contains {
                let needle = body_sub.to_ascii_lowercase();
                let Some(haystack) = body_lower.as_deref() else {
                    continue;
                };
                if !haystack.contains(&needle) {
                    continue;
                }
            }
            findings.push(build_catalog_finding(module, rule, url));
        }
        findings
    }

    /// Evaluates passive catalog body/URL rules against a captured DOM HTML snapshot.
    #[must_use]
    pub fn evaluate_dom(&self, url: &str, html: &str) -> Vec<Finding> {
        if html.is_empty() {
            return Vec::new();
        }
        let mut findings = Vec::new();
        let url_lower = url.to_ascii_lowercase();
        let html_lower = html.to_ascii_lowercase();

        for (module, rule) in self.passive_rules() {
            let matcher = &rule.matcher;
            if matcher.header_name.is_some()
                || matcher.header_contains.is_some()
                || matcher.body_contains.is_none()
            {
                continue;
            }
            if let Some(url_sub) = &matcher.url_contains
                && !url_lower.contains(&url_sub.to_ascii_lowercase())
            {
                continue;
            }
            if let Some(body_sub) = &matcher.body_contains
                && html_lower.contains(&body_sub.to_ascii_lowercase())
            {
                findings.push(build_catalog_finding(module, rule, url));
            }
        }
        findings
    }
}

fn build_catalog_finding(module: &PtkModule, rule: &PtkRuleDefinition, url: &str) -> Finding {
    let sev = rule
        .metadata
        .severity
        .or(module.metadata.severity)
        .unwrap_or(Severity::Low);
    let category = rule
        .metadata
        .owasp
        .as_deref()
        .or(module.metadata.owasp.as_deref())
        .and_then(|code| OwaspCategory::from_str(code).ok())
        .unwrap_or(OwaspCategory::A05SecurityMisconfiguration);
    let mut finding = Finding::new(&rule.id, &rule.name, sev, category, AuditorKind::Ptk)
        .location(url)
        .tag(format!("ptk:{}", module.engine.as_str()));
    if let Some(cwe_str) = rule
        .metadata
        .cwe
        .as_deref()
        .or(module.metadata.cwe.as_deref())
        && let Some(num) = parse_cwe_number(cwe_str)
    {
        finding = finding.cwe(num);
    }
    if let Some(wstg) = rule
        .metadata
        .wstg
        .as_deref()
        .or(module.metadata.wstg.as_deref())
    {
        finding = finding.wstg(wstg);
    }
    if let Some(desc) = rule
        .metadata
        .description
        .as_deref()
        .or(module.metadata.description.as_deref())
    {
        finding = finding.description(desc);
    }
    if let Some(rem) = rule
        .metadata
        .remediation
        .as_deref()
        .or(module.metadata.remediation.as_deref())
    {
        finding = finding.remediation(rem);
    }
    finding
}
