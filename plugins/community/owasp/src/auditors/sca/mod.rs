//! Passive client-side Software Composition Analysis (SCA) and EOL advisory lookup.

mod advisories;
mod model;

use crate::auditors::cwe;
use crate::auditors::dom::DomSnapshot;
use crate::types::{AuditorKind, Finding, OwaspCategory, Severity};

use advisories::evaluate_advisory;
pub use model::{ComponentStatus, DetectedComponent, ScaResult, SemVer};

/// Runs passive client-side SCA across a [`DomSnapshot`] and optional HTTP response headers.
#[must_use]
pub fn audit_sca(snapshot: &DomSnapshot, headers: &[(String, String)]) -> ScaResult {
    let mut detected: Vec<DetectedComponent> = Vec::new();
    let mut findings = Vec::new();

    collect_global_components(snapshot, &mut detected);
    collect_asset_components(snapshot, &mut detected);
    collect_header_components(headers, &mut detected);
    evaluate_component_advisories(&snapshot.url, &mut detected, &mut findings);

    ScaResult {
        components: detected,
        findings,
    }
}

fn collect_global_components(snapshot: &DomSnapshot, detected: &mut Vec<DetectedComponent>) {
    let global_candidates = [
        (
            "jquery",
            snapshot.globals.jquery_version.as_deref(),
            "js:jQuery.fn.jquery",
        ),
        (
            "angularjs",
            snapshot.globals.angular_version.as_deref(),
            "js:angular.version",
        ),
        (
            "angular",
            snapshot.globals.ng_version.as_deref(),
            "dom:[ng-version]",
        ),
        (
            "react",
            snapshot.globals.react_version.as_deref(),
            "js:React.version",
        ),
        (
            "lodash",
            snapshot.globals.lodash_version.as_deref(),
            "js:_.VERSION",
        ),
        (
            "bootstrap",
            snapshot.globals.bootstrap_version.as_deref(),
            "js:bootstrap.VERSION",
        ),
        (
            "vue",
            snapshot.globals.vue_version.as_deref(),
            "js:Vue.version",
        ),
    ];
    for (name, ver_opt, src) in global_candidates {
        if let Some(ver) = ver_opt {
            push_component(detected, name, ver, src);
        }
    }
}

fn collect_asset_components(snapshot: &DomSnapshot, detected: &mut Vec<DetectedComponent>) {
    for script in &snapshot.scripts {
        if let Some(src) = &script.src {
            detect_from_asset_url(src, detected);
        }
    }
    for sheet in &snapshot.stylesheets {
        detect_from_asset_url(&sheet.href, detected);
    }
}

fn collect_header_components(headers: &[(String, String)], detected: &mut Vec<DetectedComponent>) {
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("x-powered-by")
            || name.eq_ignore_ascii_case("x-generator")
            || name.eq_ignore_ascii_case("x-framework")
        {
            detect_from_header(name, value, detected);
        }
    }
}

fn evaluate_component_advisories(
    page_url: &str,
    detected: &mut [DetectedComponent],
    findings: &mut Vec<Finding>,
) {
    for comp in detected {
        if let Some((sev, summary, remediation)) = evaluate_advisory(&comp.name, comp.semver) {
            comp.status = if sev >= Severity::Medium {
                ComponentStatus::VulnerableOrEol
            } else {
                ComponentStatus::Outdated
            };
            comp.advisory = Some(summary.clone());

            let rule_id = format!(
                "OWASP-SCA-OUTDATED-{}",
                comp.name.to_ascii_uppercase().replace(['.', '-'], "_")
            );
            findings.push(
                Finding::new(
                    rule_id,
                    format!(
                        "Outdated/EOL client-side library `{}` v{}",
                        comp.name, comp.version
                    ),
                    sev,
                    OwaspCategory::A06VulnerableAndOutdatedComponents,
                    AuditorKind::Sca,
                )
                .cwe(cwe::UNMAINTAINED_THIRD_PARTY_COMPONENT)
                .wstg("WSTG-CONF-04")
                .location(page_url)
                .evidence(format!(
                    "component={}@{}, source={}: {}",
                    comp.name, comp.version, comp.source, summary
                ))
                .description(summary)
                .remediation(remediation),
            );
        }
    }
}

fn push_component(out: &mut Vec<DetectedComponent>, name: &str, version: &str, source: &str) {
    let clean_ver = version.trim();
    if clean_ver.is_empty() {
        return;
    }
    let semver = SemVer::parse(clean_ver);
    if out.iter().any(|c| c.name == name && c.version == clean_ver) {
        return;
    }
    out.push(DetectedComponent {
        name: name.to_owned(),
        version: clean_ver.to_owned(),
        semver,
        source: source.to_owned(),
        status: ComponentStatus::Current,
        advisory: None,
    });
}

fn detect_from_asset_url(url: &str, out: &mut Vec<DetectedComponent>) {
    let lower = url.to_ascii_lowercase();
    let specs: &[(&str, &[&str])] = &[
        ("jquery", &["jquery", "jquery.min", "jquery.slim"]),
        ("angularjs", &["angularjs", "angular.js", "angular.min.js"]),
        ("angular", &["@angular/core", "angular-core"]),
        (
            "react",
            &[
                "react-dom",
                "react.production",
                "react.development",
                "react@",
            ],
        ),
        ("lodash", &["lodash"]),
        ("bootstrap", &["bootstrap"]),
        ("vue", &["vue.min.js", "vue.global", "vue.esm", "vue@"]),
    ];

    for (lib, needles) in specs {
        if needles.iter().any(|n| lower.contains(n))
            && let Some(ver) = extract_version_near(&lower, lib)
        {
            push_component(out, lib, &ver, url);
        }
    }
    if lower.contains("angular.js/")
        && let Some(ver) = extract_version_after(&lower, "angular.js/")
    {
        push_component(out, "angularjs", &ver, url);
    }
    if lower.contains("/vue/")
        && let Some(ver) = extract_version_after(&lower, "/vue/")
    {
        push_component(out, "vue", &ver, url);
    }
    if lower.contains("/react/")
        && let Some(ver) = extract_version_after(&lower, "/react/")
    {
        push_component(out, "react", &ver, url);
    }
}

fn detect_from_header(header_name: &str, value: &str, out: &mut Vec<DetectedComponent>) {
    let lower = value.to_ascii_lowercase();
    for lib in ["express", "php", "next.js", "aspnet", "jquery"] {
        if lower.contains(lib)
            && let Some(ver) = extract_first_semver(value)
        {
            push_component(out, lib, &ver, &format!("header:{header_name}"));
        }
    }
}

fn extract_version_near(lower_url: &str, lib: &str) -> Option<String> {
    let key = if lib == "angularjs" { "angular" } else { lib };
    let mut search_from = 0;
    while let Some(rel) = lower_url[search_from..].find(key) {
        let after_idx = search_from + rel + key.len();
        let tail = &lower_url[after_idx..];
        if let Some(rest) = tail
            .strip_prefix('@')
            .or_else(|| tail.strip_prefix('-'))
            .or_else(|| tail.strip_prefix('/'))
            .or_else(|| tail.strip_prefix(".js/"))
            && let Some(ver) = take_leading_semver(rest)
        {
            return Some(ver);
        }
        if let Some(ver) = extract_first_semver(tail.split('?').next().unwrap_or(tail)) {
            return Some(ver);
        }
        search_from = after_idx;
    }
    None
}

fn extract_version_after(lower_url: &str, marker: &str) -> Option<String> {
    let pos = lower_url.find(marker)?;
    take_leading_semver(&lower_url[pos + marker.len()..])
}

fn take_leading_semver(text: &str) -> Option<String> {
    let trimmed = text.trim_start_matches('v');
    let candidate: String = trimmed
        .chars()
        .take_while(|ch| ch.is_ascii_digit() || *ch == '.')
        .collect();
    let clean = candidate.trim_end_matches('.');
    if clean.contains('.') && SemVer::parse(clean).is_some() {
        Some(clean.to_owned())
    } else {
        None
    }
}

fn extract_first_semver(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx].is_ascii_digit()
            && (idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric())
            && let Some(ver) = take_leading_semver(&text[idx..])
        {
            return Some(ver);
        }
        idx += 1;
    }
    None
}
