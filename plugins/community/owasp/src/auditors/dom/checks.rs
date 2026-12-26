//! Passive DOM mixed-content, SRI, tabnabbing, and password-form checks.

use crate::auditors::cwe;
use crate::types::{AuditorKind, Finding, OwaspCategory, Severity, url_host};

use super::hardening::{audit_dangerous_uris, audit_iframe_sandboxing};
use super::scripts::{SinkInventoryMode, audit_inline_scripts};
use super::secrets::{audit_html_comments, audit_storage_map};
use super::snapshot::DomSnapshot;
use super::types::{DomAuditOptions, is_third_party_resource};

/// Audits a [`DomSnapshot`] passively for mixed content, missing SRI, tabnabbing,
/// storage/comment secret exposure, insecure password forms, and `postMessage('*')` sinks.
#[must_use]
pub fn audit_dom(snapshot: &DomSnapshot, options: &DomAuditOptions) -> Vec<Finding> {
    let mut findings = Vec::new();
    let page_is_https = snapshot
        .url
        .trim()
        .to_ascii_lowercase()
        .starts_with("https://");
    let page_host = url_host(&snapshot.url);

    if page_is_https {
        audit_mixed_content(snapshot, &mut findings);
    }
    audit_missing_sri(snapshot, page_host.as_deref(), &mut findings);
    audit_tabnabbing_links(snapshot, &mut findings);
    audit_dangerous_uris(snapshot, &mut findings);
    audit_iframe_sandboxing(snapshot, page_host.as_deref(), &mut findings);
    audit_password_inputs(snapshot, &mut findings);
    if options.audit_storage {
        audit_storage_map(
            &snapshot.url,
            "localStorage",
            &snapshot.local_storage,
            &mut findings,
        );
        audit_storage_map(
            &snapshot.url,
            "sessionStorage",
            &snapshot.session_storage,
            &mut findings,
        );
    }
    audit_html_comments(snapshot, &mut findings);
    let sink_mode = if options.inventory_dom_sinks {
        SinkInventoryMode::Collect
    } else {
        SinkInventoryMode::Skip
    };
    audit_inline_scripts(snapshot, sink_mode, &mut findings);

    findings
}

fn audit_mixed_content(snapshot: &DomSnapshot, findings: &mut Vec<Finding>) {
    for script in &snapshot.scripts {
        if let Some(src) = &script.src
            && is_plaintext_http_url(src)
        {
            findings.push(mixed_active_finding(&snapshot.url, "script", "src", src));
        }
    }
    for sheet in &snapshot.stylesheets {
        if is_plaintext_http_url(&sheet.href) {
            findings.push(mixed_active_finding(
                &snapshot.url,
                "link",
                "href",
                &sheet.href,
            ));
        }
    }
    for elem in &snapshot.active_elements {
        if is_plaintext_http_url(&elem.url) {
            findings.push(mixed_active_finding(
                &snapshot.url,
                &elem.tag,
                &elem.attr,
                &elem.url,
            ));
        }
    }
    for elem in &snapshot.passive_elements {
        if is_plaintext_http_url(&elem.url) {
            findings.push(
                Finding::new(
                    "OWASP-DOM-MIXED-PASSIVE",
                    format!("Mixed passive `http://` {} resource on HTTPS page", elem.tag),
                    Severity::Low,
                    OwaspCategory::A02CryptographicFailures,
                    AuditorKind::Dom,
                )
                .cwe(cwe::CLEARTEXT_TRANSMISSION)
                .wstg("WSTG-CRYP-03")
                .location(snapshot.url.as_str())
                .evidence(format!("<{} {}=\"{}\">", elem.tag, elem.attr, elem.url))
                .description("Loading passive media over `http://` on an HTTPS page triggers mixed-content degradation.")
                .remediation("Serve all subresources over HTTPS."),
            );
        }
    }
}

fn audit_missing_sri(snapshot: &DomSnapshot, page_host: Option<&str>, findings: &mut Vec<Finding>) {
    for script in &snapshot.scripts {
        if let Some(src) = &script.src
            && is_third_party_resource(src, page_host)
            && script.integrity.as_deref().is_none_or(str::is_empty)
        {
            findings.push(
                Finding::new(
                    "OWASP-DOM-MISSING-SRI",
                    "Third-party `<script>` loaded without Subresource Integrity (`integrity`)",
                    Severity::Medium,
                    OwaspCategory::A08SoftwareAndDataIntegrityFailures,
                    AuditorKind::Dom,
                )
                .cwe(cwe::MISSING_INTEGRITY_CHECK)
                .wstg("WSTG-CONF-07")
                .location(snapshot.url.as_str())
                .evidence(format!("<script src=\"{src}\">"))
                .description(
                    "External scripts without an `integrity` hash run arbitrary code if the third-party CDN is compromised or tampered with.",
                )
                .remediation(
                    "Add `integrity=\"sha384-...\"` and `crossorigin=\"anonymous\"` to third-party script tags, or self-host pinned assets.",
                ),
            );
        }
    }

    for sheet in &snapshot.stylesheets {
        if is_third_party_resource(&sheet.href, page_host)
            && sheet.integrity.as_deref().is_none_or(str::is_empty)
        {
            findings.push(
                Finding::new(
                    "OWASP-DOM-STYLESHEET-MISSING-SRI",
                    "Third-party `<link rel=\"stylesheet\">` missing `integrity` attribute",
                    Severity::Low,
                    OwaspCategory::A08SoftwareAndDataIntegrityFailures,
                    AuditorKind::Dom,
                )
                .cwe(cwe::MISSING_INTEGRITY_CHECK)
                .wstg("WSTG-CONF-07")
                .location(snapshot.url.as_str())
                .evidence(format!("<link rel=\"stylesheet\" href=\"{}\">", sheet.href))
                .description("External stylesheets without Subresource Integrity are trusted blindly from remote hosts.")
                .remediation("Add SRI `integrity` and `crossorigin=\"anonymous\"` attributes to external stylesheets."),
            );
        }
    }
}

fn audit_tabnabbing_links(snapshot: &DomSnapshot, findings: &mut Vec<Finding>) {
    for link in &snapshot.links {
        if link
            .target
            .as_deref()
            .is_some_and(|target| target.trim().eq_ignore_ascii_case("_blank"))
        {
            let rel_tokens: Vec<String> = link
                .rel
                .as_deref()
                .unwrap_or_default()
                .split_ascii_whitespace()
                .map(str::to_ascii_lowercase)
                .collect();
            let has_noopener = rel_tokens.iter().any(|token| token == "noopener");
            let has_noreferrer = rel_tokens.iter().any(|token| token == "noreferrer");
            if !has_noopener || !has_noreferrer {
                let sev = if !has_noopener && !has_noreferrer {
                    Severity::Low
                } else {
                    Severity::Info
                };
                findings.push(
                    Finding::new(
                        "OWASP-DOM-TABNABBING",
                        "`target=\"_blank\"` link missing `rel=\"noopener noreferrer\"`",
                        sev,
                        OwaspCategory::A05SecurityMisconfiguration,
                        AuditorKind::Dom,
                    )
                    .cwe(cwe::WEB_LINK_TO_UNTRUSTED_TARGET)
                    .wstg("WSTG-CLNT-04")
                    .location(snapshot.url.as_str())
                    .evidence(format!(
                        "<a href=\"{}\" target=\"_blank\" rel=\"{}\">",
                        link.href,
                        link.rel.as_deref().unwrap_or("")
                    ))
                    .description(
                        "Opening links with `target=\"_blank\"` without `noopener noreferrer` risks reverse tabnabbing on older browsers and leaks referrer headers.",
                    )
                    .remediation("Add `rel=\"noopener noreferrer\"` to every `target=\"_blank\"` link."),
                );
            }
        }
    }
}

fn audit_password_inputs(snapshot: &DomSnapshot, findings: &mut Vec<Finding>) {
    let insecure_page = snapshot
        .url
        .trim()
        .to_ascii_lowercase()
        .starts_with("http://");
    for pwd in &snapshot.password_inputs {
        let insecure_action = pwd
            .form_action
            .as_deref()
            .is_some_and(is_plaintext_http_url);
        if insecure_page || insecure_action {
            findings.push(
                Finding::new(
                    "OWASP-DOM-INSECURE-PASSWORD-FORM",
                    "Password input submitted or hosted over unencrypted `http://`",
                    Severity::High,
                    OwaspCategory::A02CryptographicFailures,
                    AuditorKind::Dom,
                )
                .cwe(cwe::CLEARTEXT_TRANSMISSION)
                .wstg("WSTG-CRYP-03")
                .location(snapshot.url.as_str())
                .evidence(format!(
                    "page_url={}, form_action={}",
                    snapshot.url,
                    pwd.form_action.as_deref().unwrap_or("(same-page)")
                ))
                .description(
                    "Credentials entered into password forms over `http://` can be intercepted in transit.",
                )
                .remediation(
                    "Host authentication pages and form `action` targets strictly over HTTPS.",
                ),
            );
        }
    }
}

fn mixed_active_finding(page_url: &str, tag: &str, attr: &str, resource_url: &str) -> Finding {
    Finding::new(
        "OWASP-DOM-MIXED-ACTIVE",
        format!("Mixed active `http://` <{tag}> resource on HTTPS page"),
        Severity::High,
        OwaspCategory::A02CryptographicFailures,
        AuditorKind::Dom,
    )
    .cwe(cwe::CLEARTEXT_TRANSMISSION)
    .wstg("WSTG-CRYP-03")
    .location(page_url)
    .evidence(format!("<{tag} {attr}=\"{resource_url}\">"))
    .description("Active resources loaded over plaintext `http://` on an HTTPS origin can be tampered with in transit.")
    .remediation("Upgrade all script, stylesheet, iframe, form, and object URLs to `https://`.")
}

fn is_plaintext_http_url(url: &str) -> bool {
    url.trim().to_ascii_lowercase().starts_with("http://")
}
