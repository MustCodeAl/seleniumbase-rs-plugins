//! Passive DOM URI, `<iframe>` sandbox, `ws://` WebSocket, and inline source-map checks.

use crate::auditors::cwe;
use crate::types::{AuditorKind, Finding, OwaspCategory, Severity};

use super::snapshot::DomSnapshot;
use super::types::is_third_party_resource;

const URI_PREVIEW_MAX_CHARS: usize = 48;

pub(super) fn audit_dangerous_uris(snapshot: &DomSnapshot, findings: &mut Vec<Finding>) {
    for link in &snapshot.links {
        if is_dangerous_executable_uri(&link.href) {
            let preview: String = link
                .href
                .trim()
                .chars()
                .take(URI_PREVIEW_MAX_CHARS)
                .collect();
            findings.push(
                Finding::new(
                    "OWASP-DOM-DANGEROUS-URI",
                    "Anchor `href` uses an executable `javascript:` or `data:text/html` URI",
                    Severity::Medium,
                    OwaspCategory::A03Injection,
                    AuditorKind::Dom,
                )
                .cwe(cwe::CROSS_SITE_SCRIPTING)
                .wstg("WSTG-CLNT-01")
                .location(snapshot.url.clone())
                .evidence(format!("<a href=\"{preview}\">"))
                .description(
                    "Executable `javascript:` or `data:text/html` link targets execute inline script in the document origin and conflict with strict CSP.",
                )
                .remediation(
                    "Replace `javascript:` links with `<button>` elements and attached event listeners.",
                ),
            );
        }
    }
    for elem in &snapshot.active_elements {
        if elem.tag != "form" && is_dangerous_executable_uri(&elem.url) {
            let preview: String = elem
                .url
                .trim()
                .chars()
                .take(URI_PREVIEW_MAX_CHARS)
                .collect();
            findings.push(
                Finding::new(
                    "OWASP-DOM-DANGEROUS-URI",
                    format!(
                        "Active `<{}>` embeds an executable `javascript:` or `data:text/html` URI",
                        elem.tag
                    ),
                    Severity::High,
                    OwaspCategory::A03Injection,
                    AuditorKind::Dom,
                )
                .cwe(cwe::CROSS_SITE_SCRIPTING)
                .wstg("WSTG-CLNT-01")
                .location(snapshot.url.clone())
                .evidence(format!("<{} {}=\"{preview}\">", elem.tag, elem.attr))
                .description(
                    "Embedding `javascript:` or `data:text/html` URIs inside frames or objects executes script without origin isolation.",
                )
                .remediation(
                    "Load framed documents from isolated HTTPS origins with restrictive `sandbox` attributes.",
                ),
            );
        }
    }
}

fn is_dangerous_executable_uri(raw: &str) -> bool {
    let normalized: String = raw
        .chars()
        .filter(|ch| !ch.is_ascii_control() && !ch.is_ascii_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();
    if let Some(after_js) = normalized.strip_prefix("javascript:") {
        return after_js != "void(0)" && after_js != "void(0);" && after_js != ";";
    }
    normalized.starts_with("data:text/html")
}

pub(super) fn audit_iframe_sandboxing(
    snapshot: &DomSnapshot,
    page_host: Option<&str>,
    findings: &mut Vec<Finding>,
) {
    for elem in &snapshot.active_elements {
        if elem.tag != "iframe" || !is_third_party_resource(&elem.url, page_host) {
            continue;
        }
        match elem.sandbox.as_deref() {
            None => {
                findings.push(
                    Finding::new(
                        "OWASP-DOM-IFRAME-SANDBOX",
                        "Third-party `<iframe>` lacks a `sandbox` attribute",
                        Severity::Low,
                        OwaspCategory::A05SecurityMisconfiguration,
                        AuditorKind::Dom,
                    )
                    .cwe(cwe::IMPROPER_RESTRICTION_OF_RENDERED_UI)
                    .wstg("WSTG-CLNT-09")
                    .location(snapshot.url.clone())
                    .evidence(format!("<iframe src=\"{}\">", elem.url))
                    .description(
                        "Cross-origin iframes without a `sandbox` attribute retain default permissions for forms, popups, scripts, and top-level navigation prompts.",
                    )
                    .remediation(
                        "Add a least-privilege `sandbox` attribute to third-party `<iframe>` elements.",
                    ),
                );
            }
            Some(tokens) => {
                let has_scripts = tokens
                    .split_ascii_whitespace()
                    .any(|tok| tok.eq_ignore_ascii_case("allow-scripts"));
                let has_same_origin = tokens
                    .split_ascii_whitespace()
                    .any(|tok| tok.eq_ignore_ascii_case("allow-same-origin"));
                if has_scripts && has_same_origin {
                    findings.push(
                        Finding::new(
                            "OWASP-DOM-IFRAME-SANDBOX-WEAK",
                            "`<iframe>` combines `allow-scripts` and `allow-same-origin` in `sandbox`",
                            Severity::Medium,
                            OwaspCategory::A05SecurityMisconfiguration,
                            AuditorKind::Dom,
                        )
                        .cwe(cwe::IMPROPER_RESTRICTION_OF_RENDERED_UI)
                        .wstg("WSTG-CLNT-09")
                        .location(snapshot.url.clone())
                        .evidence(format!("<iframe src=\"{}\" sandbox=\"{tokens}\">", elem.url))
                        .description(
                            "Combining `allow-scripts` with `allow-same-origin` weakens iframe sandboxing and permits same-origin content to remove its own sandbox attribute.",
                        )
                        .remediation(
                            "Omit `allow-same-origin` whenever `allow-scripts` is granted unless third-party origin storage access is strictly required.",
                        ),
                    );
                }
            }
        }
    }
}

pub(super) fn audit_inline_script_transport_and_maps(
    page_url: &str,
    idx: usize,
    code: &str,
    findings: &mut Vec<Finding>,
) {
    let page_is_https = page_url.trim().to_ascii_lowercase().starts_with("https://");
    if page_is_https && let Some(ws_url) = find_insecure_websocket_url(code) {
        findings.push(
            Finding::new(
                "OWASP-DOM-INSECURE-WEBSOCKET",
                "Inline script opens unencrypted `ws://` WebSocket on HTTPS page",
                Severity::Medium,
                OwaspCategory::A02CryptographicFailures,
                AuditorKind::Dom,
            )
            .cwe(cwe::CLEARTEXT_TRANSMISSION)
            .wstg("WSTG-CRYP-03")
            .location(format!("{page_url} [inline-script#{idx}]"))
            .evidence(ws_url)
            .description(
                "Unencrypted `ws://` WebSocket connections expose real-time frames to interception and are blocked by modern mixed-content policies.",
            )
            .remediation("Upgrade WebSocket endpoints to TLS-encrypted `wss://`."),
        );
    }
    if code.contains("sourceMappingURL=") {
        findings.push(
            Finding::new(
                "OWASP-DOM-SOURCEMAP",
                "Inline script advertises a `sourceMappingURL` directive",
                Severity::Low,
                OwaspCategory::A05SecurityMisconfiguration,
                AuditorKind::Dom,
            )
            .cwe(cwe::SOURCE_CODE_EXPOSURE)
            .wstg("WSTG-CONF-05")
            .location(format!("{page_url} [inline-script#{idx}]"))
            .evidence("sourceMappingURL=")
            .description(
                "Inline `sourceMappingURL` directives expose unminified client source maps in production pages.",
            )
            .remediation("Strip source map directives from production inline scripts."),
        );
    }
}

fn find_insecure_websocket_url(code: &str) -> Option<String> {
    let lower = code.to_ascii_lowercase();
    let mut search_from = 0;
    while let Some(rel) = lower[search_from..].find("ws://") {
        let start = search_from + rel;
        let candidate: String = code[start..]
            .chars()
            .take_while(|ch| {
                !ch.is_ascii_whitespace() && !matches!(ch, '"' | '\'' | '`' | ')' | ';')
            })
            .collect();
        let cand_lower = candidate.to_ascii_lowercase();
        let loopback = cand_lower.starts_with("ws://localhost")
            || cand_lower.starts_with("ws://127.0.0.1")
            || cand_lower.starts_with("ws://[::1]");
        if !loopback && candidate.len() > "ws://a.b".len() {
            return Some(candidate);
        }
        search_from = start + "ws://".len();
    }
    None
}
