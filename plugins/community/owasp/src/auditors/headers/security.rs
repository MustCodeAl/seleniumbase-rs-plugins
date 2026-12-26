//! Passive transport, HSTS, CSP, clickjacking, and MIME-sniffing header checks.

use crate::auditors::cwe;
use crate::types::{AuditorKind, Finding, OwaspCategory, Severity};

use super::checks::{audit_csp_policy, audit_hsts};
use super::context::{ContentKind, FrameAncestorsPolicy, HeaderAuditContext, TransportScheme};
use super::cors::{find_all_headers, find_first_header, is_loopback_http};
use super::csp::CspPolicy;

pub(super) fn audit_cleartext_transport(
    ctx: &HeaderAuditContext<'_>,
    url_lower: &str,
    scheme: TransportScheme,
    findings: &mut Vec<Finding>,
) {
    if scheme == TransportScheme::CleartextHttp && !is_loopback_http(url_lower) {
        findings.push(
            Finding::new(
                "OWASP-HDR-CLEARTEXT-HTTP",
                "Response served over unencrypted HTTP",
                Severity::Medium,
                OwaspCategory::A02CryptographicFailures,
                AuditorKind::Headers,
            )
            .cwe(cwe::CLEARTEXT_TRANSMISSION)
            .wstg("WSTG-CRYP-03")
            .location(ctx.url)
            .evidence(format!("scheme=http, status={}", ctx.status))
            .description("Traffic served over `http://` exposes headers, cookies, and payloads to interception.")
            .remediation("Serve all endpoints over HTTPS and redirect HTTP requests with 301/308 to HTTPS."),
        );
    }
}

pub(super) fn audit_hsts_headers(
    ctx: &HeaderAuditContext<'_>,
    scheme: TransportScheme,
    findings: &mut Vec<Finding>,
) {
    let hsts_values = find_all_headers(ctx.headers, "strict-transport-security");
    match scheme {
        TransportScheme::Https => {
            if hsts_values.is_empty() {
                if ctx.is_document {
                    findings.push(
                        Finding::new(
                            "OWASP-HDR-HSTS-MISSING",
                            "Missing `Strict-Transport-Security` (HSTS) header",
                            Severity::Medium,
                            OwaspCategory::A05SecurityMisconfiguration,
                            AuditorKind::Headers,
                        )
                        .cwe(cwe::UNPROTECTED_TRANSPORT_OF_CREDENTIALS)
                        .wstg("WSTG-CONF-07")
                        .location(ctx.url)
                        .description("HTTPS response omits HSTS, leaving users vulnerable to initial HTTP downgrade attacks.")
                        .remediation("Set `Strict-Transport-Security: max-age=31536000; includeSubDomains`."),
                    );
                }
            } else {
                for val in &hsts_values {
                    audit_hsts(ctx.url, val, findings);
                }
            }
        }
        TransportScheme::CleartextHttp if !hsts_values.is_empty() => {
            findings.push(
                Finding::new(
                    "OWASP-HDR-HSTS-OVER-HTTP",
                    "`Strict-Transport-Security` sent over insecure HTTP",
                    Severity::Info,
                    OwaspCategory::A05SecurityMisconfiguration,
                    AuditorKind::Headers,
                )
                .cwe(cwe::UNPROTECTED_TRANSPORT_OF_CREDENTIALS)
                .wstg("WSTG-CONF-07")
                .location(ctx.url)
                .evidence(hsts_values[0].as_str())
                .description(
                    "Per RFC 6797, user agents ignore HSTS headers received over plaintext HTTP.",
                )
                .remediation("Emit HSTS exclusively on HTTPS responses."),
            );
        }
        TransportScheme::CleartextHttp | TransportScheme::Other => {}
    }
}

pub(super) fn audit_csp_headers(
    ctx: &HeaderAuditContext<'_>,
    content: ContentKind,
    findings: &mut Vec<Finding>,
) -> FrameAncestorsPolicy {
    if content != ContentKind::HtmlDocument {
        return FrameAncestorsPolicy::Absent;
    }

    let csp_headers = find_all_headers(ctx.headers, "content-security-policy");
    let csp_ro_headers = find_all_headers(ctx.headers, "content-security-policy-report-only");
    let mut frame_ancestors = FrameAncestorsPolicy::Absent;

    if csp_headers.is_empty() {
        if !csp_ro_headers.is_empty() {
            findings.push(
                Finding::new(
                    "OWASP-CSP-REPORT-ONLY-WITHOUT-ENFORCING",
                    "Only `Content-Security-Policy-Report-Only` is configured",
                    Severity::Low,
                    OwaspCategory::A05SecurityMisconfiguration,
                    AuditorKind::Headers,
                )
                .cwe(cwe::PROTECTION_MECHANISM_FAILURE)
                .wstg("WSTG-CONF-12")
                .location(ctx.url)
                .description("A report-only CSP observes violations without enforcing script or framing restrictions.")
                .remediation("Promote the validated policy to an enforcing `Content-Security-Policy` header."),
            );
        } else {
            findings.push(
                Finding::new(
                    "OWASP-CSP-MISSING",
                    "Missing `Content-Security-Policy` header",
                    Severity::Medium,
                    OwaspCategory::A05SecurityMisconfiguration,
                    AuditorKind::Headers,
                )
                .cwe(cwe::PROTECTION_MECHANISM_FAILURE)
                .wstg("WSTG-CONF-12")
                .location(ctx.url)
                .description("Document lacks a Content-Security-Policy to mitigate XSS and unauthorized script injection.")
                .remediation("Define a restrictive `Content-Security-Policy` with `default-src 'self'`, `object-src 'none'`, `base-uri 'self'`, and `frame-ancestors`."),
            );
        }
    } else {
        for raw_csp in &csp_headers {
            let policy = CspPolicy::parse(raw_csp);
            if policy.has_directive("frame-ancestors") {
                frame_ancestors = FrameAncestorsPolicy::Present;
            }
            audit_csp_policy(ctx.url, &policy, findings);
        }
    }
    frame_ancestors
}

pub(super) fn audit_clickjacking_headers(
    ctx: &HeaderAuditContext<'_>,
    content: ContentKind,
    frame_ancestors: FrameAncestorsPolicy,
    findings: &mut Vec<Finding>,
) {
    if content != ContentKind::HtmlDocument {
        return;
    }
    match find_first_header(ctx.headers, "x-frame-options") {
        None if frame_ancestors == FrameAncestorsPolicy::Absent => {
            findings.push(
                Finding::new(
                    "OWASP-HDR-CLICKJACKING-MISSING",
                    "Missing clickjacking protection (`X-Frame-Options` / CSP `frame-ancestors`)",
                    Severity::Medium,
                    OwaspCategory::A05SecurityMisconfiguration,
                    AuditorKind::Headers,
                )
                .cwe(cwe::IMPROPER_RESTRICTION_OF_RENDERED_UI)
                .wstg("WSTG-CLNT-09")
                .location(ctx.url)
                .description("Neither `X-Frame-Options` nor CSP `frame-ancestors` prevents cross-origin framing.")
                .remediation("Set `Content-Security-Policy: frame-ancestors 'none'` (or `'self'`) and `X-Frame-Options: DENY` / `SAMEORIGIN`."),
            );
        }
        Some(val) => {
            let upper = val.trim().to_ascii_uppercase();
            if upper != "DENY" && upper != "SAMEORIGIN" {
                findings.push(
                    Finding::new(
                        "OWASP-HDR-XFO-WEAK",
                        "Weak or deprecated `X-Frame-Options` value",
                        Severity::Low,
                        OwaspCategory::A05SecurityMisconfiguration,
                        AuditorKind::Headers,
                    )
                    .cwe(cwe::IMPROPER_RESTRICTION_OF_RENDERED_UI)
                    .wstg("WSTG-CLNT-09")
                    .location(ctx.url)
                    .evidence(format!("X-Frame-Options: {val}"))
                    .description("Modern browsers ignore `ALLOW-FROM` or malformed `X-Frame-Options` values.")
                    .remediation("Use `X-Frame-Options: DENY` or `SAMEORIGIN` alongside CSP `frame-ancestors`."),
                );
            }
        }
        _ => {}
    }
}

pub(super) fn audit_content_type_options(
    ctx: &HeaderAuditContext<'_>,
    findings: &mut Vec<Finding>,
) {
    match find_first_header(ctx.headers, "x-content-type-options") {
        None if ctx.is_document => {
            findings.push(
                Finding::new(
                    "OWASP-HDR-XCTO-MISSING",
                    "Missing `X-Content-Type-Options: nosniff` header",
                    Severity::Low,
                    OwaspCategory::A05SecurityMisconfiguration,
                    AuditorKind::Headers,
                )
                .cwe(cwe::CONFIGURATION)
                .wstg("WSTG-CONF-07")
                .location(ctx.url)
                .description("Without `nosniff`, browsers may MIME-sniff non-script responses into executable types.")
                .remediation("Send `X-Content-Type-Options: nosniff` on all responses."),
            );
        }
        Some(val) if !val.trim().eq_ignore_ascii_case("nosniff") => {
            findings.push(
                Finding::new(
                    "OWASP-HDR-XCTO-INVALID",
                    "Non-standard `X-Content-Type-Options` value",
                    Severity::Low,
                    OwaspCategory::A05SecurityMisconfiguration,
                    AuditorKind::Headers,
                )
                .cwe(cwe::CONFIGURATION)
                .wstg("WSTG-CONF-07")
                .location(ctx.url)
                .evidence(format!("X-Content-Type-Options: {val}"))
                .description(
                    "`X-Content-Type-Options` must be set to `nosniff` to disable MIME sniffing.",
                )
                .remediation("Set `X-Content-Type-Options: nosniff`."),
            );
        }
        _ => {}
    }
}
