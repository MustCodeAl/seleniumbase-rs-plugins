//! Passive referrer, permissions, cross-origin isolation, banner, cookie, and auth header checks.

use crate::auditors::cookies::{CookieAuditContext, audit_set_cookie};
use crate::auditors::{cwe, jwt};
use crate::types::{AuditorKind, Finding, OwaspCategory, Severity, redact_secret};

use super::context::{ContentKind, HeaderAuditContext, TransportScheme};
use super::cors::{
    audit_permissions_policy, find_all_headers, find_first_header, is_informative_banner,
};

pub(super) fn audit_referrer_policy(ctx: &HeaderAuditContext<'_>, findings: &mut Vec<Finding>) {
    if !ctx.is_document {
        return;
    }
    match find_first_header(ctx.headers, "referrer-policy") {
        None => {
            findings.push(
                Finding::new(
                    "OWASP-HDR-REFERRER-POLICY-MISSING",
                    "Missing `Referrer-Policy` header",
                    Severity::Low,
                    OwaspCategory::A05SecurityMisconfiguration,
                    AuditorKind::Headers,
                )
                .cwe(cwe::INFORMATION_EXPOSURE)
                .wstg("WSTG-CONF-07")
                .location(ctx.url)
                .description("No `Referrer-Policy` header was observed; full path/query URLs may leak to third parties depending on defaults.")
                .remediation("Set `Referrer-Policy: strict-origin-when-cross-origin` or `no-referrer`."),
            );
        }
        Some(val) => {
            let lower = val.trim().to_ascii_lowercase();
            if lower == "unsafe-url" || lower == "no-referrer-when-downgrade" || lower == "origin" {
                let sev = if lower == "unsafe-url" {
                    Severity::Medium
                } else {
                    Severity::Low
                };
                findings.push(
                    Finding::new(
                        "OWASP-HDR-REFERRER-POLICY-WEAK",
                        "Permissive `Referrer-Policy` may leak URL paths or query parameters",
                        sev,
                        OwaspCategory::A05SecurityMisconfiguration,
                        AuditorKind::Headers,
                    )
                    .cwe(cwe::INFORMATION_EXPOSURE)
                    .wstg("WSTG-CONF-07")
                    .location(ctx.url)
                    .evidence(format!("Referrer-Policy: {val}"))
                    .description("Permissive referrer policies can expose sensitive query parameters or paths cross-origin.")
                    .remediation("Use `strict-origin-when-cross-origin`, `same-origin`, or `no-referrer`."),
                );
            }
        }
    }
}

pub(super) fn audit_permissions_policy_header(
    ctx: &HeaderAuditContext<'_>,
    content: ContentKind,
    findings: &mut Vec<Finding>,
) {
    if content != ContentKind::HtmlDocument {
        return;
    }
    match find_first_header(ctx.headers, "permissions-policy") {
        None => {
            findings.push(
                Finding::new(
                    "OWASP-HDR-PERMISSIONS-POLICY-MISSING",
                    "Missing `Permissions-Policy` header",
                    Severity::Info,
                    OwaspCategory::A05SecurityMisconfiguration,
                    AuditorKind::Headers,
                )
                .cwe(cwe::CONFIGURATION)
                .wstg("WSTG-CONF-07")
                .location(ctx.url)
                .description("Document does not explicitly restrict powerful browser APIs (camera, microphone, geolocation).")
                .remediation("Send `Permissions-Policy: camera=(), microphone=(), geolocation=()`."),
            );
        }
        Some(val) => audit_permissions_policy(ctx.url, val, findings),
    }
}

pub(super) fn audit_cross_origin_isolation(
    ctx: &HeaderAuditContext<'_>,
    content: ContentKind,
    findings: &mut Vec<Finding>,
) {
    if content != ContentKind::HtmlDocument {
        return;
    }
    if find_first_header(ctx.headers, "cross-origin-opener-policy").is_none() {
        findings.push(
            Finding::new(
                "OWASP-HDR-COOP-MISSING",
                "Missing `Cross-Origin-Opener-Policy` (COOP) header",
                Severity::Info,
                OwaspCategory::A05SecurityMisconfiguration,
                AuditorKind::Headers,
            )
            .cwe(cwe::ORIGIN_VALIDATION_ERROR)
            .wstg("WSTG-CONF-07")
            .location(ctx.url)
            .description("Without COOP (`same-origin`), cross-origin popups may share a browsing context group.")
            .remediation("Set `Cross-Origin-Opener-Policy: same-origin` when cross-origin popup communication is unnecessary."),
        );
    }
    if find_first_header(ctx.headers, "cross-origin-embedder-policy").is_none() {
        findings.push(
            Finding::new(
                "OWASP-HDR-COEP-MISSING",
                "Missing `Cross-Origin-Embedder-Policy` (COEP) header",
                Severity::Info,
                OwaspCategory::A05SecurityMisconfiguration,
                AuditorKind::Headers,
            )
            .cwe(cwe::ORIGIN_VALIDATION_ERROR)
            .wstg("WSTG-CONF-07")
            .location(ctx.url)
            .description("COEP prevents documents from loading non-CORP/CORS cross-origin resources.")
            .remediation("Consider `Cross-Origin-Embedder-Policy: require-corp` or `credentialless` for cross-origin isolation."),
        );
    }
    if find_first_header(ctx.headers, "cross-origin-resource-policy").is_none() {
        findings.push(
            Finding::new(
                "OWASP-HDR-CORP-MISSING",
                "Missing `Cross-Origin-Resource-Policy` (CORP) header",
                Severity::Info,
                OwaspCategory::A05SecurityMisconfiguration,
                AuditorKind::Headers,
            )
            .cwe(cwe::ORIGIN_VALIDATION_ERROR)
            .wstg("WSTG-CONF-07")
            .location(ctx.url)
            .description("Without CORP, cross-origin embeds may attempt speculative/no-cors reads of resources.")
            .remediation("Set `Cross-Origin-Resource-Policy: same-origin` (or `same-site`)."),
        );
    }
}

pub(super) fn audit_banner_leaks(ctx: &HeaderAuditContext<'_>, findings: &mut Vec<Finding>) {
    for banner_header in [
        "server",
        "x-powered-by",
        "x-aspnet-version",
        "x-aspnetmvc-version",
        "x-generator",
    ] {
        if let Some(val) = find_first_header(ctx.headers, banner_header)
            && is_informative_banner(banner_header, val)
        {
            findings.push(
                Finding::new(
                    "OWASP-HDR-BANNER-LEAK",
                    format!("Server technology banner disclosed via `{banner_header}`"),
                    Severity::Low,
                    OwaspCategory::A05SecurityMisconfiguration,
                    AuditorKind::Headers,
                )
                .cwe(cwe::INFORMATION_EXPOSURE)
                .wstg("WSTG-INFO-02")
                .location(ctx.url)
                .evidence(format!("{banner_header}: {val}"))
                .description("Technology and version banners help fingerprint server stacks and patch levels.")
                .remediation("Suppress or strip `Server` version details and `X-Powered-By` / `X-AspNet-Version` headers."),
            );
        }
    }
}

pub(super) fn audit_set_cookie_headers(ctx: &HeaderAuditContext<'_>, findings: &mut Vec<Finding>) {
    let cookie_ctx = CookieAuditContext::from_url(Some(ctx.url));
    for set_cookie in find_all_headers(ctx.headers, "set-cookie") {
        findings.extend(audit_set_cookie(&set_cookie, &cookie_ctx));
    }
}

pub(super) fn audit_authorization_header(
    ctx: &HeaderAuditContext<'_>,
    scheme: TransportScheme,
    findings: &mut Vec<Finding>,
) {
    if let Some(auth) = find_first_header(ctx.headers, "authorization")
        && auth != "[redacted]"
    {
        let auth_loc = format!("{} [Authorization]", ctx.url);
        for token in jwt::find_jwts_in_text(auth) {
            jwt::audit_jwt_candidate(&token, &auth_loc, findings);
        }
        if auth.to_ascii_lowercase().starts_with("basic ") {
            findings.push(
                Finding::new(
                    "OWASP-HDR-BASIC-AUTH-EXPOSED",
                    "HTTP Basic authentication credential observed in request header",
                    if scheme == TransportScheme::Https {
                        Severity::Info
                    } else {
                        Severity::High
                    },
                    OwaspCategory::A07IdentificationAndAuthenticationFailures,
                    AuditorKind::Headers,
                )
                .cwe(cwe::INSUFFICIENTLY_PROTECTED_CREDENTIALS)
                .wstg("WSTG-ATHN-01")
                .location(ctx.url)
                .evidence(format!("Authorization: Basic {}", redact_secret(auth)))
                .description("HTTP Basic authentication sends static encoded credentials on every request.")
                .remediation("Prefer short-lived bearer/session tokens over HTTPS rather than HTTP Basic credentials."),
            );
        }
    }
}
