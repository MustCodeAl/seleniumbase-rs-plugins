//! Passive cookie and `Set-Cookie` security posture checks.

mod checks;
mod model;

use crate::auditors::cwe;
use crate::types::{AuditorKind, Finding, OwaspCategory, Severity};

use checks::{
    check_cookie_httponly, check_cookie_jwt_value, check_cookie_prefixes, check_cookie_samesite,
    check_cookie_scope, check_cookie_secure,
};
pub use model::{CookieAuditContext, CookieInput, SameSite, SetCookie, is_session_cookie_name};
use model::{CookiePurpose, CookieSensitivity, is_csrf_cookie_name};

/// Audits a raw `Set-Cookie` header string. Handles `[redacted]` placeholders cleanly when
/// the plugin does not hold `net.sensitive`.
#[must_use]
pub fn audit_set_cookie(raw: &str, ctx: &CookieAuditContext) -> Vec<Finding> {
    let trimmed = raw.trim();
    if trimmed == "[redacted]" {
        return vec![
            Finding::new(
                "OWASP-COOKIE-REDACTED",
                "Set-Cookie header redacted without `net.sensitive` capability",
                Severity::Info,
                OwaspCategory::A05SecurityMisconfiguration,
                AuditorKind::Cookies,
            )
            .wstg("WSTG-SESS-02")
            .location(ctx.url.as_deref().unwrap_or("Set-Cookie"))
            .description(
                "The plugin host redacted `Set-Cookie` because `net.sensitive` is not granted; cookie attributes could not be inspected from network events.",
            )
            .remediation(
                "Grant `net.sensitive` to inspect `Set-Cookie` attributes passively during network observation.",
            ),
        ];
    }

    let mut findings = Vec::new();
    let parsed = match SetCookie::parse(trimmed) {
        Ok(cookie) => cookie,
        Err(err) => {
            findings.push(
                Finding::new(
                    "OWASP-COOKIE-MALFORMED",
                    "Malformed `Set-Cookie` header observed",
                    Severity::Low,
                    OwaspCategory::A05SecurityMisconfiguration,
                    AuditorKind::Cookies,
                )
                .cwe(cwe::CONFIGURATION)
                .wstg("WSTG-SESS-02")
                .location(ctx.url.as_deref().unwrap_or("Set-Cookie"))
                .evidence(err.to_string())
                .description(
                    "Response sent a `Set-Cookie` header that failed RFC 6265 syntax checks.",
                )
                .remediation(
                    "Ensure `Set-Cookie` headers emit valid `name=value; Attributes` syntax.",
                ),
            );
            return findings;
        }
    };

    let loc = match &ctx.url {
        Some(url) => format!("{url} [cookie:{}]", parsed.name),
        None => format!("cookie:{}", parsed.name),
    };
    let evidence = parsed.redacted_attributes();
    let sensitivity = if is_session_cookie_name(&parsed.name) {
        CookieSensitivity::Session
    } else {
        CookieSensitivity::Standard
    };
    let role = if is_csrf_cookie_name(&parsed.name.to_ascii_lowercase()) {
        CookiePurpose::CsrfToken
    } else {
        CookiePurpose::General
    };

    check_cookie_prefixes(&parsed, ctx, &loc, &evidence, &mut findings);
    check_cookie_httponly(&parsed, sensitivity, role, &loc, &evidence, &mut findings);
    check_cookie_secure(&parsed, ctx, sensitivity, &loc, &evidence, &mut findings);
    check_cookie_samesite(&parsed, sensitivity, &loc, &evidence, &mut findings);
    check_cookie_scope(&parsed, ctx, sensitivity, &loc, &evidence, &mut findings);
    check_cookie_jwt_value(&parsed.value, &loc, &mut findings);

    findings
}

/// Audits runtime-observed cookies (e.g. from `document.cookie`).
#[must_use]
pub fn audit_cookies(cookies: &[CookieInput], ctx: &CookieAuditContext) -> Vec<Finding> {
    let mut findings = Vec::new();
    for cookie in cookies {
        if cookie.value == "[redacted]" {
            continue;
        }
        let loc = match &ctx.url {
            Some(url) => format!("{url} [cookie:{}]", cookie.name),
            None => format!("cookie:{}", cookie.name),
        };
        let is_session = is_session_cookie_name(&cookie.name);
        let is_csrf = is_csrf_cookie_name(&cookie.name.to_ascii_lowercase());

        if cookie.from_document_cookie && is_session && !is_csrf {
            findings.push(
                Finding::new(
                    "OWASP-COOKIE-JS-ACCESSIBLE-SESSION",
                    "Session-like cookie is accessible to JavaScript (`document.cookie`)",
                    Severity::High,
                    OwaspCategory::A05SecurityMisconfiguration,
                    AuditorKind::Cookies,
                )
                .cwe(cwe::SENSITIVE_COOKIE_WITHOUT_HTTPONLY)
                .wstg("WSTG-SESS-02")
                .location(loc.clone())
                .evidence(format!(
                    "{}=[redacted] (visible in document.cookie)",
                    cookie.name
                ))
                .description(
                    "Any cookie readable in `document.cookie` does not carry `HttpOnly` and can be read by client scripts.",
                )
                .remediation(
                    "Set `HttpOnly` on session and authentication cookies via `Set-Cookie`.",
                ),
            );
        }

        check_cookie_jwt_value(&cookie.value, &loc, &mut findings);
    }
    findings
}
