//! Individual attribute posture checks for parsed `Set-Cookie` headers.

use crate::auditors::{cwe, jwt};
use crate::types::{AuditorKind, Finding, OwaspCategory, Severity};

use super::model::{CookieAuditContext, CookiePurpose, CookieSensitivity, SameSite, SetCookie};

pub(super) fn check_cookie_prefixes(
    parsed: &SetCookie,
    ctx: &CookieAuditContext,
    loc: &str,
    evidence: &str,
    findings: &mut Vec<Finding>,
) {
    if parsed.name.starts_with("__Host-") {
        let mut violations = Vec::new();
        if !parsed.secure {
            violations.push("missing `Secure` attribute");
        }
        if parsed.domain.is_some() {
            violations.push("must not set `Domain` attribute");
        }
        if parsed.path.as_deref() != Some("/") {
            violations.push("must set `Path=/`");
        }
        if ctx.url.is_some() && !ctx.is_https {
            violations.push("set over non-HTTPS scheme");
        }
        if !violations.is_empty() {
            findings.push(
                Finding::new(
                    "OWASP-COOKIE-HOST-PREFIX-VIOLATION",
                    "Cookie uses `__Host-` prefix but violates RFC 6265bis constraints",
                    Severity::High,
                    OwaspCategory::A05SecurityMisconfiguration,
                    AuditorKind::Cookies,
                )
                .cwe(cwe::RELIANCE_ON_COOKIES_WITHOUT_VALIDATION)
                .wstg("WSTG-SESS-02")
                .location(loc)
                .evidence(format!("{evidence} ({})", violations.join(", ")))
                .description(
                    "`__Host-` cookies are ignored by compliant browsers unless `Secure` is set, `Domain` is omitted, `Path=/` is specified, and the origin is HTTPS.",
                )
                .remediation(
                    "Set `Secure; Path=/`, omit `Domain`, and deliver `__Host-` cookies strictly over HTTPS.",
                ),
            );
        }
    } else if parsed.name.starts_with("__Secure-")
        && (!parsed.secure || (ctx.url.is_some() && !ctx.is_https))
    {
        findings.push(
            Finding::new(
                "OWASP-COOKIE-SECURE-PREFIX-VIOLATION",
                "Cookie uses `__Secure-` prefix without `Secure` or HTTPS origin",
                Severity::High,
                OwaspCategory::A05SecurityMisconfiguration,
                AuditorKind::Cookies,
            )
            .cwe(cwe::SENSITIVE_COOKIE_WITHOUT_SECURE)
            .wstg("WSTG-SESS-02")
            .location(loc)
            .evidence(evidence)
            .description(
                "`__Secure-` prefixed cookies require the `Secure` flag and an HTTPS origin.",
            )
            .remediation("Add the `Secure` attribute and set `__Secure-` cookies over HTTPS only."),
        );
    }
}

pub(super) fn check_cookie_httponly(
    parsed: &SetCookie,
    sensitivity: CookieSensitivity,
    purpose: CookiePurpose,
    loc: &str,
    evidence: &str,
    findings: &mut Vec<Finding>,
) {
    // Double-submit CSRF cookies legitimately omit HttpOnly so SPA code can echo them.
    if !parsed.http_only && purpose != CookiePurpose::CsrfToken {
        let severity = if sensitivity.is_session() {
            Severity::High
        } else {
            Severity::Medium
        };
        findings.push(
            Finding::new(
                "OWASP-COOKIE-NO-HTTPONLY",
                "Cookie set without `HttpOnly` attribute",
                severity,
                OwaspCategory::A05SecurityMisconfiguration,
                AuditorKind::Cookies,
            )
            .cwe(cwe::SENSITIVE_COOKIE_WITHOUT_HTTPONLY)
            .wstg("WSTG-SESS-02")
            .location(loc)
            .evidence(evidence)
            .description(
                "Cookies without `HttpOnly` are readable via `document.cookie` if any script executes on the origin.",
            )
            .remediation(
                "Add the `HttpOnly` flag to session, authentication, and sensitive cookies.",
            ),
        );
    }
}

pub(super) fn check_cookie_secure(
    parsed: &SetCookie,
    ctx: &CookieAuditContext,
    sensitivity: CookieSensitivity,
    loc: &str,
    evidence: &str,
    findings: &mut Vec<Finding>,
) {
    if !parsed.secure {
        let severity = if sensitivity.is_session() || ctx.is_https {
            Severity::High
        } else {
            Severity::Medium
        };
        findings.push(
            Finding::new(
                "OWASP-COOKIE-NO-SECURE",
                "Cookie set without `Secure` attribute",
                severity,
                OwaspCategory::A02CryptographicFailures,
                AuditorKind::Cookies,
            )
            .cwe(cwe::SENSITIVE_COOKIE_WITHOUT_SECURE)
            .wstg("WSTG-SESS-02")
            .location(loc)
            .evidence(evidence)
            .description(
                "Cookies without `Secure` may be transmitted over unencrypted HTTP requests on downgrade or mixed-scheme paths.",
            )
            .remediation("Always add the `Secure` attribute and serve cookies strictly over HTTPS."),
        );
    }
}

pub(super) fn check_cookie_samesite(
    parsed: &SetCookie,
    sensitivity: CookieSensitivity,
    loc: &str,
    evidence: &str,
    findings: &mut Vec<Finding>,
) {
    if let Some(bad) = &parsed.invalid_same_site {
        findings.push(
            Finding::new(
                "OWASP-COOKIE-INVALID-SAMESITE",
                "Cookie sets unrecognized `SameSite` attribute value",
                Severity::Medium,
                OwaspCategory::A05SecurityMisconfiguration,
                AuditorKind::Cookies,
            )
            .cwe(cwe::SENSITIVE_COOKIE_IMPROPER_SAMESITE)
            .wstg("WSTG-SESS-02")
            .location(loc)
            .evidence(format!("{evidence}; invalid SameSite={bad}"))
            .description(
                "Unrecognized `SameSite` values fall back inconsistently across browsers.",
            )
            .remediation(
                "Set `SameSite=Strict` or `SameSite=Lax` (or `SameSite=None; Secure` when required).",
            ),
        );
    } else {
        match parsed.same_site {
            None => {
                findings.push(
                    Finding::new(
                        "OWASP-COOKIE-NO-SAMESITE",
                        "Cookie set without explicit `SameSite` attribute",
                        if sensitivity.is_session() {
                            Severity::Medium
                        } else {
                            Severity::Low
                        },
                        OwaspCategory::A01BrokenAccessControl,
                        AuditorKind::Cookies,
                    )
                    .cwe(cwe::SENSITIVE_COOKIE_IMPROPER_SAMESITE)
                    .wstg("WSTG-SESS-02")
                    .location(loc)
                    .evidence(evidence)
                    .description(
                        "Omitting `SameSite` leaves CSRF cookie transmission behavior dependent on browser defaults.",
                    )
                    .remediation(
                        "Explicitly specify `SameSite=Lax` or `SameSite=Strict` on session cookies.",
                    ),
                );
            }
            Some(SameSite::None) if !parsed.secure => {
                findings.push(
                    Finding::new(
                        "OWASP-COOKIE-SAMESITE-NONE-INSECURE",
                        "Cookie specifies `SameSite=None` without `Secure`",
                        Severity::High,
                        OwaspCategory::A05SecurityMisconfiguration,
                        AuditorKind::Cookies,
                    )
                    .cwe(cwe::SENSITIVE_COOKIE_WITHOUT_SECURE)
                    .wstg("WSTG-SESS-02")
                    .location(loc)
                    .evidence(evidence)
                    .description(
                        "Modern browsers reject `SameSite=None` cookies that omit `Secure`.",
                    )
                    .remediation(
                        "Add `Secure` when `SameSite=None` is necessary, or switch to `SameSite=Lax`/`Strict`.",
                    ),
                );
            }
            Some(SameSite::None) if sensitivity.is_session() => {
                findings.push(
                    Finding::new(
                        "OWASP-COOKIE-SAMESITE-NONE-SESSION",
                        "Session-like cookie allows cross-site requests via `SameSite=None`",
                        Severity::Low,
                        OwaspCategory::A01BrokenAccessControl,
                        AuditorKind::Cookies,
                    )
                    .cwe(cwe::SENSITIVE_COOKIE_IMPROPER_SAMESITE)
                    .wstg("WSTG-SESS-02")
                    .location(loc)
                    .evidence(evidence)
                    .description(
                        "`SameSite=None` permits the cookie on cross-site requests, increasing CSRF exposure.",
                    )
                    .remediation(
                        "Prefer `SameSite=Lax` or `SameSite=Strict` for session cookies unless cross-site SSO/embed requires `None`.",
                    ),
                );
            }
            Some(_) => {}
        }
    }
}

pub(super) fn check_cookie_scope(
    parsed: &SetCookie,
    ctx: &CookieAuditContext,
    sensitivity: CookieSensitivity,
    loc: &str,
    evidence: &str,
    findings: &mut Vec<Finding>,
) {
    if let Some(domain) = &parsed.domain
        && is_overly_broad_domain(domain, ctx.host.as_deref())
    {
        findings.push(
            Finding::new(
                "OWASP-COOKIE-BROAD-DOMAIN",
                "Cookie sets overly broad `Domain` scope",
                if sensitivity.is_session() {
                    Severity::Medium
                } else {
                    Severity::Low
                },
                OwaspCategory::A05SecurityMisconfiguration,
                AuditorKind::Cookies,
            )
            .cwe(cwe::INFORMATION_EXPOSURE)
            .wstg("WSTG-SESS-02")
            .location(loc)
            .evidence(format!("Domain={domain}"))
            .description(
                "Setting `Domain` shares the cookie with all subdomains, expanding blast radius if any subdomain is compromised.",
            )
            .remediation(
                "Omit the `Domain` attribute (host-only cookie) unless cross-subdomain sharing is explicitly required.",
            ),
        );
    }

    if sensitivity.is_session() && parsed.path.is_none() {
        findings.push(
            Finding::new(
                "OWASP-COOKIE-MISSING-PATH",
                "Session cookie omits explicit `Path` attribute",
                Severity::Info,
                OwaspCategory::A05SecurityMisconfiguration,
                AuditorKind::Cookies,
            )
            .cwe(cwe::CONFIGURATION)
            .wstg("WSTG-SESS-02")
            .location(loc)
            .evidence(evidence)
            .description(
                "Session cookies without an explicit `Path` inherit the directory path of the request URL.",
            )
            .remediation("Set `Path=/` (or the narrowest application base path) explicitly."),
        );
    }
}

pub(super) fn check_cookie_jwt_value(value: &str, loc: &str, findings: &mut Vec<Finding>) {
    if value.starts_with("eyJ") && value.matches('.').count() == 2 {
        jwt::audit_jwt_candidate(value, loc, findings);
    }
}

fn is_overly_broad_domain(domain_attr: &str, request_host: Option<&str>) -> bool {
    let cleaned = domain_attr
        .trim()
        .trim_start_matches('.')
        .to_ascii_lowercase();
    if cleaned.is_empty() {
        return false;
    }
    if domain_attr.trim().starts_with('.') {
        return true;
    }
    if let Some(host) = request_host {
        let host_lower = host.to_ascii_lowercase();
        if host_lower != cleaned && host_lower.ends_with(&format!(".{cleaned}")) {
            return true;
        }
    }
    false
}
