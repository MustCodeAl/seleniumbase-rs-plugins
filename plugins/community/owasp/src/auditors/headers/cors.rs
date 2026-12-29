//! Passive CORS posture audit, Permissions-Policy checks, and HTTP header lookup helpers.

use crate::auditors::cwe;
use crate::types::{AuditorKind, Finding, OwaspCategory, Severity};

use super::context::HeaderAuditContext;

const SENSITIVE_PERMISSIONS: &[&str] = &["camera", "microphone", "geolocation", "payment", "usb"];

pub(crate) fn audit_permissions_policy(url: &str, raw: &str, findings: &mut Vec<Finding>) {
    let lower = raw.to_ascii_lowercase();
    for feature in SENSITIVE_PERMISSIONS {
        let wildcard_a = format!("{feature}=*");
        let wildcard_b = format!("{feature}=(*)");
        if lower.contains(&wildcard_a) || lower.contains(&wildcard_b) {
            findings.push(
                Finding::new(
                    "OWASP-HDR-PERMISSIONS-WILDCARD",
                    format!("`Permissions-Policy` allows wildcard `*` access to `{feature}`"),
                    Severity::Medium,
                    OwaspCategory::A05SecurityMisconfiguration,
                    AuditorKind::Headers,
                )
                .cwe(cwe::CONFIGURATION)
                .wstg("WSTG-CONF-07")
                .location(url)
                .evidence(format!("Permissions-Policy: {raw}"))
                .description(format!("Granting `{feature}=*` allows any embedded third-party iframe to request `{feature}` permissions."))
                .remediation(format!("Restrict `{feature}=()` or `{feature}=(self)` in `Permissions-Policy`.")),
            );
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AllowCredentials {
    Allowed,
    Disallowed,
}

impl AllowCredentials {
    const fn is_allowed(self) -> bool {
        matches!(self, Self::Allowed)
    }
}

pub(crate) fn audit_cors(ctx: &HeaderAuditContext<'_>, findings: &mut Vec<Finding>) {
    let Some(acao) = find_first_header(ctx.headers, "access-control-allow-origin") else {
        return;
    };
    let acao_trimmed = acao.trim();
    let allow_creds = if find_first_header(ctx.headers, "access-control-allow-credentials")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
    {
        AllowCredentials::Allowed
    } else {
        AllowCredentials::Disallowed
    };

    if acao_trimmed == "*" && allow_creds.is_allowed() {
        findings.push(
            Finding::new(
                "OWASP-CORS-WILDCARD-CREDENTIALS",
                "CORS combines `Access-Control-Allow-Origin: *` with `Allow-Credentials: true`",
                Severity::Critical,
                OwaspCategory::A01BrokenAccessControl,
                AuditorKind::Headers,
            )
            .cwe(cwe::PERMISSIVE_CROSS_DOMAIN_POLICY)
            .wstg("WSTG-CLNT-07")
            .location(ctx.url)
            .evidence("Access-Control-Allow-Origin: *, Access-Control-Allow-Credentials: true")
            .description(
                "Combining wildcard ACAO with credentials violates the CORS specification and indicates overly permissive cross-origin policy logic.",
            )
            .remediation(
                "Never emit `*` alongside `Access-Control-Allow-Credentials: true`; validate against a strict explicit origin allowlist.",
            ),
        );
    } else if acao_trimmed.eq_ignore_ascii_case("null") {
        let sev = if allow_creds.is_allowed() {
            Severity::High
        } else {
            Severity::Medium
        };
        findings.push(
            Finding::new(
                "OWASP-CORS-NULL-ORIGIN",
                "CORS allows untrusted `null` origin",
                sev,
                OwaspCategory::A01BrokenAccessControl,
                AuditorKind::Headers,
            )
            .cwe(cwe::PERMISSIVE_CROSS_DOMAIN_POLICY)
            .wstg("WSTG-CLNT-07")
            .location(ctx.url)
            .evidence(format!(
                "Access-Control-Allow-Origin: {acao_trimmed}, Allow-Credentials: {}",
                allow_creds.is_allowed()
            ))
            .description(
                "Sandboxed iframes (`sandbox=\"allow-scripts\"`) and `file:`/`data:` contexts send `Origin: null`, bypassing origin restrictions.",
            )
            .remediation("Never allowlist the `null` origin in `Access-Control-Allow-Origin`."),
        );
    } else if acao_trimmed == "*" {
        findings.push(
            Finding::new(
                "OWASP-CORS-WILDCARD",
                "CORS permits wildcard cross-origin reads (`Access-Control-Allow-Origin: *`)",
                Severity::Low,
                OwaspCategory::A05SecurityMisconfiguration,
                AuditorKind::Headers,
            )
            .cwe(cwe::PERMISSIVE_CROSS_DOMAIN_POLICY)
            .wstg("WSTG-CLNT-07")
            .location(ctx.url)
            .evidence("Access-Control-Allow-Origin: *")
            .description("Wildcard CORS allows any website to read unauthenticated responses from this endpoint.")
            .remediation("Verify this endpoint carries only public data, or restrict ACAO to specific trusted origins."),
        );
    } else {
        audit_cors_explicit_origin(ctx, acao_trimmed, allow_creds, findings);
    }
}

fn audit_cors_explicit_origin(
    ctx: &HeaderAuditContext<'_>,
    acao_trimmed: &str,
    allow_creds: AllowCredentials,
    findings: &mut Vec<Finding>,
) {
    if let Some(req_origin) = ctx.request_origin
        && acao_trimmed.eq_ignore_ascii_case(req_origin.trim())
    {
        let sev = if allow_creds.is_allowed() {
            Severity::High
        } else {
            Severity::Medium
        };
        findings.push(
            Finding::new(
                "OWASP-CORS-REFLECTED-ORIGIN",
                "CORS `Access-Control-Allow-Origin` reflects request `Origin` header",
                sev,
                OwaspCategory::A01BrokenAccessControl,
                AuditorKind::Headers,
            )
            .cwe(cwe::PERMISSIVE_CROSS_DOMAIN_POLICY)
            .wstg("WSTG-CLNT-07")
            .location(ctx.url)
            .evidence(format!(
                "Origin={req_origin}, ACAO={acao_trimmed}, Allow-Credentials={}",
                allow_creds.is_allowed()
            ))
            .description(
                "The response echoes the request's `Origin` header into `Access-Control-Allow-Origin`; ensure only strictly allowlisted origins are reflected.",
            )
            .remediation(
                "Verify the reflected origin matches a static server-side allowlist (not substring/regex suffix matches) before echoing.",
            ),
        );
    }

    let has_vary_origin = find_all_headers(ctx.headers, "vary").iter().any(|v| {
        v.split(',')
            .any(|item| item.trim().eq_ignore_ascii_case("origin"))
    });
    if !has_vary_origin {
        findings.push(
            Finding::new(
                "OWASP-CORS-MISSING-VARY-ORIGIN",
                "Dynamic `Access-Control-Allow-Origin` omits `Vary: Origin`",
                Severity::Low,
                OwaspCategory::A05SecurityMisconfiguration,
                AuditorKind::Headers,
            )
            .cwe(cwe::PERMISSIVE_CROSS_DOMAIN_POLICY)
            .wstg("WSTG-CLNT-07")
            .location(ctx.url)
            .evidence(format!("Access-Control-Allow-Origin: {acao_trimmed}"))
            .description("Without `Vary: Origin`, shared caches may serve an origin-specific CORS header to unintended origins.")
            .remediation("Add `Vary: Origin` whenever `Access-Control-Allow-Origin` varies per request."),
        );
    }
}

pub(crate) fn find_first_header<'a>(
    headers: &'a [(String, String)],
    name: &str,
) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

pub(crate) fn find_all_headers(headers: &[(String, String)], name: &str) -> Vec<String> {
    headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.to_owned())
        .collect()
}

pub(crate) fn is_loopback_http(url_lower: &str) -> bool {
    url_lower.starts_with("http://localhost")
        || url_lower.starts_with("http://127.0.0.1")
        || url_lower.starts_with("http://[::1]")
}

pub(crate) fn is_informative_banner(header_name: &str, value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return false;
    }
    if header_name != "server" {
        return true;
    }
    // Require `/` because generic CDN labels without a version (e.g. `cloudflare`) leak less than `nginx/1.18.0`.
    trimmed.contains('/')
        || trimmed.bytes().any(|b| b.is_ascii_digit())
        || trimmed.to_ascii_lowercase().contains("apache")
        || trimmed.to_ascii_lowercase().contains("nginx")
        || trimmed.to_ascii_lowercase().contains("microsoft-iis")
        || trimmed.to_ascii_lowercase().contains("jetty")
}
