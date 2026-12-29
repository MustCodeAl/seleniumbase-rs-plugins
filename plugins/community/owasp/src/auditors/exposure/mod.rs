//! Passive HTTP response exposure, recon surface, source map, error leak, and body secret auditor.

mod payload;

use crate::auditors::cwe;
use crate::types::{AuditorKind, Finding, OwaspCategory, Severity, url_host};

use payload::{
    HTTP_OK_END_EXCLUSIVE, HTTP_OK_MIN, audit_body_secrets_and_jwts, audit_error_disclosure,
    audit_graphql_introspection, extract_textual_body,
};

const SOURCEMAP_PREVIEW_MAX_BYTES: usize = 96;
const SCHEME_SEPARATOR_LEN: usize = 3;
const RFC1918_CLASS_A: u8 = 10;
const RFC1918_CLASS_B_FIRST: u8 = 172;
const RFC1918_CLASS_B_MIN: u8 = 16;
const RFC1918_CLASS_B_MAX: u8 = 31;
const RFC1918_CLASS_C_FIRST: u8 = 192;
const RFC1918_CLASS_C_SECOND: u8 = 168;

const SENSITIVE_ENDPOINTS: &[(&str, &str, Severity)] = &[
    (
        "/.env",
        "Dotenv configuration file exposed",
        Severity::Critical,
    ),
    (
        "/.git/config",
        "Git repository config exposed",
        Severity::Critical,
    ),
    ("/.git/head", "Git repository HEAD exposed", Severity::High),
    (
        "/wp-config.php.bak",
        "Backup configuration file exposed",
        Severity::Critical,
    ),
    (
        "/phpinfo.php",
        "PHP runtime info page exposed",
        Severity::High,
    ),
    (
        "/actuator/env",
        "Spring Boot Actuator environment exposed",
        Severity::Critical,
    ),
    (
        "/actuator/heapdump",
        "Spring Boot Actuator heapdump exposed",
        Severity::Critical,
    ),
    (
        "/actuator",
        "Spring Boot Actuator endpoint exposed",
        Severity::Medium,
    ),
    (
        "/debug/pprof",
        "Go pprof debug profiler exposed",
        Severity::High,
    ),
    (
        "/server-status",
        "Apache server-status endpoint exposed",
        Severity::Medium,
    ),
    (
        "/server-info",
        "Apache server-info endpoint exposed",
        Severity::Medium,
    ),
    (
        "/swagger.json",
        "OpenAPI/Swagger specification exposed",
        Severity::Low,
    ),
    (
        "/openapi.json",
        "OpenAPI specification exposed",
        Severity::Low,
    ),
    (
        "/v2/api-docs",
        "OpenAPI v2 specification exposed",
        Severity::Low,
    ),
    (
        "/v3/api-docs",
        "OpenAPI v3 specification exposed",
        Severity::Low,
    ),
    (
        "/.ds_store",
        "macOS directory metadata (.DS_Store) exposed",
        Severity::Medium,
    ),
];

/// Context passed into the passive response exposure and reconnaissance auditor.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ExposureAuditContext<'a> {
    /// Target URL of the observed HTTP response.
    pub url: &'a str,
    /// HTTP status code (`0` when blocked or failed prior to response).
    pub status: u16,
    /// Response MIME type (such as `application/json` or `application/javascript`).
    pub mime: &'a str,
    /// Observed HTTP headers `(name, value)`.
    pub headers: &'a [(String, String)],
    /// Optional passively captured response body bytes.
    pub body: Option<&'a [u8]>,
}

impl<'a> ExposureAuditContext<'a> {
    /// Creates a new passive exposure audit context for an HTTP response.
    #[must_use]
    pub const fn new(
        url: &'a str,
        status: u16,
        mime: &'a str,
        headers: &'a [(String, String)],
    ) -> Self {
        Self {
            url,
            status,
            mime,
            headers,
            body: None,
        }
    }

    /// Attaches passively captured response body bytes (inspected up to 256 KiB).
    #[must_use]
    pub const fn body(mut self, body: &'a [u8]) -> Self {
        self.body = Some(body);
        self
    }
}

/// Passively inspects an HTTP response for exposed debug/schema endpoints, source maps,
/// internal IP/metadata leaks, verbose SQL/stack-trace errors, GraphQL introspection, and secrets.
#[must_use]
pub fn audit_exposure(ctx: &ExposureAuditContext<'_>) -> Vec<Finding> {
    let mut findings = Vec::new();
    if ctx.status == 0 {
        return findings;
    }

    let body_text = extract_textual_body(ctx.mime, ctx.body);
    audit_sensitive_endpoints(ctx, body_text.as_deref(), &mut findings);
    audit_sourcemaps(ctx, body_text.as_deref(), &mut findings);
    audit_internal_address_headers(ctx, &mut findings);

    if let Some(text) = body_text.as_deref() {
        audit_graphql_introspection(ctx, text, &mut findings);
        audit_error_disclosure(ctx, text, &mut findings);
        audit_body_secrets_and_jwts(ctx, text, &mut findings);
    }

    findings
}

fn audit_sensitive_endpoints(
    ctx: &ExposureAuditContext<'_>,
    body_text: Option<&str>,
    findings: &mut Vec<Finding>,
) {
    if !(HTTP_OK_MIN..HTTP_OK_END_EXCLUSIVE).contains(&ctx.status) {
        return;
    }
    let path_lower = url_path_lower(ctx.url);

    for &(suffix, title, severity) in SENSITIVE_ENDPOINTS {
        if !path_matches_endpoint(&path_lower, suffix) {
            continue;
        }
        if is_spa_html_fallback(suffix, ctx.mime, body_text) {
            continue;
        }
        findings.push(
            Finding::new(
                "OWASP-EXP-SENSITIVE-ENDPOINT",
                title,
                severity,
                OwaspCategory::A05SecurityMisconfiguration,
                AuditorKind::Exposure,
            )
            .cwe(cwe::INFORMATION_EXPOSURE)
            .wstg("WSTG-CONF-04")
            .location(ctx.url)
            .evidence(format!("status={}, path={suffix}", ctx.status))
            .description(
                "Operational, debug, or repository metadata endpoint returned a 2xx response.",
            )
            .remediation(
                "Block public access to dotfiles, debug profilers, and unauthenticated schema/actuator routes at the reverse proxy or application router.",
            ),
        );
        break;
    }
}

fn path_matches_endpoint(path_lower: &str, suffix: &str) -> bool {
    path_lower == suffix
        || path_lower.ends_with(suffix)
        || (suffix == "/actuator" && path_lower.contains("/actuator/"))
}

fn is_spa_html_fallback(suffix: &str, mime: &str, body_text: Option<&str>) -> bool {
    let expects_non_html = matches!(
        suffix,
        "/.env"
            | "/.git/config"
            | "/.git/head"
            | "/swagger.json"
            | "/openapi.json"
            | "/v2/api-docs"
            | "/v3/api-docs"
            | "/.ds_store"
    );
    if !expects_non_html || !mime.to_ascii_lowercase().contains("html") {
        return false;
    }
    let Some(text) = body_text else {
        return true;
    };
    let trimmed = text.trim_start().to_ascii_lowercase();
    trimmed.starts_with("<!doctype html") || trimmed.starts_with("<html")
}

fn audit_sourcemaps(
    ctx: &ExposureAuditContext<'_>,
    body_text: Option<&str>,
    findings: &mut Vec<Finding>,
) {
    for (name, val) in ctx.headers {
        if (name.eq_ignore_ascii_case("sourcemap") || name.eq_ignore_ascii_case("x-sourcemap"))
            && !val.trim().is_empty()
        {
            findings.push(sourcemap_finding(
                ctx.url,
                format!("{name}: {}", val.trim()),
            ));
            return;
        }
    }
    if let Some(text) = body_text
        && let Some(pos) = text.find("sourceMappingURL=")
    {
        let tail = &text[pos..text.len().min(pos + SOURCEMAP_PREVIEW_MAX_BYTES)];
        let line = tail.lines().next().unwrap_or("sourceMappingURL=");
        findings.push(sourcemap_finding(ctx.url, line.trim().to_owned()));
    }
}

fn sourcemap_finding(url: &str, evidence: String) -> Finding {
    Finding::new(
        "OWASP-EXP-SOURCEMAP",
        "Production bundle advertises a JavaScript/CSS source map",
        Severity::Low,
        OwaspCategory::A05SecurityMisconfiguration,
        AuditorKind::Exposure,
    )
    .cwe(cwe::SOURCE_CODE_EXPOSURE)
    .wstg("WSTG-CONF-05")
    .location(url)
    .evidence(evidence)
    .description(
        "Publicly reachable source maps expose original unminified client source code, internal API routes, and comments.",
    )
    .remediation(
        "Strip `SourceMap` headers and `sourceMappingURL` directives from public production assets, uploading maps privately to your error tracker instead.",
    )
}

fn audit_internal_address_headers(ctx: &ExposureAuditContext<'_>, findings: &mut Vec<Finding>) {
    if let Some(req_host) = url_host(ctx.url)
        && (is_loopback_or_private_host(&req_host)
            || req_host
                .rsplit_once('.')
                .is_some_and(|(_, tld)| tld.eq_ignore_ascii_case("local")))
    {
        return;
    }
    for (name, val) in ctx.headers {
        let lower_name = name.to_ascii_lowercase();
        let relevant = matches!(
            lower_name.as_str(),
            "location"
                | "x-backend-server"
                | "x-upstream"
                | "x-forwarded-server"
                | "via"
                | "content-location"
        );
        if !relevant {
            continue;
        }
        if let Some(leaked) = find_internal_host_token(val) {
            let is_metadata = leaked == "169.254.169.254" || leaked == "metadata.google.internal";
            findings.push(
                Finding::new(
                    "OWASP-EXP-INTERNAL-ADDRESS",
                    "Internal network or cloud metadata address disclosed in response header",
                    if is_metadata {
                        Severity::High
                    } else {
                        Severity::Low
                    },
                    OwaspCategory::A05SecurityMisconfiguration,
                    AuditorKind::Exposure,
                )
                .cwe(cwe::INFORMATION_EXPOSURE)
                .wstg("WSTG-INFO-05")
                .location(ctx.url)
                .evidence(format!("{name}: {leaked}"))
                .description(
                    "Response header reveals private RFC-1918 upstream addressing or cloud instance metadata hostnames.",
                )
                .remediation(
                    "Sanitize upstream proxy headers (`Via`, `X-Upstream`, `X-Backend-Server`) and rewrite internal `Location` redirects at the edge.",
                ),
            );
            break;
        }
    }
}

fn url_path_lower(url: &str) -> String {
    let trimmed = url.trim();
    let after_scheme = trimmed
        .find("://")
        .map_or(trimmed, |idx| &trimmed[idx + SCHEME_SEPARATOR_LEN..]);
    let path_start = after_scheme.find('/').unwrap_or(after_scheme.len());
    let raw_path = &after_scheme[path_start..];
    let without_query = raw_path.split(['?', '#']).next().unwrap_or("");
    if without_query.is_empty() {
        "/".to_owned()
    } else {
        without_query.to_ascii_lowercase()
    }
}

fn is_loopback_or_private_host(host: &str) -> bool {
    let host_lower = host.trim().to_ascii_lowercase();
    host_lower == "localhost"
        || host_lower == "127.0.0.1"
        || host_lower == "::1"
        || host_lower == "[::1]"
        || is_rfc1918_ipv4(&host_lower)
}

fn find_internal_host_token(header_val: &str) -> Option<String> {
    let lower = header_val.to_ascii_lowercase();
    if lower.contains("169.254.169.254") {
        return Some("169.254.169.254".to_owned());
    }
    if lower.contains("metadata.google.internal") {
        return Some("metadata.google.internal".to_owned());
    }
    for raw_tok in lower.split(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '.' || ch == '-')) {
        if is_rfc1918_ipv4(raw_tok) {
            return Some(raw_tok.to_owned());
        }
    }
    None
}

fn is_rfc1918_ipv4(candidate: &str) -> bool {
    let mut parts = candidate.split('.');
    let (Some(oct0), Some(oct1), Some(oct2), Some(oct3), None) = (
        parts.next().and_then(|seg| seg.parse::<u8>().ok()),
        parts.next().and_then(|seg| seg.parse::<u8>().ok()),
        parts.next().and_then(|seg| seg.parse::<u8>().ok()),
        parts.next().and_then(|seg| seg.parse::<u8>().ok()),
        parts.next(),
    ) else {
        return false;
    };
    let _ = (oct2, oct3);
    oct0 == RFC1918_CLASS_A
        || (oct0 == RFC1918_CLASS_C_FIRST && oct1 == RFC1918_CLASS_C_SECOND)
        || (oct0 == RFC1918_CLASS_B_FIRST
            && (RFC1918_CLASS_B_MIN..=RFC1918_CLASS_B_MAX).contains(&oct1))
}
