//! Passive HTTP response header, HSTS, CSP, CORS, and server banner auditor.

mod checks;
mod csp;

use std::collections::BTreeMap;

use crate::auditors::cookies::{CookieAuditContext, audit_set_cookie};
use crate::auditors::jwt;
use crate::types::{AuditorKind, Finding, OwaspCategory, Severity, redact_secret};

use checks::{
    audit_cors, audit_csp_policy, audit_hsts, audit_permissions_policy, find_all_headers,
    find_first_header, is_informative_banner, is_loopback_http,
};
pub use csp::{CspDirective, CspPolicy, CspSource};

/// Context passed into the HTTP header auditor.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct HeaderAuditContext<'a> {
    /// Target URL of the HTTP response.
    pub url: &'a str,
    /// HTTP response status code (`0` if blocked/failed before receiving a response).
    pub status: u16,
    /// Response MIME type (for example `text/html`, `application/json`).
    pub mime: &'a str,
    /// Whether this resource is a top-level/frame document navigation.
    pub is_document: bool,
    /// Header pairs `(name, value)` preserving multi-value headers such as `Set-Cookie` and `CSP`.
    pub headers: &'a [(String, String)],
    /// Optional request `Origin` header for reflected-CORS correlation.
    pub request_origin: Option<&'a str>,
}

impl<'a> HeaderAuditContext<'a> {
    /// Creates a new header audit context for an HTTP response.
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
            is_document: false,
            headers,
            request_origin: None,
        }
    }

    /// Marks whether the response is a top-level/frame document navigation.
    #[must_use]
    pub const fn document(mut self, is_document: bool) -> Self {
        self.is_document = is_document;
        self
    }

    /// Supplies the request `Origin` header for reflected-CORS correlation.
    #[must_use]
    pub const fn request_origin(mut self, origin: Option<&'a str>) -> Self {
        self.request_origin = origin;
        self
    }
}

/// Convenience helper for auditing a `BTreeMap<String, String>` header map.
#[must_use]
pub fn audit_headers_map(
    url: &str,
    status: u16,
    mime: &str,
    is_document: bool,
    headers: &BTreeMap<String, String>,
) -> Vec<Finding> {
    let pairs: Vec<(String, String)> = headers
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let request_origin = find_first_header(&pairs, "origin").map(str::to_owned);
    audit_headers(&HeaderAuditContext {
        url,
        status,
        mime,
        is_document,
        headers: &pairs,
        request_origin: request_origin.as_deref(),
    })
}

/// Audits HTTP response headers, CSP policies, CORS posture, HSTS, banners, and `Set-Cookie`.
#[must_use]
pub fn audit_headers(ctx: &HeaderAuditContext<'_>) -> Vec<Finding> {
    let mut findings = Vec::new();
    let url_lower = ctx.url.trim().to_ascii_lowercase();
    let is_https = url_lower.starts_with("https://");
    let is_http = url_lower.starts_with("http://");
    let is_html = ctx.is_document || ctx.mime.to_ascii_lowercase().contains("html");

    if ctx.status == 0 {
        return findings;
    }

    // 1. Plaintext HTTP transport check
    if is_http && !is_loopback_http(&url_lower) {
        findings.push(
            Finding::new(
                "OWASP-HDR-CLEARTEXT-HTTP",
                "Response served over unencrypted HTTP",
                Severity::Medium,
                OwaspCategory::A02CryptographicFailures,
                AuditorKind::Headers,
            )
            .cwe(319)
            .wstg("WSTG-CRYP-03")
            .location(ctx.url)
            .evidence(format!("scheme=http, status={}", ctx.status))
            .description("Traffic served over `http://` exposes headers, cookies, and payloads to interception.")
            .remediation("Serve all endpoints over HTTPS and redirect HTTP requests with 301/308 to HTTPS."),
        );
    }

    // 2. HSTS (Strict-Transport-Security)
    let hsts_values = find_all_headers(ctx.headers, "strict-transport-security");
    if is_https {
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
                    .cwe(523)
                    .wstg("WSTG-CONF-07")
                    .location(ctx.url)
                    .description("HTTPS response omits HSTS, leaving users vulnerable to initial HTTP downgrade attacks.")
                    .remediation("Set `Strict-Transport-Security: max-age=31536000; includeSubDomains`."),
                );
            }
        } else {
            for val in &hsts_values {
                audit_hsts(ctx.url, val, &mut findings);
            }
        }
    } else if is_http && !hsts_values.is_empty() {
        findings.push(
            Finding::new(
                "OWASP-HDR-HSTS-OVER-HTTP",
                "`Strict-Transport-Security` sent over insecure HTTP",
                Severity::Info,
                OwaspCategory::A05SecurityMisconfiguration,
                AuditorKind::Headers,
            )
            .cwe(523)
            .wstg("WSTG-CONF-07")
            .location(ctx.url)
            .evidence(hsts_values[0].clone())
            .description(
                "Per RFC 6797, user agents ignore HSTS headers received over plaintext HTTP.",
            )
            .remediation("Emit HSTS exclusively on HTTPS responses."),
        );
    }

    // 3. Content-Security-Policy (AST parser)
    let csp_headers = find_all_headers(ctx.headers, "content-security-policy");
    let csp_ro_headers = find_all_headers(ctx.headers, "content-security-policy-report-only");
    let mut csp_has_frame_ancestors = false;

    if is_html {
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
                    .cwe(693)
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
                    .cwe(693)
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
                    csp_has_frame_ancestors = true;
                }
                audit_csp_policy(ctx.url, &policy, &mut findings);
            }
        }
    }

    // 4. Clickjacking (`X-Frame-Options` & `frame-ancestors`)
    let xfo = find_first_header(ctx.headers, "x-frame-options");
    if is_html {
        match xfo {
            None if !csp_has_frame_ancestors => {
                findings.push(
                    Finding::new(
                        "OWASP-HDR-CLICKJACKING-MISSING",
                        "Missing clickjacking protection (`X-Frame-Options` / CSP `frame-ancestors`)",
                        Severity::Medium,
                        OwaspCategory::A05SecurityMisconfiguration,
                        AuditorKind::Headers,
                    )
                    .cwe(1021)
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
                        .cwe(1021)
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

    // 5. X-Content-Type-Options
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
                .cwe(16)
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
                .cwe(16)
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

    // 6. Referrer-Policy
    if ctx.is_document {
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
                    .cwe(200)
                    .wstg("WSTG-CONF-07")
                    .location(ctx.url)
                    .description("No `Referrer-Policy` header was observed; full path/query URLs may leak to third parties depending on defaults.")
                    .remediation("Set `Referrer-Policy: strict-origin-when-cross-origin` or `no-referrer`."),
                );
            }
            Some(val) => {
                let lower = val.trim().to_ascii_lowercase();
                if lower == "unsafe-url"
                    || lower == "no-referrer-when-downgrade"
                    || lower == "origin"
                {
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
                        .cwe(200)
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

    // 7. Permissions-Policy
    if is_html {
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
                    .cwe(16)
                    .wstg("WSTG-CONF-07")
                    .location(ctx.url)
                    .description("Document does not explicitly restrict powerful browser APIs (camera, microphone, geolocation).")
                    .remediation("Send `Permissions-Policy: camera=(), microphone=(), geolocation=()`."),
                );
            }
            Some(val) => audit_permissions_policy(ctx.url, val, &mut findings),
        }
    }

    // 8. Cross-Origin Isolation headers (COOP / COEP / CORP)
    if is_html {
        if find_first_header(ctx.headers, "cross-origin-opener-policy").is_none() {
            findings.push(
                Finding::new(
                    "OWASP-HDR-COOP-MISSING",
                    "Missing `Cross-Origin-Opener-Policy` (COOP) header",
                    Severity::Info,
                    OwaspCategory::A05SecurityMisconfiguration,
                    AuditorKind::Headers,
                )
                .cwe(346)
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
                .cwe(346)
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
                .cwe(346)
                .wstg("WSTG-CONF-07")
                .location(ctx.url)
                .description("Without CORP, cross-origin embeds may attempt speculative/no-cors reads of resources.")
                .remediation("Set `Cross-Origin-Resource-Policy: same-origin` (or `same-site`)."),
            );
        }
    }

    // 9. Server / stack banner leaks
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
                .cwe(200)
                .wstg("WSTG-INFO-02")
                .location(ctx.url)
                .evidence(format!("{banner_header}: {val}"))
                .description("Technology and version banners help fingerprint server stacks and patch levels.")
                .remediation("Suppress or strip `Server` version details and `X-Powered-By` / `X-AspNet-Version` headers."),
            );
        }
    }

    // 10. CORS posture checks
    audit_cors(ctx, &mut findings);

    // 11. Set-Cookie headers
    let cookie_ctx = CookieAuditContext::from_url(Some(ctx.url));
    for set_cookie in find_all_headers(ctx.headers, "set-cookie") {
        findings.extend(audit_set_cookie(&set_cookie, &cookie_ctx));
    }

    // 12. Passive JWT detection in Authorization header (when unredacted)
    if let Some(auth) = find_first_header(ctx.headers, "authorization")
        && auth != "[redacted]"
    {
        for token in jwt::find_jwts_in_text(auth) {
            if let Ok(res) =
                jwt::audit_jwt(&token, Some(&format!("{} [Authorization]", ctx.url)), None)
            {
                findings.extend(res.findings);
            }
        }
        if auth.to_ascii_lowercase().starts_with("basic ") {
            findings.push(
                Finding::new(
                    "OWASP-HDR-BASIC-AUTH-EXPOSED",
                    "HTTP Basic authentication credential observed in request header",
                    if is_https { Severity::Info } else { Severity::High },
                    OwaspCategory::A07IdentificationAndAuthenticationFailures,
                    AuditorKind::Headers,
                )
                .cwe(522)
                .wstg("WSTG-ATHN-01")
                .location(ctx.url)
                .evidence(format!("Authorization: Basic {}", redact_secret(auth)))
                .description("HTTP Basic authentication sends static encoded credentials on every request.")
                .remediation("Prefer short-lived bearer/session tokens over HTTPS rather than HTTP Basic credentials."),
            );
        }
    }

    findings
}
