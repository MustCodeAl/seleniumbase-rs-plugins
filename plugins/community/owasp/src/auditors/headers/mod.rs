//! Passive HTTP response header, HSTS, CSP, CORS, and server banner auditor.

mod checks;
mod csp;

use std::collections::BTreeMap;

use crate::auditors::cookies::{CookieAuditContext, audit_set_cookie};
use crate::auditors::{cwe, jwt};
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
        .map(|(name, value)| (name.clone(), value.clone()))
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

    audit_cleartext_transport(ctx, &url_lower, is_http, &mut findings);
    audit_hsts_headers(ctx, is_https, is_http, &mut findings);
    let csp_has_frame_ancestors = audit_csp_headers(ctx, is_html, &mut findings);
    audit_clickjacking_headers(ctx, is_html, csp_has_frame_ancestors, &mut findings);
    audit_content_type_options(ctx, &mut findings);
    audit_referrer_policy(ctx, &mut findings);
    audit_permissions_policy_header(ctx, is_html, &mut findings);
    audit_cross_origin_isolation(ctx, is_html, &mut findings);
    audit_banner_leaks(ctx, &mut findings);
    audit_cors(ctx, &mut findings);
    audit_set_cookie_headers(ctx, &mut findings);
    audit_authorization_header(ctx, is_https, &mut findings);

    findings
}

fn audit_cleartext_transport(
    ctx: &HeaderAuditContext<'_>,
    url_lower: &str,
    is_http: bool,
    findings: &mut Vec<Finding>,
) {
    if is_http && !is_loopback_http(url_lower) {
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

fn audit_hsts_headers(
    ctx: &HeaderAuditContext<'_>,
    is_https: bool,
    is_http: bool,
    findings: &mut Vec<Finding>,
) {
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
    } else if is_http && !hsts_values.is_empty() {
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
            .evidence(hsts_values[0].clone())
            .description(
                "Per RFC 6797, user agents ignore HSTS headers received over plaintext HTTP.",
            )
            .remediation("Emit HSTS exclusively on HTTPS responses."),
        );
    }
}

fn audit_csp_headers(
    ctx: &HeaderAuditContext<'_>,
    is_html: bool,
    findings: &mut Vec<Finding>,
) -> bool {
    let csp_headers = find_all_headers(ctx.headers, "content-security-policy");
    let csp_ro_headers = find_all_headers(ctx.headers, "content-security-policy-report-only");
    let mut csp_has_frame_ancestors = false;

    if !is_html {
        return false;
    }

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
                csp_has_frame_ancestors = true;
            }
            audit_csp_policy(ctx.url, &policy, findings);
        }
    }
    csp_has_frame_ancestors
}

fn audit_clickjacking_headers(
    ctx: &HeaderAuditContext<'_>,
    is_html: bool,
    csp_has_frame_ancestors: bool,
    findings: &mut Vec<Finding>,
) {
    let xfo = find_first_header(ctx.headers, "x-frame-options");
    if !is_html {
        return;
    }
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

fn audit_content_type_options(ctx: &HeaderAuditContext<'_>, findings: &mut Vec<Finding>) {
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

fn audit_referrer_policy(ctx: &HeaderAuditContext<'_>, findings: &mut Vec<Finding>) {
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

fn audit_permissions_policy_header(
    ctx: &HeaderAuditContext<'_>,
    is_html: bool,
    findings: &mut Vec<Finding>,
) {
    if !is_html {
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

fn audit_cross_origin_isolation(
    ctx: &HeaderAuditContext<'_>,
    is_html: bool,
    findings: &mut Vec<Finding>,
) {
    if !is_html {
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

fn audit_banner_leaks(ctx: &HeaderAuditContext<'_>, findings: &mut Vec<Finding>) {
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

fn audit_set_cookie_headers(ctx: &HeaderAuditContext<'_>, findings: &mut Vec<Finding>) {
    let cookie_ctx = CookieAuditContext::from_url(Some(ctx.url));
    for set_cookie in find_all_headers(ctx.headers, "set-cookie") {
        findings.extend(audit_set_cookie(&set_cookie, &cookie_ctx));
    }
}

fn audit_authorization_header(
    ctx: &HeaderAuditContext<'_>,
    is_https: bool,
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
                    if is_https {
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
