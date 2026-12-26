//! Passive HTTP response header, HSTS, CSP, CORS, and server banner auditor.

mod checks;
mod context;
mod cors;
mod csp;
mod hardening;
mod isolation;
mod security;

use std::collections::BTreeMap;

use crate::types::Finding;

use context::{ContentKind, TransportScheme};
pub use context::{HeaderAuditContext, IntoResourceRole, ResourceRole};
use cors::{audit_cors, find_first_header};
pub use csp::{CspDirective, CspPolicy, CspSource};
use hardening::{audit_open_redirect_headers, audit_sensitive_caching};
use isolation::{
    audit_authorization_header, audit_banner_leaks, audit_cross_origin_isolation,
    audit_permissions_policy_header, audit_referrer_policy, audit_set_cookie_headers,
};
use security::{
    audit_cleartext_transport, audit_clickjacking_headers, audit_content_type_options,
    audit_csp_headers, audit_hsts_headers,
};

/// Convenience helper for auditing a `BTreeMap<String, String>` header map.
///
/// `role` accepts either [`ResourceRole`] or a `bool` (`true` maps to [`ResourceRole::Document`]).
#[must_use]
pub fn audit_headers_map(
    url: &str,
    status: u16,
    mime: &str,
    role: impl IntoResourceRole,
    headers: &BTreeMap<String, String>,
) -> Vec<Finding> {
    let pairs: Vec<(String, String)> = headers
        .iter()
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect();
    let request_origin = find_first_header(&pairs, "origin").map(str::to_owned);
    audit_headers(&HeaderAuditContext {
        url,
        status,
        mime,
        is_document: role.into_resource_role().is_document(),
        headers: &pairs,
        request_origin: request_origin.as_deref(),
    })
}

/// Audits HTTP response headers, CSP policies, CORS posture, HSTS, banners, and `Set-Cookie`.
#[must_use]
pub fn audit_headers(ctx: &HeaderAuditContext<'_>) -> Vec<Finding> {
    let mut findings = Vec::new();
    if ctx.status == 0 {
        return findings;
    }

    let url_lower = ctx.url.trim().to_ascii_lowercase();
    let scheme = TransportScheme::from_url_lower(&url_lower);
    let content = ContentKind::classify(ctx);

    audit_cleartext_transport(ctx, &url_lower, scheme, &mut findings);
    audit_hsts_headers(ctx, scheme, &mut findings);
    let frame_ancestors = audit_csp_headers(ctx, content, &mut findings);
    audit_clickjacking_headers(ctx, content, frame_ancestors, &mut findings);
    audit_content_type_options(ctx, &mut findings);
    audit_referrer_policy(ctx, &mut findings);
    audit_permissions_policy_header(ctx, content, &mut findings);
    audit_cross_origin_isolation(ctx, content, &mut findings);
    audit_banner_leaks(ctx, &mut findings);
    audit_cors(ctx, &mut findings);
    audit_set_cookie_headers(ctx, &mut findings);
    audit_authorization_header(ctx, scheme, &mut findings);
    audit_sensitive_caching(ctx, &mut findings);
    audit_open_redirect_headers(ctx, &mut findings);

    findings
}
