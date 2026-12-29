//! Passive `Cache-Control: no-store` and unvalidated external `Location` redirect checks.

use crate::auditors::cookies::is_session_cookie_name;
use crate::auditors::cwe;
use crate::types::{AuditorKind, Finding, OwaspCategory, Severity, url_host};

use super::context::HeaderAuditContext;
use super::cors::{find_all_headers, find_first_header};

const HTTP_REDIRECT_MIN: u16 = 300;
const HTTP_REDIRECT_END_EXCLUSIVE: u16 = 400;
const HEX_RADIX: u32 = 16;
const NIBBLE_SHIFT: u32 = 4;
const PERCENT_TRIPLET_LEN: usize = 3;

const REDIRECT_PARAMS: &[&str] = &[
    "redirect",
    "redirect_uri",
    "redirect_url",
    "next",
    "url",
    "return",
    "return_to",
    "returnurl",
    "continue",
    "dest",
    "destination",
    "goto",
    "target",
];

pub(super) fn audit_sensitive_caching(ctx: &HeaderAuditContext<'_>, findings: &mut Vec<Finding>) {
    let has_auth = find_first_header(ctx.headers, "authorization").is_some();
    let has_session_cookie = find_all_headers(ctx.headers, "set-cookie")
        .iter()
        .any(|raw| {
            raw.split(';')
                .next()
                .and_then(|pair| pair.split_once('='))
                .is_some_and(|(name, _)| is_session_cookie_name(name.trim()))
        });
    if !has_auth && !has_session_cookie {
        return;
    }

    let cache_ctrl = find_first_header(ctx.headers, "cache-control").unwrap_or("");
    let has_no_store = cache_ctrl
        .split(',')
        .any(|directive| directive.trim().eq_ignore_ascii_case("no-store"));
    if !has_no_store {
        let evidence = if cache_ctrl.trim().is_empty() {
            "Cache-Control: <missing>".to_owned()
        } else {
            format!("Cache-Control: {cache_ctrl}")
        };
        findings.push(
            Finding::new(
                "OWASP-HDR-CACHE-SENSITIVE",
                "Authenticated or session-bearing response lacks `Cache-Control: no-store`",
                Severity::Medium,
                OwaspCategory::A05SecurityMisconfiguration,
                AuditorKind::Headers,
            )
            .cwe(cwe::SENSITIVE_BROWSER_CACHE)
            .wstg("WSTG-ATHN-06")
            .location(ctx.url)
            .evidence(evidence)
            .description(
                "Responses carrying session `Set-Cookie` or `Authorization` headers without `Cache-Control: no-store` may be retained in shared or disk caches.",
            )
            .remediation(
                "Send `Cache-Control: no-store` on authenticated and session-issuing responses.",
            ),
        );
    }
}

pub(super) fn audit_open_redirect_headers(
    ctx: &HeaderAuditContext<'_>,
    findings: &mut Vec<Finding>,
) {
    if !(HTTP_REDIRECT_MIN..HTTP_REDIRECT_END_EXCLUSIVE).contains(&ctx.status) {
        return;
    }
    let Some(location) = find_first_header(ctx.headers, "location") else {
        return;
    };
    let Some(target_host) = redirect_target_host(location) else {
        return;
    };
    if let Some(req_host) = url_host(ctx.url)
        && target_host.eq_ignore_ascii_case(&req_host)
    {
        return;
    }
    if query_reflects_redirect_host(ctx.url, &target_host) {
        findings.push(
            Finding::new(
                "OWASP-HDR-OPEN-REDIRECT",
                "HTTP redirect `Location` matches an external host supplied in query parameters",
                Severity::High,
                OwaspCategory::A01BrokenAccessControl,
                AuditorKind::Headers,
            )
            .cwe(cwe::OPEN_REDIRECT)
            .wstg("WSTG-CLNT-04")
            .location(ctx.url)
            .evidence(format!("status={}, Location: {location}", ctx.status))
            .description(
                "An HTTP 3xx redirect points to an off-origin host present in a redirect query parameter, indicating potential unvalidated open redirection.",
            )
            .remediation(
                "Restrict redirect targets to relative paths or validate destination hosts against a strict server-side allowlist.",
            ),
        );
    }
}

fn redirect_target_host(location: &str) -> Option<String> {
    let trimmed = location.trim();
    if let Some(rest) = trimmed.strip_prefix("//") {
        return url_host(&format!("https://{rest}"));
    }
    url_host(trimmed)
}

fn query_reflects_redirect_host(url: &str, target_host: &str) -> bool {
    let Some((_, query_and_frag)) = url.split_once('?') else {
        return false;
    };
    let query = query_and_frag.split('#').next().unwrap_or("");
    let host_lower = target_host.to_ascii_lowercase();
    for pair in query.split('&') {
        let Some((raw_key, raw_val)) = pair.split_once('=') else {
            continue;
        };
        let key_lower = raw_key.trim().to_ascii_lowercase();
        if REDIRECT_PARAMS.contains(&key_lower.as_str()) {
            let decoded = percent_decode_ascii(raw_val).to_ascii_lowercase();
            if decoded.contains(&host_lower) {
                return true;
            }
        }
    }
    false
}

fn percent_decode_ascii(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'%'
            && idx + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (
                char::from(bytes[idx + 1]).to_digit(HEX_RADIX),
                char::from(bytes[idx + 2]).to_digit(HEX_RADIX),
            )
            && let Ok(decoded_byte) = u8::try_from((hi << NIBBLE_SHIFT) | lo)
        {
            out.push(decoded_byte);
            idx += PERCENT_TRIPLET_LEN;
            continue;
        }
        out.push(bytes[idx]);
        idx += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}
