//! Passive HTML comment, Web Storage, and high-confidence token/secret exposure checks.

use std::collections::BTreeMap;

use crate::auditors::{cwe, jwt};
use crate::types::{AuditorKind, Finding, OwaspCategory, Severity, redact_secret};

use super::snapshot::DomSnapshot;

const COMMENT_PREVIEW_MAX_CHARS: usize = 80;
const AWS_KEY_MIN_LEN: usize = 20;
const GITHUB_CLASSIC_TOKEN_MIN_LEN: usize = 20;
const GITHUB_PAT_MIN_LEN: usize = 24;
const STRIPE_KEY_MIN_LEN: usize = 20;
const GOOGLE_API_KEY_MIN_LEN: usize = 30;
const HARDCODED_CREDENTIAL_MIN_LEN: usize = 4;

const SENSITIVE_STORAGE_KEY_HINTS: &[&str] = &[
    "token",
    "jwt",
    "auth",
    "secret",
    "api_key",
    "apikey",
    "password",
    "passwd",
    "private_key",
    "access_token",
    "refresh_token",
    "id_token",
    "session",
    "bearer",
    "credential",
];

const DEBUG_COMMENT_HINTS: &[&str] = &[
    "todo",
    "fixme",
    "hack",
    "staging",
    "internal",
    "debug",
    "jdbc:",
    "mongodb://",
    "postgres://",
    "mysql://",
    "stack trace",
];

pub(super) fn audit_html_comments(snapshot: &DomSnapshot, findings: &mut Vec<Finding>) {
    for comment in &snapshot.comments {
        if let Some((pattern_name, snippet)) = detect_secret_pattern(comment) {
            findings.push(
                Finding::new(
                    "OWASP-DOM-SECRET-IN-COMMENT",
                    format!("Potential secret or credential ({pattern_name}) exposed in HTML comment"),
                    Severity::High,
                    OwaspCategory::A02CryptographicFailures,
                    AuditorKind::Dom,
                )
                .cwe(cwe::SENSITIVE_INFO_IN_COMMENTS)
                .wstg("WSTG-INFO-05")
                .location(snapshot.url.as_str())
                .evidence(format!("<!-- {snippet} -->"))
                .description("HTML comments are shipped to every client and inspected passively by browsers and proxies.")
                .remediation("Remove credentials, API keys, and internal secrets from HTML templates and comments."),
            );
        } else {
            let lower = comment.to_ascii_lowercase();
            if let Some(hint) = DEBUG_COMMENT_HINTS
                .iter()
                .find(|hint| lower.contains(*hint))
            {
                let preview: String = comment
                    .trim()
                    .chars()
                    .take(COMMENT_PREVIEW_MAX_CHARS)
                    .collect();
                findings.push(
                    Finding::new(
                        "OWASP-DOM-DEBUG-COMMENT",
                        "Internal debug or environment note found in HTML comment",
                        Severity::Info,
                        OwaspCategory::A05SecurityMisconfiguration,
                        AuditorKind::Dom,
                    )
                    .cwe(cwe::SENSITIVE_INFO_IN_COMMENTS)
                    .wstg("WSTG-INFO-05")
                    .location(snapshot.url.as_str())
                    .evidence(format!("matched={hint}, comment=<!-- {preview} -->"))
                    .description("HTML comments containing internal URLs, connection strings, or developer notes aid reconnaissance.")
                    .remediation("Strip developer and build comments before deploying HTML to production."),
                );
            }
        }
    }
}

pub(super) fn audit_storage_map(
    page_url: &str,
    storage_name: &str,
    entries: &BTreeMap<String, String>,
    findings: &mut Vec<Finding>,
) {
    for (key, value) in entries {
        let loc = format!("{page_url} [{storage_name}:{key}]");
        let found_jwt = audit_storage_jwts(storage_name, key, value, &loc, findings);
        if audit_storage_secret_pattern(storage_name, key, value, &loc, findings) {
            continue;
        }
        if !found_jwt {
            audit_sensitive_storage_key(storage_name, key, value, &loc, findings);
        }
    }
}

fn audit_storage_jwts(
    storage_name: &str,
    key: &str,
    value: &str,
    loc: &str,
    findings: &mut Vec<Finding>,
) -> bool {
    let jwts = jwt::find_jwts_in_text(value);
    for token in &jwts {
        findings.push(
            Finding::new(
                "OWASP-DOM-JWT-IN-STORAGE",
                format!("JWT stored in browser `{storage_name}`"),
                Severity::Medium,
                OwaspCategory::A04InsecureDesign,
                AuditorKind::Dom,
            )
            .cwe(cwe::INSECURE_STORAGE_OF_SENSITIVE_INFO)
            .wstg("WSTG-CLNT-12")
            .location(loc)
            .evidence(format!("{storage_name}[{key}]={}", redact_secret(token)))
            .description(
                "Tokens stored in Web Storage (`localStorage`/`sessionStorage`) are readable by any JavaScript running on the origin.",
            )
            .remediation(
                "Store sensitive session/bearer tokens in `HttpOnly; Secure; SameSite=Lax` cookies instead of Web Storage.",
            ),
        );
        jwt::audit_jwt_candidate(token, loc, findings);
    }
    !jwts.is_empty()
}

fn audit_storage_secret_pattern(
    storage_name: &str,
    key: &str,
    value: &str,
    loc: &str,
    findings: &mut Vec<Finding>,
) -> bool {
    let Some((pattern_name, masked)) = detect_secret_pattern(value) else {
        return false;
    };
    findings.push(
        Finding::new(
            "OWASP-DOM-SECRET-IN-STORAGE",
            format!("Exposed secret pattern ({pattern_name}) in `{storage_name}`"),
            Severity::High,
            OwaspCategory::A02CryptographicFailures,
            AuditorKind::Dom,
        )
        .cwe(cwe::INSECURE_STORAGE_OF_SENSITIVE_INFO)
        .wstg("WSTG-CLNT-12")
        .location(loc)
        .evidence(format!("{storage_name}[{key}]={masked}"))
        .description("Sensitive keys or credentials persisted in Web Storage can be exfiltrated via any XSS flaw or third-party script.")
        .remediation("Remove long-lived API keys/secrets from client storage and keep secrets server-side."),
    );
    true
}

fn audit_sensitive_storage_key(
    storage_name: &str,
    key: &str,
    value: &str,
    loc: &str,
    findings: &mut Vec<Finding>,
) {
    let lower_key = key.to_ascii_lowercase();
    if !value.trim().is_empty()
        && SENSITIVE_STORAGE_KEY_HINTS
            .iter()
            .any(|hint| lower_key.contains(hint))
    {
        findings.push(
            Finding::new(
                "OWASP-DOM-SENSITIVE-STORAGE-KEY",
                format!("Sensitive credential-named entry `{key}` in `{storage_name}`"),
                Severity::Medium,
                OwaspCategory::A04InsecureDesign,
                AuditorKind::Dom,
            )
            .cwe(cwe::INSECURE_STORAGE_OF_SENSITIVE_INFO)
            .wstg("WSTG-CLNT-12")
            .location(loc)
            .evidence(format!("{storage_name}[{key}]={}", redact_secret(value)))
            .description("Authentication or session artifacts stored in Web Storage lack `HttpOnly` protection.")
            .remediation("Move sensitive session/auth tokens into `HttpOnly` server cookies."),
        );
    }
}

pub(crate) fn detect_high_confidence_token(text: &str) -> Option<(&'static str, String)> {
    const SLACK_TOKEN_MIN_LEN: usize = 20;
    if let Some(pos) = text.find("-----BEGIN ")
        && text[pos..].contains("PRIVATE KEY-----")
    {
        return Some(("PEM Private Key", redact_secret(&text[pos..])));
    }
    for (prefix, label, min_len) in [
        ("AKIA", "AWS Access Key ID", AWS_KEY_MIN_LEN),
        (
            "ghp_",
            "GitHub Personal Access Token",
            GITHUB_CLASSIC_TOKEN_MIN_LEN,
        ),
        (
            "github_pat_",
            "GitHub Fine-Grained Token",
            GITHUB_PAT_MIN_LEN,
        ),
        ("sk_live_", "Stripe Live Secret Key", STRIPE_KEY_MIN_LEN),
        ("AIza", "Google API Key", GOOGLE_API_KEY_MIN_LEN),
        ("xoxb-", "Slack Bot Token", SLACK_TOKEN_MIN_LEN),
        ("xoxp-", "Slack User Token", SLACK_TOKEN_MIN_LEN),
    ] {
        if let Some(pos) = text.find(prefix) {
            let token: String = text[pos..]
                .chars()
                .take_while(|ch| ch.is_ascii_alphanumeric() || *ch == '_' || *ch == '-')
                .collect();
            if token.len() >= min_len {
                return Some((label, redact_secret(&token)));
            }
        }
    }
    None
}

fn detect_secret_pattern(text: &str) -> Option<(&'static str, String)> {
    if let Some(hit) = detect_high_confidence_token(text) {
        return Some(hit);
    }

    let lower = text.to_ascii_lowercase();
    for kw in ["password", "api_key", "apikey", "client_secret", "secret"] {
        if let Some(pos) = lower.find(kw) {
            let after = &text[pos + kw.len()..];
            let trimmed = after.trim_start();
            if let Some(rest) = trimmed
                .strip_prefix('=')
                .or_else(|| trimmed.strip_prefix(':'))
            {
                let val = rest.trim_start().trim_matches(|ch| ch == '"' || ch == '\'');
                let token: String = val
                    .chars()
                    .take_while(|ch| !ch.is_whitespace() && *ch != '"' && *ch != '\'' && *ch != ';')
                    .collect();
                if token.len() >= HARDCODED_CREDENTIAL_MIN_LEN {
                    return Some((
                        "Hardcoded Credential",
                        format!("{kw}={}", redact_secret(&token)),
                    ));
                }
            }
        }
    }
    None
}
