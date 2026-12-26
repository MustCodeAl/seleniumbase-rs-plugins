//! Passive HTTP response body inspection for GraphQL schemas, stack traces, and secrets.

use crate::auditors::dom::detect_high_confidence_token;
use crate::auditors::{cwe, jwt};
use crate::types::{AuditorKind, Finding, OwaspCategory, Severity};

use super::ExposureAuditContext;

const MAX_BODY_INSPECT_BYTES: usize = 262_144;
pub(super) const HTTP_OK_MIN: u16 = 200;
pub(super) const HTTP_OK_END_EXCLUSIVE: u16 = 300;
const MAX_BODY_JWT_CANDIDATES: usize = 5;

const ERROR_SIGNATURES: &[(&str, &str, Severity)] = &[
    (
        "you have an error in your sql syntax",
        "MySQL syntax error disclosure",
        Severity::High,
    ),
    (
        "postgresql query failed",
        "PostgreSQL query error disclosure",
        Severity::High,
    ),
    (
        "pg::syntaxerror",
        "PostgreSQL syntax error disclosure",
        Severity::High,
    ),
    ("ora-0", "Oracle database error disclosure", Severity::High),
    (
        "sqlite3::sqlexception",
        "SQLite exception disclosure",
        Severity::High,
    ),
    (
        "odbc sql server driver",
        "SQL Server ODBC driver error disclosure",
        Severity::High,
    ),
    (
        "traceback (most recent call last):",
        "Python stack trace disclosure",
        Severity::Medium,
    ),
    (
        "werkzeug debugger",
        "Werkzeug interactive debugger exposed",
        Severity::Critical,
    ),
    (
        "fatal error: uncaught ",
        "PHP uncaught fatal error trace",
        Severity::Medium,
    ),
    (
        "java.lang.nullpointerexception",
        "Java stack trace disclosure",
        Severity::Medium,
    ),
    (
        "org.springframework.",
        "Spring framework exception trace",
        Severity::Medium,
    ),
    (
        "system.nullreferenceexception:",
        ".NET stack trace disclosure",
        Severity::Medium,
    ),
];

pub(super) fn extract_textual_body(mime: &str, body: Option<&[u8]>) -> Option<String> {
    let bytes = body?;
    if bytes.is_empty() {
        return None;
    }
    let lower = mime.trim().to_ascii_lowercase();
    let textual = lower.is_empty()
        || lower.contains("json")
        || lower.contains("javascript")
        || lower.contains("ecmascript")
        || lower.contains("text/")
        || lower.contains("xml")
        || lower.contains("html")
        || lower.contains("urlencoded");
    if !textual {
        return None;
    }
    let capped = &bytes[..bytes.len().min(MAX_BODY_INSPECT_BYTES)];
    Some(String::from_utf8_lossy(capped).into_owned())
}

pub(super) fn audit_graphql_introspection(
    ctx: &ExposureAuditContext<'_>,
    text: &str,
    findings: &mut Vec<Finding>,
) {
    if (HTTP_OK_MIN..HTTP_OK_END_EXCLUSIVE).contains(&ctx.status)
        && text.contains("\"__schema\"")
        && (text.contains("\"queryType\"") || text.contains("\"types\""))
    {
        findings.push(
            Finding::new(
                "OWASP-EXP-GRAPHQL-INTROSPECTION",
                "GraphQL schema introspection response observed",
                Severity::Medium,
                OwaspCategory::A05SecurityMisconfiguration,
                AuditorKind::Exposure,
            )
            .cwe(cwe::INFORMATION_EXPOSURE)
            .wstg("WSTG-CONF-04")
            .location(ctx.url)
            .evidence("__schema + queryType/types in JSON payload")
            .description(
                "GraphQL introspection enumerates every query, mutation, input object, and internal field name to unauthenticated or external callers.",
            )
            .remediation(
                "Disable GraphQL schema introspection in production environments or restrict it to authenticated internal tooling.",
            ),
        );
    }
}

pub(super) fn audit_error_disclosure(
    ctx: &ExposureAuditContext<'_>,
    text: &str,
    findings: &mut Vec<Finding>,
) {
    let lower = text.to_ascii_lowercase();
    for &(needle, title, severity) in ERROR_SIGNATURES {
        if lower.contains(needle) {
            findings.push(
                Finding::new(
                    "OWASP-EXP-ERROR-DISCLOSURE",
                    title,
                    severity,
                    OwaspCategory::A05SecurityMisconfiguration,
                    AuditorKind::Exposure,
                )
                .cwe(cwe::ERROR_MESSAGE_INFO_LEAK)
                .wstg("WSTG-ERRH-02")
                .location(ctx.url)
                .evidence(format!("status={}, matched `{needle}`", ctx.status))
                .description(
                    "Verbose database error message or application stack trace leaked internal file paths, query syntax, or framework internals.",
                )
                .remediation(
                    "Disable debug mode in production and return generic error envelopes while logging stack traces server-side.",
                ),
            );
            break;
        }
    }
}

pub(super) fn audit_body_secrets_and_jwts(
    ctx: &ExposureAuditContext<'_>,
    text: &str,
    findings: &mut Vec<Finding>,
) {
    if let Some((label, redacted)) = detect_high_confidence_token(text) {
        findings.push(
            Finding::new(
                "OWASP-EXP-SECRET-IN-BODY",
                format!("Potential {label} exposed in HTTP response body"),
                Severity::High,
                OwaspCategory::A02CryptographicFailures,
                AuditorKind::Exposure,
            )
            .cwe(cwe::INFORMATION_EXPOSURE)
            .wstg("WSTG-ATHN-06")
            .location(ctx.url)
            .evidence(redacted)
            .description(
                "High-confidence API credential or private key material was observed inside a response body.",
            )
            .remediation(
                "Rotate the exposed credential immediately, remove secret tokens from client-facing payloads, and keep secrets strictly server-side.",
            ),
        );
    }

    let loc = format!("{} [response-body]", ctx.url);
    for token in jwt::find_jwts_in_text(text)
        .into_iter()
        .take(MAX_BODY_JWT_CANDIDATES)
    {
        jwt::audit_jwt_candidate(&token, &loc, findings);
    }
}
