//! Passive JWT header, key-pinning, expiration, and sensitive-claim checks.

use std::collections::BTreeSet;

use serde_json::{Map, Value};

use crate::auditors::cwe;
use crate::types::{AuditorKind, Finding, OwaspCategory, Severity};

use super::decode::DecodedJwt;

const THIRTY_DAYS_SECS: i64 = 30 * 24 * 60 * 60;

const CREDENTIAL_CLAIM_KEYS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "secret",
    "client_secret",
    "api_key",
    "apikey",
    "private_key",
    "credit_card",
    "card_number",
    "cvv",
    "cvc",
    "ssn",
    "pin",
];

const PII_CLAIM_KEYS: &[&str] = &[
    "email",
    "email_address",
    "phone",
    "phone_number",
    "mobile",
    "address",
    "street_address",
    "dob",
    "birth_date",
    "date_of_birth",
    "national_id",
    "passport",
];

pub(super) fn audit_jwt_header(
    decoded: &DecodedJwt,
    loc: &str,
    masked: &str,
    findings: &mut Vec<Finding>,
) {
    match decoded.alg.as_deref() {
        Some(alg) if alg.eq_ignore_ascii_case("none") => {
            findings.push(
                Finding::new(
                    "OWASP-JWT-ALG-NONE",
                    "JWT uses insecure `alg: none`",
                    Severity::Critical,
                    OwaspCategory::A02CryptographicFailures,
                    AuditorKind::Jwt,
                )
                .cwe(cwe::IMPROPER_SIGNATURE_VERIFICATION)
                .wstg("WSTG-SESS-10")
                .location(loc)
                .evidence(format!("alg={alg}, token={masked}"))
                .description(
                    "The observed JWT specifies `alg: none`, indicating an unsigned token accepted without cryptographic signature integrity.",
                )
                .remediation(
                    "Reject `alg: none` server-side and strictly enforce an explicit allowlist of strong asymmetric/MAC algorithms (such as RS256, ES256, or EdDSA).",
                ),
            );
        }
        None => {
            findings.push(
                Finding::new(
                    "OWASP-JWT-MISSING-ALG",
                    "JWT header is missing `alg` parameter",
                    Severity::High,
                    OwaspCategory::A07IdentificationAndAuthenticationFailures,
                    AuditorKind::Jwt,
                )
                .cwe(cwe::IMPROPER_SIGNATURE_VERIFICATION)
                .wstg("WSTG-SESS-10")
                .location(loc)
                .evidence(format!("token={masked}"))
                .description(
                    "The JWT header lacks an `alg` claim specifying the signing algorithm.",
                )
                .remediation(
                    "Always require and validate a trusted `alg` parameter in JWT headers.",
                ),
            );
        }
        Some(_) if !decoded.has_signature => {
            findings.push(
                Finding::new(
                    "OWASP-JWT-EMPTY-SIGNATURE",
                    "JWT carries an empty signature segment",
                    Severity::Critical,
                    OwaspCategory::A02CryptographicFailures,
                    AuditorKind::Jwt,
                )
                .cwe(cwe::IMPROPER_SIGNATURE_VERIFICATION)
                .wstg("WSTG-SESS-10")
                .location(loc)
                .evidence(format!(
                    "alg={}, token={masked}",
                    decoded.alg.as_deref().unwrap_or("unknown")
                ))
                .description("The JWT has a blank third segment despite declaring a signing algorithm.")
                .remediation("Ensure all tokens carry valid cryptographic signatures verified on the server."),
            );
        }
        Some(_) => {}
    }
}

pub(super) fn audit_jwt_remote_key_headers(
    decoded: &DecodedJwt,
    loc: &str,
    findings: &mut Vec<Finding>,
) {
    if let Some(jku) = &decoded.jku {
        findings.push(
            Finding::new(
                "OWASP-JWT-JKU-HEADER",
                "JWT header specifies remote `jku` key URL",
                Severity::High,
                OwaspCategory::A08SoftwareAndDataIntegrityFailures,
                AuditorKind::Jwt,
            )
            .cwe(cwe::IMPROPER_SIGNATURE_VERIFICATION)
            .wstg("WSTG-SESS-10")
            .location(loc)
            .evidence(format!("jku={jku}"))
            .description(
                "The JWT header includes a `jku` (JWK Set URL). If servers fetch unvalidated `jku` URLs, it can enable key substitution or SSRF.",
            )
            .remediation(
                "Ignore untrusted `jku` header URLs and resolve verification keys strictly from a server-pinned JWK store.",
            ),
        );
    }

    if let Some(x5u) = &decoded.x5u {
        findings.push(
            Finding::new(
                "OWASP-JWT-X5U-HEADER",
                "JWT header specifies remote `x5u` certificate URL",
                Severity::High,
                OwaspCategory::A08SoftwareAndDataIntegrityFailures,
                AuditorKind::Jwt,
            )
            .cwe(cwe::IMPROPER_SIGNATURE_VERIFICATION)
            .wstg("WSTG-SESS-10")
            .location(loc)
            .evidence(format!("x5u={x5u}"))
            .description(
                "The JWT header includes an `x5u` remote X.509 URL, which poses key-confusion and SSRF risks unless strictly ignored or pinned.",
            )
            .remediation(
                "Do not fetch verification certificates from `x5u` token headers; verify against server-pinned public keys.",
            ),
        );
    }
}

pub(super) fn audit_jwt_expiration(
    decoded: &DecodedJwt,
    loc: &str,
    now_unix_secs: Option<i64>,
    findings: &mut Vec<Finding>,
) {
    match decoded.exp {
        None => {
            findings.push(
                Finding::new(
                    "OWASP-JWT-MISSING-EXP",
                    "JWT payload lacks `exp` expiration claim",
                    Severity::Medium,
                    OwaspCategory::A07IdentificationAndAuthenticationFailures,
                    AuditorKind::Jwt,
                )
                .cwe(cwe::INSUFFICIENT_SESSION_EXPIRATION)
                .wstg("WSTG-SESS-07")
                .location(loc)
                .evidence(format!(
                    "alg={}, claims_keys={}",
                    decoded.alg.as_deref().unwrap_or("unknown"),
                    decoded
                        .claims
                        .keys()
                        .map(String::as_str)
                        .collect::<Vec<_>>()
                        .join(",")
                ))
                .description(
                    "The observed JWT has no `exp` claim, allowing tokens to remain valid indefinitely unless explicitly revoked.",
                )
                .remediation(
                    "Include a short-lived `exp` (expiration time) claim on all session and access tokens.",
                ),
            );
        }
        Some(exp) => {
            if let Some(now) = now_unix_secs
                && exp < now
            {
                findings.push(
                    Finding::new(
                        "OWASP-JWT-EXPIRED",
                        "Expired JWT observed in client context",
                        Severity::Info,
                        OwaspCategory::A07IdentificationAndAuthenticationFailures,
                        AuditorKind::Jwt,
                    )
                    .cwe(cwe::INSUFFICIENT_SESSION_EXPIRATION)
                    .wstg("WSTG-SESS-07")
                    .location(loc)
                    .evidence(format!("exp={exp}, observed_at={now}"))
                    .description(
                        "An already-expired JWT remains stored or transmitted in the browser.",
                    )
                    .remediation("Clear expired tokens from client storage upon logout or expiry."),
                );
            }
            if let Some(iat) = decoded.iat
                && exp.saturating_sub(iat) > THIRTY_DAYS_SECS
            {
                findings.push(
                    Finding::new(
                        "OWASP-JWT-LONG-EXPIRY",
                        "JWT has excessive expiration lifetime (> 30 days)",
                        Severity::Low,
                        OwaspCategory::A07IdentificationAndAuthenticationFailures,
                        AuditorKind::Jwt,
                    )
                    .cwe(cwe::INSUFFICIENT_SESSION_EXPIRATION)
                    .wstg("WSTG-SESS-07")
                    .location(loc)
                    .evidence(format!("ttl_seconds={}", exp.saturating_sub(iat)))
                    .description("Long-lived JWTs enlarge the replay window if a token is exposed.")
                    .remediation(
                        "Use short-lived access tokens paired with rotating refresh tokens stored in HttpOnly cookies.",
                    ),
                );
            }
        }
    }
}

pub(super) fn audit_jwt_sensitive_claims(
    decoded: &DecodedJwt,
    loc: &str,
    findings: &mut Vec<Finding>,
) {
    let mut cred_keys = BTreeSet::new();
    let mut pii_keys = BTreeSet::new();
    collect_sensitive_claim_keys(&decoded.claims, "", &mut cred_keys, &mut pii_keys);

    if !cred_keys.is_empty() {
        let joined = cred_keys.into_iter().collect::<Vec<_>>().join(", ");
        findings.push(
            Finding::new(
                "OWASP-JWT-SENSITIVE-CREDENTIAL-CLAIM",
                "JWT payload contains credential/secret claim keys",
                Severity::High,
                OwaspCategory::A02CryptographicFailures,
                AuditorKind::Jwt,
            )
            .cwe(cwe::CLEARTEXT_STORAGE_OF_SENSITIVE_INFO)
            .wstg("WSTG-ATHN-06")
            .location(loc)
            .evidence(format!("claim_keys=[{joined}]"))
            .description(
                "Standard JWS payloads are only Base64URL-encoded, not encrypted. Secret or credential claims are readable by any holder.",
            )
            .remediation(
                "Remove passwords, secrets, API keys, and financial identifiers from JWT claims, or use JWE when confidentiality is required.",
            ),
        );
    }

    if !pii_keys.is_empty() {
        let joined = pii_keys.into_iter().collect::<Vec<_>>().join(", ");
        findings.push(
            Finding::new(
                "OWASP-JWT-PII-CLAIM",
                "JWT payload exposes unencrypted PII claim keys",
                Severity::Low,
                OwaspCategory::A02CryptographicFailures,
                AuditorKind::Jwt,
            )
            .cwe(cwe::INFORMATION_EXPOSURE)
            .wstg("WSTG-SESS-10")
            .location(loc)
            .evidence(format!("pii_claim_keys=[{joined}]"))
            .description(
                "JWT claims are readable client-side via Base64URL decoding; storing PII in tokens increases exposure in logs and browser storage.",
            )
            .remediation(
                "Minimize PII embedded in JWT payloads and prefer opaque subject identifiers (`sub`).",
            ),
        );
    }
}

fn collect_sensitive_claim_keys(
    map: &Map<String, Value>,
    prefix: &str,
    creds: &mut BTreeSet<String>,
    pii: &mut BTreeSet<String>,
) {
    for (key, val) in map {
        let full = if prefix.is_empty() {
            key.clone()
        } else {
            format!("{prefix}.{key}")
        };
        let lower = key.to_ascii_lowercase();
        let non_empty =
            !matches!(val, Value::Null) && val.as_str().is_none_or(|s| !s.trim().is_empty());
        if non_empty {
            if CREDENTIAL_CLAIM_KEYS
                .iter()
                .any(|pat| lower == *pat || lower.ends_with(pat))
            {
                creds.insert(full.clone());
            } else if PII_CLAIM_KEYS.iter().any(|pat| lower == *pat) {
                pii.insert(full.clone());
            }
        }
        match val {
            Value::Object(nested) => collect_sensitive_claim_keys(nested, &full, creds, pii),
            Value::Array(items) => {
                for item in items {
                    if let Value::Object(nested) = item {
                        collect_sensitive_claim_keys(nested, &full, creds, pii);
                    }
                }
            }
            _ => {}
        }
    }
}
