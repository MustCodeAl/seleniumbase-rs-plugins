//! Passive `Base64URL` JWT header and claims decoder (no signing, cracking, or brute-forcing).

mod checks;
mod decode;

use crate::error::{OwaspError, Result};
use crate::types::{Finding, redact_secret};

use checks::{
    audit_jwt_expiration, audit_jwt_header, audit_jwt_remote_key_headers,
    audit_jwt_sensitive_claims,
};
pub use decode::{DecodedJwt, JwtAuditResult, decode_jwt, find_jwts_in_text};

/// Passively inspects a JWT for `alg: none`, unpinned remote key headers (`jku`/`x5u`),
/// missing or excessive expiration (`exp`), and sensitive credential/PII claims.
///
/// # Errors
///
/// Returns [`OwaspError::InvalidJwt`] if the token cannot be decoded.
pub fn audit_jwt(
    token: &str,
    location: Option<&str>,
    now_unix_secs: Option<i64>,
) -> Result<JwtAuditResult> {
    let decoded = decode_jwt(token)?;
    let mut findings = Vec::new();
    let loc = location.unwrap_or("jwt");
    let masked = redact_secret(token);

    audit_jwt_header(&decoded, loc, &masked, &mut findings);
    audit_jwt_remote_key_headers(&decoded, loc, &mut findings);
    audit_jwt_expiration(&decoded, loc, now_unix_secs, &mut findings);
    audit_jwt_sensitive_claims(&decoded, loc, &mut findings);

    Ok(JwtAuditResult { decoded, findings })
}

/// Audits a heuristically extracted JWT candidate, silently ignoring strings
/// that fail `Base64URL`/JSON decoding as non-JWT false positives.
pub(crate) fn audit_jwt_candidate(token: &str, location: &str, findings: &mut Vec<Finding>) {
    match audit_jwt(token, Some(location), None) {
        Ok(result) => findings.extend(result.findings),
        Err(OwaspError::InvalidJwt(_) | OwaspError::Json { .. }) => {
            // Heuristic text matches can resemble 3-segment tokens without being valid JWTs.
        }
        Err(other) => {
            debug_assert!(
                false,
                "audit_jwt only fails on decode errors; unexpected error: {other}"
            );
        }
    }
}
