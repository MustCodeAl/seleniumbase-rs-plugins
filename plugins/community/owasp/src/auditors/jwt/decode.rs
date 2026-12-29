//! Passive `Base64URL` JWT decoding, structure model, and heuristic text extraction.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::{OwaspError, Result};
use crate::types::Finding;

const JWT_HEADER_PREFIX: &[u8] = b"eyJ";
const MIN_JWT_HEADER_LEN: usize = 8;
const BASE64_QUANTUM_CHARS: usize = 4;
const BASE64_QUANTUM_BYTES: usize = 3;
const BASE64_LOWER_OFFSET: u8 = 26;
const BASE64_DIGIT_OFFSET: u8 = 52;
const BASE64_DASH_VALUE: u8 = 62;
const BASE64_UNDERSCORE_VALUE: u8 = 63;
const BASE64_BITS_PER_CHAR: u8 = 6;
const BITS_PER_BYTE: u8 = 8;
const BYTE_MASK: u32 = 0xFF;

/// Passively decoded JWT header and payload claims without signature verification or secrets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DecodedJwt {
    /// Header `alg` field, if present.
    pub alg: Option<String>,
    /// Header `typ` field, if present.
    pub typ: Option<String>,
    /// Header `kid` field, if present.
    pub kid: Option<String>,
    /// Header `jku` field (remote JWK Set URL), if present.
    pub jku: Option<String>,
    /// Header `x5u` field (remote X.509 certificate URL), if present.
    pub x5u: Option<String>,
    /// Raw parsed JSON header object.
    pub header: Map<String, Value>,
    /// Raw parsed JSON claims object.
    pub claims: Map<String, Value>,
    /// Whether the third segment (signature) is non-empty.
    pub has_signature: bool,
    /// Claims `iss` field, if present.
    pub iss: Option<String>,
    /// Claims `sub` field, if present.
    pub sub: Option<String>,
    /// Claims `aud` strings, if present.
    pub aud: Vec<String>,
    /// Claims `exp` (Unix epoch seconds), if numeric.
    pub exp: Option<i64>,
    /// Claims `nbf` (Unix epoch seconds), if numeric.
    pub nbf: Option<i64>,
    /// Claims `iat` (Unix epoch seconds), if numeric.
    pub iat: Option<i64>,
}

/// Result of passively decoding and auditing a JWT string.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct JwtAuditResult {
    /// Decoded metadata and claims structure.
    pub decoded: DecodedJwt,
    /// Defensive findings emitted for weak header parameters, expiry, or sensitive claims.
    pub findings: Vec<Finding>,
}

/// Passively decodes a JWT (`header.payload.signature`) from `Base64URL` without modifying
/// or verifying any cryptographic signature.
///
/// # Errors
///
/// Returns [`OwaspError::InvalidJwt`] if the token does not have three dot-separated
/// segments, contains invalid `Base64URL` bytes, or header/payload are not JSON objects.
pub fn decode_jwt(token: &str) -> Result<DecodedJwt> {
    let trimmed = token.trim();
    let raw = trimmed
        .strip_prefix("Bearer ")
        .or_else(|| trimmed.strip_prefix("bearer "))
        .unwrap_or(trimmed)
        .trim();

    let mut parts = raw.split('.');
    let header_b64 = parts
        .next()
        .ok_or_else(|| OwaspError::InvalidJwt("missing header segment".to_owned()))?;
    let claims_b64 = parts
        .next()
        .ok_or_else(|| OwaspError::InvalidJwt("missing payload segment".to_owned()))?;
    let sig_b64 = parts
        .next()
        .ok_or_else(|| OwaspError::InvalidJwt("missing signature segment".to_owned()))?;
    if parts.next().is_some() {
        return Err(OwaspError::InvalidJwt(
            "expected exactly 3 dot-separated JWT segments (JWS)".to_owned(),
        ));
    }

    let header_bytes = decode_base64url(header_b64)?;
    let claims_bytes = decode_base64url(claims_b64)?;

    let header_val: Value =
        serde_json::from_slice(&header_bytes).map_err(|source| OwaspError::Json {
            context: "JWT header".to_owned(),
            source,
        })?;
    let claims_val: Value =
        serde_json::from_slice(&claims_bytes).map_err(|source| OwaspError::Json {
            context: "JWT payload".to_owned(),
            source,
        })?;

    let Value::Object(header) = header_val else {
        return Err(OwaspError::InvalidJwt(
            "JWT header must be a JSON object".to_owned(),
        ));
    };
    let Value::Object(claims) = claims_val else {
        return Err(OwaspError::InvalidJwt(
            "JWT payload must be a JSON object".to_owned(),
        ));
    };

    let aud = match claims.get("aud") {
        Some(Value::String(aud_str)) => vec![aud_str.clone()],
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    };
    let iss = claims.get("iss").and_then(Value::as_str).map(str::to_owned);
    let sub = claims.get("sub").and_then(Value::as_str).map(str::to_owned);
    let exp = claims.get("exp").and_then(Value::as_i64);
    let nbf = claims.get("nbf").and_then(Value::as_i64);
    let iat = claims.get("iat").and_then(Value::as_i64);

    Ok(DecodedJwt {
        alg: header.get("alg").and_then(Value::as_str).map(str::to_owned),
        typ: header.get("typ").and_then(Value::as_str).map(str::to_owned),
        kid: header.get("kid").and_then(Value::as_str).map(str::to_owned),
        jku: header.get("jku").and_then(Value::as_str).map(str::to_owned),
        x5u: header.get("x5u").and_then(Value::as_str).map(str::to_owned),
        header,
        claims,
        has_signature: !sig_b64.trim().is_empty(),
        iss,
        sub,
        aud,
        exp,
        nbf,
        iat,
    })
}

/// Scans arbitrary text passively for JWT-shaped `eyJ...` strings.
#[must_use]
pub fn find_jwts_in_text(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    let bytes = text.as_bytes();
    let prefix_len = JWT_HEADER_PREFIX.len();
    let mut i = 0;
    while i + prefix_len < bytes.len() {
        if &bytes[i..i + prefix_len] == JWT_HEADER_PREFIX && (i == 0 || !is_jwt_char(bytes[i - 1]))
        {
            let mut end = i;
            let mut dots = 0_usize;
            while end < bytes.len() && (is_jwt_char(bytes[end]) || bytes[end] == b'.') {
                if bytes[end] == b'.' {
                    dots += 1;
                    if dots > 2 {
                        break;
                    }
                }
                end += 1;
            }
            let candidate = &text[i..end];
            if candidate.matches('.').count() == 2 {
                let mut parts = candidate.split('.');
                if let (Some(header_seg), Some(payload_seg), Some(_)) =
                    (parts.next(), parts.next(), parts.next())
                    && header_seg.len() >= MIN_JWT_HEADER_LEN
                    && payload_seg.starts_with("eyJ")
                    && !found.iter().any(|existing| existing == candidate)
                {
                    found.push(candidate.to_owned());
                }
            }
            i = end;
            continue;
        }
        i += 1;
    }
    found
}

const fn is_jwt_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_' || byte == b'='
}

/// Decodes RFC 4648 `Base64URL` (padded or unpadded) into bytes.
fn decode_base64url(input: &str) -> Result<Vec<u8>> {
    let stripped = input.trim().trim_end_matches('=');
    if stripped.is_empty() {
        return Err(OwaspError::InvalidJwt("empty Base64URL segment".to_owned()));
    }
    if stripped.len() % BASE64_QUANTUM_CHARS == 1 {
        return Err(OwaspError::InvalidJwt(
            "invalid Base64URL segment length".to_owned(),
        ));
    }

    let mut out =
        Vec::with_capacity((stripped.len() * BASE64_QUANTUM_BYTES) / BASE64_QUANTUM_CHARS);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;

    for byte in stripped.bytes() {
        let val = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + BASE64_LOWER_OFFSET,
            b'0'..=b'9' => byte - b'0' + BASE64_DIGIT_OFFSET,
            b'-' => BASE64_DASH_VALUE,
            b'_' => BASE64_UNDERSCORE_VALUE,
            _ => {
                return Err(OwaspError::InvalidJwt(format!(
                    "invalid Base64URL byte `{}`",
                    char::from(byte)
                )));
            }
        };
        buf = (buf << BASE64_BITS_PER_CHAR) | u32::from(val);
        bits += BASE64_BITS_PER_CHAR;
        if bits >= BITS_PER_BYTE {
            bits -= BITS_PER_BYTE;
            out.push(u8::try_from((buf >> bits) & BYTE_MASK).unwrap_or(0));
        }
    }
    Ok(out)
}
