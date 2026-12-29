//! Zero-dependency pure-Rust X.509 certificate SPKI SHA-256 pin extraction and validation.
//!
//! Computes and validates 44-character standard Base64 SHA-256 digests over a
//! certificate's DER-encoded `SubjectPublicKeyInfo` (`SPKI`), matching
//! Chromium's `--ignore-certificate-errors-spki-list` format without any
//! `unsafe` code or external dependencies. Safe for native and `wasm32` targets.

#![forbid(unsafe_code)]

mod base64;
mod der;
mod error;
mod sha256;

#[cfg(test)]
mod tests;

use std::collections::BTreeSet;

use crate::base64::{
    BASE64_LAST_CHAR_TRAILING_BITS_MASK, BASE64_PAD_BYTE, decode_base64, decode_base64_sextet,
    encode_base64,
};
use crate::der::extract_spki_tlv;
pub use crate::error::CertTrustError;
use crate::sha256::sha256;

/// Length of a canonical standard-Base64-encoded SHA-256 digest (32 bytes).
pub const SPKI_SHA256_PIN_LEN: usize = 44;

const PEM_CERT_BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const PEM_CERT_END: &str = "-----END CERTIFICATE-----";

/// Validates that `pin` is a canonical 44-character standard Base64 SHA-256 SPKI pin.
///
/// # Errors
///
/// Returns [`CertTrustError::InvalidSpkiPin`] when the length, alphabet,
/// trailing padding byte, or canonical padding bits do not match a 32-byte
/// standard Base64 digest.
pub fn validate_spki_sha256_pin(pin: &str) -> Result<(), CertTrustError> {
    let bytes = pin.as_bytes();
    if bytes.len() != SPKI_SHA256_PIN_LEN {
        return Err(CertTrustError::InvalidSpkiPin {
            pin: pin.to_owned(),
            reason: "must be exactly 44 standard Base64 characters",
        });
    }
    let Some((&last_byte, payload)) = bytes.split_last() else {
        return Err(CertTrustError::InvalidSpkiPin {
            pin: pin.to_owned(),
            reason: "must be exactly 44 standard Base64 characters",
        });
    };
    if last_byte != BASE64_PAD_BYTE {
        return Err(CertTrustError::InvalidSpkiPin {
            pin: pin.to_owned(),
            reason: "must end with a single `=` padding character",
        });
    }
    let mut last_sextet = 0u8;
    for &byte in payload {
        let Some(sextet) = decode_base64_sextet(byte) else {
            return Err(CertTrustError::InvalidSpkiPin {
                pin: pin.to_owned(),
                reason: "contains characters outside the standard Base64 alphabet",
            });
        };
        last_sextet = sextet;
    }
    if last_sextet & BASE64_LAST_CHAR_TRAILING_BITS_MASK != 0 {
        return Err(CertTrustError::InvalidSpkiPin {
            pin: pin.to_owned(),
            reason: "non-canonical trailing Base64 padding bits",
        });
    }
    Ok(())
}

/// Returns `true` when `pin` is a valid canonical 44-character standard Base64 SHA-256 SPKI pin.
#[must_use]
pub fn is_valid_spki_sha256_pin(pin: &str) -> bool {
    validate_spki_sha256_pin(pin).is_ok()
}

/// Extracts the `SubjectPublicKeyInfo` TLV from a DER-encoded X.509 certificate
/// and returns its 44-character standard Base64 SHA-256 pin.
///
/// # Errors
///
/// Returns [`CertTrustError::EmptyInput`] when `der` is empty or
/// [`CertTrustError::InvalidDer`] when `der` is not a valid X.509 certificate.
pub fn spki_sha256_pin_from_der(der: &[u8]) -> Result<String, CertTrustError> {
    if der.is_empty() {
        return Err(CertTrustError::EmptyInput);
    }
    let spki_tlv = extract_spki_tlv(der)?;
    let digest = sha256(spki_tlv);
    Ok(encode_base64(&digest))
}

/// Extracts the first `CERTIFICATE` PEM block from `pem` and computes its
/// 44-character standard Base64 SHA-256 SPKI pin.
///
/// # Errors
///
/// Returns [`CertTrustError::EmptyInput`], [`CertTrustError::InvalidPem`],
/// [`CertTrustError::InvalidBase64`], or [`CertTrustError::InvalidDer`].
pub fn spki_sha256_pin_from_pem(pem: &str) -> Result<String, CertTrustError> {
    if pem.trim().is_empty() {
        return Err(CertTrustError::EmptyInput);
    }
    let der = decode_first_pem_certificate(pem)?;
    spki_sha256_pin_from_der(&der)
}

/// Extracts deduplicated 44-character standard Base64 SHA-256 SPKI pins for
/// every `CERTIFICATE` block in a PEM bundle, preserving first-seen order.
///
/// # Errors
///
/// Returns [`CertTrustError::EmptyInput`] when `pem` is blank,
/// [`CertTrustError::InvalidPem`] when no `CERTIFICATE` block exists or a block
/// is unterminated/empty, [`CertTrustError::InvalidBase64`] on corrupt Base64,
/// or [`CertTrustError::InvalidDer`] if any certificate DER payload is malformed.
pub fn spki_sha256_pins_from_pem(pem: &str) -> Result<Vec<String>, CertTrustError> {
    if pem.trim().is_empty() {
        return Err(CertTrustError::EmptyInput);
    }
    let mut pins = Vec::new();
    let mut remaining = pem;
    while let Some(begin_idx) = remaining.find(PEM_CERT_BEGIN) {
        let after_begin = &remaining[begin_idx + PEM_CERT_BEGIN.len()..];
        let end_rel = after_begin
            .find(PEM_CERT_END)
            .ok_or(CertTrustError::InvalidPem("missing END CERTIFICATE footer"))?;
        let der = decode_pem_body(&after_begin[..end_rel])?;
        let pin = spki_sha256_pin_from_der(&der)?;
        if !pins.contains(&pin) {
            pins.push(pin);
        }
        remaining = &after_begin[end_rel + PEM_CERT_END.len()..];
    }
    if pins.is_empty() {
        return Err(CertTrustError::InvalidPem(
            "missing BEGIN CERTIFICATE header",
        ));
    }
    Ok(pins)
}

/// Computes the 44-character standard Base64 SHA-256 SPKI pin from either PEM or
/// raw DER X.509 certificate bytes.
///
/// # Errors
///
/// Returns [`CertTrustError`] if the input is empty or is neither a valid PEM
/// nor a valid DER X.509 certificate.
pub fn spki_sha256_pin_from_cert_bytes(bytes: &[u8]) -> Result<String, CertTrustError> {
    if bytes.is_empty() {
        return Err(CertTrustError::EmptyInput);
    }
    if let Ok(text) = std::str::from_utf8(bytes)
        && text.contains(PEM_CERT_BEGIN)
    {
        return spki_sha256_pin_from_pem(text);
    }
    spki_sha256_pin_from_der(bytes)
}

/// Extracts deduplicated 44-character standard Base64 SHA-256 SPKI pins from
/// either a PEM certificate bundle or a single raw DER X.509 certificate.
///
/// # Errors
///
/// Returns [`CertTrustError`] if `bytes` is empty or cannot be parsed as PEM
/// or DER.
pub fn spki_sha256_pins_from_bytes(bytes: &[u8]) -> Result<Vec<String>, CertTrustError> {
    if bytes.is_empty() {
        return Err(CertTrustError::EmptyInput);
    }
    if let Ok(text) = std::str::from_utf8(bytes)
        && text.contains(PEM_CERT_BEGIN)
    {
        return spki_sha256_pins_from_pem(text);
    }
    Ok(vec![spki_sha256_pin_from_der(bytes)?])
}

/// Validates and deterministically merges SPKI pins (sorted and deduplicated).
///
/// # Errors
///
/// Returns [`CertTrustError::InvalidSpkiPin`] on the first invalid pin.
pub fn merge_spki_pins<I>(pins: I) -> Result<Vec<String>, CertTrustError>
where
    I: IntoIterator<Item = String>,
{
    let mut unique = BTreeSet::new();
    for pin in pins {
        validate_spki_sha256_pin(&pin)?;
        unique.insert(pin);
    }
    Ok(unique.into_iter().collect())
}

pub(crate) fn decode_first_pem_certificate(pem: &str) -> Result<Vec<u8>, CertTrustError> {
    let start_idx = pem.find(PEM_CERT_BEGIN).ok_or(CertTrustError::InvalidPem(
        "missing BEGIN CERTIFICATE header",
    ))?;
    let body_start = start_idx + PEM_CERT_BEGIN.len();
    let after_begin = &pem[body_start..];
    let end_rel = after_begin
        .find(PEM_CERT_END)
        .ok_or(CertTrustError::InvalidPem("missing END CERTIFICATE footer"))?;
    decode_pem_body(&after_begin[..end_rel])
}

fn decode_pem_body(body: &str) -> Result<Vec<u8>, CertTrustError> {
    let compact: Vec<u8> = body
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    if compact.is_empty() {
        return Err(CertTrustError::InvalidPem("empty PEM certificate body"));
    }
    decode_base64(&compact)
}
