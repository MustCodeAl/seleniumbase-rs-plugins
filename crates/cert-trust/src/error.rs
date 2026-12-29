//! Error type for X.509 certificate parsing and SPKI SHA-256 pin validation.

use std::error::Error;
use std::fmt;

/// Failure while parsing an X.509 certificate or validating a SHA-256 SPKI pin.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CertTrustError {
    /// No certificate bytes were supplied.
    EmptyInput,
    /// PEM framing markers were missing or malformed.
    InvalidPem(&'static str),
    /// Base64 payload contained invalid characters or malformed padding.
    InvalidBase64,
    /// ASN.1 DER structure did not match an X.509 certificate with a valid SPKI.
    InvalidDer(&'static str),
    /// An SPKI pin was not a canonical 44-character standard Base64 SHA-256 hash.
    InvalidSpkiPin {
        /// The rejected pin string.
        pin: String,
        /// Why the pin failed validation.
        reason: &'static str,
    },
}

impl fmt::Display for CertTrustError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyInput => f.write_str("certificate input is empty"),
            Self::InvalidPem(msg) => write!(f, "invalid PEM certificate: {msg}"),
            Self::InvalidBase64 => f.write_str("invalid base64 payload in certificate"),
            Self::InvalidDer(msg) => write!(f, "invalid X.509 DER structure: {msg}"),
            Self::InvalidSpkiPin { pin, reason } => {
                write!(f, "invalid SHA-256 SPKI pin `{pin}`: {reason}")
            }
        }
    }
}

impl Error for CertTrustError {}
