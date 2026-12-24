//! Typed errors for `seleniumbase-rs-plugin-burp`.

use seleniumbase_rs_plugin::CertTrustError;
use thiserror::Error;

/// Errors returned by Burp configuration validation, CA fetching, exporters, and API calls.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum BurpError {
    /// Configuration failed validation.
    #[error("invalid Burp configuration: {0}")]
    InvalidConfig(String),
    /// A configured proxy, CA, API, or item URL could not be parsed.
    #[error("{context}: {source}")]
    InvalidUrl {
        /// Which URL field failed parsing.
        context: &'static str,
        /// Underlying URL parse failure.
        #[source]
        source: url::ParseError,
    },
    /// Parsing a Burp DER/PEM CA certificate or validating an SPKI pin failed.
    #[error("Burp CA certificate error: {0}")]
    CertTrust(#[from] CertTrustError),
    /// Reading a CA file or writing an export artifact failed.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Sending an HTTP request to Burp failed.
    #[error("Burp HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),
    /// Building the configured HTTP client failed.
    #[error("Burp HTTP client initialization failed: {0}")]
    ClientInit(#[source] reqwest::Error),
    /// Burp returned a non-success HTTP status code.
    #[error("Burp endpoint `{endpoint}` returned HTTP {status}: {body}")]
    ApiStatus {
        /// Requested Burp endpoint path or URL.
        endpoint: String,
        /// HTTP status code returned by Burp.
        status: u16,
        /// Truncated response body for diagnosis.
        body: String,
    },
    /// Burp returned an unexpected or malformed payload.
    #[error("Burp endpoint `{endpoint}` error: {message}")]
    ApiResponse {
        /// Requested Burp endpoint path or URL.
        endpoint: String,
        /// Diagnostic message.
        message: String,
    },
    /// Burp REST/Montoya API action was invoked without configuring `api_url`.
    #[error("Burp REST/Montoya API base URL is not configured")]
    ApiNotConfigured,
    /// Burp REST/Montoya API URL must be a loopback address unless explicitly overridden.
    #[error("Burp API URL `{0}` is not a loopback address")]
    NonLoopbackApi(String),
    /// Serializing or deserializing JSON failed.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    /// Base64 decoding failed when round-tripping Burp XML items.
    #[error("invalid base64 payload: {0}")]
    InvalidBase64(#[from] base64::DecodeError),
    /// Parsing an integer field inside a Burp XML element failed.
    #[error("invalid Burp XML <{tag}> `{value}`: {source}")]
    InvalidXmlInt {
        /// XML element tag whose text failed integer parsing.
        tag: &'static str,
        /// Raw text inside the XML element.
        value: String,
        /// Underlying integer parse error.
        #[source]
        source: std::num::ParseIntError,
    },
    /// Parsing a Burp XML document failed.
    #[error("invalid Burp XML: {0}")]
    InvalidXml(String),
}

/// Result alias for `seleniumbase-rs-plugin-burp`.
pub type Result<T> = std::result::Result<T, BurpError>;
