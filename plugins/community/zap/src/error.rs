//! Typed errors for `seleniumbase-rs-plugin-zap`.

use std::sync::Arc;

use seleniumbase_rs_plugin::CertTrustError;
use thiserror::Error;

/// Errors returned by ZAP configuration validation, CA trust setup, HTTP API calls, and reporting.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ZapError {
    /// Configuration failed validation.
    #[error("invalid ZAP configuration: {0}")]
    InvalidConfig(String),
    /// A configured proxy or API URL could not be parsed.
    #[error("{context}: {source}")]
    InvalidUrl {
        /// Which URL field failed parsing.
        context: &'static str,
        /// Underlying URL parse failure.
        #[source]
        source: url::ParseError,
    },
    /// Parsing the ZAP root CA certificate or validating its SPKI pin failed.
    #[error("ZAP CA certificate error: {0}")]
    CertTrust(#[from] CertTrustError),
    /// Reading a local CA certificate or HAR file failed.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Sending a request to the ZAP REST API failed.
    #[error("ZAP HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),
    /// Building the configured HTTP client failed.
    #[error("ZAP HTTP client initialization failed: {0}")]
    ClientInit(#[source] Arc<reqwest::Error>),
    /// ZAP returned a non-success HTTP status code.
    #[error("ZAP API `{endpoint}` returned HTTP {status}: {body}")]
    ApiStatus {
        /// Requested ZAP endpoint path.
        endpoint: String,
        /// HTTP status code returned by ZAP.
        status: u16,
        /// Truncated response body for diagnosis.
        body: String,
    },
    /// ZAP returned a malformed payload or structured API error body.
    #[error("ZAP API `{endpoint}` error: {message}")]
    ApiResponse {
        /// Requested ZAP endpoint path.
        endpoint: String,
        /// Diagnostic message from ZAP or response parser.
        message: String,
    },
    /// Serializing or deserializing JSON payloads failed.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    /// Polling passive scan completion exceeded the configured deadline.
    #[error("{operation} timed out with {remaining} records still pending")]
    Timeout {
        /// Which wait operation timed out.
        operation: &'static str,
        /// Last reported count of pending items.
        remaining: u64,
    },
    /// Active scan invocation was requested while scan mode is passive-only.
    #[error("ZAP active scanning is disabled; set `scan_mode` to `active-opt-in` explicitly")]
    ActiveScanDisabled,
}

/// Result alias for `seleniumbase-rs-plugin-zap`.
pub type Result<T> = std::result::Result<T, ZapError>;
