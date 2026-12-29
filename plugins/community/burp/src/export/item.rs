//! Captured HTTP exchange model shared by Burp XML and HAR 1.2 exporters.

use serde::{Deserialize, Serialize};

use crate::error::{BurpError, Result};

const DEFAULT_HTTP_PORT: u16 = 80;
const DEFAULT_HTTPS_PORT: u16 = 443;

/// One captured HTTP request/response exchange suitable for Burp XML and HAR 1.2 export.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct BurpHttpItem {
    /// Human-readable timestamp (e.g. `"Mon Dec 23 20:00:00 UTC 2026"` or ISO-8601).
    pub time: String,
    /// Full request URL (`https://example.test/api/v1?x=1`).
    pub url: String,
    /// Target host name or IP address.
    pub host: String,
    /// Optional resolved IP address recorded in `<host ip="...">`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_ip: Option<String>,
    /// Target TCP port.
    pub port: u16,
    /// Protocol scheme (`"http"` or `"https"`).
    pub protocol: String,
    /// HTTP method (`"GET"`, `"POST"`, etc.).
    pub method: String,
    /// Request path plus optional query string (`"/api/v1?x=1"`).
    pub path: String,
    /// Optional file extension without leading dot (`"json"`, `"js"`, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extension: Option<String>,
    /// Raw HTTP request bytes (request line, headers, CRLF, optional body).
    pub request: Vec<u8>,
    /// HTTP response status code.
    pub status: u16,
    /// Response MIME type (for example `"application/json"` or `"HTML"`).
    pub mime_type: String,
    /// Raw HTTP response bytes (status line, headers, CRLF, body).
    pub response: Vec<u8>,
    /// Optional analyst comment attached to the Burp item.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub comment: String,
}

impl BurpHttpItem {
    /// Constructs a [`BurpHttpItem`] by deriving `host`, `port`, `protocol`, `path`, and
    /// `extension` from `url`.
    ///
    /// # Errors
    ///
    /// Returns [`BurpError::InvalidUrl`] when `url` cannot be parsed or
    /// [`BurpError::InvalidConfig`] when `url` is not an HTTP(S) URL with a host.
    pub fn from_exchange(
        time: impl Into<String>,
        method: impl Into<String>,
        url: &str,
        request: Vec<u8>,
        status: u16,
        mime_type: impl Into<String>,
        response: Vec<u8>,
    ) -> Result<Self> {
        let parsed = crate::config::validate_http_url(url, "invalid Burp item URL")?;
        let protocol = parsed.scheme().to_owned();
        let host = parsed
            .host_str()
            .ok_or_else(|| BurpError::InvalidConfig("Burp item URL missing host".to_owned()))?
            .to_owned();
        let port = parsed
            .port_or_known_default()
            .unwrap_or(if protocol == "https" {
                DEFAULT_HTTPS_PORT
            } else {
                DEFAULT_HTTP_PORT
            });
        let path = match parsed.query() {
            Some(query) => format!("{}?{query}", parsed.path()),
            None => parsed.path().to_owned(),
        };
        let extension = parsed
            .path_segments()
            .and_then(|mut segments| segments.next_back())
            .and_then(|segment| segment.rsplit_once('.'))
            .map(|(_, ext)| ext.to_owned())
            .filter(|ext| !ext.is_empty());

        Ok(Self {
            time: time.into(),
            url: url.to_owned(),
            host,
            host_ip: None,
            port,
            protocol,
            method: method.into(),
            path,
            extension,
            request,
            status,
            mime_type: mime_type.into(),
            response,
            comment: String::new(),
        })
    }

    /// Sets the optional host IP attribute emitted on `<host ip="...">`.
    #[must_use]
    pub fn with_host_ip(mut self, ip: impl Into<String>) -> Self {
        self.host_ip = Some(ip.into());
        self
    }

    /// Attaches an analyst comment to this item.
    #[must_use]
    pub fn with_comment(mut self, comment: impl Into<String>) -> Self {
        self.comment = comment.into();
        self
    }
}
