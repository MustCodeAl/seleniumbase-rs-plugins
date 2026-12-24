//! Async Burp CA certificate fetcher and optional loopback Burp REST / Montoya API client.

use std::fmt;
use std::sync::OnceLock;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use reqwest::{Client, Proxy};
use seleniumbase_rs_plugin::spki_sha256_pin_from_cert_bytes;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Url;

use crate::config::{BurpConfig, is_loopback_url, validate_http_url};
use crate::error::{BurpError, Result};

const CONNECT_TIMEOUT_CAP_SECS: u64 = 10;
const ERROR_BODY_PREVIEW_CHARS: usize = 256;
const HEADER_AUTHORIZATION: &str = "Authorization";
const BURP_AUTH_HEADER_NAME: &str = "X-Burp-Api-Key";
const HEADER_CONTENT_TYPE: &str = "Content-Type";
const JSON_MIME: &str = "application/json";

const ENDPOINT_SCOPE: &str = "/v0.1/scope";
const ENDPOINT_ISSUES: &str = "/v0.1/issues";
const ENDPOINT_REPEATER: &str = "/v0.1/repeater";
const ENDPOINT_SITEMAP: &str = "/v0.1/sitemap";

/// Destination inside Burp Suite for forwarding a raw HTTP request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum BurpDestination {
    /// Send request to Burp Repeater.
    #[default]
    Repeater,
    /// Record request/response in Burp Target Sitemap.
    SiteMap,
}

/// Issue record returned by a loopback Burp REST / Montoya API bridge.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct BurpIssue {
    /// Issue title.
    pub name: String,
    /// Severity string (`"High"`, `"Medium"`, `"Low"`, `"Information"`).
    pub severity: String,
    /// Confidence string (`"Certain"`, `"Firm"`, `"Tentative"`).
    pub confidence: String,
    /// Affected URL or origin.
    pub url: String,
    /// Optional detail description.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

/// Scope check response returned by the loopback Burp REST / Montoya API.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct BurpScopeStatus {
    /// Target URL queried.
    pub url: String,
    /// Whether the URL is inside Burp's configured target scope.
    pub in_scope: bool,
}

/// Request payload forwarded to Burp Repeater or Sitemap via the loopback API.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct BurpForwardRequest {
    /// Destination tool (`repeater` or `site-map`).
    pub destination: BurpDestination,
    /// Target URL for host/port/TLS routing.
    pub url: String,
    /// Raw HTTP request bytes.
    pub request: Vec<u8>,
    /// Optional raw HTTP response bytes (used for sitemap entries).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response: Option<Vec<u8>>,
    /// Optional tab name in Burp Repeater or note in Sitemap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tab_name: Option<String>,
}

impl BurpForwardRequest {
    /// Builds a forward request targeting `destination` for `url`.
    #[must_use]
    pub fn new(destination: BurpDestination, url: impl Into<String>, request: Vec<u8>) -> Self {
        Self {
            destination,
            url: url.into(),
            request,
            response: None,
            tab_name: None,
        }
    }

    /// Attaches raw response bytes for sitemap forwarding.
    #[must_use]
    pub fn with_response(mut self, response: Vec<u8>) -> Self {
        self.response = Some(response);
        self
    }

    /// Attaches a Repeater tab name or Sitemap label.
    #[must_use]
    pub fn with_tab_name(mut self, tab_name: impl Into<String>) -> Self {
        self.tab_name = Some(tab_name.into());
        self
    }
}

/// Fetches the Burp Suite DER/PEM CA certificate from `cert_url` (usually `http://burp/cert`)
/// routed through `proxy_url` with explicit timeouts, and computes its validated SHA-256 SPKI pin.
///
/// # Errors
///
/// Returns [`BurpError`] when URLs are invalid, the HTTP fetch fails, or the certificate bytes
/// cannot be parsed as a valid DER/PEM X.509 certificate.
pub async fn fetch_burp_ca_spki_pin(
    proxy_url: &str,
    cert_url: &str,
    timeout: Duration,
) -> Result<String> {
    let bytes = fetch_burp_ca_bytes(proxy_url, cert_url, timeout).await?;
    Ok(spki_sha256_pin_from_cert_bytes(&bytes)?)
}

/// Fetches raw Burp Suite CA certificate bytes (DER or PEM) from `cert_url` through `proxy_url`.
///
/// # Errors
///
/// Returns [`BurpError`] on invalid URL, timeout zero, HTTP error, or non-2xx response.
pub async fn fetch_burp_ca_bytes(
    proxy_url: &str,
    cert_url: &str,
    timeout: Duration,
) -> Result<Vec<u8>> {
    validate_http_url(proxy_url, "invalid Burp proxy_url")?;
    let target = validate_http_url(cert_url, "invalid Burp CA certificate URL")?;
    if timeout.is_zero() {
        return Err(BurpError::InvalidConfig(
            "Burp CA fetch timeout must be greater than zero".to_owned(),
        ));
    }
    install_rustls_ring_provider();
    let connect_timeout = timeout.min(Duration::from_secs(CONNECT_TIMEOUT_CAP_SECS));
    let mut builder = Client::builder()
        .connect_timeout(connect_timeout)
        .timeout(timeout);
    if is_loopback_url(&target) {
        builder = builder.no_proxy();
    } else {
        let proxy = Proxy::all(proxy_url)?;
        builder = builder.proxy(proxy);
    }
    let client = builder.build().map_err(BurpError::ClientInit)?;
    let resp = client.get(target).send().await?;
    let status = resp.status().as_u16();
    let bytes = resp.bytes().await?;
    if !is_success_status(status) {
        let preview = String::from_utf8_lossy(&bytes);
        return Err(BurpError::ApiStatus {
            endpoint: cert_url.to_owned(),
            status,
            body: truncate_preview(&preview),
        });
    }
    if bytes.is_empty() {
        return Err(BurpError::ApiResponse {
            endpoint: cert_url.to_owned(),
            message: "empty certificate response body".to_owned(),
        });
    }
    Ok(bytes.to_vec())
}

/// Optional loopback HTTP client for Burp Suite REST / Montoya extension bridges.
#[derive(Clone)]
pub struct BurpClient {
    base_url: Url,
    api_key: Option<String>,
    http: Client,
    timeout: Duration,
}

impl fmt::Debug for BurpClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BurpClient")
            .field("base_url", &self.base_url.as_str())
            .field("api_key", &self.api_key.as_ref().map(|_| "<redacted>"))
            .field("timeout", &self.timeout)
            .finish()
    }
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<BurpClient>();
};

impl BurpClient {
    /// Builds a loopback [`BurpClient`] with an explicit per-request `timeout`.
    ///
    /// # Errors
    ///
    /// Returns [`BurpError::InvalidUrl`], [`BurpError::NonLoopbackApi`],
    /// [`BurpError::InvalidConfig`], or [`BurpError::ClientInit`].
    pub fn new(base_url: &str, api_key: Option<String>, timeout: Duration) -> Result<Self> {
        let mut parsed = validate_http_url(base_url, "invalid Burp API base URL")?;
        if !parsed.path().ends_with('/') {
            let normalized = format!("{}/", parsed.path());
            parsed.set_path(&normalized);
        }
        if !is_loopback_url(&parsed) {
            return Err(BurpError::NonLoopbackApi(base_url.to_owned()));
        }
        if timeout.is_zero() {
            return Err(BurpError::InvalidConfig(
                "Burp API timeout must be greater than zero".to_owned(),
            ));
        }
        install_rustls_ring_provider();
        let connect_timeout = timeout.min(Duration::from_secs(CONNECT_TIMEOUT_CAP_SECS));
        let http = Client::builder()
            .no_proxy()
            .connect_timeout(connect_timeout)
            .timeout(timeout)
            .build()
            .map_err(BurpError::ClientInit)?;
        let cleaned_key = api_key.filter(|val| !val.trim().is_empty());
        Ok(Self {
            base_url: parsed,
            api_key: cleaned_key,
            http,
            timeout,
        })
    }

    /// Builds a [`BurpClient`] from a validated [`BurpConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`BurpError::ApiNotConfigured`] when `config.api_url` is `None`, or any validation
    /// or client initialization error.
    pub fn from_config(config: &BurpConfig) -> Result<Self> {
        config.validate()?;
        let api_url = config
            .api_url
            .as_deref()
            .ok_or(BurpError::ApiNotConfigured)?;
        Self::new(api_url, config.resolve_api_key(), config.http_timeout())
    }

    /// Builds a [`BurpClient`] from `config` using a custom env lookup callback.
    ///
    /// # Errors
    ///
    /// Returns [`BurpError::ApiNotConfigured`] or validation/client errors.
    pub fn from_config_with_env(
        config: &BurpConfig,
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<Self> {
        config.validate()?;
        let api_url = config
            .api_url
            .as_deref()
            .ok_or(BurpError::ApiNotConfigured)?;
        Self::new(
            api_url,
            config.resolve_api_key_with(lookup),
            config.http_timeout(),
        )
    }

    /// Checks whether `target_url` is within Burp's configured target scope (`GET /v0.1/scope`).
    ///
    /// # Errors
    ///
    /// Returns [`BurpError`] on invalid target URL or HTTP/API failure.
    pub async fn check_scope(&self, target_url: &str) -> Result<BurpScopeStatus> {
        validate_http_url(target_url, "invalid scope check URL")?;
        let url = self.endpoint_url(ENDPOINT_SCOPE, &[("url", target_url)])?;
        let value = self.get_json(ENDPOINT_SCOPE, url).await?;
        let in_scope = value
            .get("in_scope")
            .or_else(|| value.get("inScope"))
            .and_then(Value::as_bool)
            .ok_or_else(|| BurpError::ApiResponse {
                endpoint: ENDPOINT_SCOPE.to_owned(),
                message: "missing boolean `in_scope` field".to_owned(),
            })?;
        Ok(BurpScopeStatus {
            url: target_url.to_owned(),
            in_scope,
        })
    }

    /// Fetches scanner issues from Burp (`GET /v0.1/issues`), optionally filtered by `url_prefix`.
    ///
    /// # Errors
    ///
    /// Returns [`BurpError`] on HTTP failure or unexpected JSON format.
    pub async fn fetch_issues(&self, url_prefix: Option<&str>) -> Result<Vec<BurpIssue>> {
        let params: Vec<(&str, &str)> = url_prefix
            .map(|prefix| vec![("urlPrefix", prefix)])
            .unwrap_or_default();
        let url = self.endpoint_url(ENDPOINT_ISSUES, &params)?;
        let value = self.get_json(ENDPOINT_ISSUES, url).await?;
        let raw_list = value
            .get("issues")
            .or_else(|| value.get("issue_events"))
            .and_then(Value::as_array)
            .or_else(|| value.as_array())
            .ok_or_else(|| BurpError::ApiResponse {
                endpoint: ENDPOINT_ISSUES.to_owned(),
                message: "missing `issues` array".to_owned(),
            })?;
        Ok(raw_list.iter().map(parse_issue_value).collect())
    }

    /// Forwards an HTTP request to Burp Repeater (`POST /v0.1/repeater`) or Target Sitemap
    /// (`POST /v0.1/sitemap`).
    ///
    /// # Errors
    ///
    /// Returns [`BurpError`] on invalid target URL or HTTP/API failure.
    pub async fn forward(&self, request: &BurpForwardRequest) -> Result<Value> {
        validate_http_url(&request.url, "invalid Burp forward target URL")?;
        let endpoint = match request.destination {
            BurpDestination::Repeater => ENDPOINT_REPEATER,
            BurpDestination::SiteMap => ENDPOINT_SITEMAP,
        };
        let url = self.endpoint_url(endpoint, &[])?;
        let mut payload = json!({
            "url": request.url,
            "requestBase64": BASE64_STANDARD.encode(&request.request),
        });
        if let Some(obj) = payload.as_object_mut() {
            if let Some(resp) = &request.response {
                obj.insert(
                    "responseBase64".to_owned(),
                    Value::String(BASE64_STANDARD.encode(resp)),
                );
            }
            if let Some(tab_name) = &request.tab_name {
                obj.insert("tabName".to_owned(), Value::String(tab_name.clone()));
            }
        }
        self.post_json(endpoint, url, &payload).await
    }

    fn endpoint_url(&self, path: &str, params: &[(&str, &str)]) -> Result<Url> {
        let relative = path.trim_start_matches('/');
        let mut url = self
            .base_url
            .join(relative)
            .map_err(|source| BurpError::InvalidUrl {
                context: "failed to join Burp API endpoint path",
                source,
            })?;
        if !params.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (key, value) in params {
                pairs.append_pair(key, value);
            }
        }
        Ok(url)
    }

    async fn get_json(&self, endpoint: &str, url: Url) -> Result<Value> {
        let mut req = self.http.get(url);
        if let Some(key) = &self.api_key {
            req = req
                .header(BURP_AUTH_HEADER_NAME, key)
                .header(HEADER_AUTHORIZATION, format!("Bearer {key}"));
        }
        let resp = req.send().await?;
        decode_json_response(endpoint, resp).await
    }

    async fn post_json(&self, endpoint: &str, url: Url, payload: &Value) -> Result<Value> {
        let body = serde_json::to_string(payload)?;
        let mut req = self
            .http
            .post(url)
            .header(HEADER_CONTENT_TYPE, JSON_MIME)
            .body(body);
        if let Some(key) = &self.api_key {
            req = req
                .header(BURP_AUTH_HEADER_NAME, key)
                .header(HEADER_AUTHORIZATION, format!("Bearer {key}"));
        }
        let resp = req.send().await?;
        decode_json_response(endpoint, resp).await
    }
}

fn install_rustls_ring_provider() {
    static PROVIDER_INIT: OnceLock<()> = OnceLock::new();
    let _ = PROVIDER_INIT.get_or_init(|| {
        #[expect(
            deprecated,
            reason = "ring keeps TLS pure-Rust without requiring aws-lc-sys C toolchains"
        )]
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

async fn decode_json_response(endpoint: &str, resp: reqwest::Response) -> Result<Value> {
    let status = resp.status().as_u16();
    let text = resp.text().await?;
    if !is_success_status(status) {
        return Err(BurpError::ApiStatus {
            endpoint: endpoint.to_owned(),
            status,
            body: truncate_preview(&text),
        });
    }
    if text.trim().is_empty() {
        return Ok(json!({ "status": "ok" }));
    }
    Ok(serde_json::from_str(&text)?)
}

fn parse_issue_value(value: &Value) -> BurpIssue {
    let str_field = |primary: &str, fallback: &str| -> String {
        value
            .get(primary)
            .or_else(|| value.get(fallback))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned()
    };
    BurpIssue {
        name: str_field("name", "title"),
        severity: str_field("severity", "risk"),
        confidence: str_field("confidence", "certainty"),
        url: str_field("url", "origin"),
        detail: str_field("detail", "description"),
    }
}

const fn is_success_status(status: u16) -> bool {
    const HTTP_OK_START: u16 = 200;
    const HTTP_OK_END: u16 = 300;
    status >= HTTP_OK_START && status < HTTP_OK_END
}

fn truncate_preview(text: &str) -> String {
    if text.chars().count() <= ERROR_BODY_PREVIEW_CHARS {
        text.to_owned()
    } else {
        let prefix: String = text.chars().take(ERROR_BODY_PREVIEW_CHARS).collect();
        format!("{prefix}...")
    }
}
