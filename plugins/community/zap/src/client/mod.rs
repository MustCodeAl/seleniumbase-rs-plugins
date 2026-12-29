//! Async OWASP ZAP REST API client with explicit HTTP timeouts.

mod parse;
mod types;

use std::fmt;
use std::path::Path;
use std::time::{Duration, Instant};

use reqwest::Client;
use seleniumbase_rs_plugin::spki_sha256_pin_from_pem;
use seleniumbase_rs_security_common::proxy::{
    endpoint_url as join_endpoint_url, install_rustls_ring_provider, is_success_status,
    truncate_preview,
};
use serde_json::Value;
use url::{Url, form_urlencoded};

use crate::config::{ZapConfig, validate_http_url};
use crate::error::{Result, ZapError};
use crate::report::{ZapAlert, ZapReport};

use parse::{
    decode_zap_json_response, parse_alert_value, parse_import_result, parse_string_or_u64_field,
    parse_u64_field,
};

pub use types::{
    ActiveScanRequest, ActiveScanScope, ActiveScanStatus, AlertQuery, InScopeFilter,
    ZapImportResult,
};

const ZAP_AUTH_HEADER_NAME: &str = "X-ZAP-API-Key";
const HEADER_CONTENT_TYPE: &str = "Content-Type";
const FORM_URLENCODED_MIME: &str = "application/x-www-form-urlencoded";
const CONNECT_TIMEOUT_CAP_SECS: u64 = 10;
const COMPLETE_PERCENT: u8 = 100;

const ENDPOINT_ROOT_CERT: &str = "/OTHER/core/other/rootcert/";
const ENDPOINT_IMPORT_HAR: &str = "/JSON/exim/action/importHar/";
const ENDPOINT_PSCAN_RECORDS: &str = "/JSON/pscan/view/recordsToScan/";
const ENDPOINT_ASCAN_START: &str = "/JSON/ascan/action/scan/";
const ENDPOINT_ASCAN_STATUS: &str = "/JSON/ascan/view/status/";
const ENDPOINT_ALERTS: &str = "/JSON/alert/view/alerts/";

/// Async client for the local OWASP ZAP REST API.
#[derive(Clone)]
pub struct ZapClient {
    base_url: Url,
    api_key: Option<String>,
    http: Client,
    timeout: Duration,
}

impl fmt::Debug for ZapClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ZapClient")
            .field("base_url", &self.base_url.as_str())
            .field("api_key", &self.api_key.as_ref().map(|_| "<redacted>"))
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<ZapClient>();
};

impl ZapClient {
    /// Builds a [`ZapClient`] targeting `base_url` with an explicit per-request `timeout`.
    ///
    /// # Errors
    ///
    /// Returns [`ZapError::InvalidUrl`], [`ZapError::InvalidConfig`], or [`ZapError::ClientInit`].
    pub fn new(base_url: &str, api_key: Option<String>, timeout: Duration) -> Result<Self> {
        let mut parsed = validate_http_url(base_url, "invalid ZAP API base URL")?;
        if !parsed.path().ends_with('/') {
            let normalized = format!("{}/", parsed.path());
            parsed.set_path(&normalized);
        }
        if timeout.is_zero() {
            return Err(ZapError::InvalidConfig(
                "ZAP client timeout must be greater than zero".to_owned(),
            ));
        }
        install_rustls_ring_provider();
        let connect_timeout = timeout.min(Duration::from_secs(CONNECT_TIMEOUT_CAP_SECS));
        let http = Client::builder()
            .no_proxy()
            .connect_timeout(connect_timeout)
            .timeout(timeout)
            .build()
            .map_err(ZapError::ClientInit)?;
        let cleaned_key = api_key.filter(|value| !value.trim().is_empty());
        Ok(Self {
            base_url: parsed,
            api_key: cleaned_key,
            http,
            timeout,
        })
    }

    /// Builds a [`ZapClient`] from a validated [`ZapConfig`] (reading `ZAP_API_KEY` from env if unset).
    ///
    /// # Errors
    ///
    /// Returns [`ZapError`] if `config` is invalid or HTTP client initialization fails.
    pub fn from_config(config: &ZapConfig) -> Result<Self> {
        config.validate()?;
        Self::new(
            config.effective_api_url(),
            config.resolve_api_key(),
            config.http_timeout(),
        )
    }

    /// Builds a [`ZapClient`] from `config` using a custom env lookup callback.
    ///
    /// # Errors
    ///
    /// Returns [`ZapError`] if `config` is invalid or HTTP client initialization fails.
    pub fn from_config_with_env(
        config: &ZapConfig,
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<Self> {
        config.validate()?;
        Self::new(
            config.effective_api_url(),
            config.resolve_api_key_with(lookup),
            config.http_timeout(),
        )
    }

    /// Returns the parsed ZAP API base URL.
    #[must_use]
    pub fn base_url(&self) -> &Url {
        &self.base_url
    }

    /// Fetches the ZAP root CA certificate in PEM format from `/OTHER/core/other/rootcert/`.
    ///
    /// # Errors
    ///
    /// Returns [`ZapError::Http`], [`ZapError::ApiStatus`], or [`ZapError::ApiResponse`].
    pub async fn fetch_root_ca_pem(&self) -> Result<String> {
        let url = self.endpoint_url(ENDPOINT_ROOT_CERT, &[])?;
        let mut req = self.http.get(url);
        if let Some(key) = &self.api_key {
            req = req.header(ZAP_AUTH_HEADER_NAME, key);
        }
        let resp = req.send().await?;
        let status = resp.status().as_u16();
        let body = resp.text().await?;
        if !is_success_status(status) {
            return Err(ZapError::ApiStatus {
                endpoint: ENDPOINT_ROOT_CERT.to_owned(),
                status,
                body: truncate_preview(&body),
            });
        }
        if !body.contains("-----BEGIN CERTIFICATE-----") {
            return Err(ZapError::ApiResponse {
                endpoint: ENDPOINT_ROOT_CERT.to_owned(),
                message: "response did not contain a PEM certificate".to_owned(),
            });
        }
        Ok(body)
    }

    /// Fetches ZAP's root CA PEM certificate and computes its validated 44-character
    /// standard Base64 SHA-256 SPKI pin.
    ///
    /// # Errors
    ///
    /// Returns [`ZapError`] on HTTP failure or malformed certificate output.
    pub async fn fetch_root_ca_spki_pin(&self) -> Result<String> {
        let pem = self.fetch_root_ca_pem().await?;
        Ok(spki_sha256_pin_from_pem(&pem)?)
    }

    /// Imports a HAR JSON payload into ZAP via `POST /JSON/exim/action/importHar/`.
    ///
    /// # Errors
    ///
    /// Returns [`ZapError::Json`] if `har_json` is not valid JSON or [`ZapError::Http`] /
    /// [`ZapError::ApiStatus`] / [`ZapError::ApiResponse`] on API failure.
    pub async fn import_har(&self, har_json: &str) -> Result<ZapImportResult> {
        let _: Value = serde_json::from_str(har_json)?;
        let form = encode_form(&[("har", har_json)]);
        let value = self.post_form_json(ENDPOINT_IMPORT_HAR, form).await?;
        parse_import_result(ENDPOINT_IMPORT_HAR, &value)
    }

    /// Imports a HAR file on disk into ZAP via `POST /JSON/exim/action/importHar/` (`filePath`).
    ///
    /// # Errors
    ///
    /// Returns [`ZapError::InvalidConfig`] when `path` is empty, or API errors on failure.
    pub async fn import_har_file(&self, path: &Path) -> Result<ZapImportResult> {
        let Some(path_str) = path.to_str() else {
            return Err(ZapError::InvalidConfig(
                "HAR file path must be valid UTF-8".to_owned(),
            ));
        };
        if path_str.trim().is_empty() {
            return Err(ZapError::InvalidConfig(
                "HAR file path must not be empty".to_owned(),
            ));
        }
        let form = encode_form(&[("filePath", path_str)]);
        let value = self.post_form_json(ENDPOINT_IMPORT_HAR, form).await?;
        parse_import_result(ENDPOINT_IMPORT_HAR, &value)
    }

    /// Queries `/JSON/pscan/view/recordsToScan/` and returns the remaining passive scan queue length.
    ///
    /// # Errors
    ///
    /// Returns [`ZapError`] on HTTP failure or malformed ZAP JSON response.
    pub async fn passive_scan_records_to_scan(&self) -> Result<u64> {
        let value = self.get_json(ENDPOINT_PSCAN_RECORDS, &[]).await?;
        parse_u64_field(ENDPOINT_PSCAN_RECORDS, &value, "recordsToScan")
    }

    /// Polls `/JSON/pscan/view/recordsToScan/` until zero records remain or `timeout` elapses.
    ///
    /// # Errors
    ///
    /// Returns [`ZapError::Timeout`] if pending records remain when `timeout` expires, or any
    /// underlying HTTP/API error.
    pub async fn wait_for_passive_scan(
        &self,
        poll_interval: Duration,
        timeout: Duration,
    ) -> Result<()> {
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = self.passive_scan_records_to_scan().await?;
            if remaining == 0 {
                return Ok(());
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(ZapError::Timeout {
                    operation: "passive_scan_wait",
                    remaining,
                });
            }
            let sleep_for = poll_interval.min(deadline.saturating_duration_since(now));
            if sleep_for.is_zero() {
                tokio::task::yield_now().await;
            } else {
                tokio::time::sleep(sleep_for).await;
            }
        }
    }

    /// Triggers an active scan via `POST /JSON/ascan/action/scan/` and returns the ZAP scan ID.
    ///
    /// # Errors
    ///
    /// Returns [`ZapError::InvalidUrl`] if `request.url` is not an HTTP(S) URL, or API errors.
    pub async fn start_active_scan(&self, request: &ActiveScanRequest) -> Result<String> {
        validate_http_url(&request.url, "invalid active scan target URL")?;
        let recurse = match request.scope {
            ActiveScanScope::SingleUrl => "false",
            ActiveScanScope::Subtree => "true",
        };
        let in_scope = match request.in_scope_filter {
            InScopeFilter::InScopeOnly => "true",
            InScopeFilter::AnyTarget => "false",
        };
        let mut pairs: Vec<(&str, &str)> = vec![
            ("url", request.url.as_str()),
            ("recurse", recurse),
            ("inScopeOnly", in_scope),
        ];
        if let Some(policy) = &request.scan_policy_name {
            pairs.push(("scanPolicyName", policy.as_str()));
        }
        if let Some(method) = &request.method {
            pairs.push(("method", method.as_str()));
        }
        if let Some(post_data) = &request.post_data {
            pairs.push(("postData", post_data.as_str()));
        }
        let form = encode_form(&pairs);
        let value = self.post_form_json(ENDPOINT_ASCAN_START, form).await?;
        parse_string_or_u64_field(ENDPOINT_ASCAN_START, &value, "scan")
    }

    /// Polls `/JSON/ascan/view/status/` for `scan_id`.
    ///
    /// # Errors
    ///
    /// Returns [`ZapError`] on HTTP or parsing errors.
    pub async fn active_scan_status(&self, scan_id: &str) -> Result<ActiveScanStatus> {
        if scan_id.trim().is_empty() {
            return Err(ZapError::InvalidConfig(
                "scan_id must not be empty".to_owned(),
            ));
        }
        let value = self
            .get_json(ENDPOINT_ASCAN_STATUS, &[("scanId", scan_id)])
            .await?;
        let raw_percent = parse_u64_field(ENDPOINT_ASCAN_STATUS, &value, "status")?;
        let percent =
            u8::try_from(raw_percent.min(u64::from(COMPLETE_PERCENT))).unwrap_or(COMPLETE_PERCENT);
        Ok(ActiveScanStatus {
            scan_id: scan_id.to_owned(),
            percent,
        })
    }

    /// Fetches alerts from `/JSON/alert/view/alerts/` matching `query`.
    ///
    /// # Errors
    ///
    /// Returns [`ZapError`] on HTTP failure or malformed alert JSON.
    pub async fn fetch_alerts(&self, query: &AlertQuery) -> Result<Vec<ZapAlert>> {
        let mut owned_pairs: Vec<(&str, String)> = Vec::new();
        if let Some(base_url) = &query.base_url {
            owned_pairs.push(("baseurl", base_url.clone()));
        }
        if let Some(start) = query.start {
            owned_pairs.push(("start", start.to_string()));
        }
        if let Some(count) = query.count {
            owned_pairs.push(("count", count.to_string()));
        }
        if let Some(risk) = query.risk {
            owned_pairs.push(("riskId", risk.risk_id().to_owned()));
        }
        let borrowed: Vec<(&str, &str)> = owned_pairs
            .iter()
            .map(|(key, val)| (*key, val.as_str()))
            .collect();
        let value = self.get_json(ENDPOINT_ALERTS, &borrowed).await?;
        let raw_alerts = value
            .get("alerts")
            .and_then(Value::as_array)
            .ok_or_else(|| ZapError::ApiResponse {
                endpoint: ENDPOINT_ALERTS.to_owned(),
                message: "missing `alerts` array".to_owned(),
            })?;
        Ok(raw_alerts.iter().map(parse_alert_value).collect())
    }

    /// Fetches alerts matching `query` and builds a sorted [`ZapReport`].
    ///
    /// # Errors
    ///
    /// Returns [`ZapError`] if fetching alerts fails.
    pub async fn fetch_report(
        &self,
        query: &AlertQuery,
        scan_mode: crate::config::ZapScanMode,
    ) -> Result<ZapReport> {
        let alerts = self.fetch_alerts(query).await?;
        Ok(ZapReport::from_alerts(
            query.base_url.clone(),
            scan_mode,
            alerts,
        ))
    }

    fn endpoint_url(&self, path: &str, params: &[(&str, &str)]) -> Result<Url> {
        join_endpoint_url(&self.base_url, path, params).map_err(|source| ZapError::InvalidUrl {
            context: "failed to join ZAP endpoint path",
            source,
        })
    }

    async fn get_json(&self, endpoint: &str, params: &[(&str, &str)]) -> Result<Value> {
        let url = self.endpoint_url(endpoint, params)?;
        let mut req = self.http.get(url);
        if let Some(key) = &self.api_key {
            req = req.header(ZAP_AUTH_HEADER_NAME, key);
        }
        let resp = req.send().await?;
        decode_zap_json_response(endpoint, resp).await
    }

    async fn post_form_json(&self, endpoint: &str, form_body: String) -> Result<Value> {
        let url = self.endpoint_url(endpoint, &[])?;
        let mut req = self
            .http
            .post(url)
            .header(HEADER_CONTENT_TYPE, FORM_URLENCODED_MIME)
            .body(form_body);
        if let Some(key) = &self.api_key {
            req = req.header(ZAP_AUTH_HEADER_NAME, key);
        }
        let resp = req.send().await?;
        decode_zap_json_response(endpoint, resp).await
    }
}

fn encode_form(pairs: &[(&str, &str)]) -> String {
    let mut serializer = form_urlencoded::Serializer::new(String::new());
    for (key, value) in pairs {
        serializer.append_pair(key, value);
    }
    serializer.finish()
}
