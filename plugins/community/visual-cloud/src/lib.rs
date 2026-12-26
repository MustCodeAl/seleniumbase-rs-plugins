//! Visual cloud snapshot uploader plugin (Percy and Applitools) for `seleniumbase-rs`.
//!
//! Formats and uploads DOM snapshots (Percy) and PNG checkpoints (Applitools
//! Eyes) without adding cloud SDK dependencies to `seleniumbase-rs` core.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![warn(missing_debug_implementations)]

use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use reqwest::Client;
use seleniumbase_rs_plugin::{
    Capability, Category, Configurable, Metadata, NetScope, PathScope, Plugin, PluginError,
    Requirements, Result as PluginResult, Task, TaskContext, config::options,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use tokio::fs;
use url::Url;

/// Canonical plugin identifier.
pub const NAME: &str = "visual-cloud";

const DEFAULT_PERCY_URL: &str = "https://percy.io/api/v1";
const DEFAULT_APPLITOOLS_URL: &str = "https://eyesapi.applitools.com/api/sessions";
const HTTP_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_PERCY_WIDTHS: [u32; 2] = [1280, 375];
const HTTP_SUCCESS_START: u16 = 200;
const HTTP_SUCCESS_END: u16 = 300;

/// Errors produced by [`VisualCloudPlugin`], [`PercyUploader`], and [`ApplitoolsUploader`].
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum VisualCloudError {
    /// A required environment variable was unset or blank.
    #[error("missing environment variable {0}")]
    MissingEnv(&'static str),
    /// A configured URL or payload input was invalid.
    #[error("invalid visual cloud configuration: {0}")]
    InvalidConfig(String),
    /// A configured endpoint URL could not be parsed.
    #[error("{context}: {source}")]
    InvalidUrl {
        /// Description of the invalid endpoint URL.
        context: &'static str,
        /// Underlying URL parse error.
        #[source]
        source: url::ParseError,
    },
    /// Reading the local snapshot or screenshot file failed.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Serializing the upload payload failed.
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    /// The visual cloud endpoint rejected the upload.
    #[error("upload failed: status={status} body={body}")]
    Upload {
        /// HTTP status code.
        status: u16,
        /// Diagnostic response body.
        body: String,
    },
    /// Sending the HTTP request failed.
    #[error("request failed: {0}")]
    Request(#[from] reqwest::Error),
    /// Initializing the shared HTTP client failed.
    #[error("HTTP client initialization failed: {0}")]
    ClientInit(#[source] Arc<reqwest::Error>),
}

/// Result alias for `seleniumbase-rs-plugin-visual-cloud`.
pub type Result<T> = std::result::Result<T, VisualCloudError>;

/// Visual testing cloud provider backend.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum VisualProvider {
    /// Percy (`PERCY_TOKEN`, `PERCY_BUILD_ID`).
    #[default]
    Percy,
    /// Applitools Eyes (`APPLITOOLS_API_KEY`, `APPLITOOLS_BATCH_ID`).
    Applitools,
}

/// Configuration for [`VisualCloudPlugin`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct VisualCloudConfig {
    /// Target visual cloud provider (`"percy"` or `"applitools"`).
    pub provider: VisualProvider,
    /// Snapshot or checkpoint tag name.
    pub snapshot_name: Option<String>,
    /// Optional path to a captured HTML DOM snapshot (used by Percy).
    pub dom_snapshot_path: Option<PathBuf>,
    /// Optional path to a PNG screenshot (used by Applitools).
    pub screenshot_path: Option<PathBuf>,
    /// Optional page URL associated with the snapshot.
    pub page_url: Option<String>,
    /// Optional API endpoint override.
    pub endpoint_url: Option<String>,
    /// Application name (Applitools).
    pub app_name: Option<String>,
    /// Test name (Applitools).
    pub test_name: Option<String>,
    /// Responsive widths in pixels (Percy).
    pub widths: Vec<u32>,
}

/// Outcome returned by a visual snapshot upload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct UploadResult {
    /// Provider that accepted the snapshot.
    pub provider: VisualProvider,
    /// HTTP status code returned by the provider.
    pub status: u16,
    /// Snapshot or checkpoint identifier if returned by the server.
    pub snapshot_id: Option<String>,
}

/// Percy snapshot uploader (`PERCY_TOKEN`, `PERCY_BUILD_ID`).
#[non_exhaustive]
pub struct PercyUploader {
    token: String,
    build_id: String,
    endpoint: String,
}

impl fmt::Debug for PercyUploader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PercyUploader")
            .field("build_id", &self.build_id)
            .field("endpoint", &self.endpoint)
            .field("token", &"<redacted>")
            .finish()
    }
}

impl PercyUploader {
    /// Creates a Percy uploader with explicit credentials.
    #[must_use]
    pub fn new(token: impl Into<String>, build_id: impl Into<String>) -> Self {
        Self {
            token: token.into(),
            build_id: build_id.into(),
            endpoint: DEFAULT_PERCY_URL.to_owned(),
        }
    }

    /// Overrides the Percy API base URL.
    #[must_use]
    pub fn endpoint(mut self, url: impl Into<String>) -> Self {
        self.endpoint = url.into();
        self
    }

    /// Loads `PERCY_TOKEN`, `PERCY_BUILD_ID`, and optional `PERCY_API_URL` from
    /// the environment.
    ///
    /// # Errors
    ///
    /// Returns [`VisualCloudError::MissingEnv`] if required variables are unset.
    pub fn from_env() -> Result<Self> {
        let token = required_env("PERCY_TOKEN")?;
        let build_id = required_env("PERCY_BUILD_ID")?;
        let mut uploader = Self::new(token, build_id);
        if let Ok(url) = std::env::var("PERCY_API_URL")
            && !url.trim().is_empty()
        {
            uploader = uploader.endpoint(url);
        }
        Ok(uploader)
    }

    /// Formats a Percy snapshot JSON API payload.
    #[must_use]
    pub fn format_snapshot_payload(
        &self,
        name: &str,
        dom_html: &str,
        page_url: &str,
        widths: &[u32],
    ) -> Value {
        let resolved_widths = if widths.is_empty() {
            DEFAULT_PERCY_WIDTHS.to_vec()
        } else {
            widths.to_vec()
        };
        json!({
            "data": {
                "type": "snapshots",
                "attributes": {
                    "name": name,
                    "widths": resolved_widths,
                    "enable-javascript": false,
                    "dom-snapshot": dom_html,
                    "url": page_url,
                },
                "relationships": {
                    "build": {
                        "data": {
                            "type": "builds",
                            "id": self.build_id,
                        }
                    }
                }
            }
        })
    }

    /// Uploads a DOM snapshot to Percy.
    ///
    /// # Errors
    ///
    /// Returns [`VisualCloudError`] if the URL is invalid, serialization fails,
    /// or the Percy API returns a non-success status.
    pub async fn upload_snapshot(
        &self,
        name: &str,
        dom_html: &str,
        page_url: &str,
        widths: &[u32],
    ) -> Result<UploadResult> {
        let base = self.endpoint.trim_end_matches('/');
        let url = Url::parse(&format!("{base}/builds/{}/snapshots", self.build_id)).map_err(
            |source| VisualCloudError::InvalidUrl {
                context: "invalid Percy endpoint URL",
                source,
            },
        )?;
        let payload = self.format_snapshot_payload(name, dom_html, page_url, widths);
        let body = serde_json::to_vec(&payload)?;

        let resp = shared_http_client()?
            .post(url)
            .header("Authorization", format!("Token token={}", self.token))
            .header("Content-Type", "application/vnd.api+json")
            .body(body)
            .send()
            .await?;

        parse_upload_response(VisualProvider::Percy, resp).await
    }
}

/// Applitools Eyes checkpoint uploader (`APPLITOOLS_API_KEY`, `APPLITOOLS_BATCH_ID`).
#[non_exhaustive]
pub struct ApplitoolsUploader {
    api_key: String,
    batch_id: String,
    endpoint: String,
}

impl fmt::Debug for ApplitoolsUploader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApplitoolsUploader")
            .field("batch_id", &self.batch_id)
            .field("endpoint", &self.endpoint)
            .field("api_key", &"<redacted>")
            .finish()
    }
}

impl ApplitoolsUploader {
    /// Creates an Applitools uploader with explicit credentials.
    #[must_use]
    pub fn new(api_key: impl Into<String>, batch_id: impl Into<String>) -> Self {
        Self {
            api_key: api_key.into(),
            batch_id: batch_id.into(),
            endpoint: DEFAULT_APPLITOOLS_URL.to_owned(),
        }
    }

    /// Overrides the Applitools server URL.
    #[must_use]
    pub fn endpoint(mut self, url: impl Into<String>) -> Self {
        self.endpoint = url.into();
        self
    }

    /// Loads `APPLITOOLS_API_KEY`, `APPLITOOLS_BATCH_ID`, and optional
    /// `APPLITOOLS_SERVER_URL` from the environment.
    ///
    /// # Errors
    ///
    /// Returns [`VisualCloudError::MissingEnv`] if required variables are unset.
    pub fn from_env() -> Result<Self> {
        let api_key = required_env("APPLITOOLS_API_KEY")?;
        let batch_id = required_env("APPLITOOLS_BATCH_ID")?;
        let mut uploader = Self::new(api_key, batch_id);
        if let Ok(url) = std::env::var("APPLITOOLS_SERVER_URL")
            && !url.trim().is_empty()
        {
            uploader = uploader.endpoint(url);
        }
        Ok(uploader)
    }

    /// Formats an Applitools Eyes checkpoint JSON payload.
    #[must_use]
    pub fn format_checkpoint_payload(
        &self,
        app_name: &str,
        test_name: &str,
        tag: &str,
        png_bytes: &[u8],
    ) -> Value {
        let encoded = BASE64_STANDARD.encode(png_bytes);
        json!({
            "batchId": self.batch_id,
            "appName": app_name,
            "testName": test_name,
            "tag": tag,
            "image": {
                "format": "png",
                "data": encoded,
            }
        })
    }

    /// Uploads a PNG checkpoint to Applitools Eyes.
    ///
    /// # Errors
    ///
    /// Returns [`VisualCloudError`] if the URL is invalid, serialization fails,
    /// or the Applitools API returns a non-success status.
    pub async fn upload_checkpoint(
        &self,
        app_name: &str,
        test_name: &str,
        tag: &str,
        png_bytes: &[u8],
    ) -> Result<UploadResult> {
        let base = self.endpoint.trim_end_matches('/');
        let url = Url::parse(&format!("{base}/render")).map_err(|source| {
            VisualCloudError::InvalidUrl {
                context: "invalid Applitools endpoint URL",
                source,
            }
        })?;
        let payload = self.format_checkpoint_payload(app_name, test_name, tag, png_bytes);
        let body = serde_json::to_vec(&payload)?;

        let resp = shared_http_client()?
            .post(url)
            .header("X-Eyes-Api-Key", &self.api_key)
            .header("Content-Type", "application/json")
            .body(body)
            .send()
            .await?;

        parse_upload_response(VisualProvider::Applitools, resp).await
    }
}

fn required_env(name: &'static str) -> Result<String> {
    std::env::var(name)
        .ok()
        .map(|val| val.trim().to_owned())
        .filter(|val| !val.is_empty())
        .ok_or(VisualCloudError::MissingEnv(name))
}

fn shared_http_client() -> Result<&'static Client> {
    static CLIENT: OnceLock<std::result::Result<Client, Arc<reqwest::Error>>> = OnceLock::new();
    CLIENT
        .get_or_init(|| {
            #[expect(
                deprecated,
                reason = "ring keeps TLS pure-Rust without requiring aws-lc-sys C toolchains"
            )]
            let _ = rustls::crypto::ring::default_provider().install_default();
            Client::builder()
                .no_proxy()
                .timeout(HTTP_REQUEST_TIMEOUT)
                .build()
                .map_err(Arc::new)
        })
        .as_ref()
        .map_err(|error| VisualCloudError::ClientInit(Arc::clone(error)))
}

async fn parse_upload_response(
    provider: VisualProvider,
    resp: reqwest::Response,
) -> Result<UploadResult> {
    let status = resp.status().as_u16();
    let text = resp.text().await?;
    if !(HTTP_SUCCESS_START..HTTP_SUCCESS_END).contains(&status) {
        return Err(VisualCloudError::Upload { status, body: text });
    }
    let snapshot_id = serde_json::from_str::<Value>(&text).ok().and_then(|value| {
        value
            .pointer("/data/id")
            .or_else(|| value.get("id"))
            .and_then(Value::as_str)
            .map(str::to_owned)
    });
    Ok(UploadResult {
        provider,
        status,
        snapshot_id,
    })
}

/// Community plugin uploading visual snapshots to Percy or Applitools Eyes.
#[derive(Debug, Default)]
pub struct VisualCloudPlugin {
    config: VisualCloudConfig,
}

impl VisualCloudPlugin {
    /// Creates a [`VisualCloudPlugin`] with default configuration.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a [`VisualCloudPlugin`] with explicit `config`.
    #[must_use]
    pub const fn with_config(config: VisualCloudConfig) -> Self {
        Self { config }
    }

    /// Returns the active plugin configuration.
    #[must_use]
    pub const fn config(&self) -> &VisualCloudConfig {
        &self.config
    }
}

impl Configurable for VisualCloudPlugin {
    const NAME: &'static str = NAME;

    fn describe() -> Metadata {
        Metadata::new(Category::Core)
            .version(env!("CARGO_PKG_VERSION"))
            .summary("Upload visual regression snapshots to Percy or Applitools Eyes")
            .capabilities([
                Capability::Task,
                Capability::HostNet(NetScope::Any),
                Capability::HostFsRead(PathScope::RunOutput),
            ])
    }

    fn configure(value: &Value) -> PluginResult<Self> {
        let config: VisualCloudConfig = options(NAME, value)?;
        Ok(Self::with_config(config))
    }
}

#[async_trait]
impl Plugin for VisualCloudPlugin {
    fn name(&self) -> &str {
        NAME
    }

    fn requirements(&self) -> Requirements {
        Requirements::empty()
    }

    fn metadata(&self) -> Metadata {
        Self::describe()
    }

    fn task(&self) -> Option<&dyn Task> {
        Some(self)
    }
}

#[async_trait]
impl Task for VisualCloudPlugin {
    async fn run(&self, cx: &TaskContext<'_>) -> PluginResult<Value> {
        let cfg: VisualCloudConfig = if cx.input().is_null() {
            self.config.clone()
        } else {
            options(NAME, cx.input())?
        };
        let name = cfg
            .snapshot_name
            .clone()
            .unwrap_or_else(|| "snapshot".to_owned());

        let result = match cfg.provider {
            VisualProvider::Percy => {
                let mut uploader =
                    PercyUploader::from_env().map_err(|err| PluginError::with_source(NAME, err))?;
                if let Some(ep) = &cfg.endpoint_url {
                    uploader = uploader.endpoint(ep.clone());
                }
                let dom_path = cfg.dom_snapshot_path.as_ref().ok_or_else(|| {
                    PluginError::with_source(
                        NAME,
                        VisualCloudError::InvalidConfig(
                            "Percy upload requires dom_snapshot_path".to_owned(),
                        ),
                    )
                })?;
                let html = fs::read_to_string(dom_path)
                    .await
                    .map_err(|err| PluginError::with_source(NAME, err))?;
                let page_url = cfg.page_url.as_deref().unwrap_or("https://localhost/");
                uploader
                    .upload_snapshot(&name, &html, page_url, &cfg.widths)
                    .await
                    .map_err(|err| PluginError::with_source(NAME, err))?
            }
            VisualProvider::Applitools => {
                let mut uploader = ApplitoolsUploader::from_env()
                    .map_err(|err| PluginError::with_source(NAME, err))?;
                if let Some(ep) = &cfg.endpoint_url {
                    uploader = uploader.endpoint(ep.clone());
                }
                let png_path = cfg.screenshot_path.as_ref().ok_or_else(|| {
                    PluginError::with_source(
                        NAME,
                        VisualCloudError::InvalidConfig(
                            "Applitools upload requires screenshot_path".to_owned(),
                        ),
                    )
                })?;
                let png = fs::read(png_path)
                    .await
                    .map_err(|err| PluginError::with_source(NAME, err))?;
                let app = cfg.app_name.as_deref().unwrap_or("seleniumbase-rs");
                let test = cfg.test_name.as_deref().unwrap_or("visual-check");
                uploader
                    .upload_checkpoint(app, test, &name, &png)
                    .await
                    .map_err(|err| PluginError::with_source(NAME, err))?
            }
        };

        serde_json::to_value(result).map_err(|err| PluginError::with_source(NAME, err))
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    async fn spawn_mock_http_server(
        response_body: &'static str,
    ) -> (String, tokio::task::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock server");
        let addr = listener.local_addr().expect("local addr");
        let handle = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut buf = vec![0u8; 8192];
            let bytes_read = stream.read(&mut buf).await.expect("read request");
            let req = String::from_utf8_lossy(&buf[..bytes_read]).into_owned();
            let resp = format!(
                "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                response_body.len(),
                response_body
            );
            stream
                .write_all(resp.as_bytes())
                .await
                .expect("write response");
            req
        });
        (format!("http://{addr}"), handle)
    }

    #[test]
    fn metadata_and_configurable_parse_options() {
        let plugin = VisualCloudPlugin::configure(&json!({
            "provider": "applitools",
            "snapshot_name": "login-screen",
            "app_name": "MyApp",
            "widths": [1280, 375]
        }))
        .expect("configure succeeds");
        assert_eq!(plugin.name(), NAME);
        assert!(plugin.task().is_some());
        assert_eq!(plugin.metadata().category, Some(Category::Core));
        assert_eq!(plugin.config().provider, VisualProvider::Applitools);
        assert_eq!(
            plugin.config().snapshot_name.as_deref(),
            Some("login-screen")
        );
        assert_eq!(plugin.config().widths, vec![1280, 375]);
    }

    #[tokio::test]
    async fn percy_upload_formats_payload_and_posts_to_mock_server() {
        let (base_url, handle) = spawn_mock_http_server(r#"{"data":{"id":"snap-1"}}"#).await;
        let uploader = PercyUploader::new("percy-secret", "build-99").endpoint(base_url);
        let result = uploader
            .upload_snapshot(
                "home",
                "<html><body>hi</body></html>",
                "https://app.test/",
                &[1280],
            )
            .await
            .expect("percy upload succeeds");

        assert_eq!(result.provider, VisualProvider::Percy);
        assert_eq!(result.status, 201);
        assert_eq!(result.snapshot_id.as_deref(), Some("snap-1"));

        let req = handle.await.expect("server join");
        assert!(req.starts_with("POST /builds/build-99/snapshots HTTP/1.1"));
        assert!(req.contains("Token token=percy-secret"));
        assert!(req.contains("dom-snapshot"));
    }

    #[tokio::test]
    async fn applitools_upload_formats_base64_and_posts_to_mock_server() {
        let (base_url, handle) = spawn_mock_http_server(r#"{"id":"chk-7"}"#).await;
        let uploader = ApplitoolsUploader::new("eyes-key", "batch-5").endpoint(base_url);
        let result = uploader
            .upload_checkpoint("DemoApp", "LoginTest", "after-login", b"\x89PNG\r\n")
            .await
            .expect("applitools upload succeeds");

        assert_eq!(result.provider, VisualProvider::Applitools);
        assert_eq!(result.status, 201);
        assert_eq!(result.snapshot_id.as_deref(), Some("chk-7"));

        let req = handle.await.expect("server join");
        assert!(req.starts_with("POST /render HTTP/1.1"));
        assert!(req.contains("eyes-key"));
        assert!(req.contains("DemoApp"));
    }
}
