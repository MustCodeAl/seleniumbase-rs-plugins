//! Configuration types for [`BurpPlugin`](crate::BurpPlugin) and [`BurpClient`](crate::BurpClient).

use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

use seleniumbase_rs_plugin::validate_spki_sha256_pin;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::{BurpError, Result};

/// Canonical plugin identifier.
pub const NAME: &str = "burp";
/// Default local Burp Suite proxy listener URL.
pub const DEFAULT_PROXY_URL: &str = "http://127.0.0.1:8080";
/// Default Burp Suite DER CA certificate URL served through the Burp proxy.
pub const DEFAULT_CA_CERT_URL: &str = "http://burp/cert";
/// Default environment variable read for the Burp REST/Montoya API key.
pub const DEFAULT_API_KEY_ENV: &str = "BURP_API_KEY";
/// Default per-request HTTP timeout for Burp CA and API calls in seconds.
pub const DEFAULT_HTTP_TIMEOUT_SECS: u64 = 30;
/// Chromium proxy bypass rule that routes loopback addresses through the local proxy.
pub const LOOPBACK_PROXY_BYPASS_SWITCH: &str = "--proxy-bypass-list=<-loopback>";

/// Whether Chromium loopback traffic should be routed through the Burp proxy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum LoopbackBypass {
    /// Add `--proxy-bypass-list=<-loopback>` so localhost test targets traverse Burp.
    #[default]
    RouteThroughProxy,
    /// Leave Chromium's default direct loopback handling untouched.
    Direct,
}

/// How the Burp CA certificate SPKI pin is resolved during launch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[non_exhaustive]
pub enum BurpCaSource {
    /// Fetch the DER certificate live from `url` (defaults to `http://burp/cert`) via the proxy.
    LiveCertUrl {
        /// Certificate endpoint URL (`http://burp/cert` by default).
        #[serde(default = "default_ca_cert_url")]
        url: String,
    },
    /// Load a local DER or PEM CA certificate file from disk.
    LocalFile {
        /// Filesystem path to the DER or PEM CA certificate.
        path: PathBuf,
    },
    /// Trust a pre-computed 44-character standard Base64 SHA-256 SPKI pin.
    PinnedSpki {
        /// Validated 44-character standard Base64 SHA-256 SPKI pin.
        pin: String,
    },
}

impl Default for BurpCaSource {
    fn default() -> Self {
        Self::LiveCertUrl {
            url: DEFAULT_CA_CERT_URL.to_owned(),
        }
    }
}

fn default_ca_cert_url() -> String {
    DEFAULT_CA_CERT_URL.to_owned()
}

/// Export file format used when writing captured traffic or cookies.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum BurpExportFormat {
    /// Burp Suite `<items>` XML format.
    #[default]
    BurpXml,
    /// HTTP Archive (HAR) 1.2 JSON format.
    Har12,
    /// Netscape HTTP Cookie File format.
    NetscapeCookies,
}

/// Configuration for [`BurpPlugin`](crate::BurpPlugin).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct BurpConfig {
    /// Proxy URL configured on the browser (`http://127.0.0.1:8080` by default).
    pub proxy_url: String,
    /// How the Burp CA SPKI pin is obtained at launch (`http://burp/cert` DER by default).
    pub ca_source: BurpCaSource,
    /// Optional loopback Burp REST / Montoya API base URL (for example `http://127.0.0.1:1337`).
    pub api_url: Option<String>,
    /// Optional explicit Burp API key (never logged in `Debug`; falls back to [`Self::api_key_env`]).
    #[serde(skip_serializing)]
    pub api_key: Option<String>,
    /// Environment variable checked when [`Self::api_key`] is unset (`BURP_API_KEY` by default).
    pub api_key_env: String,
    /// Optional default export output file path for Burp XML / HAR / Netscape cookie tasks.
    pub export_output_path: Option<PathBuf>,
    /// Per-request HTTP timeout for Burp CA fetches and API calls in seconds.
    pub http_timeout_secs: u64,
    /// Whether loopback traffic is routed through the Burp proxy.
    pub loopback_bypass: LoopbackBypass,
}

impl Default for BurpConfig {
    fn default() -> Self {
        Self {
            proxy_url: DEFAULT_PROXY_URL.to_owned(),
            ca_source: BurpCaSource::default(),
            api_url: None,
            api_key: None,
            api_key_env: DEFAULT_API_KEY_ENV.to_owned(),
            export_output_path: None,
            http_timeout_secs: DEFAULT_HTTP_TIMEOUT_SECS,
            loopback_bypass: LoopbackBypass::RouteThroughProxy,
        }
    }
}

impl fmt::Debug for BurpConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BurpConfig")
            .field("proxy_url", &self.proxy_url)
            .field("ca_source", &self.ca_source)
            .field("api_url", &self.api_url)
            .field("api_key", &self.api_key.as_ref().map(|_| "<redacted>"))
            .field("api_key_env", &self.api_key_env)
            .field("export_output_path", &self.export_output_path)
            .field("http_timeout_secs", &self.http_timeout_secs)
            .field("loopback_bypass", &self.loopback_bypass)
            .finish()
    }
}

impl BurpConfig {
    /// Creates a [`BurpConfig`] with default local Burp proxy settings.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the Burp proxy URL.
    #[must_use]
    pub fn with_proxy_url(mut self, proxy_url: impl Into<String>) -> Self {
        self.proxy_url = proxy_url.into();
        self
    }

    /// Fetches the Burp DER CA certificate live from `cert_url` (for example `http://burp/cert`).
    #[must_use]
    pub fn with_live_ca_url(mut self, cert_url: impl Into<String>) -> Self {
        self.ca_source = BurpCaSource::LiveCertUrl {
            url: cert_url.into(),
        };
        self
    }

    /// Loads a local DER or PEM Burp CA certificate file from disk.
    #[must_use]
    pub fn with_ca_cert_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.ca_source = BurpCaSource::LocalFile { path: path.into() };
        self
    }

    /// Uses a pre-computed 44-character standard Base64 SHA-256 SPKI pin.
    #[must_use]
    pub fn with_pinned_spki(mut self, pin: impl Into<String>) -> Self {
        self.ca_source = BurpCaSource::PinnedSpki { pin: pin.into() };
        self
    }

    /// Configures an optional loopback Burp REST / Montoya API base URL.
    #[must_use]
    pub fn with_api_url(mut self, api_url: impl Into<String>) -> Self {
        self.api_url = Some(api_url.into());
        self
    }

    /// Sets an explicit Burp REST/Montoya API key (redacted in `Debug` output).
    #[must_use]
    pub fn with_api_key(mut self, api_key: impl Into<String>) -> Self {
        self.api_key = Some(api_key.into());
        self
    }

    /// Overrides the environment variable checked for the Burp API key.
    #[must_use]
    pub fn with_api_key_env(mut self, env_var: impl Into<String>) -> Self {
        self.api_key_env = env_var.into();
        self
    }

    /// Sets the default export file path for Burp XML / HAR / Netscape cookie output.
    #[must_use]
    pub fn with_export_output_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.export_output_path = Some(path.into());
        self
    }

    /// Sets the per-request HTTP timeout (non-zero sub-second durations are clamped up to 1 second).
    #[must_use]
    pub const fn with_http_timeout(mut self, timeout: Duration) -> Self {
        self.http_timeout_secs = if timeout.is_zero() {
            0
        } else if timeout.as_secs() == 0 {
            1
        } else {
            timeout.as_secs()
        };
        self
    }

    /// Sets Chromium loopback proxy bypass behavior.
    #[must_use]
    pub const fn with_loopback_bypass(mut self, bypass: LoopbackBypass) -> Self {
        self.loopback_bypass = bypass;
        self
    }

    /// Returns the configured HTTP timeout as a [`Duration`].
    #[must_use]
    pub const fn http_timeout(&self) -> Duration {
        Duration::from_secs(self.http_timeout_secs)
    }

    /// Resolves the Burp API key from [`Self::api_key`] or [`Self::api_key_env`].
    #[must_use]
    pub fn resolve_api_key(&self) -> Option<String> {
        self.resolve_api_key_with(|var_name| std::env::var(var_name).ok())
    }

    /// Resolves the Burp API key using a custom lookup function for deterministic tests.
    #[must_use]
    pub fn resolve_api_key_with(&self, lookup: impl Fn(&str) -> Option<String>) -> Option<String> {
        self.api_key
            .as_deref()
            .filter(|value| !value.trim().is_empty())
            .map(str::to_owned)
            .or_else(|| lookup(self.api_key_env.trim()).filter(|value| !value.trim().is_empty()))
    }

    /// Returns `true` when [`Self::proxy_url`] targets a loopback host.
    #[must_use]
    pub fn is_loopback_proxy(&self) -> bool {
        Url::parse(&self.proxy_url)
            .ok()
            .is_some_and(|parsed| is_loopback_url(&parsed))
    }

    /// Validates proxy URL, CA source, optional loopback API URL, and timeout settings.
    ///
    /// # Errors
    ///
    /// Returns [`BurpError::InvalidUrl`], [`BurpError::InvalidConfig`],
    /// [`BurpError::NonLoopbackApi`], or [`BurpError::CertTrust`].
    pub fn validate(&self) -> Result<()> {
        validate_http_url(&self.proxy_url, "invalid Burp proxy_url")?;
        if let Some(api_url) = &self.api_url {
            let parsed = validate_http_url(api_url, "invalid Burp api_url")?;
            if !is_loopback_url(&parsed) {
                return Err(BurpError::NonLoopbackApi(api_url.clone()));
            }
        }
        if self.api_key_env.trim().is_empty() {
            return Err(BurpError::InvalidConfig(
                "api_key_env must not be empty".to_owned(),
            ));
        }
        if self.http_timeout_secs == 0 {
            return Err(BurpError::InvalidConfig(
                "http_timeout_secs must be greater than zero".to_owned(),
            ));
        }
        match &self.ca_source {
            BurpCaSource::LiveCertUrl { url } => {
                validate_http_url(url, "invalid Burp CA certificate URL")?;
            }
            BurpCaSource::LocalFile { path } => {
                if path.as_os_str().is_empty() {
                    return Err(BurpError::InvalidConfig(
                        "ca_source local file path must not be empty".to_owned(),
                    ));
                }
            }
            BurpCaSource::PinnedSpki { pin } => {
                validate_spki_sha256_pin(pin)?;
            }
        }
        Ok(())
    }
}

pub(crate) fn validate_http_url(raw: &str, context: &'static str) -> Result<Url> {
    let parsed = Url::parse(raw).map_err(|source| BurpError::InvalidUrl { context, source })?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(BurpError::InvalidConfig(format!(
            "{context}: scheme must be http or https, got `{}`",
            parsed.scheme()
        )));
    }
    if parsed.host_str().is_none() {
        return Err(BurpError::InvalidConfig(format!("{context}: missing host")));
    }
    Ok(parsed)
}

pub(crate) fn is_loopback_url(parsed: &Url) -> bool {
    match parsed.host() {
        Some(url::Host::Ipv4(addr)) => addr.is_loopback(),
        Some(url::Host::Ipv6(addr)) => addr.is_loopback(),
        Some(url::Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}
