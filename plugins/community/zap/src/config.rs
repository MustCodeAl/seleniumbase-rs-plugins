//! Configuration types for [`ZapPlugin`](crate::ZapPlugin) and [`ZapClient`](crate::ZapClient).

use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

use seleniumbase_rs_plugin::validate_spki_sha256_pin;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::{Result, ZapError};

/// Canonical plugin identifier.
pub const NAME: &str = "zap";
/// Default local OWASP ZAP proxy and REST API base URL.
pub const DEFAULT_PROXY_URL: &str = "http://127.0.0.1:8080";
/// Default environment variable read for the ZAP API key.
pub const DEFAULT_API_KEY_ENV: &str = "ZAP_API_KEY";
/// Default per-request HTTP timeout for ZAP API calls in seconds.
pub const DEFAULT_HTTP_TIMEOUT_SECS: u64 = 30;
/// Default interval between passive-scan queue polls in milliseconds.
pub const DEFAULT_PSCAN_POLL_INTERVAL_MS: u64 = 250;
/// Default maximum wait for passive-scan queue drain in seconds.
pub const DEFAULT_PSCAN_WAIT_TIMEOUT_SECS: u64 = 60;
/// Chromium proxy bypass rule that routes loopback addresses through the local proxy.
pub const LOOPBACK_PROXY_BYPASS_SWITCH: &str = "--proxy-bypass-list=<-loopback>";

/// Scanning posture for OWASP ZAP integration.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum ZapScanMode {
    /// Route traffic through ZAP and read passive alerts only (safe default).
    #[default]
    PassiveOnly,
    /// Opt in to triggering ZAP active scans against explicitly authorized targets.
    ActiveOptIn,
}

impl ZapScanMode {
    /// Stable kebab-case identifier for reports and metadata.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PassiveOnly => "passive-only",
            Self::ActiveOptIn => "active-opt-in",
        }
    }
}

/// Whether to wait for ZAP's passive scan queue to drain before collecting alerts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum PassiveScanWait {
    /// Return immediately without polling `/JSON/pscan/view/recordsToScan/`.
    #[default]
    Skip,
    /// Poll `/JSON/pscan/view/recordsToScan/` until zero records remain.
    WaitUntilDrained,
}

/// Whether Chromium loopback traffic should be routed through the ZAP proxy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum LoopbackBypass {
    /// Add `--proxy-bypass-list=<-loopback>` so localhost test targets traverse ZAP.
    #[default]
    RouteThroughProxy,
    /// Leave Chromium's default direct loopback handling untouched.
    Direct,
}

/// How the ZAP root CA certificate SPKI pin is obtained during launch.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[non_exhaustive]
pub enum CaCertSource {
    /// Fetch the PEM root certificate live from ZAP `/OTHER/core/other/rootcert/`.
    #[default]
    LiveEndpoint,
    /// Load a local PEM or DER CA certificate file from disk.
    LocalFile {
        /// Filesystem path to the PEM or DER CA certificate.
        path: PathBuf,
    },
    /// Trust a pre-computed 44-character standard Base64 SHA-256 SPKI pin.
    PinnedSpki {
        /// Validated 44-character standard Base64 SHA-256 SPKI pin.
        pin: String,
    },
}

/// Configuration for [`ZapPlugin`](crate::ZapPlugin).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct ZapConfig {
    /// Proxy URL configured on the browser (`http://127.0.0.1:8080` by default).
    pub proxy_url: String,
    /// Optional separate ZAP REST API base URL; defaults to [`Self::proxy_url`].
    pub api_url: Option<String>,
    /// Optional explicit ZAP API key (never logged in `Debug`; falls back to [`Self::api_key_env`]).
    #[serde(skip_serializing)]
    pub api_key: Option<String>,
    /// Environment variable checked when [`Self::api_key`] is unset (`ZAP_API_KEY` by default).
    pub api_key_env: String,
    /// How the ZAP root CA SPKI pin is resolved at launch.
    pub ca_source: CaCertSource,
    /// Passive-only (default) or explicit opt-in active scanning posture.
    pub scan_mode: ZapScanMode,
    /// Whether alert collection waits for passive scan queue drain first.
    pub passive_scan_wait: PassiveScanWait,
    /// Per-request HTTP timeout for ZAP API calls in seconds.
    pub http_timeout_secs: u64,
    /// Polling interval for passive-scan wait in milliseconds.
    pub passive_scan_poll_interval_ms: u64,
    /// Maximum wait duration for passive-scan drain in seconds.
    pub passive_scan_timeout_secs: u64,
    /// Whether loopback traffic is routed through the proxy via `--proxy-bypass-list=<-loopback>`.
    pub loopback_bypass: LoopbackBypass,
}

impl Default for ZapConfig {
    fn default() -> Self {
        Self {
            proxy_url: DEFAULT_PROXY_URL.to_owned(),
            api_url: None,
            api_key: None,
            api_key_env: DEFAULT_API_KEY_ENV.to_owned(),
            ca_source: CaCertSource::LiveEndpoint,
            scan_mode: ZapScanMode::PassiveOnly,
            passive_scan_wait: PassiveScanWait::Skip,
            http_timeout_secs: DEFAULT_HTTP_TIMEOUT_SECS,
            passive_scan_poll_interval_ms: DEFAULT_PSCAN_POLL_INTERVAL_MS,
            passive_scan_timeout_secs: DEFAULT_PSCAN_WAIT_TIMEOUT_SECS,
            loopback_bypass: LoopbackBypass::RouteThroughProxy,
        }
    }
}

impl fmt::Debug for ZapConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ZapConfig")
            .field("proxy_url", &self.proxy_url)
            .field("api_url", &self.api_url)
            .field("api_key", &self.api_key.as_ref().map(|_| "<redacted>"))
            .field("api_key_env", &self.api_key_env)
            .field("ca_source", &self.ca_source)
            .field("scan_mode", &self.scan_mode)
            .field("passive_scan_wait", &self.passive_scan_wait)
            .field("http_timeout_secs", &self.http_timeout_secs)
            .field(
                "passive_scan_poll_interval_ms",
                &self.passive_scan_poll_interval_ms,
            )
            .field("passive_scan_timeout_secs", &self.passive_scan_timeout_secs)
            .field("loopback_bypass", &self.loopback_bypass)
            .finish()
    }
}

impl ZapConfig {
    /// Creates a [`ZapConfig`] with default local proxy settings.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the browser proxy URL.
    #[must_use]
    pub fn with_proxy_url(mut self, proxy_url: impl Into<String>) -> Self {
        self.proxy_url = proxy_url.into();
        self
    }

    /// Sets an explicit ZAP REST API base URL separate from [`Self::proxy_url`].
    #[must_use]
    pub fn with_api_url(mut self, api_url: impl Into<String>) -> Self {
        self.api_url = Some(api_url.into());
        self
    }

    /// Sets an explicit ZAP API key (redacted in `Debug` output).
    #[must_use]
    pub fn with_api_key(mut self, api_key: impl Into<String>) -> Self {
        self.api_key = Some(api_key.into());
        self
    }

    /// Overrides the environment variable checked for the ZAP API key.
    #[must_use]
    pub fn with_api_key_env(mut self, env_var: impl Into<String>) -> Self {
        self.api_key_env = env_var.into();
        self
    }

    /// Reads the ZAP CA certificate (PEM or DER) from a local file path.
    #[must_use]
    pub fn with_ca_cert_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.ca_source = CaCertSource::LocalFile { path: path.into() };
        self
    }

    /// Uses a pre-computed 44-character standard Base64 SHA-256 SPKI pin.
    #[must_use]
    pub fn with_pinned_spki(mut self, pin: impl Into<String>) -> Self {
        self.ca_source = CaCertSource::PinnedSpki { pin: pin.into() };
        self
    }

    /// Fetches the ZAP root CA PEM live from `/OTHER/core/other/rootcert/`.
    #[must_use]
    pub fn with_live_ca_fetch(mut self) -> Self {
        self.ca_source = CaCertSource::LiveEndpoint;
        self
    }

    /// Selects passive-only or opt-in active scanning mode.
    #[must_use]
    pub const fn with_scan_mode(mut self, mode: ZapScanMode) -> Self {
        self.scan_mode = mode;
        self
    }

    /// Configures whether alert retrieval waits for passive scan completion.
    #[must_use]
    pub const fn with_passive_scan_wait(mut self, wait: PassiveScanWait) -> Self {
        self.passive_scan_wait = wait;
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

    /// Configures loopback proxy bypass behavior for Chromium launches.
    #[must_use]
    pub const fn with_loopback_bypass(mut self, bypass: LoopbackBypass) -> Self {
        self.loopback_bypass = bypass;
        self
    }

    /// Returns the effective ZAP REST API base URL.
    #[must_use]
    pub fn effective_api_url(&self) -> &str {
        self.api_url.as_deref().unwrap_or(self.proxy_url.as_str())
    }

    /// Returns the configured HTTP timeout as a [`Duration`].
    #[must_use]
    pub const fn http_timeout(&self) -> Duration {
        Duration::from_secs(self.http_timeout_secs)
    }

    /// Wait cadence between consecutive `/JSON/pscan/view/recordsToScan/` polls (millisecond precision).
    #[must_use]
    pub const fn passive_scan_poll_interval(&self) -> Duration {
        Duration::from_millis(self.passive_scan_poll_interval_ms)
    }

    /// Returns the passive scan wait deadline as a [`Duration`].
    #[must_use]
    pub const fn passive_scan_timeout(&self) -> Duration {
        Duration::from_secs(self.passive_scan_timeout_secs)
    }

    /// Resolves the ZAP API key from [`Self::api_key`] or the environment variable named by
    /// [`Self::api_key_env`].
    #[must_use]
    pub fn resolve_api_key(&self) -> Option<String> {
        self.resolve_api_key_with(|var_name| std::env::var(var_name).ok())
    }

    /// Resolves the ZAP API key using a custom lookup callback for deterministic offline tests.
    #[must_use]
    pub fn resolve_api_key_with(&self, lookup: impl Fn(&str) -> Option<String>) -> Option<String> {
        self.api_key
            .as_deref()
            .filter(|value| !value.trim().is_empty())
            .map(str::to_owned)
            .or_else(|| lookup(self.api_key_env.trim()).filter(|value| !value.trim().is_empty()))
    }

    /// Returns `true` when [`Self::effective_api_url`] targets a loopback host.
    #[must_use]
    pub fn is_loopback_api(&self) -> bool {
        Url::parse(self.effective_api_url())
            .ok()
            .is_some_and(|parsed| is_loopback_url(&parsed))
    }

    /// Validates all URLs, timeouts, env var names, and static SPKI pins.
    ///
    /// # Errors
    ///
    /// Returns [`ZapError::InvalidUrl`], [`ZapError::InvalidConfig`], or [`ZapError::CertTrust`].
    pub fn validate(&self) -> Result<()> {
        validate_http_url(&self.proxy_url, "invalid ZAP proxy_url")?;
        if let Some(api_url) = &self.api_url {
            validate_http_url(api_url, "invalid ZAP api_url")?;
        }
        if self.api_key_env.trim().is_empty() {
            return Err(ZapError::InvalidConfig(
                "api_key_env must not be empty".to_owned(),
            ));
        }
        if self.http_timeout_secs == 0 {
            return Err(ZapError::InvalidConfig(
                "http_timeout_secs must be greater than zero".to_owned(),
            ));
        }
        if self.passive_scan_timeout_secs == 0 {
            return Err(ZapError::InvalidConfig(
                "passive_scan_timeout_secs must be greater than zero".to_owned(),
            ));
        }
        match &self.ca_source {
            CaCertSource::LiveEndpoint => {}
            CaCertSource::LocalFile { path } => {
                if path.as_os_str().is_empty() {
                    return Err(ZapError::InvalidConfig(
                        "ca_source local file path must not be empty".to_owned(),
                    ));
                }
            }
            CaCertSource::PinnedSpki { pin } => {
                validate_spki_sha256_pin(pin)?;
            }
        }
        Ok(())
    }
}

pub(crate) fn validate_http_url(raw: &str, context: &'static str) -> Result<Url> {
    let parsed = Url::parse(raw).map_err(|source| ZapError::InvalidUrl { context, source })?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(ZapError::InvalidConfig(format!(
            "{context}: scheme must be http or https, got `{}`",
            parsed.scheme()
        )));
    }
    if parsed.host_str().is_none() {
        return Err(ZapError::InvalidConfig(format!("{context}: missing host")));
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
