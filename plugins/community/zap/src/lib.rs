//! OWASP ZAP local proxy, scoped CA SPKI trust, REST API client, and SARIF/JSON/Markdown
//! alert reporting plugin for [seleniumbase-rs](https://github.com/MustCodeAl/seleniumbase-rs).
//!
//! Routes browser traffic through a local OWASP ZAP proxy (`http://127.0.0.1:8080` by default)
//! and pins ZAP's root CA certificate using
//! [`seleniumbase_rs_plugin::LaunchSettings::trusted_ca_spkis`] rather than
//! disabling TLS verification globally. Active scanning is disabled by default
//! ([`ZapScanMode::PassiveOnly`]) and requires explicit opt-in via [`ZapScanMode::ActiveOptIn`].
//!
//! # Example
//!
//! ```
//! use seleniumbase_rs_plugin_zap::{ZapConfig, ZapPlugin, ZapScanMode};
//!
//! let config = ZapConfig::new()
//!     .with_proxy_url("http://127.0.0.1:8080")
//!     .with_pinned_spki("SaOTYkSzMlby6IlJYj2mEdpQSuhfZ1X5hapfmUXxhbo=")
//!     .with_scan_mode(ZapScanMode::PassiveOnly);
//! let plugin = ZapPlugin::new(config)?;
//! assert_eq!(plugin.config().scan_mode, ZapScanMode::PassiveOnly);
//! # Ok::<(), seleniumbase_rs_plugin::PluginError>(())
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![warn(missing_debug_implementations)]

pub mod client;
pub mod config;
pub mod error;
pub mod plugin;
pub mod report;

pub use client::{
    ActiveScanRequest, ActiveScanScope, ActiveScanStatus, AlertQuery, InScopeFilter, ZapClient,
    ZapImportResult,
};
pub use config::{
    CaCertSource, DEFAULT_API_KEY_ENV, DEFAULT_HTTP_TIMEOUT_SECS, DEFAULT_PROXY_URL,
    DEFAULT_PSCAN_POLL_INTERVAL_MS, DEFAULT_PSCAN_WAIT_TIMEOUT_SECS, LOOPBACK_PROXY_BYPASS_SWITCH,
    LoopbackBypass, NAME, PassiveScanWait, ZapConfig, ZapScanMode,
};
pub use error::{Result, ZapError};
pub use plugin::ZapPlugin;
pub use report::{
    SARIF_SCHEMA_URL, ZapAlert, ZapConfidence, ZapReport, ZapRisk, ZapSeveritySummary,
};
