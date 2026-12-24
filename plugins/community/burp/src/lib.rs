//! Burp Suite local proxy, scoped CA SPKI trust, Burp XML / HAR 1.2 / Netscape cookie
//! exporters, and optional loopback REST / Montoya API bridge for
//! [seleniumbase-rs](https://github.com/MustCodeAl/seleniumbase-rs).
//!
//! Routes browser traffic through Burp Suite (`http://127.0.0.1:8080` by default) and registers
//! Burp's CA certificate pin via
//! [`seleniumbase_rs_plugin::LaunchSettings::trusted_ca_spkis`] rather than disabling
//! certificate verification globally.
//!
//! # Example
//!
//! ```
//! use seleniumbase_rs_plugin_burp::{BurpConfig, BurpPlugin};
//!
//! let config = BurpConfig::new()
//!     .with_proxy_url("http://127.0.0.1:8080")
//!     .with_pinned_spki("SaOTYkSzMlby6IlJYj2mEdpQSuhfZ1X5hapfmUXxhbo=");
//! let plugin = BurpPlugin::new(config)?;
//! assert_eq!(plugin.config().proxy_url, "http://127.0.0.1:8080");
//! # Ok::<(), seleniumbase_rs_plugin::PluginError>(())
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![warn(missing_debug_implementations)]

pub mod client;
pub mod config;
pub mod error;
pub mod export;
pub mod plugin;

pub use client::{
    BurpClient, BurpDestination, BurpForwardRequest, BurpIssue, BurpScopeStatus,
    fetch_burp_ca_bytes, fetch_burp_ca_spki_pin,
};
pub use config::{
    BurpCaSource, BurpConfig, BurpExportFormat, DEFAULT_API_KEY_ENV, DEFAULT_CA_CERT_URL,
    DEFAULT_HTTP_TIMEOUT_SECS, DEFAULT_PROXY_URL, LOOPBACK_PROXY_BYPASS_SWITCH, LoopbackBypass,
    NAME,
};
pub use error::{BurpError, Result};
pub use export::{
    BurpHttpItem, BurpXmlExport, CookieSubdomainScope, CookieTransport, DEFAULT_BURP_VERSION,
    NETSCAPE_COOKIE_HEADER, NetscapeCookie, export_har_1_2, export_har_1_2_pretty,
    export_netscape_cookies,
};
pub use plugin::BurpPlugin;
