//! Containerized persistent browser sessions and Chromium extension loading for
//! `seleniumbase-rs`.
//!
//! Keep cookies, `localStorage`, `sessionStorage`, authentication state, open
//! tabs, and regional identity alive across calls and runs without reconnecting
//! or repeating logins. Pair with built-in geolocation targeting, proxy/IP
//! auto-rotation across isolated contexts, session TTL expiry, interactive
//! manual sign-in capture, dynamic SPA flow/extraction tasks, and opt-in
//! Chromium extension loading (`.crx`, `.zip`, and unpacked Manifest V3 folders
//! via the `crx` Cargo feature, enabled by default).
//!
//! ```
//! use seleniumbase_rs_plugin::PluginSet;
//! use seleniumbase_rs_plugin_browser::BrowserSession;
//!
//! // One-line containerized persistent session
//! let plugin = BrowserSession::container("checkout-account")?;
//! let plugins = PluginSet::strict().with(plugin)?;
//! assert_eq!(plugins.names(), ["browser"]);
//! # Ok::<(), seleniumbase_rs_plugin::PluginError>(())
//! ```

mod config;
#[cfg(feature = "crx")]
pub mod crx;
mod flow;
pub mod geo;
mod identity;
mod interactive;
mod io;
mod metadata;
pub mod profile_set;
mod runtime;
mod session;

pub use config::{
    InteractiveMode, IntoInteractiveMode, IntoRestoreTabs, IntoSaveOnClose, ProfileReferrerRule,
    RestoreTabs, RotationMode, SaveOnClose, SessionConfig, SessionConfigBuilder, TargetBrowser,
};
#[cfg(feature = "crx")]
pub use crx::{
    CrxConfig, CrxConfigBuilder, CrxError, IntoManifestPolicy, IntoWorkerWait, ManifestPolicy,
    WorkerWait, archive, unpack,
};
pub use geo::GeoProfile;
pub use profile_set::{BucketSignature, ProfileEntry, ProfileSet};
pub use runtime::BrowserSession;
pub use session::{ContainerIdentity, OriginStorage, SaveSummary};

pub(crate) const MS_PER_SECOND: u64 = 1_000;

impl ProfileSet {
    /// Build a [`BrowserSession`] plugin instance for every provisioned profile.
    ///
    /// # Errors
    ///
    /// Returns [`seleniumbase_rs_plugin::PluginError`] if any profile configuration is invalid.
    pub fn into_plugins(&self) -> seleniumbase_rs_plugin::Result<Vec<BrowserSession>> {
        self.entries()
            .iter()
            .map(|entry| BrowserSession::new(entry.config.clone()))
            .collect()
    }
}
