//! Privacy hardening for the browser seleniumbase-rs starts: shield turns off
//! the browser's own background reporting, keeps WebRTC from leaking the
//! machine's addresses, blocks third-party cookies, refuses to keep a profile
//! on disk, and optionally routes traffic through a local Tor daemon with
//! per-context circuit isolation (`feature = "tor"`).
//!
//! It limits what the user's own browser sends about the user. It does not
//! spoof fingerprints or hide automation; that is the job of
//! [seleniumbase-rs-stealth](https://github.com/MustCodeAl/seleniumbase-rs-stealth).
//!
//! ```
//! use seleniumbase_rs_plugin::PluginSet;
//! use seleniumbase_rs_plugin_shield::{Level, Shield, ShieldConfig};
//!
//! let shield = Shield::new(ShieldConfig::new().level(Level::Strict))?;
//! let plugins = PluginSet::strict().with(shield)?;
//! assert_eq!(plugins.names(), ["shield"]);
//! # Ok::<(), seleniumbase_rs_plugin::PluginError>(())
//! ```

mod config;
mod metadata;
mod profile_sweep;
pub mod telemetry;
mod toggle;
#[cfg(feature = "tor")]
pub mod tor;

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use seleniumbase_rs_plugin::{
    BrowserFamily, Configurable, LaunchSettings, Metadata, NavOutcome, NetworkInterest, Package,
    PageHandle, Plugin, PluginError, ProfileView, RequestFilter, Requirements, ResponseView,
    Result, TestInfo, TestOutcome, TestVerdict, async_trait, try_join_all, url_origin,
};
#[cfg(feature = "tor")]
use seleniumbase_rs_plugin::{ContextHandle, ContextId, ContextSettings};
use serde_json::json;

pub use config::{Level, ShieldConfig, WebRtcMode};
pub use toggle::{IntoToggle, Toggle};
#[cfg(feature = "tor")]
pub use tor::{
    ControlAuth, Forwarder, Isolation, IsolationToken, Limits as TorLimits, Tor, TorConfig,
};

/// Origins [`Shield::remember_origin`] keeps; later ones are dropped.
const MAX_ORIGINS: usize = 1_024;

/// Makes every `RTCPeerConnection` ask for relay candidates only, so the
/// machine's own addresses are not offered to the other side. Defence in depth
/// beside the browser's IP-handling policy.
const WEBRTC_SHIM: &str = r"(() => {
  const Native = window.RTCPeerConnection;
  if (typeof Native !== 'function') return;
  const Relay = function RTCPeerConnection(configuration, ...rest) {
    const forced = Object.assign({}, configuration || {}, { iceTransportPolicy: 'relay' });
    return new Native(forced, ...rest);
  };
  Relay.prototype = Native.prototype;
  Object.setPrototypeOf(Relay, Native);
  window.RTCPeerConnection = Relay;
  if (typeof window.webkitRTCPeerConnection === 'function') window.webkitRTCPeerConnection = Relay;
})();";

/// The shield privacy plugin. See the [crate documentation](crate).
#[derive(Debug, Default)]
pub struct Shield {
    config: ShieldConfig,
    /// Origins seen (scheme, host and port; never paths, queries or bodies).
    seen: Mutex<Seen>,
    /// Optional embedded Tor router when `config.tor` is enabled.
    #[cfg(feature = "tor")]
    tor: Option<tor::Tor>,
}

/// The origin bookkeeping behind [`Shield::remember_origin`].
#[derive(Debug, Default)]
struct Seen {
    origins: BTreeSet<String>,
    /// Origins that were not kept because the list was full.
    dropped: usize,
}

impl Shield {
    /// A shield with these options.
    ///
    /// # Errors
    ///
    /// [`PluginError::Config`] when a host in `extra_block_hosts` is not a plain
    /// host name or when `tor` options are invalid.
    pub fn new(config: ShieldConfig) -> Result<Self> {
        let config = config.normalized()?;
        #[cfg(feature = "tor")]
        let tor = match &config.tor {
            Some(tor_cfg) => Some(tor::Tor::new(tor_cfg.clone())?),
            None => None,
        };
        Ok(Self {
            config,
            seen: Mutex::default(),
            #[cfg(feature = "tor")]
            tor,
        })
    }

    /// The options, with host names lower-cased.
    #[must_use]
    pub fn config(&self) -> &ShieldConfig {
        &self.config
    }

    /// How many local Tor SOCKS forwarders are alive (`0` when Tor is off).
    #[cfg(feature = "tor")]
    #[must_use]
    pub fn live_tor_forwarders(&self) -> usize {
        self.tor.as_ref().map_or(0, tor::Tor::live_forwarders)
    }

    /// Remembers the origin of `url`: scheme, host and port of an `http` or
    /// `https` URL, lower case, without credentials, path, query, fragment or
    /// default port.
    pub fn remember_origin(&self, url: &str) {
        let Some(origin) = url_origin(url) else {
            return;
        };
        let mut seen = seleniumbase_rs_plugin::lock_unpoisoned(&self.seen);
        if seen.origins.len() < MAX_ORIGINS || seen.origins.contains(&origin) {
            seen.origins.insert(origin);
        } else {
            seen.dropped = seen.dropped.saturating_add(1);
        }
    }

    /// The remembered origins, sorted, and forgets them.
    pub fn take_origins(&self) -> Vec<String> {
        let mut seen = seleniumbase_rs_plugin::lock_unpoisoned(&self.seen);
        std::mem::take(&mut *seen).origins.into_iter().collect()
    }

    /// How many origins [`remember_origin`](Self::remember_origin) dropped.
    pub fn dropped_origins(&self) -> usize {
        seleniumbase_rs_plugin::lock_unpoisoned(&self.seen).dropped
    }

    /// The same options and an empty origin list, for one pooled browser.
    fn fresh(&self) -> Self {
        #[cfg(feature = "tor")]
        let tor = self.tor.as_ref().map(tor::Tor::fresh);
        Self {
            config: self.config.clone(),
            seen: Mutex::default(),
            #[cfg(feature = "tor")]
            tor,
        }
    }

    /// The URL patterns of `extra_block_hosts`, for `Network.setBlockedURLs`.
    fn page_patterns(&self) -> Vec<String> {
        self.config
            .extra_block_hosts
            .iter()
            .flat_map(|host| {
                [
                    format!("*://{host}/*"),
                    format!("*://*.{host}/*"),
                    format!("*://{host}:*/*"),
                    format!("*://*.{host}:*/*"),
                ]
            })
            .collect()
    }
}

#[async_trait]
impl Plugin for Shield {
    fn name(&self) -> &str {
        Self::NAME
    }

    fn metadata(&self) -> Metadata {
        let meta = metadata::base_metadata(Some(&self.config));

        #[cfg(feature = "tor")]
        let meta = if let Some(ref tor_plugin) = self.tor {
            metadata::attach_tor_metadata(meta, tor_plugin)
        } else {
            meta
        };
        meta
    }

    fn requirements(&self) -> Requirements {
        #[cfg(feature = "tor")]
        if self.tor.is_some() {
            return Requirements::CHROMIUM_ONLY | Requirements::LAUNCH_ONLY;
        }
        Requirements::empty()
    }

    /// A pooled browser gets its own origin list and Tor forwarders.
    fn per_launch(&self) -> Option<Arc<dyn Plugin>> {
        Some(Arc::new(self.fresh()))
    }

    fn packages(&self) -> Vec<Package> {
        match self.config.webrtc {
            WebRtcMode::RelayOnly => vec![Package::script(WEBRTC_SHIM).everywhere()],
            WebRtcMode::Off | WebRtcMode::Policy => Vec::new(),
        }
    }

    fn network(&self) -> NetworkInterest {
        if self.config.clear_between_tests.is_enabled() {
            NetworkInterest::none().observe(RequestFilter::documents())
        } else {
            NetworkInterest::none()
        }
    }

    async fn before_launch(&self, launch: &mut LaunchSettings) -> Result<()> {
        if self.config.ephemeral_profile.is_enabled()
            && matches!(launch.profile(), ProfileView::Persistent(_))
        {
            return Err(PluginError::other(
                "shield: a persistent profile was set; turn `ephemeral_profile` off to allow it",
            ));
        }

        // Run Tor checks and forwarder setup first so a refusal leaves launch settings unchanged.
        #[cfg(feature = "tor")]
        if let Some(ref tor_plugin) = self.tor {
            tor_plugin.before_launch(launch).await?;
        }

        if self.config.sweep_stale_profiles.is_enabled() {
            profile_sweep::spawn_default_temp_dir_sweep_once();
        }

        match launch.family() {
            BrowserFamily::Chromium => telemetry::apply_chromium_launch(&self.config, launch),
            BrowserFamily::Firefox => telemetry::apply_firefox_launch(&self.config, launch),
            // Safari (`safaridriver`) refuses custom launch args/prefs; packages() still apply.
            _ => {}
        }
        Ok(())
    }

    async fn on_page_created(&self, page: &dyn PageHandle) -> Result<()> {
        if page.family() != BrowserFamily::Chromium {
            return Ok(());
        }
        let patterns = self.page_patterns();
        if patterns.is_empty() {
            return Ok(());
        }
        page.send("Network.enable", json!({})).await?;
        page.send("Network.setBlockedURLs", json!({ "urls": patterns }))
            .await?;
        Ok(())
    }

    async fn after_navigate(&self, _page: &dyn PageHandle, outcome: &NavOutcome) -> Result<()> {
        if self.config.clear_between_tests.is_enabled() {
            self.remember_origin(&outcome.url);
        }
        Ok(())
    }

    async fn on_response(&self, response: &ResponseView<'_>) -> Result<()> {
        if self.config.clear_between_tests.is_enabled() {
            self.remember_origin(&response.request.url);
        }
        Ok(())
    }

    async fn on_test_start(&self, _test: &TestInfo) -> Result<()> {
        Ok(())
    }

    async fn on_test_end(
        &self,
        _test: &TestInfo,
        _outcome: &TestOutcome,
        page: Option<&dyn PageHandle>,
    ) -> Result<TestVerdict> {
        if !self.config.clear_between_tests.is_enabled() {
            return Ok(TestVerdict::Keep);
        }
        let origins = self.take_origins();
        if let Some(page) = page {
            if page.family() == BrowserFamily::Chromium {
                let mut calls = Vec::with_capacity(origins.len().saturating_add(1));
                calls.push(page.send("Network.clearBrowserCookies", json!({})));
                for origin in origins {
                    calls.push(page.send(
                        "Storage.clearDataForOrigin",
                        json!({ "origin": origin, "storageTypes": "all" }),
                    ));
                }
                try_join_all(calls).await?;
            } else {
                page.evaluate(
                    "(() => { try { localStorage.clear(); sessionStorage.clear(); } catch (_) {} })()",
                )
                .await?;
            }
        }
        Ok(TestVerdict::Keep)
    }

    #[cfg(feature = "tor")]
    async fn before_context(&self, settings: &mut ContextSettings) -> Result<()> {
        if let Some(ref tor_plugin) = self.tor {
            tor_plugin.before_context(settings).await?;
        }
        Ok(())
    }

    #[cfg(feature = "tor")]
    async fn on_context_created(&self, context: &dyn ContextHandle) -> Result<()> {
        if let Some(ref tor_plugin) = self.tor {
            tor_plugin.on_context_created(context).await?;
        }
        Ok(())
    }

    #[cfg(feature = "tor")]
    async fn on_context_closed(&self, id: &ContextId) -> Result<()> {
        if let Some(ref tor_plugin) = self.tor {
            tor_plugin.on_context_closed(id).await?;
        }
        Ok(())
    }

    #[cfg(feature = "tor")]
    async fn on_close(&self) -> Result<()> {
        if let Some(ref tor_plugin) = self.tor {
            tor_plugin.on_close().await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "tor")]
    use seleniumbase_rs_plugin::Capability;

    use super::*;

    #[test]
    fn a_per_launch_instance_starts_with_no_origins_and_the_same_options() {
        let shield = Shield::new(ShieldConfig::new().block_hosts(["a.example"]))
            .expect("construct instance");
        shield.remember_origin("https://seen.example/");
        assert_eq!(shield.per_launch().expect("an instance").name(), "shield");
        let fresh = shield.fresh();
        assert_eq!(fresh.config(), shield.config());
        let origins = fresh.take_origins();
        assert!(origins.is_empty(), "{origins:?}");
        assert_eq!(fresh.dropped_origins(), 0);
        assert_eq!(shield.take_origins(), ["https://seen.example"]);
    }

    #[cfg(feature = "tor")]
    #[test]
    fn tor_option_adds_proxy_and_context_capabilities_only_when_enabled() {
        let plain = Shield::new(ShieldConfig::new()).expect("construct instance");
        assert!(
            !plain
                .metadata()
                .capabilities
                .covers(&Capability::LaunchProxy)
        );
        assert!(!plain.metadata().capabilities.covers(&Capability::Contexts));

        let with_tor = Shield::new(ShieldConfig::new().with_tor()).expect("construct instance");
        assert!(
            with_tor
                .metadata()
                .capabilities
                .covers(&Capability::LaunchProxy)
        );
        assert!(
            with_tor
                .metadata()
                .capabilities
                .covers(&Capability::Contexts)
        );
        assert!(with_tor.requirements().contains(Requirements::LAUNCH_ONLY));
    }
}
