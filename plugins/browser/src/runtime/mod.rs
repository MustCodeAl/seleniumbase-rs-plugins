//! Core [`BrowserSession`] struct, constructors, and persistence methods.

mod hooks;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use seleniumbase_rs_plugin::config::options;
use seleniumbase_rs_plugin::{
    BrowserFamily, BrowserHandle, Configurable, Metadata, NetworkInterest, PluginError, Result,
};
use serde_json::Value;

use crate::config::{
    DEFAULT_SESSION_DIR, RestoreTabs, RotationMode, SaveOnClose, SessionConfig, TargetBrowser,
};
#[cfg(feature = "crx")]
use crate::crx::{CrxConfig, CrxState};
use crate::io::spawn_blocking_io;
use crate::session::{self, ContainerIdentity, MS_PER_SECOND, OriginStorage, SaveSummary};
use crate::{identity, metadata};

pub(super) const NAME: &str = "browser";
const MAX_RECORDED_TABS: usize = 32;
pub(super) const MAX_CDP_OVERRIDES: usize = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ProxyTarget {
    Browser,
    Context,
}

/// Live state tracked for one running browser instance.
#[derive(Debug, Default)]
pub(super) struct LiveState {
    pub(super) storage_init_script: Option<String>,
    pub(super) storage: BTreeMap<String, OriginStorage>,
    pub(super) tabs: Vec<String>,
    pub(super) identity: ContainerIdentity,
    pub(super) browser_family: Option<BrowserFamily>,
}

/// Containerized persistent browser sessions and Chromium extension plugin.
/// See the [crate docs](crate).
#[derive(Debug)]
pub struct BrowserSession {
    pub(super) config: SessionConfig,
    pub(super) store: Option<session::Store>,
    pub(super) proxy_cursor: Arc<AtomicUsize>,
    live: Mutex<LiveState>,
    #[cfg(feature = "crx")]
    pub(super) crx_state: CrxState,
}

impl BrowserSession {
    /// One-line constructor for a named persistent container (`save_on_close = Enabled`,
    /// `restore_tabs = Enabled`).
    ///
    /// # Errors
    ///
    /// [`PluginError::Config`] when `name` is invalid or persistence is unavailable.
    pub fn container(name: impl Into<String>) -> Result<Self> {
        let config = SessionConfig::builder()
            .session(name)
            .save_on_close(SaveOnClose::Enabled)
            .restore_tabs(RestoreTabs::Enabled)
            .build()?;
        Self::new(config)
    }

    /// One-line constructor for a geo-targeted persistent container.
    ///
    /// # Errors
    ///
    /// [`PluginError::Config`] when `name` or `country` is invalid.
    pub fn for_country(name: impl Into<String>, country: impl Into<String>) -> Result<Self> {
        let config = SessionConfig::builder()
            .session(name)
            .country(country)
            .save_on_close(SaveOnClose::Enabled)
            .restore_tabs(RestoreTabs::Enabled)
            .build()?;
        Self::new(config)
    }

    /// One-line constructor for a Firefox persistent session (`TargetBrowser::Firefox`,
    /// WebDriver BiDi preload scripts + Firefox locale/UA preferences).
    ///
    /// # Errors
    ///
    /// [`PluginError::Config`] when `name` is invalid or persistence is unavailable.
    pub fn for_firefox(name: impl Into<String>) -> Result<Self> {
        let config = SessionConfig::builder()
            .session(name)
            .browser(TargetBrowser::Firefox)
            .restore_tabs(RestoreTabs::Enabled)
            .build()?;
        Self::new(config)
    }

    /// One-line constructor for a Safari persistent session (`TargetBrowser::Safari`,
    /// `safaridriver`-safe launch settings + storage/identity init scripts).
    ///
    /// # Errors
    ///
    /// [`PluginError::Config`] when `name` is invalid or persistence is unavailable.
    pub fn for_safari(name: impl Into<String>) -> Result<Self> {
        let config = SessionConfig::builder()
            .session(name)
            .browser(TargetBrowser::Safari)
            .restore_tabs(RestoreTabs::Enabled)
            .build()?;
        Self::new(config)
    }

    /// One-line constructor for a Chromium session that loads the given [`CrxConfig`].
    ///
    /// # Errors
    ///
    /// [`PluginError::Config`] when any option in `crx` is invalid.
    #[cfg(feature = "crx")]
    pub fn with_extensions(crx: CrxConfig) -> Result<Self> {
        let config = SessionConfig::builder().crx_config(crx).build()?;
        Self::new(config)
    }

    /// Builds the plugin from a validated [`SessionConfig`].
    ///
    /// # Errors
    ///
    /// [`PluginError::Config`] when any option in `config` is invalid.
    pub fn new(mut config: SessionConfig) -> Result<Self> {
        config.normalize_and_check()?;
        let store = session::Store::from_config(&config)?;
        let loaded_identity = match &store {
            Some(store) => store.peek_identity(config.ttl_secs)?,
            None => None,
        };
        let resolved = identity::merge_identity(&config, loaded_identity.as_ref());
        Ok(Self::from_identity(
            config,
            store,
            Arc::new(AtomicUsize::new(0)),
            resolved,
        ))
    }

    pub(super) fn from_identity(
        config: SessionConfig,
        store: Option<session::Store>,
        proxy_cursor: Arc<AtomicUsize>,
        resolved: ContainerIdentity,
    ) -> Self {
        let live = LiveState {
            identity: resolved,
            ..LiveState::default()
        };
        Self {
            config,
            store,
            proxy_cursor,
            live: Mutex::new(live),
            #[cfg(feature = "crx")]
            crx_state: CrxState::new(),
        }
    }

    /// Returns the configuration this plugin was built with.
    #[must_use]
    pub fn config(&self) -> &SessionConfig {
        &self.config
    }

    /// Attach or replace the 256-bit AES-GCM key used to encrypt saved profiles.
    #[must_use]
    pub fn with_encryption_key(mut self, key: [u8; 32]) -> Self {
        self.config.encryption_key = Some(key);
        self.store = self.store.take().map(|s| s.with_encryption_key(key));
        self
    }

    /// Capture cookies, Web Storage, open tabs, fingerprint, `user_data_dir`,
    /// and referrer policy into this profile's persistent store.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError`] if no `session` is configured or persistence fails.
    pub async fn save_profile(&self, browser: &dyn BrowserHandle) -> Result<SaveSummary> {
        self.save_container(browser).await
    }

    /// Restore a saved profile's cookies, storage init script, and identity into
    /// `browser`. Returns `false` if no saved profile exists or its TTL expired.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError`] if no `session` is configured or loading/restoring fails.
    pub async fn load_profile(&self, browser: &dyn BrowserHandle) -> Result<bool> {
        let Some(ref store) = self.store else {
            return Err(PluginError::Config(
                "browser: `load_profile` requires a configured `session` name".into(),
            ));
        };
        let Some(snapshot) = self.load_store_async(store).await? else {
            return Ok(false);
        };
        let _restored = session::restore_cookies(browser, &snapshot.cookies).await?;
        let mut live = self.live();
        live.storage_init_script = snapshot.storage_init_script();
        live.storage = snapshot.storage;
        live.tabs = snapshot.tabs;
        live.identity = identity::merge_identity(&self.config, Some(&snapshot.identity));
        Ok(true)
    }

    /// Delete the saved container profile on disk for this plugin's configured session.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::Config`] if no session is configured, or [`PluginError`] on I/O failure.
    pub fn delete_profile(&self) -> Result<bool> {
        let Some(store) = &self.store else {
            return Err(PluginError::Config(
                "browser: `delete_profile` requires a configured `session` name".into(),
            ));
        };
        store.delete()
    }

    /// List saved profile names inside `dir` (or the default `saved_sessions` directory).
    ///
    /// # Errors
    ///
    /// Returns [`PluginError`] if the directory cannot be read.
    pub fn list_profiles(dir: Option<&std::path::Path>) -> Result<Vec<String>> {
        let fallback = std::path::PathBuf::from(DEFAULT_SESSION_DIR);
        let root = dir.unwrap_or(&fallback);
        session::Store::list_in(root)
    }

    pub(super) fn live(&self) -> MutexGuard<'_, LiveState> {
        seleniumbase_rs_plugin::lock_unpoisoned(&self.live)
    }

    pub(super) fn effective_referrer_interest(&self) -> NetworkInterest {
        let live_id = self.live().identity.clone();
        identity::referrer_interest(&self.config, &live_id)
    }

    pub(super) fn next_proxy(&self, target: ProxyTarget) -> Option<(usize, String)> {
        if self.config.proxies.is_empty() {
            return None;
        }
        let len = self.config.proxies.len();
        let idx = match self.config.rotation {
            RotationMode::Sticky => {
                if target == ProxyTarget::Context {
                    return None;
                }
                self.live().identity.proxy_index.unwrap_or(0) % len
            }
            RotationMode::RoundRobin => self.proxy_cursor.fetch_add(1, Ordering::Relaxed) % len,
            RotationMode::PerContext => {
                if target == ProxyTarget::Context {
                    self.proxy_cursor.fetch_add(1, Ordering::Relaxed) % len
                } else {
                    0
                }
            }
        };
        Some((idx, self.config.proxies[idx].clone()))
    }

    pub(super) async fn save_container(&self, browser: &dyn BrowserHandle) -> Result<SaveSummary> {
        let Some(ref store) = self.store else {
            return Err(PluginError::other(
                "browser: saving a container requires `session`",
            ));
        };
        let cookies = session::capture_cookies(browser).await?;
        let now_ms = session::unix_millis();
        let expires_at_ms = self
            .config
            .ttl_secs
            .map(|ttl| now_ms.saturating_add(ttl.saturating_mul(MS_PER_SECOND)));
        let (storage, tabs, resolved) = {
            let live = self.live();
            (
                live.storage.clone(),
                live.tabs.clone(),
                live.identity.clone(),
            )
        };
        let summary = SaveSummary {
            session: store.name().to_owned(),
            cookies: cookies.len(),
            storage_origins: storage.len(),
            tabs: tabs.len(),
        };
        let snapshot = session::ContainerSnapshot {
            saved_at_ms: now_ms,
            expires_at_ms,
            cookies,
            storage,
            tabs,
            identity: resolved,
        };
        let store = store.clone();
        spawn_blocking_io(move || store.write(&snapshot)).await?;
        Ok(summary)
    }

    pub(super) async fn load_store_async(
        &self,
        store: &session::Store,
    ) -> Result<Option<session::ContainerSnapshot>> {
        let store = store.clone();
        let ttl_secs = self.config.ttl_secs;
        spawn_blocking_io(move || store.load(ttl_secs)).await
    }

    pub(super) fn record_tab(&self, url: &str) {
        if !session::is_http_url(url) {
            return;
        }
        let mut live = self.live();
        if !live.tabs.iter().any(|existing| existing == url) && live.tabs.len() < MAX_RECORDED_TABS
        {
            live.tabs.push(url.to_owned());
        }
    }

    pub(super) fn record_storage(&self, origin: String, storage: OriginStorage) {
        if storage.local_storage.is_empty() && storage.session_storage.is_empty() {
            return;
        }
        let mut live = self.live();
        live.storage.insert(origin, storage);
    }
}

impl Configurable for BrowserSession {
    const NAME: &'static str = NAME;

    fn describe() -> Metadata {
        metadata::declared()
    }

    fn configure(value: &Value) -> Result<Self> {
        let config = if value.is_null() {
            SessionConfig::new()
        } else {
            options::<SessionConfig>(NAME, value)?
        };
        Self::new(config)
    }
}
