//! Configuration and fluent builder for the containerized persistent `browser` plugin.

mod raw;
mod types;
mod validate;

use std::fmt;
use std::path::PathBuf;

use seleniumbase_rs_plugin::Result;
use serde::Deserialize;

#[cfg(feature = "crx")]
use crate::crx::{CrxConfig, IntoManifestPolicy, IntoWorkerWait};
use crate::geo;

pub use types::{
    InteractiveMode, IntoInteractiveMode, IntoRestoreTabs, IntoSaveOnClose, RestoreTabs,
    RotationMode, SaveOnClose, TargetBrowser,
};
pub use validate::ProfileReferrerRule;
pub(crate) use validate::{DEFAULT_SESSION_DIR, check_name};

use validate::{DEFAULT_PAUSE_MESSAGE, ValidationInput, redact_proxies, validate_fields};

/// Options for [`BrowserSession`](crate::BrowserSession): `[plugins.browser]` in
/// a settings file or `--plugin-opt 'browser.session="account-a"'`.
///
/// Containerizes browser state (cookies, `localStorage`, `sessionStorage`, open
/// tab URLs, and identity metadata) with optional TTL expiry, geolocation
/// targeting, IP auto-rotation, interactive / multi-step SPA flow tasks, and
/// Chromium extension loading (`feature = "crx"`).
#[derive(Clone, Default, PartialEq, Deserialize)]
#[serde(from = "raw::RawSessionConfig")]
#[non_exhaustive]
pub struct SessionConfig {
    /// Name of the persistent container (`1..=64` ASCII letters, digits, `.`, `_`, `-`).
    pub session: Option<String>,
    /// Target browser family (`chromium`, `firefox`, `safari`; aliases `chrome`, `edge`, `brave`, `opera`, `vivaldi`).
    pub browser: TargetBrowser,
    /// Save cookies, storage, open tabs, and identity before close (`before_close`).
    pub save_on_close: bool,
    /// Folder storing container JSON bundles (default `saved_sessions`).
    pub session_dir: Option<PathBuf>,
    /// Re-open saved `http://`/`https://` tab URLs when restoring a container (default `true`).
    pub restore_tabs: bool,
    /// Container Time-To-Live in seconds (`1..=2_592_000`). Expired containers reset cleanly on load.
    pub ttl_secs: Option<u64>,
    /// Two-letter ISO country code for geolocation targeting (derives default locale, timezone, coords).
    pub country: Option<String>,
    /// Explicit BCP 47 locale override (for example `"de-DE"`).
    pub locale: Option<String>,
    /// Explicit IANA timezone override (for example `"Europe/Berlin"`).
    pub timezone: Option<String>,
    /// Explicit `[latitude, longitude]` geolocation coordinates.
    pub geolocation: Option<[f64; 2]>,
    /// Explicit `User-Agent` override kept with the container identity.
    pub user_agent: Option<String>,
    /// Optional serialized `Fingerprint` JSON bound to this browser profile.
    pub fingerprint: Option<serde_json::Value>,
    /// Optional persistent Chrome `user-data-dir` path bound to this profile.
    pub user_data_dir: Option<PathBuf>,
    /// Optional default `Referrer-Policy` saved with this profile and applied via `NetworkInterest`.
    pub referrer_policy: Option<String>,
    /// Optional reusable `{ url_match, replace_with }` rules saved with this profile.
    pub referrer_rules: Vec<ProfileReferrerRule>,
    /// Optional 256-bit AES-GCM encryption key for atomic profile persistence (never serialized or logged).
    pub encryption_key: Option<[u8; 32]>,
    /// Proxy URLs (`http://`, `https://`, `socks5://`, `socks5h://`) for IP auto-rotation.
    pub proxies: Vec<String>,
    /// Proxy rotation policy across launches and contexts (default `sticky`).
    pub rotation: RotationMode,
    /// Enable interactive manual sign-in capture for `sbrs plugin run browser` (needs headed browser).
    pub interactive: bool,
    /// Prompt shown while waiting during interactive sign-in.
    pub pause_message: Option<String>,
    /// Optional Chromium extension loading options (`.crx`, `.zip`, and unpacked MV3 folders).
    #[cfg(feature = "crx")]
    pub crx: Option<CrxConfig>,
}

impl From<raw::RawSessionConfig> for SessionConfig {
    fn from(mut raw: raw::RawSessionConfig) -> Self {
        #[cfg(feature = "crx")]
        let crx = raw::resolve_crx(&mut raw);
        Self {
            session: raw.session,
            browser: raw.browser,
            save_on_close: raw.save_on_close,
            session_dir: raw.session_dir,
            restore_tabs: raw.restore_tabs,
            ttl_secs: raw.ttl_secs,
            country: raw.country,
            locale: raw.locale,
            timezone: raw.timezone,
            geolocation: raw.geolocation,
            user_agent: raw.user_agent,
            fingerprint: raw.fingerprint,
            user_data_dir: raw.user_data_dir,
            referrer_policy: raw.referrer_policy,
            referrer_rules: raw.referrer_rules,
            encryption_key: None,
            proxies: raw.proxies,
            rotation: raw.rotation,
            interactive: raw.interactive,
            pause_message: raw.pause_message,
            #[cfg(feature = "crx")]
            crx,
        }
    }
}

impl fmt::Debug for SessionConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_proxies = redact_proxies(&self.proxies);
        let mut s = f.debug_struct("SessionConfig");
        s.field("session", &self.session)
            .field("browser", &self.browser)
            .field("save_on_close", &self.save_on_close)
            .field("session_dir", &self.session_dir)
            .field("restore_tabs", &self.restore_tabs)
            .field("ttl_secs", &self.ttl_secs)
            .field("country", &self.country)
            .field("locale", &self.locale)
            .field("timezone", &self.timezone)
            .field("geolocation", &self.geolocation)
            .field("user_agent", &self.user_agent)
            .field("fingerprint", &self.fingerprint.is_some())
            .field("user_data_dir", &self.user_data_dir)
            .field("referrer_policy", &self.referrer_policy)
            .field("referrer_rules", &self.referrer_rules.len())
            .field("encrypted", &self.encryption_key.is_some())
            .field("proxies", &redacted_proxies)
            .field("rotation", &self.rotation)
            .field("interactive", &self.interactive)
            .field("pause_message", &self.pause_message);
        #[cfg(feature = "crx")]
        s.field("crx", &self.crx);
        s.finish()
    }
}

impl SessionConfig {
    /// Default empty session config (`restore_tabs = true`).
    #[must_use]
    pub fn new() -> Self {
        Self {
            restore_tabs: true,
            ..Self::default()
        }
    }

    /// Starts a [`SessionConfigBuilder`].
    #[must_use = "a builder does nothing until `build` is called"]
    pub fn builder() -> SessionConfigBuilder {
        SessionConfigBuilder::default()
    }

    /// Converts this config into a builder.
    #[must_use = "a builder does nothing until `build` is called"]
    pub fn into_builder(self) -> SessionConfigBuilder {
        SessionConfigBuilder { config: self }
    }

    /// Whether this config persists container state to disk.
    #[must_use]
    pub const fn saves(&self) -> bool {
        self.save_on_close || self.interactive
    }

    /// Whether any Chromium extension archive or directory is configured.
    #[cfg(feature = "crx")]
    #[must_use]
    pub fn has_extensions(&self) -> bool {
        self.crx.as_ref().is_some_and(|crx| !crx.is_empty())
    }

    /// Effective prompt message for interactive sign-in.
    #[must_use]
    pub fn pause_message_or_default(&self) -> &str {
        self.pause_message
            .as_deref()
            .unwrap_or(DEFAULT_PAUSE_MESSAGE)
    }

    fn country_geo(&self) -> Option<geo::GeoProfile> {
        self.country.as_deref().and_then(geo::lookup)
    }

    /// Effective locale (explicit override or derived from `country`).
    #[must_use]
    pub fn effective_locale(&self) -> Option<&str> {
        self.locale
            .as_deref()
            .or_else(|| self.country_geo().map(|g| g.locale))
    }

    /// Effective timezone (explicit override or derived from `country`).
    #[must_use]
    pub fn effective_timezone(&self) -> Option<&str> {
        self.timezone
            .as_deref()
            .or_else(|| self.country_geo().map(|g| g.timezone))
    }

    /// Effective geolocation `(latitude, longitude)` (explicit override or derived from `country`).
    #[must_use]
    pub fn effective_geolocation(&self) -> Option<(f64, f64)> {
        self.geolocation
            .map(|[lat, lon]| (lat, lon))
            .or_else(|| self.country_geo().map(|g| (g.latitude, g.longitude)))
    }

    /// Normalizes country codes and validates all options.
    pub(crate) fn normalize_and_check(&mut self) -> Result<()> {
        validate_fields(&mut ValidationInput {
            session: self.session.as_deref(),
            browser: self.browser,
            save_on_close: self.save_on_close.into_save_on_close(),
            session_dir: self.session_dir.as_ref(),
            user_data_dir: self.user_data_dir.as_ref(),
            referrer_policy: &mut self.referrer_policy,
            referrer_rules: &self.referrer_rules,
            ttl_secs: self.ttl_secs,
            country: &mut self.country,
            geolocation: self.geolocation,
            proxies: &self.proxies,
            interactive: self.interactive.into_interactive_mode(),
            pause_message: self.pause_message.as_deref(),
            #[cfg(feature = "crx")]
            crx: self.crx.as_ref(),
        })
    }
}

/// Fluent builder for [`SessionConfig`].
#[must_use = "a builder does nothing until `build` is called"]
#[derive(Clone, Debug)]
pub struct SessionConfigBuilder {
    config: SessionConfig,
}

impl Default for SessionConfigBuilder {
    fn default() -> Self {
        Self {
            config: SessionConfig::new(),
        }
    }
}

impl SessionConfigBuilder {
    #[cfg(feature = "crx")]
    fn crx_mut(&mut self) -> &mut CrxConfig {
        self.config.crx.get_or_insert_with(CrxConfig::new)
    }

    /// Names the persistent container (`session`).
    #[must_use = "a builder does nothing until `build` is called"]
    pub fn session(mut self, name: impl Into<String>) -> Self {
        self.config.session = Some(name.into());
        self
    }

    /// Sets the target browser family (`Chromium`, `Firefox`, or `Safari`).
    #[must_use = "a builder does nothing until `build` is called"]
    pub fn browser(mut self, browser: TargetBrowser) -> Self {
        self.config.browser = browser;
        self
    }

    /// Alias for [`session`](Self::session).
    #[must_use = "a builder does nothing until `build` is called"]
    pub fn container(self, name: impl Into<String>) -> Self {
        self.session(name)
    }

    /// Enables or disables persisting full state before close.
    #[must_use = "a builder does nothing until `build` is called"]
    pub fn save_on_close(mut self, save: impl IntoSaveOnClose) -> Self {
        self.config.save_on_close = save.into_save_on_close().is_enabled();
        self
    }

    /// Sets the folder storing container state files.
    #[must_use = "a builder does nothing until `build` is called"]
    pub fn session_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.config.session_dir = Some(dir.into());
        self
    }

    /// Enables or disables re-opening persisted tabs on container restore.
    #[must_use = "a builder does nothing until `build` is called"]
    pub fn restore_tabs(mut self, restore: impl IntoRestoreTabs) -> Self {
        self.config.restore_tabs = restore.into_restore_tabs().is_enabled();
        self
    }

    /// Sets container Time-To-Live in seconds (`1..=2_592_000`).
    #[must_use = "a builder does nothing until `build` is called"]
    pub fn ttl_secs(mut self, secs: u64) -> Self {
        self.config.ttl_secs = Some(secs);
        self
    }

    /// Sets two-letter ISO country code for geolocation targeting.
    #[must_use = "a builder does nothing until `build` is called"]
    pub fn country(mut self, code: impl Into<String>) -> Self {
        self.config.country = Some(code.into());
        self
    }

    /// Sets an explicit BCP 47 locale override.
    #[must_use = "a builder does nothing until `build` is called"]
    pub fn locale(mut self, locale: impl Into<String>) -> Self {
        self.config.locale = Some(locale.into());
        self
    }

    /// Sets an explicit IANA timezone override.
    #[must_use = "a builder does nothing until `build` is called"]
    pub fn timezone(mut self, tz: impl Into<String>) -> Self {
        self.config.timezone = Some(tz.into());
        self
    }

    /// Sets explicit geolocation coordinates `(latitude, longitude)`.
    #[must_use = "a builder does nothing until `build` is called"]
    pub fn geolocation(mut self, latitude: f64, longitude: f64) -> Self {
        self.config.geolocation = Some([latitude, longitude]);
        self
    }

    /// Sets an explicit `User-Agent` override for this container.
    #[must_use = "a builder does nothing until `build` is called"]
    pub fn user_agent(mut self, ua: impl Into<String>) -> Self {
        self.config.user_agent = Some(ua.into());
        self
    }

    /// Binds a serialized `Fingerprint` JSON payload to this profile.
    #[must_use = "a builder does nothing until `build` is called"]
    pub fn fingerprint(mut self, fp: serde_json::Value) -> Self {
        self.config.fingerprint = Some(fp);
        self
    }

    /// Associates a persistent Chrome `user-data-dir` path with this profile.
    #[must_use = "a builder does nothing until `build` is called"]
    pub fn user_data_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.config.user_data_dir = Some(dir.into());
        self
    }

    /// Enables AES-256-GCM at-rest encryption for saved profile state.
    #[must_use = "a builder does nothing until `build` is called"]
    pub fn encryption_key(mut self, key: [u8; 32]) -> Self {
        self.config.encryption_key = Some(key);
        self
    }

    /// Sets the profile's default `Referrer-Policy` header.
    #[must_use = "a builder does nothing until `build` is called"]
    pub fn referrer_policy(mut self, policy: impl Into<String>) -> Self {
        self.config.referrer_policy = Some(policy.into());
        self
    }

    /// Appends a per-URL referrer rule saved with this profile.
    #[must_use = "a builder does nothing until `build` is called"]
    pub fn referrer_rule(mut self, rule: ProfileReferrerRule) -> Self {
        self.config.referrer_rules.push(rule);
        self
    }

    /// Replaces the profile's URL referrer rules.
    #[must_use = "a builder does nothing until `build` is called"]
    pub fn referrer_rules<I>(mut self, rules: I) -> Self
    where
        I: IntoIterator<Item = ProfileReferrerRule>,
    {
        self.config.referrer_rules = rules.into_iter().collect();
        self
    }

    /// Adds a proxy URL to the rotation pool.
    #[must_use = "a builder does nothing until `build` is called"]
    pub fn proxy(mut self, url: impl Into<String>) -> Self {
        self.config.proxies.push(url.into());
        self
    }

    /// Adds multiple proxy URLs to the rotation pool.
    #[must_use = "a builder does nothing until `build` is called"]
    pub fn proxies<I, S>(mut self, urls: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.config.proxies.extend(urls.into_iter().map(Into::into));
        self
    }

    /// Sets the IP rotation mode (`sticky`, `round-robin`, `per-context`).
    #[must_use = "a builder does nothing until `build` is called"]
    pub fn rotation(mut self, mode: RotationMode) -> Self {
        self.config.rotation = mode;
        self
    }

    /// Enables or disables interactive manual sign-in capture.
    #[must_use = "a builder does nothing until `build` is called"]
    pub fn interactive(mut self, interactive: impl IntoInteractiveMode) -> Self {
        self.config.interactive = interactive.into_interactive_mode().is_enabled();
        self
    }

    /// Sets the prompt message displayed during interactive sign-in.
    #[must_use = "a builder does nothing until `build` is called"]
    pub fn pause_message(mut self, message: impl Into<String>) -> Self {
        self.config.pause_message = Some(message.into());
        self
    }

    /// Sets a full [`CrxConfig`] for loading Chromium extensions in this session.
    #[cfg(feature = "crx")]
    #[must_use = "a builder does nothing until `build` is called"]
    pub fn crx_config(mut self, crx: CrxConfig) -> Self {
        self.config.crx = Some(crx);
        self
    }

    /// Appends a packed `.crx` or `.zip` Chromium extension archive.
    #[cfg(feature = "crx")]
    #[must_use = "a builder does nothing until `build` is called"]
    pub fn extension_zip(mut self, path: impl Into<PathBuf>) -> Self {
        self.crx_mut().extension_zip.push(path.into());
        self
    }

    /// Alias for [`extension_zip`](Self::extension_zip).
    #[cfg(feature = "crx")]
    #[must_use = "a builder does nothing until `build` is called"]
    pub fn crx_zip(self, path: impl Into<PathBuf>) -> Self {
        self.extension_zip(path)
    }

    /// Appends an unpacked Manifest V3 Chromium extension directory.
    #[cfg(feature = "crx")]
    #[must_use = "a builder does nothing until `build` is called"]
    pub fn extension_dir(mut self, path: impl Into<PathBuf>) -> Self {
        self.crx_mut().extension_dir.push(path.into());
        self
    }

    /// Alias for [`extension_dir`](Self::extension_dir).
    #[cfg(feature = "crx")]
    #[must_use = "a builder does nothing until `build` is called"]
    pub fn crx_dir(self, path: impl Into<PathBuf>) -> Self {
        self.extension_dir(path)
    }

    /// Configures waiting in `on_browser` until extension service workers are running.
    #[cfg(feature = "crx")]
    #[must_use = "a builder does nothing until `build` is called"]
    pub fn wait_for_extension_workers(mut self, wait: impl IntoWorkerWait) -> Self {
        self.crx_mut().wait_for_workers = wait.into_worker_wait().is_wait();
        self
    }

    /// Sets the timeout in seconds (`1..=30`) for waiting on extension service workers.
    #[cfg(feature = "crx")]
    #[must_use = "a builder does nothing until `build` is called"]
    pub fn extension_worker_timeout_secs(mut self, seconds: u64) -> Self {
        self.crx_mut().worker_timeout_secs = Some(seconds);
        self
    }

    /// Sets the Manifest V3 enforcement policy for loaded Chromium extensions.
    #[cfg(feature = "crx")]
    #[must_use = "a builder does nothing until `build` is called"]
    pub fn require_manifest_v3(mut self, policy: impl IntoManifestPolicy) -> Self {
        self.crx_mut().require_manifest_v3 = policy.into_manifest_policy().requires_v3();
        self
    }

    /// Validates all options and builds the [`SessionConfig`].
    ///
    /// # Errors
    ///
    /// [`PluginError::Config`](seleniumbase_rs_plugin::PluginError::Config) naming the invalid option.
    pub fn build(mut self) -> Result<SessionConfig> {
        self.config.normalize_and_check()?;
        Ok(self.config)
    }
}
