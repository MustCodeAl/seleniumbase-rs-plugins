//! Fluent [`SessionConfigBuilder`] for [`SessionConfig`](super::SessionConfig).

use std::path::PathBuf;

use seleniumbase_rs_plugin::Result;

#[cfg(feature = "crx")]
use crate::crx::{CrxConfig, IntoManifestPolicy, IntoWorkerWait};

use super::SessionConfig;
use super::types::{
    IntoInteractiveMode, IntoRestoreTabs, IntoSaveOnClose, ProfileReferrerRule, RotationMode,
    TargetBrowser,
};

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
        self.config
            .crx
            .get_or_insert_with(CrxConfig::new)
            .extension_zip
            .push(path.into());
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
        self.config
            .crx
            .get_or_insert_with(CrxConfig::new)
            .extension_dir
            .push(path.into());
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
        self.config
            .crx
            .get_or_insert_with(CrxConfig::new)
            .wait_for_workers = wait.into_worker_wait().is_wait();
        self
    }

    /// Sets the timeout in seconds (`1..=30`) for waiting on extension service workers.
    #[cfg(feature = "crx")]
    #[must_use = "a builder does nothing until `build` is called"]
    pub fn extension_worker_timeout_secs(mut self, seconds: u64) -> Self {
        self.config
            .crx
            .get_or_insert_with(CrxConfig::new)
            .worker_timeout_secs = Some(seconds);
        self
    }

    /// Sets the Manifest V3 enforcement policy for loaded Chromium extensions.
    #[cfg(feature = "crx")]
    #[must_use = "a builder does nothing until `build` is called"]
    pub fn require_manifest_v3(mut self, policy: impl IntoManifestPolicy) -> Self {
        self.config
            .crx
            .get_or_insert_with(CrxConfig::new)
            .require_manifest_v3 = policy.into_manifest_policy().requires_v3();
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

impl SessionConfig {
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
}
