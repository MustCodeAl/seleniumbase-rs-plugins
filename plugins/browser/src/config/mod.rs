//! Configuration for the containerized persistent `browser` plugin.

mod builder;
mod raw;
mod types;

use std::fmt;
use std::path::{Component, PathBuf};

use seleniumbase_rs_plugin::Result;
use serde::Deserialize;

#[cfg(feature = "crx")]
use crate::crx::CrxConfig;
use crate::geo;

pub use builder::SessionConfigBuilder;
pub(crate) use types::{DEFAULT_SESSION_DIR, MAX_TTL_SECS, check_name};
pub use types::{
    InteractiveMode, IntoInteractiveMode, IntoRestoreTabs, IntoSaveOnClose, ProfileReferrerRule,
    RestoreTabs, RotationMode, SaveOnClose, TargetBrowser,
};

use types::{
    DEFAULT_PAUSE_MESSAGE, MAX_LATITUDE_DEG, MAX_LONGITUDE_DEG, MAX_PAUSE_MESSAGE_CHARS, bad,
    check_referrer_policy,
};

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
    /// Also accepts `"container"` in JSON/TOML.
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
    /// Accepts a list or a comma-separated string. Credentials are never printed in `Debug`.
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
        let redacted_proxies: Vec<String> = self
            .proxies
            .iter()
            .map(|p| geo::redact_proxy_url(p))
            .collect();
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

    /// Effective locale (explicit override or derived from `country`).
    #[must_use]
    pub fn effective_locale(&self) -> Option<&str> {
        self.locale.as_deref().or_else(|| {
            self.country
                .as_deref()
                .and_then(geo::lookup)
                .map(|g| g.locale)
        })
    }

    /// Effective timezone (explicit override or derived from `country`).
    #[must_use]
    pub fn effective_timezone(&self) -> Option<&str> {
        self.timezone.as_deref().or_else(|| {
            self.country
                .as_deref()
                .and_then(geo::lookup)
                .map(|g| g.timezone)
        })
    }

    /// Effective geolocation `(latitude, longitude)` (explicit override or derived from `country`).
    #[must_use]
    pub fn effective_geolocation(&self) -> Option<(f64, f64)> {
        self.geolocation.map(|[lat, lon]| (lat, lon)).or_else(|| {
            self.country
                .as_deref()
                .and_then(geo::lookup)
                .map(|g| (g.latitude, g.longitude))
        })
    }

    /// Normalizes country codes and validates all options.
    ///
    /// # Errors
    ///
    /// [`PluginError::Config`](seleniumbase_rs_plugin::PluginError::Config) naming the invalid option.
    pub(crate) fn normalize_and_check(&mut self) -> Result<()> {
        if let Some(ref name) = self.session {
            check_name(name).map_err(bad)?;
        }
        if self.save_on_close && self.session.is_none() {
            return Err(bad("`save_on_close` requires `session` (or `container`)"));
        }
        if self.session_dir.is_some() && self.session.is_none() {
            return Err(bad("`session_dir` requires `session` (or `container`)"));
        }
        if self.interactive && self.session.is_none() {
            return Err(bad("`interactive` requires `session` (or `container`)"));
        }
        if self.interactive && !self.browser.is_chromium() {
            return Err(bad(
                "`interactive` requires `browser = \"chromium\"` (pure CDP task runner)",
            ));
        }
        if let Some(ref dir) = self.session_dir {
            let text = dir.to_string_lossy();
            if text.trim().is_empty() || text.contains('\0') {
                return Err(bad("`session_dir` must be a non-empty path without NUL"));
            }
        }
        if let Some(ref dir) = self.user_data_dir {
            let text = dir.to_string_lossy();
            if text.trim().is_empty()
                || text.contains('\0')
                || dir.components().any(|c| matches!(c, Component::ParentDir))
            {
                return Err(bad(
                    "`user_data_dir` must be a non-empty path without NUL or `..` segments",
                ));
            }
        }
        if let Some(ref policy) = self.referrer_policy {
            self.referrer_policy = Some(check_referrer_policy(policy)?);
        }
        for rule in &self.referrer_rules {
            rule.check()?;
        }
        if let Some(ttl) = self.ttl_secs {
            if self.session.is_none() {
                return Err(bad("`ttl_secs` requires `session` (or `container`)"));
            }
            if !(1..=MAX_TTL_SECS).contains(&ttl) {
                return Err(bad(format!(
                    "`ttl_secs` must be between 1 and {MAX_TTL_SECS}, got {ttl}"
                )));
            }
        }
        if let Some(ref country) = self.country {
            self.country = Some(geo::normalize_country(country)?);
        }
        if let Some([lat, lon]) = self.geolocation
            && (!lat.is_finite()
                || !lon.is_finite()
                || !(-MAX_LATITUDE_DEG..=MAX_LATITUDE_DEG).contains(&lat)
                || !(-MAX_LONGITUDE_DEG..=MAX_LONGITUDE_DEG).contains(&lon))
        {
            return Err(bad(
                "`geolocation` must be finite [latitude, longitude] within [-90, 90] and [-180, 180]",
            ));
        }
        for proxy in &self.proxies {
            geo::validate_proxy_url(proxy)?;
        }
        if let Some(ref msg) = self.pause_message {
            if !self.interactive {
                return Err(bad("`pause_message` requires `interactive = true`"));
            }
            if msg.trim().is_empty() {
                return Err(bad("`pause_message` cannot be empty"));
            }
            if msg.chars().count() > MAX_PAUSE_MESSAGE_CHARS {
                return Err(bad(format!(
                    "`pause_message` cannot exceed {MAX_PAUSE_MESSAGE_CHARS} characters"
                )));
            }
            if msg.chars().any(|c| c.is_control() && c != '\n') {
                return Err(bad(
                    "`pause_message` may not contain control characters other than newline",
                ));
            }
        }
        #[cfg(feature = "crx")]
        if let Some(ref crx) = self.crx {
            crx.check()?;
            if !crx.is_empty() && !self.browser.is_chromium() {
                return Err(bad(
                    "CRX extensions require `browser = \"chromium\"` (Chromium-only)",
                ));
            }
        }
        if self.saves() && !cfg!(unix) {
            return Err(bad(
                "saving a session requires Unix owner-only file permissions",
            ));
        }
        Ok(())
    }
}
