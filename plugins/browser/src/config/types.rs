//! Shared types and semantic toggles for [`SessionConfig`](super::SessionConfig).

use std::collections::BTreeMap;
use std::fmt;

use seleniumbase_rs_plugin::{NetRule, PluginError, RequestFilter, Result};
use serde::{Deserialize, Serialize};

/// Validation failure for a persistent container/session name.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(crate) struct NameError(String);

const MAX_SESSION_NAME_LEN: usize = 64;
const MAX_REFERRER_VALUE_BYTES: usize = 8_192;

/// Default folder storing containerized session bundles.
pub(crate) const DEFAULT_SESSION_DIR: &str = "saved_sessions";

/// Default message shown while `interactive` sign-in waits.
pub(crate) const DEFAULT_PAUSE_MESSAGE: &str =
    "Sign in in the browser window, then come back here.";

/// Maximum length of `pause_message` in characters.
pub(super) const MAX_PAUSE_MESSAGE_CHARS: usize = 500;

/// Maximum `ttl_secs` allowed (30 days).
pub(crate) const MAX_TTL_SECS: u64 = 30 * 24 * 60 * 60;

pub(super) const MAX_LATITUDE_DEG: f64 = 90.0;
pub(super) const MAX_LONGITUDE_DEG: f64 = 180.0;

/// Canonical `Referrer-Policy` header directives supported on persistent profiles.
const VALID_REFERRER_POLICIES: [&str; 8] = [
    "no-referrer",
    "no-referrer-when-downgrade",
    "origin",
    "origin-when-cross-origin",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
    "unsafe-url",
];

pub(super) fn bad(message: impl fmt::Display) -> PluginError {
    PluginError::Config(format!("browser: {message}"))
}

/// Validates a container/session name (`1..=64` ASCII alnum/`.`/`_`/`-`, starting with alnum).
pub(crate) fn check_name(name: &str) -> std::result::Result<(), NameError> {
    if name.is_empty() || name.len() > MAX_SESSION_NAME_LEN {
        return Err(NameError("`session` must be 1 to 64 characters".to_owned()));
    }
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return Err(NameError("`session` is empty".to_owned()));
    };
    if !first.is_ascii_alphanumeric() {
        return Err(NameError(
            "`session` must start with an ASCII letter or digit".to_owned(),
        ));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(NameError(
            "`session` may only contain ASCII letters, digits, `.`, `_`, or `-`".to_owned(),
        ));
    }
    Ok(())
}

pub(crate) fn check_referrer_policy(policy: &str) -> Result<String> {
    let lower = policy.trim().to_ascii_lowercase();
    if VALID_REFERRER_POLICIES.contains(&lower.as_str()) {
        Ok(lower)
    } else {
        Err(bad(format!("unknown `referrer_policy` `{policy}`")))
    }
}

/// Serializable `{ url_match, replace_with, policy }` referrer mapping saved
/// with a persistent browser profile.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct ProfileReferrerRule {
    /// URL glob pattern matched against outgoing requests.
    pub url_match: String,
    /// Optional replacement `Referer` header value; `None` applies `no-referrer`.
    pub replace_with: Option<String>,
    /// Optional `Referrer-Policy` directive for matching requests.
    pub policy: Option<String>,
}

impl ProfileReferrerRule {
    /// Create a profile referrer mapping for `url_match`.
    #[must_use]
    pub fn new(url_match: impl Into<String>, replace_with: Option<String>) -> Self {
        Self {
            url_match: url_match.into(),
            replace_with,
            policy: None,
        }
    }

    /// Attach a `Referrer-Policy` directive to this rule.
    #[must_use]
    pub fn with_policy(mut self, policy: impl Into<String>) -> Self {
        self.policy = Some(policy.into());
        self
    }

    pub(crate) fn check(&self) -> Result<()> {
        if self.url_match.is_empty()
            || self
                .url_match
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(bad(format!(
                "`referrer_rules.url_match` is invalid: `{}`",
                self.url_match
            )));
        }
        if let Some(ref val) = self.replace_with
            && (val.len() > MAX_REFERRER_VALUE_BYTES
                || val.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0))
        {
            return Err(bad(
                "`referrer_rules.replace_with` contains control characters or exceeds 8 KiB",
            ));
        }
        if let Some(ref policy) = self.policy {
            check_referrer_policy(policy)?;
        }
        Ok(())
    }

    pub(crate) fn to_net_rule(&self) -> NetRule {
        let mut headers = BTreeMap::new();
        match (&self.replace_with, &self.policy) {
            (Some(val), Some(policy)) => {
                headers.insert("Referer".to_owned(), val.clone());
                headers.insert(
                    "Referrer-Policy".to_owned(),
                    policy.trim().to_ascii_lowercase(),
                );
            }
            (Some(val), None) => {
                headers.insert("Referer".to_owned(), val.clone());
            }
            (None, Some(policy)) => {
                headers.insert(
                    "Referrer-Policy".to_owned(),
                    policy.trim().to_ascii_lowercase(),
                );
            }
            (None, None) => {
                headers.insert("Referrer-Policy".to_owned(), "no-referrer".to_owned());
            }
        }
        NetRule::set_headers(RequestFilter::any().url(self.url_match.as_str()), headers)
    }
}

/// Browser family targeted by a [`BrowserSession`](crate::BrowserSession) plugin.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum TargetBrowser {
    /// Chromium-family browsers (Chrome, Chromium, Edge, Brave, Opera, Vivaldi, Comet).
    #[default]
    #[serde(
        alias = "chrome",
        alias = "edge",
        alias = "brave",
        alias = "opera",
        alias = "vivaldi"
    )]
    Chromium,
    /// Mozilla Firefox (WebDriver / WebDriver BiDi).
    Firefox,
    /// Apple Safari (`safaridriver`).
    Safari,
}

impl TargetBrowser {
    /// Whether this target uses Chromium-specific switches and CDP task hooks.
    #[must_use]
    pub const fn is_chromium(self) -> bool {
        matches!(self, Self::Chromium)
    }
}

/// How exit proxies rotate across browser launches and isolated contexts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RotationMode {
    /// Keep one sticky proxy per named container until rotated explicitly.
    #[default]
    Sticky,
    /// Advance to the next proxy on every launch and every new browser context.
    RoundRobin,
    /// Keep the launch proxy for the default context and rotate on each new isolated context.
    PerContext,
}

/// Whether [`BrowserSession`](crate::BrowserSession) saves container state on `before_close`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum SaveOnClose {
    /// Do not save container state automatically on close.
    #[default]
    Disabled,
    /// Save cookies, storage, tabs, and identity before the browser closes.
    Enabled,
}

impl SaveOnClose {
    /// Returns `true` when [`Self::Enabled`].
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        matches!(self, Self::Enabled)
    }
}

/// Whether [`BrowserSession`](crate::BrowserSession) reopens saved HTTP(S) tabs on launch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum RestoreTabs {
    /// Skip reopening saved tabs.
    Disabled,
    /// Reopen saved non-blank HTTP(S) tabs when restoring a container.
    #[default]
    Enabled,
}

impl RestoreTabs {
    /// Returns `true` when [`Self::Enabled`].
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        matches!(self, Self::Enabled)
    }
}

/// Whether `sbrs plugin run browser` opens a headed browser for manual sign-in capture.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum InteractiveMode {
    /// Run declarative flow steps rather than interactive capture.
    #[default]
    Disabled,
    /// Pause in a headed browser so a human can sign in before saving state.
    Enabled,
}

impl InteractiveMode {
    /// Returns `true` when [`Self::Enabled`].
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        matches!(self, Self::Enabled)
    }
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for bool {}
    impl Sealed for super::SaveOnClose {}
    impl Sealed for super::RestoreTabs {}
    impl Sealed for super::InteractiveMode {}
}

/// Accepts either [`SaveOnClose`] or a `bool` (`true` maps to [`SaveOnClose::Enabled`]).
pub trait IntoSaveOnClose: sealed::Sealed {
    /// Converts this value into [`SaveOnClose`].
    fn into_save_on_close(self) -> SaveOnClose;
}

impl IntoSaveOnClose for SaveOnClose {
    fn into_save_on_close(self) -> SaveOnClose {
        self
    }
}

impl IntoSaveOnClose for bool {
    fn into_save_on_close(self) -> SaveOnClose {
        if self {
            SaveOnClose::Enabled
        } else {
            SaveOnClose::Disabled
        }
    }
}

/// Accepts either [`RestoreTabs`] or a `bool` (`true` maps to [`RestoreTabs::Enabled`]).
pub trait IntoRestoreTabs: sealed::Sealed {
    /// Converts this value into [`RestoreTabs`].
    fn into_restore_tabs(self) -> RestoreTabs;
}

impl IntoRestoreTabs for RestoreTabs {
    fn into_restore_tabs(self) -> RestoreTabs {
        self
    }
}

impl IntoRestoreTabs for bool {
    fn into_restore_tabs(self) -> RestoreTabs {
        if self {
            RestoreTabs::Enabled
        } else {
            RestoreTabs::Disabled
        }
    }
}

/// Accepts either [`InteractiveMode`] or a `bool` (`true` maps to [`InteractiveMode::Enabled`]).
pub trait IntoInteractiveMode: sealed::Sealed {
    /// Converts this value into [`InteractiveMode`].
    fn into_interactive_mode(self) -> InteractiveMode;
}

impl IntoInteractiveMode for InteractiveMode {
    fn into_interactive_mode(self) -> InteractiveMode {
        self
    }
}

impl IntoInteractiveMode for bool {
    fn into_interactive_mode(self) -> InteractiveMode {
        if self {
            InteractiveMode::Enabled
        } else {
            InteractiveMode::Disabled
        }
    }
}
