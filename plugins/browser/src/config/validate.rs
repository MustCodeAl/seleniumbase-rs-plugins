//! Validation helpers and referrer rules for [`SessionConfig`](super::SessionConfig).

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Component, Path, PathBuf};

use seleniumbase_rs_plugin::{NetRule, PluginError, RequestFilter, Result};
use serde::{Deserialize, Serialize};

#[cfg(feature = "crx")]
use crate::crx::CrxConfig;
use crate::geo;

use super::types::TargetBrowser;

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
const MAX_PAUSE_MESSAGE_CHARS: usize = 500;

const MAX_TTL_SECS: u64 = 30 * 24 * 60 * 60;

const MAX_LATITUDE_DEG: f64 = 90.0;
const MAX_LONGITUDE_DEG: f64 = 180.0;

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

const fn is_valid_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
}

/// Validates a container/session name (`1..=64` ASCII alnum/`.`/`_`/`-`, starting with alnum).
pub(crate) fn check_name(name: &str) -> std::result::Result<(), NameError> {
    if name.is_empty() || name.len() > MAX_SESSION_NAME_LEN {
        return Err(NameError("`session` must be 1 to 64 characters".to_owned()));
    }
    let Some(first) = name.bytes().next() else {
        return Err(NameError("`session` is empty".to_owned()));
    };
    if !first.is_ascii_alphanumeric() {
        return Err(NameError(
            "`session` must start with an ASCII letter or digit".to_owned(),
        ));
    }
    if !name.bytes().all(is_valid_name_byte) {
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

fn validate_url_match(url_match: &str) -> Result<()> {
    if url_match.is_empty()
        || url_match
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(bad(format!(
            "`referrer_rules.url_match` is invalid: `{url_match}`"
        )));
    }
    Ok(())
}

fn validate_replace_with(replace_with: Option<&str>) -> Result<()> {
    if let Some(val) = replace_with
        && (val.len() > MAX_REFERRER_VALUE_BYTES
            || val.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0))
    {
        return Err(bad(
            "`referrer_rules.replace_with` contains control characters or exceeds 8 KiB",
        ));
    }
    Ok(())
}

fn build_referrer_headers(
    replace_with: Option<&str>,
    policy: Option<&str>,
) -> BTreeMap<String, String> {
    let mut headers = BTreeMap::new();
    match (replace_with, policy) {
        (Some(val), Some(pol)) => {
            headers.insert("Referer".to_owned(), val.to_owned());
            headers.insert(
                "Referrer-Policy".to_owned(),
                pol.trim().to_ascii_lowercase(),
            );
        }
        (Some(val), None) => {
            headers.insert("Referer".to_owned(), val.to_owned());
        }
        (None, Some(pol)) => {
            headers.insert(
                "Referrer-Policy".to_owned(),
                pol.trim().to_ascii_lowercase(),
            );
        }
        (None, None) => {
            headers.insert("Referrer-Policy".to_owned(), "no-referrer".to_owned());
        }
    }
    headers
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
        validate_url_match(&self.url_match)?;
        validate_replace_with(self.replace_with.as_deref())?;
        if let Some(ref policy) = self.policy {
            check_referrer_policy(policy)?;
        }
        Ok(())
    }

    pub(crate) fn to_net_rule(&self) -> NetRule {
        let headers = build_referrer_headers(self.replace_with.as_deref(), self.policy.as_deref());
        NetRule::set_headers(RequestFilter::any().url(self.url_match.as_str()), headers)
    }
}

pub(super) fn redact_proxies(proxies: &[String]) -> Vec<String> {
    proxies.iter().map(|p| geo::redact_proxy_url(p)).collect()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ParentSegment {
    Allow,
    Reject,
}

fn check_non_empty_path(dir: &Path, parent: ParentSegment) -> Result<()> {
    let text = dir.to_string_lossy();
    if text.trim().is_empty() || text.contains('\0') {
        return Err(bad("path must be non-empty without NUL"));
    }
    if parent == ParentSegment::Reject
        && dir.components().any(|c| matches!(c, Component::ParentDir))
    {
        return Err(bad(
            "`user_data_dir` must be a non-empty path without NUL or `..` segments",
        ));
    }
    Ok(())
}

pub(super) struct ValidationInput<'a> {
    pub(super) session: Option<&'a str>,
    pub(super) browser: TargetBrowser,
    pub(super) save_on_close: super::types::SaveOnClose,
    pub(super) session_dir: Option<&'a PathBuf>,
    pub(super) user_data_dir: Option<&'a PathBuf>,
    pub(super) referrer_policy: &'a mut Option<String>,
    pub(super) referrer_rules: &'a [ProfileReferrerRule],
    pub(super) ttl_secs: Option<u64>,
    pub(super) country: &'a mut Option<String>,
    pub(super) geolocation: Option<[f64; 2]>,
    pub(super) proxies: &'a [String],
    pub(super) interactive: super::types::InteractiveMode,
    pub(super) pause_message: Option<&'a str>,
    #[cfg(feature = "crx")]
    pub(super) crx: Option<&'a CrxConfig>,
}

fn check_session_dependencies(input: &ValidationInput<'_>) -> Result<()> {
    let has_session = input.session.is_some();
    if input.save_on_close.is_enabled() && !has_session {
        return Err(bad("`save_on_close` requires `session` (or `container`)"));
    }
    if input.session_dir.is_some() && !has_session {
        return Err(bad("`session_dir` requires `session` (or `container`)"));
    }
    if input.interactive.is_enabled() && !has_session {
        return Err(bad("`interactive` requires `session` (or `container`)"));
    }
    if input.interactive.is_enabled() && !input.browser.is_chromium() {
        return Err(bad(
            "`interactive` requires `browser = \"chromium\"` (pure CDP task runner)",
        ));
    }
    Ok(())
}

fn check_ttl(input: &ValidationInput<'_>) -> Result<()> {
    let Some(ttl) = input.ttl_secs else {
        return Ok(());
    };
    if input.session.is_none() {
        return Err(bad("`ttl_secs` requires `session` (or `container`)"));
    }
    if !(1..=MAX_TTL_SECS).contains(&ttl) {
        return Err(bad(format!(
            "`ttl_secs` must be between 1 and {MAX_TTL_SECS}, got {ttl}"
        )));
    }
    Ok(())
}

fn check_geolocation(coords: Option<[f64; 2]>) -> Result<()> {
    if let Some([lat, lon]) = coords
        && (!lat.is_finite()
            || !lon.is_finite()
            || !(-MAX_LATITUDE_DEG..=MAX_LATITUDE_DEG).contains(&lat)
            || !(-MAX_LONGITUDE_DEG..=MAX_LONGITUDE_DEG).contains(&lon))
    {
        return Err(bad(
            "`geolocation` must be finite [latitude, longitude] within [-90, 90] and [-180, 180]",
        ));
    }
    Ok(())
}

fn check_pause_message(input: &ValidationInput<'_>) -> Result<()> {
    let Some(msg) = input.pause_message else {
        return Ok(());
    };
    if !input.interactive.is_enabled() {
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
    Ok(())
}

#[cfg(feature = "crx")]
fn check_crx(crx: Option<&CrxConfig>, browser: TargetBrowser) -> Result<()> {
    if let Some(cfg) = crx {
        cfg.check()?;
        if !cfg.is_empty() && !browser.is_chromium() {
            return Err(bad(
                "CRX extensions require `browser = \"chromium\"` (Chromium-only)",
            ));
        }
    }
    Ok(())
}

pub(super) fn validate_fields(input: &mut ValidationInput<'_>) -> Result<()> {
    if let Some(name) = input.session {
        check_name(name).map_err(bad)?;
    }
    check_session_dependencies(input)?;
    if let Some(dir) = input.session_dir
        && check_non_empty_path(dir, ParentSegment::Allow).is_err()
    {
        return Err(bad("`session_dir` must be a non-empty path without NUL"));
    }
    if let Some(dir) = input.user_data_dir
        && check_non_empty_path(dir, ParentSegment::Reject).is_err()
    {
        return Err(bad(
            "`user_data_dir` must be a non-empty path without NUL or `..` segments",
        ));
    }
    if let Some(ref policy) = *input.referrer_policy {
        *input.referrer_policy = Some(check_referrer_policy(policy)?);
    }
    for rule in input.referrer_rules {
        rule.check()?;
    }
    check_ttl(input)?;
    if let Some(ref code) = *input.country {
        *input.country = Some(geo::normalize_country(code)?);
    }
    check_geolocation(input.geolocation)?;
    for proxy in input.proxies {
        geo::validate_proxy_url(proxy)?;
    }
    check_pause_message(input)?;
    #[cfg(feature = "crx")]
    check_crx(input.crx, input.browser)?;
    if (input.save_on_close.is_enabled() || input.interactive.is_enabled()) && !cfg!(unix) {
        return Err(bad(
            "saving a session requires Unix owner-only file permissions",
        ));
    }
    Ok(())
}
