//! Raw deserialization layer for [`ShieldConfig`](super::ShieldConfig).
//!
//! Accepts both nested `tor = true | false | { ... }` and flat CLI options
//! (`tor_socks`, `tor_control`, `tor_control_auth`, `tor_control_cookie`,
//! `tor_control_password_env`, `tor_isolation`, `tor_require_bootstrapped`).

#[cfg(feature = "tor")]
use std::net::SocketAddr;
#[cfg(feature = "tor")]
use std::path::PathBuf;

use serde::Deserialize;

#[cfg(feature = "tor")]
use crate::tor::{ControlAuth, Isolation, TorConfig};

use super::{Level, ShieldConfig, WebRtcMode};

#[cfg(feature = "tor")]
#[derive(Deserialize)]
#[serde(untagged)]
enum RawTorOption {
    Bool(bool),
    Config(TorConfig),
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "mirrors public ShieldConfig flat TOML/JSON boolean policy toggles"
)]
pub(super) struct RawShieldConfig {
    level: Level,
    webrtc: WebRtcMode,
    block_third_party_cookies: bool,
    ephemeral_profile: bool,
    sweep_stale_profiles: bool,
    clear_between_tests: bool,
    extra_block_hosts: Vec<String>,
    safe_browsing: bool,
    #[cfg(feature = "tor")]
    tor: Option<RawTorOption>,
    #[cfg(feature = "tor")]
    tor_socks: Option<SocketAddr>,
    #[cfg(feature = "tor")]
    tor_control: Option<SocketAddr>,
    #[cfg(feature = "tor")]
    tor_control_auth: Option<ControlAuth>,
    #[cfg(feature = "tor")]
    tor_control_cookie: Option<PathBuf>,
    #[cfg(feature = "tor")]
    tor_control_password_env: Option<String>,
    #[cfg(feature = "tor")]
    tor_isolation: Option<Isolation>,
    #[cfg(feature = "tor")]
    tor_require_bootstrapped: Option<bool>,
}

impl Default for RawShieldConfig {
    fn default() -> Self {
        Self {
            level: Level::default(),
            webrtc: WebRtcMode::default(),
            block_third_party_cookies: true,
            ephemeral_profile: true,
            sweep_stale_profiles: false,
            clear_between_tests: false,
            extra_block_hosts: Vec::new(),
            safe_browsing: true,
            #[cfg(feature = "tor")]
            tor: None,
            #[cfg(feature = "tor")]
            tor_socks: None,
            #[cfg(feature = "tor")]
            tor_control: None,
            #[cfg(feature = "tor")]
            tor_control_auth: None,
            #[cfg(feature = "tor")]
            tor_control_cookie: None,
            #[cfg(feature = "tor")]
            tor_control_password_env: None,
            #[cfg(feature = "tor")]
            tor_isolation: None,
            #[cfg(feature = "tor")]
            tor_require_bootstrapped: None,
        }
    }
}

#[cfg(feature = "tor")]
fn resolve_tor(raw: &mut RawShieldConfig) -> Result<Option<TorConfig>, String> {
    let has_flat = raw.tor_socks.is_some()
        || raw.tor_control.is_some()
        || raw.tor_control_auth.is_some()
        || raw.tor_control_cookie.is_some()
        || raw.tor_control_password_env.is_some()
        || raw.tor_isolation.is_some()
        || raw.tor_require_bootstrapped.is_some();

    let mut cfg = match raw.tor.take() {
        Some(RawTorOption::Bool(false)) if has_flat => {
            return Err("cannot combine `tor = false` with `tor_*` options".to_owned());
        }
        Some(RawTorOption::Bool(false)) => return Ok(None),
        None if !has_flat => return Ok(None),
        None | Some(RawTorOption::Bool(true)) => TorConfig::default(),
        Some(RawTorOption::Config(cfg)) => cfg,
    };

    let auth_sources = usize::from(raw.tor_control_auth.is_some())
        + usize::from(raw.tor_control_cookie.is_some())
        + usize::from(raw.tor_control_password_env.is_some());
    if auth_sources > 1 {
        return Err(
            "specify at most one of `tor_control_auth`, `tor_control_cookie`, or \
             `tor_control_password_env`"
                .to_owned(),
        );
    }

    if let Some(socks) = raw.tor_socks {
        cfg.socks = socks;
    }
    if let Some(control) = raw.tor_control {
        cfg.control = Some(control);
    }
    if let Some(auth) = raw.tor_control_auth.take() {
        cfg.control_auth = Some(auth);
    }
    if let Some(cookie) = raw.tor_control_cookie.take() {
        cfg.control_auth = Some(ControlAuth::cookie(cookie));
    }
    if let Some(pw_env) = raw.tor_control_password_env.take() {
        cfg.control_auth = Some(ControlAuth::password_env(pw_env));
    }
    if let Some(isolation) = raw.tor_isolation {
        cfg.isolation = isolation;
    }
    if let Some(require) = raw.tor_require_bootstrapped {
        cfg.require_bootstrapped = require;
    }
    Ok(Some(cfg))
}

impl TryFrom<RawShieldConfig> for ShieldConfig {
    type Error = String;

    fn try_from(mut raw: RawShieldConfig) -> Result<Self, Self::Error> {
        #[cfg(feature = "tor")]
        let tor = resolve_tor(&mut raw)?;

        Ok(Self {
            level: raw.level,
            webrtc: raw.webrtc,
            block_third_party_cookies: raw.block_third_party_cookies,
            ephemeral_profile: raw.ephemeral_profile,
            sweep_stale_profiles: raw.sweep_stale_profiles,
            clear_between_tests: raw.clear_between_tests,
            extra_block_hosts: raw.extra_block_hosts,
            safe_browsing: raw.safe_browsing,
            #[cfg(feature = "tor")]
            tor,
        })
    }
}
