//! The options of the shield plugin.

mod raw;

use std::fmt;
#[cfg(feature = "tor")]
use std::net::SocketAddr;

use seleniumbase_rs_plugin::PluginError;
use serde::Deserialize;

use crate::toggle::{IntoToggle, Toggle};
#[cfg(feature = "tor")]
use crate::tor::{ControlAuth, Isolation, TorConfig};

/// How much of the browser's own background traffic shield cuts off.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum Level {
    /// Telemetry switches and features, privacy preferences, the WebRTC policy.
    #[default]
    Basic,
    /// Everything in [`Basic`](Self::Basic), and the browser process can no
    /// longer resolve the hosts it reports to
    /// ([`telemetry::BROWSER_HOSTS`](crate::telemetry::BROWSER_HOSTS)).
    Strict,
}

/// What shield does about WebRTC leaking the machine's addresses.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum WebRtcMode {
    /// Leave WebRTC as the browser has it.
    Off,
    /// Set Chrome's `disable_non_proxied_udp` IP-handling policy.
    Policy,
    /// The policy, and a page script that makes every `RTCPeerConnection` use
    /// relay candidates only.
    #[default]
    RelayOnly,
}

/// The options of [`Shield`](crate::Shield): `[plugins.shield]` in a config
/// file, `--plugin-opt 'shield.level="strict"'` on the command line.
///
/// Enable Tor routing with `tor = true` (default local daemon at `127.0.0.1:9050`),
/// a `[plugins.shield.tor]` table (`socks`, `control`, `control_auth`, `isolation`,
/// `require_bootstrapped`), or flat CLI options (`tor_socks`, `tor_control`,
/// `tor_control_cookie`, `tor_control_password_env`, `tor_isolation`,
/// `tor_require_bootstrapped`).
///
/// An option that is not listed here is an error, so a typo does not turn a
/// protection off without a word.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "raw::RawShieldConfig")]
#[non_exhaustive]
pub struct ShieldConfig {
    /// How much background traffic to cut off. Default `basic`.
    pub level: Level,
    /// What to do about WebRTC. Default `relay-only`.
    pub webrtc: WebRtcMode,
    /// Block third-party cookies. Default [`Toggle::Enabled`] (`true` in config).
    /// [`Toggle::Disabled`] leaves the browser's own setting; it never allows them.
    pub block_third_party_cookies: Toggle,
    /// Refuse to run with a persistent profile. Default [`Toggle::Enabled`]: a launch that
    /// sets one fails with a message instead of keeping state on disk.
    pub ephemeral_profile: Toggle,
    /// Delete the profile folders of dead browsers that earlier runs left in
    /// the temporary folder. Default [`Toggle::Disabled`].
    pub sweep_stale_profiles: Toggle,
    /// Clear cookies and origin storage of every origin a test visited when
    /// the test ends. Default [`Toggle::Disabled`].
    pub clear_between_tests: Toggle,
    /// Host names whose requests pages may not make, with their subdomains,
    /// such as `tracker.example.com`. Host names only: no scheme, port, path or `*`.
    pub extra_block_hosts: Vec<String>,
    /// Leave Safe Browsing on. Default [`Toggle::Enabled`]. Only [`Toggle::Disabled`]
    /// makes shield turn it off.
    pub safe_browsing: Toggle,
    /// Optional Tor SOCKS5 routing and per-context circuit isolation through a
    /// local Tor daemon (`feature = "tor"`). Accepts `true`, `false`, a
    /// [`TorConfig`] object, or flat `tor_*` CLI options. Default `None`.
    #[cfg(feature = "tor")]
    pub tor: Option<TorConfig>,
}

impl fmt::Debug for ShieldConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut dbg = f.debug_struct("ShieldConfig");
        dbg.field("level", &self.level)
            .field("webrtc", &self.webrtc)
            .field("block_third_party_cookies", &self.block_third_party_cookies)
            .field("ephemeral_profile", &self.ephemeral_profile)
            .field("sweep_stale_profiles", &self.sweep_stale_profiles)
            .field("clear_between_tests", &self.clear_between_tests)
            .field("extra_block_hosts", &self.extra_block_hosts)
            .field("safe_browsing", &self.safe_browsing);
        #[cfg(feature = "tor")]
        dbg.field("tor", &self.tor);
        dbg.finish()
    }
}

impl Default for ShieldConfig {
    fn default() -> Self {
        Self {
            level: Level::default(),
            webrtc: WebRtcMode::default(),
            block_third_party_cookies: Toggle::Enabled,
            ephemeral_profile: Toggle::Enabled,
            sweep_stale_profiles: Toggle::Disabled,
            clear_between_tests: Toggle::Disabled,
            extra_block_hosts: Vec::new(),
            safe_browsing: Toggle::Enabled,
            #[cfg(feature = "tor")]
            tor: None,
        }
    }
}

impl ShieldConfig {
    /// The default options.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`level`](Self::level).
    #[must_use]
    pub fn level(mut self, level: Level) -> Self {
        self.level = level;
        self
    }

    /// Sets [`webrtc`](Self::webrtc).
    #[must_use]
    pub fn webrtc(mut self, webrtc: WebRtcMode) -> Self {
        self.webrtc = webrtc;
        self
    }

    /// Sets [`block_third_party_cookies`](Self::block_third_party_cookies).
    #[must_use]
    pub fn block_third_party_cookies(mut self, block: impl IntoToggle) -> Self {
        self.block_third_party_cookies = block.into_toggle();
        self
    }

    /// Sets [`ephemeral_profile`](Self::ephemeral_profile).
    #[must_use]
    pub fn ephemeral_profile(mut self, ephemeral: impl IntoToggle) -> Self {
        self.ephemeral_profile = ephemeral.into_toggle();
        self
    }

    /// Sets [`sweep_stale_profiles`](Self::sweep_stale_profiles).
    #[must_use]
    pub fn sweep_stale_profiles(mut self, sweep: impl IntoToggle) -> Self {
        self.sweep_stale_profiles = sweep.into_toggle();
        self
    }

    /// Sets [`clear_between_tests`](Self::clear_between_tests).
    #[must_use]
    pub fn clear_between_tests(mut self, clear: impl IntoToggle) -> Self {
        self.clear_between_tests = clear.into_toggle();
        self
    }

    /// Sets [`safe_browsing`](Self::safe_browsing).
    #[must_use]
    pub fn safe_browsing(mut self, on: impl IntoToggle) -> Self {
        self.safe_browsing = on.into_toggle();
        self
    }

    /// Adds hosts to [`extra_block_hosts`](Self::extra_block_hosts).
    #[must_use]
    pub fn block_hosts<I, S>(mut self, hosts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.extra_block_hosts
            .extend(hosts.into_iter().map(Into::into));
        self
    }

    /// Enables Tor routing with default local daemon settings (`127.0.0.1:9050`,
    /// per-context circuit isolation).
    #[cfg(feature = "tor")]
    #[must_use]
    pub fn with_tor(mut self) -> Self {
        self.tor = Some(TorConfig::default());
        self
    }

    /// Enables Tor routing with explicit [`TorConfig`] options.
    #[cfg(feature = "tor")]
    #[must_use]
    pub fn tor(mut self, config: TorConfig) -> Self {
        self.tor = Some(config);
        self
    }

    /// Enables Tor routing and sets Tor's loopback `SocksPort` address.
    #[cfg(feature = "tor")]
    #[must_use]
    pub fn tor_socks(mut self, socks: SocketAddr) -> Self {
        self.tor.get_or_insert_with(TorConfig::default).socks = socks;
        self
    }

    /// Enables Tor routing and sets Tor's loopback control port and authentication.
    #[cfg(feature = "tor")]
    #[must_use]
    pub fn tor_control(mut self, control: SocketAddr, auth: ControlAuth) -> Self {
        let tor = self.tor.get_or_insert_with(TorConfig::default);
        tor.control = Some(control);
        tor.control_auth = Some(auth);
        self
    }

    /// Enables Tor routing and sets circuit [`Isolation`] mode.
    #[cfg(feature = "tor")]
    #[must_use]
    pub fn tor_isolation(mut self, isolation: Isolation) -> Self {
        self.tor.get_or_insert_with(TorConfig::default).isolation = isolation;
        self
    }

    /// Enables Tor routing and sets whether the control-port bootstrap check is required.
    #[cfg(feature = "tor")]
    #[must_use]
    pub fn tor_require_bootstrapped(mut self, require: impl IntoToggle) -> Self {
        self.tor
            .get_or_insert_with(TorConfig::default)
            .require_bootstrapped = require.into_toggle().is_enabled();
        self
    }

    /// Checks the options and lower-cases the host names.
    ///
    /// # Errors
    ///
    /// [`PluginError::Config`] when a host name in `extra_block_hosts` is not a
    /// plain ASCII host name or when `tor` options are invalid.
    pub(crate) fn normalized(mut self) -> Result<Self, PluginError> {
        for host in &mut self.extra_block_hosts {
            *host = normalize_host(host)?;
        }
        let mut seen = std::collections::BTreeSet::new();
        self.extra_block_hosts
            .retain(|host| seen.insert(host.clone()));
        #[cfg(feature = "tor")]
        if let Some(ref tor) = self.tor {
            tor.validate()?;
        }
        Ok(self)
    }
}

/// A host name as it goes into a URL pattern: ASCII letters, digits, `-` and
/// `.` only, so a value cannot add a wildcard, a scheme or a second rule.
fn normalize_host(raw: &str) -> Result<String, PluginError> {
    const MAX_DNS_HOST_LEN: usize = 253;
    const MAX_DNS_LABEL_LEN: usize = 63;

    let bad =
        |why: &str| PluginError::Config(format!("shield: extra_block_hosts entry {raw:?} {why}"));
    let host = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return Err(bad("is empty"));
    }
    if host.len() > MAX_DNS_HOST_LEN {
        return Err(bad("is longer than 253 characters"));
    }
    for label in host.split('.') {
        let valid = (1..=MAX_DNS_LABEL_LEN).contains(&label.len())
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-');
        if !valid {
            return Err(bad(
                "is not a plain host name (letters, digits and `-` in dot-separated labels; \
                 no scheme, port, path or `*`; write internationalised names as punycode)",
            ));
        }
    }
    Ok(host)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_are_lowered_and_trimmed() {
        assert_eq!(
            normalize_host(" Example.COM. ").expect("normalize host should succeed"),
            "example.com"
        );
        assert_eq!(
            normalize_host("xn--bcher-kva.example").expect("normalize host should succeed"),
            "xn--bcher-kva.example"
        );
    }

    #[test]
    fn duplicates_are_dropped_in_order() {
        let config = ShieldConfig::new().block_hosts(["b.example", "a.example", "B.example"]);
        assert_eq!(
            config
                .normalized()
                .expect("normalized should succeed")
                .extra_block_hosts,
            ["b.example", "a.example"]
        );
    }

    #[cfg(feature = "tor")]
    #[test]
    fn tor_deserializes_from_bool_object_or_flat_cli_options() {
        let off: ShieldConfig = serde_json::from_value(serde_json::json!({ "tor": false }))
            .expect("deserialize JSON value");
        assert!(off.tor.is_none());

        let default_on: ShieldConfig = serde_json::from_value(serde_json::json!({ "tor": true }))
            .expect("deserialize JSON value");
        assert_eq!(default_on.tor, Some(TorConfig::default()));

        let custom: ShieldConfig = serde_json::from_value(serde_json::json!({
            "tor": { "socks": "127.0.0.1:9150", "isolation": "browser" }
        }))
        .expect("deserialize JSON value");
        let tor = custom.tor.expect("tor should succeed");
        assert_eq!(tor.socks.port(), 9150);
        assert_eq!(tor.isolation, Isolation::Browser);

        let flat: ShieldConfig = serde_json::from_value(serde_json::json!({
            "tor_socks": "127.0.0.1:9150",
            "tor_isolation": "browser",
            "tor_control": "127.0.0.1:9051",
            "tor_control_password_env": "TOR_CONTROL_PW",
            "tor_require_bootstrapped": false
        }))
        .expect("deserialize JSON value");
        let flat_tor = flat.tor.expect("tor should succeed");
        assert_eq!(flat_tor.socks.port(), 9150);
        assert_eq!(flat_tor.isolation, Isolation::Browser);
        assert_eq!(
            flat_tor.control,
            Some("127.0.0.1:9051".parse().expect("valid addr"))
        );
        assert_eq!(
            flat_tor.control_auth,
            Some(ControlAuth::password_env("TOR_CONTROL_PW"))
        );
        assert!(!flat_tor.require_bootstrapped);
    }
}
