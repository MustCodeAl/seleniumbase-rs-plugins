//! [`Configurable`] metadata and option specification for [`Shield`].

use seleniumbase_rs_plugin::{
    Capability, Category, Configurable, HostScope, Metadata, OptionSpec, OptionType, PathScope,
    PluginError, Result,
};
#[cfg(feature = "tor")]
use seleniumbase_rs_plugin::{NetScope, Seals};
use serde_json::Value;

use crate::{Shield, ShieldConfig};

pub(crate) fn base_metadata(config: Option<&ShieldConfig>) -> Metadata {
    use Capability::{Cdp, LaunchArgs, LaunchNetwork, LaunchPrefs, PageScript};
    let mut meta = Metadata::new(Category::Privacy)
        .version(env!("CARGO_PKG_VERSION"))
        .summary(
            "Privacy hardening: turns off browser telemetry, WebRTC address leaks and \
             third-party cookies, keeps profiles ephemeral, and optionally routes traffic \
             through a local Tor daemon",
        )
        .capabilities([
            LaunchArgs,
            LaunchPrefs,
            LaunchNetwork,
            PageScript(HostScope::Everywhere),
            Cdp("Network".into()),
        ]);

    if let Some(cfg) = config {
        if cfg.clear_between_tests {
            meta = meta.capabilities([
                Capability::TestHooks,
                Capability::StorageClear,
                Capability::NetObserve,
                Capability::PageEvaluate,
            ]);
        }
        if cfg.sweep_stale_profiles {
            meta = meta.capability(Capability::HostFsWrite(PathScope::Temp));
        }
    } else {
        meta = meta
            .optional(Capability::TestHooks)
            .optional(Capability::StorageClear)
            .optional(Capability::NetObserve)
            .optional(Capability::PageEvaluate)
            .optional(Capability::HostFsWrite(PathScope::Temp));
    }
    meta
}

#[cfg(feature = "tor")]
pub(crate) fn attach_tor_metadata(meta: Metadata, tor: &crate::tor::Tor) -> Metadata {
    let mut meta = meta
        .capabilities([
            Capability::LaunchProxy,
            Capability::Contexts,
            Capability::HostNet(NetScope::Loopback),
        ])
        .seal(Seals::PROXY | Seals::CONTEXT_PROXY | Seals::WEBRTC);
    tor.apply_cookie_read_capability(&mut meta);
    meta
}

impl Configurable for Shield {
    const NAME: &'static str = "shield";

    fn describe() -> Metadata {
        let meta = base_metadata(None).options([
            OptionSpec::new(
                "level",
                OptionType::Enum(vec!["basic".into(), "strict".into()]),
            )
            .default_value("basic")
            .description("How much browser background traffic to cut off"),
            OptionSpec::new(
                "webrtc",
                OptionType::Enum(vec!["off".into(), "policy".into(), "relay-only".into()]),
            )
            .default_value("relay-only")
            .description("WebRTC IP leak protection mode"),
            OptionSpec::new("block_third_party_cookies", OptionType::Bool)
                .default_value("true")
                .description("Block third-party cookies"),
            OptionSpec::new("ephemeral_profile", OptionType::Bool)
                .default_value("true")
                .description("Refuse to launch with a persistent profile directory"),
            OptionSpec::new("sweep_stale_profiles", OptionType::Bool)
                .default_value("false")
                .description("Delete stale temporary profile directories from dead browsers"),
            OptionSpec::new("clear_between_tests", OptionType::Bool)
                .default_value("false")
                .description("Clear storage of visited origins when a test ends"),
            OptionSpec::new("extra_block_hosts", OptionType::StringList)
                .default_value("[]")
                .description("Additional host names and subdomains to block"),
            OptionSpec::new("safe_browsing", OptionType::Bool)
                .default_value("true")
                .description("Keep Chrome Safe Browsing enabled"),
        ]);
        #[cfg(feature = "tor")]
        let meta = meta
            .option(
                OptionSpec::new("tor", OptionType::Object)
                    .default_value("false")
                    .description("Optional Tor SOCKS5 routing (bool or TorConfig table)"),
            )
            .optional(Capability::LaunchProxy)
            .optional(Capability::Contexts)
            .optional(Capability::HostNet(NetScope::Loopback))
            .optional(Capability::HostFsRead(PathScope::Declared(Vec::new())));
        meta
    }

    /// Options: see [`ShieldConfig`]. `Value::Null` means the defaults.
    fn configure(options: &Value) -> Result<Self> {
        let config = if options.is_null() {
            ShieldConfig::default()
        } else {
            serde_json::from_value(options.clone())
                .map_err(|error| PluginError::config_source("shield", error))?
        };
        Self::new(config)
    }
}
