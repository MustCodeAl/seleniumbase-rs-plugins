//! Metadata, option specifications, and capability declaration for the `browser` plugin.

use std::path::PathBuf;

use seleniumbase_rs_plugin::{
    Capability, Category, HostScope, Metadata, OptionSpec, OptionType, PathScope,
};

use crate::config::{DEFAULT_SESSION_DIR, SessionConfig, TargetBrowser};
use crate::session;

fn option_specs() -> Vec<OptionSpec> {
    let mut specs = vec![
        OptionSpec::new("session", OptionType::String)
            .description("Persistent container name (alias: container)"),
        OptionSpec::new(
            "browser",
            OptionType::Enum(vec!["chromium".into(), "firefox".into(), "safari".into()]),
        )
        .default_value("chromium")
        .description("Target browser family (also accepts chrome, edge, brave, opera, vivaldi)"),
        OptionSpec::new("save_on_close", OptionType::Bool)
            .default_value("false")
            .description("Persist cookies, storage, tabs, and identity before close (CDP)"),
        OptionSpec::new("session_dir", OptionType::String)
            .default_value(DEFAULT_SESSION_DIR)
            .description("Directory storing <session>.json container files"),
        OptionSpec::new("restore_tabs", OptionType::Bool)
            .default_value("true")
            .description("Reopen saved HTTP(S) tab URLs on restore"),
        OptionSpec::new("ttl_secs", OptionType::Integer)
            .description("Optional container expiry TTL in seconds (1..=2592000)"),
        OptionSpec::new("country", OptionType::String)
            .description("Two-letter ISO country code deriving locale, timezone, and coords"),
        OptionSpec::new("locale", OptionType::String)
            .description("Explicit BCP-47 locale override (for example de-DE)"),
        OptionSpec::new("timezone", OptionType::String)
            .description("Explicit IANA timezone override (for example Europe/Berlin)"),
        OptionSpec::new("geolocation", OptionType::Object)
            .description("Explicit [latitude, longitude] coordinates"),
        OptionSpec::new("user_agent", OptionType::String)
            .description("Explicit User-Agent override"),
        OptionSpec::new("proxies", OptionType::StringList)
            .description("Proxy URL pool for IP rotation"),
        OptionSpec::new(
            "rotation",
            OptionType::Enum(vec![
                "sticky".into(),
                "round-robin".into(),
                "per-context".into(),
            ]),
        )
        .default_value("sticky")
        .description("Proxy rotation policy across launches and contexts"),
        OptionSpec::new("interactive", OptionType::Bool)
            .default_value("false")
            .description("Open headed browser for manual sign-in capture (CDP task)"),
        OptionSpec::new("user_data_dir", OptionType::String)
            .description("Persistent browser user-data directory forwarded at launch"),
        OptionSpec::new("fingerprint", OptionType::Object)
            .description("Optional bound fingerprint JSON object (locale, timezone, geolocation, user_agent, screen)"),
        OptionSpec::new("referrer_policy", OptionType::String)
            .description("Default Referrer-Policy header applied to matching requests"),
        OptionSpec::new("referrer_rules", OptionType::Object)
            .description("Per-URL referrer override rules ([{ url_pattern, referer }])"),
    ];
    #[cfg(not(feature = "crx"))]
    let _ = &mut specs;
    #[cfg(feature = "crx")]
    specs.extend([
        OptionSpec::new("crx", OptionType::Object)
            .description("Optional CrxConfig table for loading Chromium extensions"),
        OptionSpec::new("crx_zip", OptionType::StringList)
            .default_value("[]")
            .description("Packed .crx and .zip Chromium extension archives (alias: extension_zip)"),
        OptionSpec::new("extension_zip", OptionType::StringList)
            .default_value("[]")
            .description("Packed .crx and .zip Chromium extension archives"),
        OptionSpec::new("crx_dir", OptionType::StringList)
            .default_value("[]")
            .description("Unpacked Manifest V3 extension folders (alias: extension_dir)"),
        OptionSpec::new("extension_dir", OptionType::StringList)
            .default_value("[]")
            .description("Unpacked Manifest V3 extension folders"),
        OptionSpec::new("wait_for_workers", OptionType::Bool)
            .default_value("false")
            .description("Wait in on_browser until extension service workers are running"),
        OptionSpec::new("worker_timeout_secs", OptionType::Integer)
            .default_value("10")
            .description("Timeout in seconds (1..=30) for wait_for_workers"),
        OptionSpec::new("require_manifest_v3", OptionType::Bool)
            .default_value("true")
            .description("Enforce manifest_version == 3 on every loaded extension"),
    ]);
    specs
}

pub(crate) fn declared() -> Metadata {
    let meta = Metadata::new(Category::Environment)
        .version(env!("CARGO_PKG_VERSION"))
        .summary(
            "Containerized persistent browser sessions and Chromium extension loading: \
             cookies, Web Storage, open tabs, identity, TTL expiry, geolocation, IP rotation, \
             SPA flows, and .crx/.zip/unpacked MV3 extensions",
        )
        .optional(Capability::LaunchArgs)
        .optional(Capability::LaunchPrefs)
        .optional(Capability::LaunchProxy)
        .optional(Capability::LaunchProfile)
        .optional(Capability::Contexts)
        .optional(Capability::CookiesRead)
        .optional(Capability::CookiesWrite)
        .optional(Capability::PageScript(HostScope::Everywhere))
        .optional(Capability::PageEvaluate)
        .optional(Capability::PageNavigate)
        .optional(Capability::Cdp("Emulation".into()))
        .optional(Capability::Cdp("Network".into()))
        .optional(Capability::Clock)
        .optional(Capability::NetIntercept)
        .optional(Capability::Task)
        .options(option_specs());
    #[cfg(feature = "crx")]
    let meta = meta
        .optional(Capability::LaunchExtensions)
        .optional(Capability::HostFsWrite(PathScope::Temp))
        .optional(Capability::HostFsRead(PathScope::Declared(Vec::new())));
    meta
}

#[derive(Clone, Copy)]
pub(crate) enum ReferrerInterception {
    Inactive,
    Active,
}

pub(crate) fn instance_metadata(
    config: &SessionConfig,
    store: Option<&session::Store>,
    referrers: ReferrerInterception,
) -> Metadata {
    let mut meta = Metadata::new(Category::Environment)
        .version(env!("CARGO_PKG_VERSION"))
        .summary(
            "Containerized persistent browser sessions and Chromium extension loading: \
             cookies, Web Storage, open tabs, identity, TTL expiry, geolocation, IP rotation, \
             SPA flows, and .crx/.zip/unpacked MV3 extensions",
        )
        .capability(Capability::PageNavigate)
        .capability(Capability::PageEvaluate)
        .capability(Capability::PageScript(HostScope::Everywhere))
        .capability(Capability::Clock)
        .options(option_specs());

    let fp = config.fingerprint.as_ref();
    let fp_screen = fp.and_then(|v| v.get("screen")).is_some();
    let fp_locale = fp.and_then(|v| v.get("locale")).is_some();
    let fp_timezone = fp.and_then(|v| v.get("timezone")).is_some();
    let fp_geo = fp.and_then(|v| v.get("geolocation")).is_some();
    let fp_ua = fp.and_then(|v| v.get("user_agent")).is_some();

    if config.user_data_dir.is_some() && config.browser != TargetBrowser::Safari {
        meta = meta.capability(Capability::LaunchProfile);
    }

    if config.browser.is_chromium() {
        meta = meta.capability(Capability::Task);
        if config.effective_locale().is_some()
            || config.effective_timezone().is_some()
            || config.effective_geolocation().is_some()
            || fp_locale
            || fp_timezone
            || fp_geo
            || fp_screen
        {
            meta = meta
                .capability(Capability::LaunchArgs)
                .capability(Capability::Cdp("Emulation".into()));
        }
        if config.user_agent.is_some() || fp_ua {
            meta = meta.capability(Capability::Cdp("Network".into()));
        }
        if !config.proxies.is_empty() {
            meta = meta
                .capability(Capability::LaunchProxy)
                .capability(Capability::Contexts);
        }
    } else if config.browser == TargetBrowser::Firefox {
        if config.effective_locale().is_some()
            || config.effective_geolocation().is_some()
            || config.user_agent.is_some()
            || fp_locale
            || fp_geo
            || fp_ua
        {
            meta = meta.capability(Capability::LaunchPrefs);
        }
        if !config.proxies.is_empty() {
            meta = meta.capability(Capability::LaunchProxy);
        }
    }
    if matches!(referrers, ReferrerInterception::Active) {
        meta = meta.capability(Capability::NetIntercept);
    }

    let mut read_paths: Vec<PathBuf> = Vec::new();
    if let Some(store) = store {
        meta = meta.capability(Capability::CookiesWrite);
        read_paths.push(store.file().to_path_buf());
        if config.saves() {
            meta = meta
                .capability(Capability::CookiesRead)
                .capability(Capability::HostFsWrite(PathScope::Declared(vec![
                    store.dir().to_path_buf(),
                ])));
        }
    }

    #[cfg(feature = "crx")]
    if let Some(ref crx) = config.crx
        && !crx.is_empty()
    {
        meta = meta.capability(Capability::LaunchExtensions);
        if crx.has_archives() {
            meta = meta.capability(Capability::HostFsWrite(PathScope::Temp));
        }
        read_paths.extend(crx.sources());
        if crx.wait_for_workers {
            meta = meta.budget(crate::crx::wait_budgets(
                crx.worker_timeout_secs_or_default(),
            ));
        }
    }

    if !read_paths.is_empty() {
        meta = meta.capability(Capability::HostFsRead(PathScope::Declared(read_paths)));
    }
    meta
}
