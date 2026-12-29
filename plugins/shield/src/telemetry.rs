//! What shield switches off in the browser itself.
//!
//! Every entry was checked against the Chromium source on 2026-10-17 (the
//! `main` branch at chromium.googlesource.com/chromium/src). Chrome renames and
//! removes switches, features and endpoints between releases: re-check this
//! file against each new Chrome stable, and drop an entry that is gone instead
//! of keeping it "just in case". Entries that could not be found in the source
//! were left out on purpose:
//!
//! - `--disable-breakpad`: no longer declared in `crash_switches.h`,
//!   `chrome_switches.h` or `content_switches.h` (Chrome uses Crashpad).
//! - the features `OptimizationGuideModelDownloading` and
//!   `AutofillServerCommunication`: not declared in
//!   `optimization_guide_features.cc` or `autofill_features.h`.
//!
//! None of the switches is on [`REFUSED_SWITCHES`], and none of the features on
//! [`REFUSED_FEATURES`] (a test checks both).
//!
//! [`REFUSED_SWITCHES`]: seleniumbase_rs_plugin::switch_policy::REFUSED_SWITCHES
//! [`REFUSED_FEATURES`]: seleniumbase_rs_plugin::switch_policy::REFUSED_FEATURES

/// Browser switches that stop the browser's background network use.
///
/// Source: `chrome/common/chrome_switches.h` for all but one;
/// `components/sync/base/command_line_switches.h` for `disable-sync`.
pub const SWITCHES: &[&str] = &[
    "--disable-background-networking",
    "--disable-component-update",
    "--disable-domain-reliability",
    "--disable-sync",
    "--no-pings",
    "--disable-default-apps",
];

/// Features turned off with `--disable-features`.
///
/// Sources, in `BASE_FEATURE` declarations (the feature name is the
/// identifier without the leading `k`):
/// `kOptimizationHints` in `components/optimization_guide/core/optimization_guide_features.cc`,
/// `kMediaRouter` in `chrome/browser/media/router/media_router_feature.cc`.
pub const FEATURES: &[&str] = &["OptimizationHints", "MediaRouter"];

/// Hosts the browser process itself reports to or fetches from. At the
/// [`Strict`](crate::Level::Strict) level the browser can no longer resolve
/// them.
///
/// The block is made in the network stack (`--host-resolver-rules`), so it
/// covers every request the browser makes to these hosts, **page requests
/// included**: a page that loads something from one of them fails too. Two of
/// the hosts are shared with things you may use:
///
/// - `clients2.google.com` also serves Chrome Web Store and extension update
///   downloads, besides the time service, so extensions are not updated or
///   installed from the store at `strict`.
/// - `clients4.google.com` is also a connectivity-check host, besides the sync
///   server, so a check that uses it reports no connection.
///
/// Sources (the URL constant, in the Chromium tree):
///
/// - `update.googleapis.com`: `kUpdaterJSONDefaultUrl`,
///   `components/component_updater/component_updater_url_constants.cc`
/// - `clientservices.googleapis.com`: `kDefaultServerUrl` (the variations
///   seed), `components/variations/variations_url_constants.cc`
/// - `optimizationguide-pa.googleapis.com`:
///   `kOptimizationGuideServiceGetModelsDefaultURL`,
///   `components/optimization_guide/core/optimization_guide_features.cc`
/// - `content-autofill.googleapis.com`: `kDefaultAutofillServerURL`,
///   `components/autofill/core/browser/crowdsourcing/autofill_crowdsourcing_manager.cc`
/// - `clients4.google.com`: `kSyncServerUrl`, `components/sync/base/sync_util.h`
/// - `clients2.google.com`: `kTimeServiceURL`,
///   `components/network_time/network_time_tracker.cc`
///
/// Safe Browsing's hosts are not here: shield leaves Safe Browsing on unless
/// `safe_browsing` is `false`.
pub const BROWSER_HOSTS: &[&str] = &[
    "update.googleapis.com",
    "clientservices.googleapis.com",
    "optimizationguide-pa.googleapis.com",
    "content-autofill.googleapis.com",
    "clients4.google.com",
    "clients2.google.com",
];

/// The `--host-resolver-rules` entry that makes `host` fail to resolve.
///
/// `^NOTFOUND` is the target `net/dns/mapped_host_resolver.h` documents: "then
/// all matched hostnames will fail to be resolved with
/// `ERR_NAME_NOT_RESOLVED`". (Many web pages spell it `~NOTFOUND`; the source on
/// `main` says `^`, so this plugin uses `^`.)
pub(crate) fn resolver_rule(host: &str) -> String {
    format!("MAP {host} ^NOTFOUND")
}

/// Applies Chromium telemetry switches, feature flags, privacy prefs, WebRTC policy,
/// and strict host-resolver rules to `launch`.
pub(crate) fn apply_chromium_launch(
    config: &crate::ShieldConfig,
    launch: &mut seleniumbase_rs_plugin::LaunchSettings,
) {
    extend_unique(&mut launch.args, SWITCHES.iter().map(|s| (*s).to_owned()));
    extend_unique(
        &mut launch.disable_features,
        FEATURES.iter().map(|s| (*s).to_owned()),
    );
    for (key, value) in chromium_prefs(config) {
        launch.prefs.insert(key.to_owned(), value);
    }
    if config.webrtc != crate::WebRtcMode::Off {
        launch.webrtc_policy = Some(seleniumbase_rs_plugin::WebRtcPolicy::DisableNonProxiedUdp);
    }
    if config.level == crate::Level::Strict {
        extend_unique(
            &mut launch.host_resolver_rules,
            BROWSER_HOSTS.iter().map(|host| resolver_rule(host)),
        );
    }
}

/// Applies native Firefox privacy preferences (telemetry, prefetch, cookie/tracking
/// protection, Safe Browsing, and WebRTC ICE restrictions) to `launch` without
/// touching Chromium-only switches.
pub(crate) fn apply_firefox_launch(
    config: &crate::ShieldConfig,
    launch: &mut seleniumbase_rs_plugin::LaunchSettings,
) {
    launch.firefox_pref("network.prefetch-next", false);
    launch.firefox_pref("network.dns.disablePrefetch", true);
    launch.firefox_pref("network.predictor.enabled", false);
    launch.firefox_pref("browser.search.suggest.enabled", false);
    launch.firefox_pref("toolkit.telemetry.enabled", false);
    launch.firefox_pref("datareporting.healthreport.uploadEnabled", false);
    if config.block_third_party_cookies.is_enabled() {
        launch.firefox_pref("network.cookie.cookieBehavior", 1);
        launch.firefox_pref("privacy.trackingprotection.enabled", true);
        launch.firefox_pref("privacy.trackingprotection.socialtracking.enabled", true);
    }
    if !config.safe_browsing.is_enabled() {
        launch.firefox_pref("browser.safebrowsing.malware.enabled", false);
        launch.firefox_pref("browser.safebrowsing.phishing.enabled", false);
        launch.firefox_pref("browser.safebrowsing.downloads.enabled", false);
    }
    if config.webrtc != crate::WebRtcMode::Off {
        launch.firefox_pref("media.peerconnection.ice.default_address_only", true);
        launch.firefox_pref("media.peerconnection.ice.proxy_only_if_behind_proxy", true);
    }
}

fn chromium_prefs(config: &crate::ShieldConfig) -> Vec<(&'static str, serde_json::Value)> {
    use serde_json::json;
    let mut prefs = vec![
        ("net.network_prediction_options", json!(2)),
        ("search.suggest_enabled", json!(false)),
        ("alternate_error_pages.enabled", json!(false)),
        ("spellcheck.use_spelling_service", json!(false)),
        ("privacy_sandbox.m1.topics_enabled", json!(false)),
        ("privacy_sandbox.m1.fledge_enabled", json!(false)),
        ("privacy_sandbox.m1.ad_measurement_enabled", json!(false)),
    ];
    if config.block_third_party_cookies.is_enabled() {
        prefs.push(("profile.cookie_controls_mode", json!(1)));
    }
    if !config.safe_browsing.is_enabled() {
        prefs.push(("safebrowsing.enabled", json!(false)));
    }
    prefs
}

fn extend_unique(list: &mut Vec<String>, new: impl IntoIterator<Item = String>) {
    for item in new {
        if !list.contains(&item) {
            list.push(item);
        }
    }
}
