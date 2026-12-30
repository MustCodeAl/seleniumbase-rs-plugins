//! The shield plugin through its public API, with the recording fakes: no browser.

use seleniumbase_rs_plugin::{
    BrowserFamily, Capability, Category, Configurable, Descriptor, Engine, HostInfo, LaunchContext,
    LaunchSettings, NavOutcome, Plugin, PluginError, PluginSet, PluginSpec, ProfileView, Registry,
    RequestView, Requirements, ResourceKind, ResponseView, TestInfo, TestOutcome, TestVerdict,
    WebRtcPolicy, switch_policy,
};
use seleniumbase_rs_plugin_shield::{Level, Shield, ShieldConfig, Toggle, WebRtcMode, telemetry};
use seleniumbase_rs_plugin_testing::{Call, RecordingPage, block_on, drive_response};
use serde_json::{Value, json};

fn shield(options: &Value) -> Shield {
    Shield::configure(options).expect("valid options")
}

fn launched(options: &Value) -> LaunchSettings {
    let mut launch = LaunchSettings::default();
    block_on(shield(options).before_launch(&mut launch)).expect("before_launch");
    launch
}

fn context(family: BrowserFamily) -> LaunchContext {
    LaunchContext {
        engine: Engine::Cdp,
        family,
        headless: true,
        connecting: false,
    }
}

// ---- config ----

#[test]
fn defaults_match_the_design() {
    let config = ShieldConfig::default();
    assert_eq!(config.level, Level::Basic);
    assert_eq!(config.webrtc, WebRtcMode::RelayOnly);
    assert_eq!(config.block_third_party_cookies, Toggle::Enabled);
    assert_eq!(config.ephemeral_profile, Toggle::Enabled);
    assert_eq!(config.sweep_stale_profiles, Toggle::Disabled);
    // Off until the hooks it needs exist: a default must not promise what is not done.
    assert_eq!(config.clear_between_tests, Toggle::Disabled);
    assert!(
        config.extra_block_hosts.is_empty(),
        "default config should have no extra_block_hosts"
    );
    assert_eq!(config.safe_browsing, Toggle::Enabled);
}

#[test]
fn no_options_and_empty_options_are_the_defaults() {
    assert_eq!(shield(&Value::Null).config(), &ShieldConfig::default());
    assert_eq!(shield(&json!({})).config(), &ShieldConfig::default());
}

#[test]
fn options_are_read_with_kebab_case_names() {
    let shield = shield(&json!({
        "level": "strict",
        "webrtc": "relay-only",
        "block_third_party_cookies": false,
        "extra_block_hosts": ["Tracker.Example.com"],
    }));
    let config = shield.config();
    assert_eq!(config.level, Level::Strict);
    assert_eq!(config.webrtc, WebRtcMode::RelayOnly);
    assert_eq!(config.block_third_party_cookies, Toggle::Disabled);
    assert_eq!(config.extra_block_hosts, ["tracker.example.com"]);
}

#[test]
fn an_unknown_option_is_refused() {
    let error = Shield::configure(&json!({ "levle": "strict" }))
        .expect_err("Shield::configure should fail");
    assert!(error.is_config(), "{error:?}");
    assert!(error.to_string().contains("levle"), "{error}");
}

#[test]
fn a_wrong_value_is_refused() {
    for options in [
        json!({ "level": "paranoid" }),
        json!({ "webrtc": "yes" }),
        json!({ "safe_browsing": "off" }),
        json!("strict"),
    ] {
        let error = Shield::configure(&options).expect_err("Shield::configure should fail");
        assert!(error.is_config(), "{options}: {error:?}");
    }
}

#[test]
fn sweep_stale_profiles_and_clear_between_tests_are_accepted() {
    let cfg = shield(&json!({
        "sweep_stale_profiles": true,
        "clear_between_tests": true,
    }));
    assert_eq!(cfg.config().sweep_stale_profiles, Toggle::Enabled);
    assert_eq!(cfg.config().clear_between_tests, Toggle::Enabled);
    assert!(cfg.metadata().capabilities.covers(&Capability::TestHooks));
    assert!(
        cfg.metadata()
            .capabilities
            .covers(&Capability::StorageClear)
    );
    assert!(cfg.metadata().capabilities.covers(&Capability::NetObserve));
}

#[test]
fn bad_block_hosts_are_refused() {
    for host in [
        "",
        "  ",
        "a b.com",
        "https://a.com",
        "a.com/path",
        "a.com:8080",
        "*.a.com",
        "a,b.com",
        "-a.com",
        "a..com",
        "bücher.example",
    ] {
        let error = Shield::configure(&json!({ "extra_block_hosts": [host] }))
            .expect_err("Shield::configure should fail");
        assert!(error.is_config(), "{host:?}: {error:?}");
    }
}

// ---- metadata and the set ----

#[test]
fn metadata_is_declared_and_describe_matches() {
    let meta = Shield::describe();
    assert_eq!(meta.category, Some(Category::Privacy));
    assert!(meta.is_declared());
    assert_eq!(meta.version, env!("CARGO_PKG_VERSION"));
    assert!(!meta.summary.is_empty());
    assert_eq!(Shield::NAME, "shield");
    let default_shield = shield(&Value::Null);
    assert_eq!(default_shield.name(), Shield::NAME);
    assert_eq!(default_shield.metadata().summary, meta.summary);
    assert_eq!(default_shield.metadata().capabilities, meta.capabilities);
    for capability in [
        Capability::LaunchArgs,
        Capability::LaunchPrefs,
        Capability::LaunchNetwork,
    ] {
        assert!(meta.capabilities.covers(&capability), "{capability}");
    }
    assert!(meta.optional.covers(&Capability::Cdp("Network".into())));
    assert!(
        shield(&json!({ "extra_block_hosts": ["tracker.example.com"] }))
            .metadata()
            .capabilities
            .covers(&Capability::Cdp("Network".into()))
    );
}

#[test]
fn multi_browser_requirements_support_chromium_firefox_and_safari() {
    let default_shield = shield(&Value::Null);
    assert_eq!(default_shield.requirements(), Requirements::empty());
    let set = PluginSet::strict()
        .with(default_shield)
        .expect("register plugin in PluginSet");

    set.check(&context(BrowserFamily::Chromium))
        .expect("plugin compatibility check should succeed");
    set.check_with(
        &context(BrowserFamily::Chromium),
        &HostInfo::webdriver(BrowserFamily::Chromium),
    )
    .expect("plugin compatibility check should succeed");

    let ff_ctx = LaunchContext {
        engine: Engine::WebDriver,
        family: BrowserFamily::Firefox,
        headless: true,
        connecting: false,
    };
    set.check_with(&ff_ctx, &HostInfo::webdriver(BrowserFamily::Firefox))
        .expect("default Shield must pass strict Firefox WebDriver checks");

    let safari_ctx = LaunchContext {
        engine: Engine::WebDriver,
        family: BrowserFamily::Safari,
        headless: false,
        connecting: false,
    };
    set.check_with(&safari_ctx, &HostInfo::webdriver(BrowserFamily::Safari))
        .expect("default Shield must pass strict Safari WebDriver checks");

    let extra_hosts = PluginSet::strict()
        .with(shield(
            &json!({ "extra_block_hosts": ["tracker.example.com"] }),
        ))
        .expect("register plugin in PluginSet");
    let cdp_only_err = extra_hosts
        .check_with(&ff_ctx, &HostInfo::webdriver(BrowserFamily::Firefox))
        .expect_err("extra_block_hosts requires cdp:Network");
    assert!(
        matches!(cdp_only_err, PluginError::Unsupported { .. }),
        "{cdp_only_err:?}"
    );

    #[cfg(feature = "tor")]
    {
        let tor_shield = shield(&json!({ "tor": true }));
        assert!(
            tor_shield
                .requirements()
                .contains(Requirements::CHROMIUM_ONLY | Requirements::LAUNCH_ONLY)
        );
        let tor_set = PluginSet::strict()
            .with(tor_shield)
            .expect("register plugin in PluginSet");
        let error = tor_set
            .check(&context(BrowserFamily::Firefox))
            .expect_err("check should fail");
        assert!(
            matches!(error, PluginError::Requirement { .. }),
            "{error:?}"
        );
    }
}

#[test]
fn firefox_before_launch_applies_privacy_prefs() {
    let mut ff_launch = LaunchSettings::default();
    ff_launch.set_family(BrowserFamily::Firefox);
    block_on(shield(&Value::Null).before_launch(&mut ff_launch)).expect("firefox before_launch");

    assert!(ff_launch.args.is_empty(), "{:?}", ff_launch.args);
    assert!(
        ff_launch.disable_features.is_empty(),
        "Firefox launch should not emit Chromium disable_features"
    );
    assert!(
        ff_launch.host_resolver_rules.is_empty(),
        "Firefox launch should not emit Chromium host_resolver_rules"
    );
    assert_eq!(ff_launch.webrtc_policy, None);
    for (key, expected) in [
        ("network.prefetch-next", json!(false)),
        ("network.dns.disablePrefetch", json!(true)),
        ("network.predictor.enabled", json!(false)),
        ("browser.search.suggest.enabled", json!(false)),
        ("toolkit.telemetry.enabled", json!(false)),
        ("datareporting.healthreport.uploadEnabled", json!(false)),
        ("network.cookie.cookieBehavior", json!(1)),
        ("privacy.trackingprotection.enabled", json!(true)),
        (
            "privacy.trackingprotection.socialtracking.enabled",
            json!(true),
        ),
        ("media.peerconnection.ice.default_address_only", json!(true)),
        (
            "media.peerconnection.ice.proxy_only_if_behind_proxy",
            json!(true),
        ),
    ] {
        assert_eq!(ff_launch.prefs[key], expected, "pref `{key}`");
    }
    assert!(
        !ff_launch
            .prefs
            .contains_key("browser.safebrowsing.malware.enabled")
    );

    let mut ff_custom = LaunchSettings::default();
    ff_custom.set_family(BrowserFamily::Firefox);
    block_on(
        shield(&json!({
            "block_third_party_cookies": false,
            "safe_browsing": false,
            "webrtc": "off",
        }))
        .before_launch(&mut ff_custom),
    )
    .expect("firefox custom before_launch");
    for absent in [
        "network.cookie.cookieBehavior",
        "privacy.trackingprotection.enabled",
        "media.peerconnection.ice.default_address_only",
    ] {
        assert!(
            !ff_custom.prefs.contains_key(absent),
            "unexpected `{absent}`"
        );
    }
    for key in [
        "browser.safebrowsing.malware.enabled",
        "browser.safebrowsing.phishing.enabled",
        "browser.safebrowsing.downloads.enabled",
    ] {
        assert_eq!(ff_custom.prefs[key], json!(false), "pref `{key}`");
    }
}

#[test]
fn safari_and_webdriver_skip_chromium_and_cdp_hooks() {
    let mut safari_launch = LaunchSettings::default();
    safari_launch.set_family(BrowserFamily::Safari);
    let safari_shield = shield(&Value::Null);
    block_on(safari_shield.before_launch(&mut safari_launch)).expect("safari before_launch");
    assert!(
        safari_launch.args.is_empty(),
        "Safari launch should emit no Chromium args"
    );
    assert!(safari_launch.prefs.is_empty());
    assert_eq!(safari_launch.webrtc_policy, None);
    assert_eq!(safari_shield.packages().len(), 1);

    // Non-Chromium WebDriver tabs skip CDP-only Network.setBlockedURLs gracefully,
    // while Chromium WebDriver tabs still send it via chromedriver's CDP bridge.
    let safari_page = RecordingPage::on(Engine::WebDriver).with_family(BrowserFamily::Safari);
    let with_hosts = shield(&json!({ "extra_block_hosts": ["tracker.example.com"] }));
    block_on(with_hosts.on_page_created(&safari_page)).expect("safari skips cdp block");
    assert!(
        safari_page.calls().is_empty(),
        "Safari WebDriver page should receive no CDP calls"
    );

    let chrome_wd_page = RecordingPage::on(Engine::WebDriver).with_family(BrowserFamily::Chromium);
    block_on(with_hosts.on_page_created(&chrome_wd_page)).expect("chromium webdriver blocks");
    assert!(
        chrome_wd_page.calls().iter().any(
            |call| matches!(call, Call::Send(method, _) if method == "Network.setBlockedURLs")
        ),
        "Chromium WebDriver page should still receive Network.setBlockedURLs"
    );
}

#[test]
fn a_strict_set_accepts_every_level_and_webrtc_mode() {
    for level in ["basic", "strict"] {
        for webrtc in ["off", "policy", "relay-only"] {
            let options = json!({ "level": level, "webrtc": webrtc });
            let set = PluginSet::strict()
                .with(shield(&options))
                .expect("register plugin in PluginSet");
            set.check(&context(BrowserFamily::Chromium))
                .expect("plugin compatibility check should succeed");
            let mut launch = LaunchSettings::default();
            block_on(set.before_launch(&mut launch)).unwrap_or_else(|e| panic!("{options}: {e}"));
        }
    }
}

#[test]
fn the_registry_builds_it_by_name() {
    let registry = Registry::new().with(Descriptor::of::<Shield>());
    assert_eq!(registry.names(), ["shield"]);
    let set = registry
        .plugin_set(&[PluginSpec::new("shield").options(json!({ "level": "strict" }))])
        .expect("build plugin set");
    assert_eq!(set.names(), ["shield"]);
    let Err(error) = registry.build(&PluginSpec::new("shield").options(json!({ "nope": 1 })))
    else {
        panic!("an unknown option must fail");
    };
    assert!(error.is_config());
}

#[test]
fn a_pooled_browser_gets_its_own_instance() {
    let shield = shield(&Value::Null);
    let set = PluginSet::strict()
        .with(shield)
        .expect("register plugin in PluginSet");
    assert_eq!(set.for_launch().names(), ["shield"]);
}

// ---- before_launch ----

#[test]
fn every_switch_feature_and_host_is_allowed_by_the_switch_policy() {
    for switch in telemetry::SWITCHES {
        assert!(switch.starts_with("--"), "{switch}");
        assert_eq!(switch_policy::refusal(switch), None, "{switch}");
        let name =
            switch_policy::switch_name(switch).expect("switch_policy::switch_name should succeed");
        assert!(
            !switch_policy::REFUSED_SWITCHES.contains(&name.as_str()),
            "{switch}"
        );
    }
    for feature in telemetry::FEATURES {
        assert!(!switch_policy::feature_refused(feature), "{feature}");
    }
    assert!(
        !telemetry::SWITCHES.is_empty(),
        "telemetry switches list should be non-empty"
    );
    assert!(
        !telemetry::FEATURES.is_empty(),
        "telemetry features list should be non-empty"
    );
    assert!(
        !telemetry::BROWSER_HOSTS.is_empty(),
        "telemetry hosts list should be non-empty"
    );
}

#[test]
fn the_telemetry_lists_have_no_duplicates_and_hosts_are_bare_names() {
    for list in [
        telemetry::SWITCHES,
        telemetry::FEATURES,
        telemetry::BROWSER_HOSTS,
    ] {
        let mut sorted = list.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), list.len());
    }
    for host in telemetry::BROWSER_HOSTS {
        assert!(
            host.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-'),
            "{host}"
        );
    }
}

#[test]
fn basic_sets_switches_features_prefs_and_the_webrtc_policy_but_no_host_rules() {
    let launch = launched(&json!({ "level": "basic" }));
    for switch in telemetry::SWITCHES {
        assert!(launch.args.iter().any(|a| a == switch), "{switch}");
    }
    assert_eq!(launch.disable_features, telemetry::FEATURES);
    assert_eq!(
        launch.webrtc_policy,
        Some(WebRtcPolicy::DisableNonProxiedUdp)
    );
    assert!(
        launch.host_resolver_rules.is_empty(),
        "launch should have no host_resolver_rules"
    );
    assert_eq!(launch.prefs["net.network_prediction_options"], json!(2));
    assert_eq!(launch.prefs["search.suggest_enabled"], json!(false));
    assert_eq!(launch.prefs["alternate_error_pages.enabled"], json!(false));
    assert_eq!(
        launch.prefs["spellcheck.use_spelling_service"],
        json!(false)
    );
    for key in [
        "privacy_sandbox.m1.topics_enabled",
        "privacy_sandbox.m1.fledge_enabled",
        "privacy_sandbox.m1.ad_measurement_enabled",
    ] {
        assert_eq!(launch.prefs[key], json!(false), "{key}");
    }
    assert_eq!(launch.prefs["profile.cookie_controls_mode"], json!(1));
    // Basic leaves Safe Browsing unset because Chromium's own `--disable-background-networking`
    // interaction with it is unverified.
    assert!(!launch.prefs.contains_key("safebrowsing.enabled"));
    assert_eq!(launch.proxy, None);
    assert!(!launch.headless);
}

#[test]
fn strict_adds_one_resolver_rule_per_browser_host() {
    let launch = launched(&json!({ "level": "strict" }));
    let expected: Vec<String> = telemetry::BROWSER_HOSTS
        .iter()
        .map(|h| format!("MAP {h} ^NOTFOUND"))
        .collect();
    assert_eq!(launch.host_resolver_rules, expected);
    assert!(
        launch
            .host_resolver_rules
            .iter()
            .all(|r| !r.contains("safebrowsing"))
    );
    assert!(
        launch
            .args
            .iter()
            .all(|a| !a.starts_with("--host-resolver-rules")),
        "{:?}",
        launch.args
    );
}

#[test]
fn webrtc_modes() {
    let off = launched(&json!({ "webrtc": "off" }));
    assert_eq!(off.webrtc_policy, None);
    assert!(
        shield(&json!({ "webrtc": "off" })).packages().is_empty(),
        "webrtc=off should emit no packages"
    );

    let policy = launched(&json!({ "webrtc": "policy" }));
    assert_eq!(
        policy.webrtc_policy,
        Some(WebRtcPolicy::DisableNonProxiedUdp)
    );
    assert!(
        shield(&json!({ "webrtc": "policy" })).packages().is_empty(),
        "webrtc=policy should emit no packages"
    );

    let relay = launched(&json!({ "webrtc": "relay-only" }));
    assert_eq!(
        relay.webrtc_policy,
        Some(WebRtcPolicy::DisableNonProxiedUdp)
    );
    let packages = shield(&json!({ "webrtc": "relay-only" })).packages();
    assert_eq!(packages.len(), 1);
    let script = packages[0].init_script().expect("says where it loads");
    assert!(script.contains("iceTransportPolicy"), "{script}");
    assert!(script.contains("relay"), "{script}");
}

#[test]
fn cookies_and_safe_browsing_options() {
    let off = launched(&json!({ "block_third_party_cookies": false }));
    assert!(!off.prefs.contains_key("profile.cookie_controls_mode"));

    let no_safe = launched(&json!({ "safe_browsing": false }));
    assert_eq!(no_safe.prefs["safebrowsing.enabled"], json!(false));
}

#[test]
fn it_keeps_what_other_plugins_set() {
    let mut launch = LaunchSettings::default();
    launch.args.push("--lang=de".into());
    launch.args.push(telemetry::SWITCHES[0].into());
    launch.disable_features.push("Translate".into());
    launch
        .prefs
        .insert("intl.accept_languages".into(), json!("de"));
    block_on(shield(&Value::Null).before_launch(&mut launch))
        .expect("before_launch hook should succeed");
    assert!(launch.args.contains(&"--lang=de".to_owned()));
    assert_eq!(
        launch
            .args
            .iter()
            .filter(|a| *a == telemetry::SWITCHES[0])
            .count(),
        1
    );
    assert_eq!(launch.disable_features[0], "Translate");
    assert_eq!(launch.prefs["intl.accept_languages"], json!("de"));

    let once = launch.clone();
    block_on(shield(&Value::Null).before_launch(&mut launch))
        .expect("before_launch hook should succeed");
    assert_eq!(launch, once);
}

#[test]
fn a_persistent_profile_is_refused() {
    let mut launch = LaunchSettings::default();
    launch.set_profile(ProfileView::Persistent("/tmp/my-profile".into()));
    let error = block_on(shield(&Value::Null).before_launch(&mut launch))
        .expect_err("before launch should fail");
    assert!(error.to_string().contains("persistent profile"), "{error}");
    assert_eq!(launch.args, Vec::<String>::new());

    let set = PluginSet::strict()
        .with(shield(&Value::Null))
        .expect("register plugin in PluginSet");
    let error = block_on(set.before_launch(&mut launch)).expect_err("before launch should fail");
    assert!(matches!(error, PluginError::Hook { .. }), "{error:?}");
}

#[test]
fn a_persistent_profile_is_allowed_when_ephemeral_profile_is_off() {
    let mut launch = LaunchSettings::default();
    launch.set_profile(ProfileView::Persistent("/tmp/my-profile".into()));
    block_on(shield(&json!({ "ephemeral_profile": false })).before_launch(&mut launch))
        .expect("before_launch hook should succeed");
    assert!(
        !launch.args.is_empty(),
        "launch should emit Chromium arguments"
    );
}

// ---- tabs ----

#[test]
fn a_tab_blocks_the_extra_hosts_through_the_raw_protocol() {
    let page = RecordingPage::new();
    let shield = shield(&json!({ "extra_block_hosts": ["tracker.example.com"] }));
    block_on(shield.on_page_created(&page)).expect("on_page_created hook should succeed");
    assert_eq!(
        page.calls(),
        [
            Call::Send("Network.enable".into(), json!({})),
            Call::Send(
                "Network.setBlockedURLs".into(),
                json!({ "urls": [
                    "*://tracker.example.com/*",
                    "*://*.tracker.example.com/*",
                    "*://tracker.example.com:*/*",
                    "*://*.tracker.example.com:*/*",
                ] })
            ),
        ]
    );
}

/// `*` matches any run of characters, as in a `Network.setBlockedURLs` pattern.
fn wildcard_match(pattern: &str, text: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == text,
        Some((head, tail)) => text.strip_prefix(head).is_some_and(|rest| {
            (0..=rest.len())
                .filter(|i| rest.is_char_boundary(*i))
                .any(|i| wildcard_match(tail, &rest[i..]))
        }),
    }
}

#[test]
fn the_block_patterns_cover_ports_and_subdomains_but_not_look_alikes() {
    let page = RecordingPage::new();
    let shield = shield(&json!({ "extra_block_hosts": ["tracker.example.com"] }));
    block_on(shield.on_page_created(&page)).expect("on_page_created hook should succeed");
    let Some(Call::Send(_, params)) = page.calls().pop() else {
        panic!("no blocked-URL command");
    };
    let patterns: Vec<String> = params["urls"]
        .as_array()
        .expect("JSON value should be an array")
        .iter()
        .map(|p| {
            p.as_str()
                .expect("JSON value should be a string")
                .to_owned()
        })
        .collect();
    let blocked = |url: &str| patterns.iter().any(|p| wildcard_match(p, url));
    for url in [
        "https://tracker.example.com/x",
        "http://tracker.example.com/",
        "https://tracker.example.com:8443/x",
        "https://a.b.tracker.example.com/x",
        "https://cdn.tracker.example.com:8443/x?y=1",
        "wss://tracker.example.com:9000/socket",
    ] {
        assert!(blocked(url), "{url}");
    }
    for url in [
        "https://nottracker.example.com/x",
        "https://nottracker.example.com:8443/x",
        "https://example.com/tracker.example.com/",
    ] {
        assert!(!blocked(url), "{url}");
    }
}

#[test]
fn a_tab_without_extra_hosts_is_left_alone() {
    let page = RecordingPage::new();
    block_on(shield(&Value::Null).on_page_created(&page))
        .expect("on_page_created hook should succeed");
    assert_eq!(page.calls(), []);
}

#[test]
fn a_failing_protocol_command_stops_the_tab() {
    let page = RecordingPage::new().failing("Network.setBlockedURLs");
    let shield = shield(&json!({ "extra_block_hosts": ["a.example"] }));
    assert!(block_on(shield.on_page_created(&page)).is_err());
}

// ---- origin bookkeeping ----

#[test]
fn origins_are_remembered_without_paths_or_credentials() {
    let shield = shield(&Value::Null);
    for url in [
        "https://User:Secret@Example.com:8443/a/b?token=1#frag",
        "http://example.com/",
        "https://example.com",
        "https://example.com/other",
        "http://[::1]:3000/x",
        "data:text/html,hi",
        "about:blank",
        "file:///etc/passwd",
        "not a url",
        "https://",
    ] {
        shield.remember_origin(url);
    }
    assert_eq!(
        shield.take_origins(),
        [
            "http://[::1]:3000",
            "http://example.com",
            "https://example.com",
            "https://example.com:8443",
        ]
    );
    assert!(
        shield.take_origins().is_empty(),
        "origins should be empty after take_origins"
    );
}

#[test]
fn an_origin_has_one_spelling_whatever_the_default_port() {
    let shield = shield(&Value::Null);
    for url in [
        "https://example.com:443/",
        "https://example.com/",
        "HTTPS://EXAMPLE.COM:443",
        "http://example.com:80/x",
        "http://example.com/",
        "http://example.com:8080/",
        "https://example.com:/",
    ] {
        shield.remember_origin(url);
    }
    assert_eq!(
        shield.take_origins(),
        [
            "http://example.com",
            "http://example.com:8080",
            "https://example.com",
        ]
    );
}

#[test]
fn the_origin_list_is_bounded() {
    let shield = shield(&Value::Null);
    for i in 0..5_000 {
        shield.remember_origin(&format!("https://h{i}.example/"));
    }
    assert!(shield.dropped_origins() >= 5_000 - 1_024);
    assert!(shield.take_origins().len() <= 1_024);
    assert_eq!(shield.dropped_origins(), 0);
}

#[test]
fn clear_between_tests_tracks_origins_and_clears_storage_on_test_end() {
    let plugin = shield(&json!({ "clear_between_tests": true }));
    let set = PluginSet::strict()
        .with(plugin)
        .expect("register plugin in PluginSet");
    set.check(&context(BrowserFamily::Chromium))
        .expect("plugin compatibility check should succeed");

    let page = RecordingPage::new();
    let req = RequestView::new("https://a.example/page", "GET", ResourceKind::Document);
    let resp = ResponseView::new(&req, 200, "text/html");
    assert!(drive_response(&set, resp).is_empty());

    let nav = NavOutcome::new("https://b.example:8443/app").status(200);
    assert!(block_on(set.after_navigate(&page, &nav)).is_empty());

    let test = TestInfo::new("login_flow");
    assert!(block_on(set.on_test_start(&test)).is_empty());
    let (verdict, failures) = block_on(set.on_test_end(&test, &TestOutcome::Passed, Some(&page)));
    assert_eq!(verdict, TestVerdict::Keep);
    assert!(failures.is_empty(), "{failures:?}");

    assert_eq!(
        page.calls(),
        [
            Call::Send("Network.clearBrowserCookies".into(), json!({})),
            Call::Send(
                "Storage.clearDataForOrigin".into(),
                json!({ "origin": "https://a.example", "storageTypes": "all" }),
            ),
            Call::Send(
                "Storage.clearDataForOrigin".into(),
                json!({ "origin": "https://b.example:8443", "storageTypes": "all" }),
            ),
        ]
    );

    // Tracked origins were drained on the first teardown, so a second teardown only clears cookies.
    let page2 = RecordingPage::new();
    let (verdict2, failures2) =
        block_on(set.on_test_end(&test, &TestOutcome::Passed, Some(&page2)));
    assert_eq!(verdict2, TestVerdict::Keep);
    assert!(failures2.is_empty(), "{failures2:?}");
    assert_eq!(
        page2.calls(),
        [Call::Send("Network.clearBrowserCookies".into(), json!({}))]
    );
}

#[test]
fn clear_between_tests_falls_back_to_js_storage_clear_on_non_cdp_engine() {
    let plugin = shield(&json!({ "clear_between_tests": true }));
    let set = PluginSet::strict()
        .with(plugin)
        .expect("register shield plugin");
    let page = RecordingPage::on(Engine::WebDriver).with_family(BrowserFamily::Firefox);

    let test = TestInfo::new("embedded_test");
    let (verdict, failures) = block_on(set.on_test_end(&test, &TestOutcome::Passed, Some(&page)));
    assert_eq!(verdict, TestVerdict::Keep);
    assert!(failures.is_empty(), "{failures:?}");
    assert_eq!(page.calls().len(), 1);
    assert!(matches!(
        &page.calls()[0],
        Call::Evaluate(script) if script.contains("localStorage.clear()") && script.contains("sessionStorage.clear()")
    ));
}

#[test]
fn sweep_stale_profiles_before_launch_runs_with_strict_set() {
    let plugin = shield(&json!({ "sweep_stale_profiles": true }));
    let set = PluginSet::strict()
        .with(plugin)
        .expect("register plugin in PluginSet");
    set.check(&context(BrowserFamily::Chromium))
        .expect("plugin compatibility check should succeed");
    let mut launch = LaunchSettings::default();
    block_on(set.before_launch(&mut launch)).expect("before_launch hook should succeed");
}

#[cfg(feature = "tor")]
#[test]
fn tor_flat_cli_options_and_builder_methods_configure_shield() {
    use seleniumbase_rs_plugin_shield::{ControlAuth, Isolation};

    let from_cli = shield(&json!({
        "level": "strict",
        "tor_socks": "127.0.0.1:9150",
        "tor_control": "127.0.0.1:9151",
        "tor_control_cookie": "/run/tor/control.authcookie",
        "tor_isolation": "browser",
        "tor_require_bootstrapped": false,
    }));
    let tor = from_cli.config().tor.as_ref().expect("tor enabled");
    assert_eq!(tor.socks, "127.0.0.1:9150".parse().expect("parse value"));
    assert_eq!(
        tor.control,
        Some("127.0.0.1:9151".parse().expect("parse value"))
    );
    assert_eq!(
        tor.control_auth,
        Some(ControlAuth::cookie("/run/tor/control.authcookie"))
    );
    assert_eq!(tor.isolation, Isolation::Browser);
    assert!(!tor.require_bootstrapped);

    let from_builder = Shield::new(
        ShieldConfig::new()
            .level(Level::Strict)
            .tor_socks("127.0.0.1:9150".parse().expect("parse value"))
            .tor_control(
                "127.0.0.1:9151".parse().expect("parse value"),
                ControlAuth::cookie("/run/tor/control.authcookie"),
            )
            .tor_isolation(Isolation::Browser)
            .tor_require_bootstrapped(Toggle::Disabled),
    )
    .expect("valid builder config");
    assert_eq!(from_builder.config(), from_cli.config());

    let described = Shield::describe();
    for name in [
        "tor",
        "tor_socks",
        "tor_control",
        "tor_control_cookie",
        "tor_control_password_env",
        "tor_isolation",
        "tor_require_bootstrapped",
    ] {
        assert!(
            described.options.iter().any(|opt| opt.name == name),
            "missing option spec `{name}`"
        );
    }
}

#[cfg(feature = "tor")]
#[test]
fn tor_flat_option_conflicts_and_non_loopback_fail_closed() {
    let disabled_conflict = Shield::configure(&json!({
        "tor": false,
        "tor_socks": "127.0.0.1:9150",
    }))
    .expect_err("Shield::configure should fail");
    assert!(disabled_conflict.is_config(), "{disabled_conflict:?}");

    let dual_auth = Shield::configure(&json!({
        "tor_control": "127.0.0.1:9051",
        "tor_control_cookie": "/run/tor/cookie",
        "tor_control_password_env": "TOR_PW",
    }))
    .expect_err("Shield::configure should fail");
    assert!(dual_auth.is_config(), "{dual_auth:?}");

    let remote_socks = Shield::configure(&json!({
        "tor_socks": "192.168.1.5:9050",
    }))
    .expect_err("Shield::configure should fail");
    assert!(remote_socks.is_config(), "{remote_socks:?}");
    assert!(
        remote_socks.to_string().contains("loopback"),
        "{remote_socks}"
    );
}
