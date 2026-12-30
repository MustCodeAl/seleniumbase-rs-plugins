//! Integration tests for containerized persistent `browser` sessions.

use std::path::Path;
use std::sync::Arc;

use seleniumbase_rs_plugin::{
    BrowserFamily, Capability, Configurable, ContextSettings, Engine, HostInfo, LaunchContext,
    LaunchSettings, NavOutcome, Plugin, PluginSet,
};
use seleniumbase_rs_plugin_browser::{BrowserSession, RotationMode, SessionConfig};
use seleniumbase_rs_plugin_testing::{Call, RecordingBrowser, RecordingPage, block_on};
use serde_json::json;

fn cdp_ctx() -> LaunchContext {
    LaunchContext {
        engine: Engine::Cdp,
        family: BrowserFamily::Chromium,
        headless: true,
        connecting: false,
    }
}

#[test]
fn one_line_container_and_country_constructors_build_strict_sets() {
    let container_plugin =
        BrowserSession::container("acct-1").expect("BrowserSession::container should succeed");
    let set = PluginSet::strict()
        .with(container_plugin)
        .expect("register plugin in PluginSet");
    set.check(&cdp_ctx())
        .expect("plugin compatibility check should succeed");
    assert_eq!(set.names(), ["browser"]);

    let country_plugin = BrowserSession::for_country("acct-de", "de")
        .expect("BrowserSession::for_country should succeed");
    assert_eq!(country_plugin.config().country.as_deref(), Some("DE"));
    assert_eq!(country_plugin.config().effective_locale(), Some("de-DE"));
    assert_eq!(
        country_plugin.config().effective_timezone(),
        Some("Europe/Berlin")
    );
    assert!(country_plugin.config().effective_geolocation().is_some());
}

#[test]
fn container_persists_and_restores_cookies_storage_tabs_and_identity() {
    let dir = tempfile::tempdir().expect("create temp directory");
    let cfg = SessionConfig::builder()
        .container("shop-user")
        .session_dir(dir.path())
        .save_on_close(true)
        .restore_tabs(true)
        .country("DE")
        .user_agent("Mozilla/5.0 TestAgent")
        .build()
        .expect("build instance");

    let plugin1 = BrowserSession::new(cfg.clone()).expect("construct instance");
    let mut launch1 = LaunchSettings::default();
    block_on(plugin1.before_launch(&mut launch1)).expect("before_launch hook should succeed");
    assert!(launch1.args.iter().any(|a| a == "--lang=de-DE"));

    let browser1 = RecordingBrowser::new().replying(
        "Storage.getCookies",
        json!({
            "cookies": [{
                "name": "sid",
                "value": "super-secret-cookie",
                "domain": "shop.example",
                "path": "/",
                "httpOnly": true,
                "secure": true,
                "sameSite": "Lax"
            }]
        }),
    );
    let page1 = RecordingPage::new()
        .at("https://shop.example/cart")
        .evaluating(
            "localStorage",
            json!({
                "origin": "https://shop.example",
                "local_storage": { "theme": "dark", "jwt": "secret-jwt" },
                "session_storage": { "cart_step": "2" }
            }),
        );

    block_on(plugin1.on_browser(&browser1)).expect("on_browser hook should succeed");
    block_on(plugin1.on_page_created(&page1)).expect("on_page_created hook should succeed");
    block_on(plugin1.after_navigate(
        &page1,
        &NavOutcome::new("https://shop.example/cart").status(200),
    ))
    .expect("after_navigate hook should succeed");
    block_on(plugin1.before_close(&browser1)).expect("before_close hook should succeed");

    let saved_file = dir.path().join("shop-user.json");
    assert!(saved_file.is_file());

    let plugin2 = BrowserSession::new(cfg).expect("construct instance");
    let mut launch2 = LaunchSettings::default();
    block_on(plugin2.before_launch(&mut launch2)).expect("before_launch hook should succeed");

    let browser2 = RecordingBrowser::new();
    block_on(plugin2.on_browser(&browser2)).expect("on_browser hook should succeed");
    let calls = browser2.calls();
    assert!(
        calls
            .iter()
            .any(|c| matches!(c, Call::Send(m, _) if m == "Storage.setCookies")),
        "expected Storage.setCookies restore, got {calls:?}"
    );

    let page2 = RecordingPage::new();
    block_on(plugin2.on_page_created(&page2)).expect("on_page_created hook should succeed");
    let page_calls = page2.calls();
    assert!(
        page_calls.iter().any(|c| matches!(
            c,
            Call::InitScript(s) if s.contains("localStorage.setItem") && s.contains("theme")
        )),
        "expected storage hydration init script, got {page_calls:?}"
    );
    assert!(
        page_calls
            .iter()
            .any(|c| matches!(c, Call::Send(m, _) if m == "Emulation.setLocaleOverride"))
    );
    assert!(
        page_calls
            .iter()
            .any(|c| matches!(c, Call::Send(m, _) if m == "Emulation.setTimezoneOverride"))
    );
    assert!(
        page_calls
            .iter()
            .any(|c| matches!(c, Call::Send(m, _) if m == "Emulation.setGeolocationOverride"))
    );
    assert!(
        page_calls
            .iter()
            .any(|c| matches!(c, Call::Send(m, _) if m == "Network.setUserAgentOverride"))
    );
}

#[test]
fn expired_container_ttl_does_not_restore_stale_state() {
    let dir = tempfile::tempdir().expect("create temp directory");
    let expired_json = json!({
        "version": 2,
        "saved_at_ms": 1_000,
        "expires_at_ms": 2_000,
        "cookies": [{
            "name": "old",
            "value": "stale",
            "domain": "example.com",
            "path": "/",
            "httpOnly": false,
            "secure": false
        }],
        "tabs": ["https://example.com/old"]
    });
    std::fs::write(
        dir.path().join("ephemeral.json"),
        serde_json::to_vec(&expired_json).expect("serialize JSON to bytes"),
    )
    .expect("serialize JSON to bytes");

    let cfg = SessionConfig::builder()
        .session("ephemeral")
        .session_dir(dir.path())
        .ttl_secs(60)
        .build()
        .expect("build instance");
    let plugin = BrowserSession::new(cfg).expect("construct instance");
    let browser = RecordingBrowser::new();
    block_on(plugin.on_browser(&browser)).expect("on_browser hook should succeed");
    assert!(
        !browser
            .calls()
            .iter()
            .any(|c| matches!(c, Call::Send(m, _) if m == "Storage.setCookies")),
        "expired container must not restore stale cookies"
    );
}

#[test]
fn legacy_v1_cookie_file_loads_cleanly() {
    let dir = tempfile::tempdir().expect("create temp directory");
    let legacy = json!({
        "version": 1,
        "saved_at_ms": 1_700_000_000_000u64,
        "cookies": [{
            "name": "legacy_auth",
            "value": "tok",
            "domain": "legacy.example",
            "path": "/",
            "httpOnly": true,
            "secure": true
        }]
    });
    std::fs::write(
        dir.path().join("legacy.json"),
        serde_json::to_vec(&legacy).expect("serialize JSON to bytes"),
    )
    .expect("serialize JSON to bytes");

    let cfg = SessionConfig::builder()
        .session("legacy")
        .session_dir(dir.path())
        .build()
        .expect("build instance");
    let plugin = BrowserSession::new(cfg).expect("construct instance");
    let browser = RecordingBrowser::new();
    block_on(plugin.on_browser(&browser)).expect("on_browser hook should succeed");
    assert!(
        browser
            .calls()
            .iter()
            .any(|c| matches!(c, Call::Send(m, _) if m == "Storage.setCookies"))
    );
}

#[test]
fn proxy_rotation_rotates_and_redacts_credentials() {
    let cfg = SessionConfig::builder()
        .proxies([
            "http://alice:hunter2@p1.example:8080",
            "http://bob:secret9@p2.example:8080",
        ])
        .rotation(RotationMode::RoundRobin)
        .build()
        .expect("build instance");

    let debug_text = format!("{cfg:?}");
    assert!(
        !debug_text.contains("hunter2"),
        "password leaked in Debug: {debug_text}"
    );
    assert!(
        !debug_text.contains("secret9"),
        "password leaked in Debug: {debug_text}"
    );
    assert!(debug_text.contains("***@p1.example:8080"));

    let plugin = BrowserSession::new(cfg).expect("construct instance");
    let mut launch = LaunchSettings::default();
    block_on(plugin.before_launch(&mut launch)).expect("before_launch hook should succeed");
    assert_eq!(
        launch.proxy.as_deref(),
        Some("http://alice:hunter2@p1.example:8080")
    );

    let mut ctx1 = ContextSettings::new();
    block_on(plugin.before_context(&mut ctx1)).expect("before_context hook should succeed");
    assert_eq!(
        ctx1.proxy.as_deref(),
        Some("http://bob:secret9@p2.example:8080")
    );

    let mut ctx2 = ContextSettings::new();
    block_on(plugin.before_context(&mut ctx2)).expect("before_context hook should succeed");
    assert_eq!(
        ctx2.proxy.as_deref(),
        Some("http://alice:hunter2@p1.example:8080")
    );
}

#[test]
fn configure_accepts_null_and_rejects_bad_options() {
    let default_plugin =
        BrowserSession::configure(&serde_json::Value::Null).expect("configure plugin");
    assert_eq!(default_plugin.name(), "browser");

    for bad in [
        json!({ "country": "GERMANY" }),
        json!({ "geolocation": [95.0, 0.0] }),
        json!({ "proxies": ["ftp://bad.example:21"] }),
        json!({ "ttl_secs": 0, "session": "a" }),
        json!({ "save_on_close": true }),
        json!({ "unknown_key": 1 }),
    ] {
        assert!(
            BrowserSession::configure(&bad).is_err(),
            "expected error for {bad}"
        );
    }
}

#[test]
fn checks_cleanly_against_cdp_host_info() {
    let plugin = Arc::new(
        BrowserSession::for_country("acct-us", "US")
            .expect("BrowserSession::for_country should succeed"),
    );
    let set = PluginSet::strict()
        .with_shared(plugin)
        .expect("register shared plugin in PluginSet");
    set.check_with(&cdp_ctx(), &HostInfo::cdp())
        .expect("plugin compatibility check should succeed");
}

fn encrypted_profile_config(dir: &Path, user_data: &Path, key: [u8; 32]) -> SessionConfig {
    use seleniumbase_rs_plugin_browser::ProfileReferrerRule;

    let fingerprint = json!({
        "seed": 77,
        "user_agent": "Mozilla/5.0 (Macintosh) Chrome/135.0.0.0",
        "locale": "fr-FR",
        "timezone": "Europe/Paris",
        "screen": { "width": 1440, "height": 900, "pixel_ratio": 2.0 }
    });
    SessionConfig::builder()
        .session("enc-acct")
        .session_dir(dir)
        .user_data_dir(user_data)
        .fingerprint(fingerprint)
        .encryption_key(key)
        .referrer_policy("strict-origin-when-cross-origin")
        .referrer_rule(ProfileReferrerRule::new(
            "https://shop.example/*",
            Some("https://shop.example/".to_owned()),
        ))
        .save_on_close(true)
        .build()
        .expect("build encrypted profile config")
}

fn save_encrypted_profile_fixture(dir: &Path, user_data: &Path, key: [u8; 32]) {
    let browser = RecordingBrowser::new().replying(
        "Storage.getCookies",
        json!({
            "cookies": [{
                "name": "auth",
                "value": "secret-session",
                "domain": "shop.example",
                "path": "/",
                "httpOnly": true,
                "secure": true
            }]
        }),
    );
    let saver = BrowserSession::new(encrypted_profile_config(dir, user_data, key))
        .expect("create encrypted profile saver");
    let summary = block_on(saver.save_profile(&browser)).expect("save encrypted profile");
    assert_eq!(
        summary.cookies, 1,
        "expected one saved cookie in encrypted profile fixture"
    );
}

#[test]
fn encrypted_profile_redacts_debug_applies_referrers_and_encrypts_at_rest() {
    use seleniumbase_rs_plugin::{RequestView, ResourceKind};

    let dir = tempfile::tempdir().expect("create tempdir");
    let user_data = dir.path().join("chrome-profile");
    let key = [0x42_u8; 32];
    let cfg = encrypted_profile_config(dir.path(), &user_data, key);

    // Ensure Debug output never reveals the raw key.
    assert!(
        !format!("{cfg:?}").contains("66, 66"),
        "SessionConfig Debug output must redact encryption key"
    );

    let plugin = BrowserSession::new(cfg).expect("create browser session");
    let set = PluginSet::strict()
        .with(plugin)
        .expect("register browser session");
    let req = RequestView::new("https://shop.example/pay", "GET", ResourceKind::Document);
    let headers = set.extra_headers(&req);
    assert_eq!(
        headers.get("Referer").map(String::as_str),
        Some("https://shop.example/")
    );
    assert_eq!(
        headers.get("Referrer-Policy").map(String::as_str),
        Some("strict-origin-when-cross-origin")
    );

    save_encrypted_profile_fixture(dir.path(), &user_data, key);
    let disk = std::fs::read(dir.path().join("enc-acct.json")).expect("read encrypted profile");
    assert!(
        disk.starts_with(b"SBRSBRW1"),
        "encrypted profile file must start with magic header"
    );
    assert!(
        !disk.windows(14).any(|w| w == b"secret-session"),
        "encrypted profile file must not contain plaintext cookie value"
    );
}

#[test]
fn encrypted_profile_restores_with_key_rejects_missing_key_and_deletes() {
    use seleniumbase_rs_plugin::{RequestView, ResourceKind};

    let dir = tempfile::tempdir().expect("create tempdir");
    let user_data = dir.path().join("chrome-profile");
    let key = [0x42_u8; 32];
    save_encrypted_profile_fixture(dir.path(), &user_data, key);

    let no_key = BrowserSession::new(
        SessionConfig::builder()
            .session("enc-acct")
            .session_dir(dir.path())
            .build()
            .expect("build keyless config"),
    )
    .expect("create keyless session");
    assert!(
        block_on(no_key.load_profile(&RecordingBrowser::new())).is_err(),
        "loading encrypted profile without key must fail"
    );

    let req = RequestView::new("https://shop.example/pay", "GET", ResourceKind::Document);
    let loader = BrowserSession::new(
        SessionConfig::builder()
            .session("enc-acct")
            .session_dir(dir.path())
            .encryption_key(key)
            .build()
            .expect("build loader config"),
    )
    .expect("create loader session");
    let loader_set = PluginSet::strict()
        .with(loader)
        .expect("register loader session");
    assert_eq!(
        loader_set
            .extra_headers(&req)
            .get("Referer")
            .map(String::as_str),
        Some("https://shop.example/")
    );

    let page = RecordingPage::new();
    let restored = BrowserSession::new(
        SessionConfig::builder()
            .session("enc-acct")
            .session_dir(dir.path())
            .encryption_key(key)
            .build()
            .expect("build restore config"),
    )
    .expect("create restored session");
    let restore_browser = RecordingBrowser::new();
    assert!(
        block_on(restored.load_profile(&restore_browser)).expect("load encrypted profile"),
        "encrypted profile should load with matching key"
    );
    block_on(restored.on_page_created(&page)).expect("dispatch on_page_created");
    assert!(
        page.calls().iter().any(|c| matches!(
            c,
            Call::Send(m, v) if m == "Emulation.setDeviceMetricsOverride" && v["width"] == 1440
        )),
        "restored fingerprint screen width should apply on page creation"
    );
    assert!(
        BrowserSession::list_profiles(Some(dir.path()))
            .expect("list profiles before delete")
            .contains(&"enc-acct".to_owned()),
        "saved profile should appear in list_profiles"
    );
    assert!(
        restored.delete_profile().expect("delete saved profile"),
        "delete_profile should remove saved profile"
    );
    assert!(
        !BrowserSession::list_profiles(Some(dir.path()))
            .expect("list profiles after delete")
            .contains(&"enc-acct".to_owned()),
        "deleted profile should no longer appear in list_profiles"
    );
}

#[test]
fn profile_set_provisions_distinct_anti_collision_buckets_and_proxies() {
    use seleniumbase_rs_plugin_browser::ProfileSet;
    use std::collections::BTreeSet;

    let dir = tempfile::tempdir().expect("create temp directory");
    let set = ProfileSet::provision("drop", 8, 9001)
        .expect("ProfileSet::provision should succeed")
        .with_proxies([
            "http://u1:pass1@p1.example:8080",
            "http://u2:pass2@p2.example:8080",
        ])
        .expect("with proxies should succeed")
        .with_user_data_dirs(dir.path())
        .expect("with user data dirs should succeed")
        .with_session_dir(dir.path())
        .expect("with session dir should succeed")
        .with_encryption_key([0x55_u8; 32]);

    assert_eq!(set.entries().len(), 8);
    let mut seen_buckets = BTreeSet::new();
    for entry in set.entries() {
        assert!(
            seen_buckets.insert(entry.buckets.clone()),
            "collision in bucket signature: {:?}",
            entry.buckets
        );
        assert!(entry.config.user_data_dir.is_some());
    }
    assert_eq!(
        set.entries()[0].config.proxies,
        vec!["http://u1:pass1@p1.example:8080"]
    );
    assert_eq!(
        set.entries()[1].config.proxies,
        vec!["http://u2:pass2@p2.example:8080"]
    );
    let saved_paths = set.save_all().expect("save all should succeed");
    assert_eq!(saved_paths.len(), 8);
    let plugins = set.into_plugins().expect("into plugins should succeed");
    assert_eq!(plugins.len(), 8);
}

fn firefox_test_config(dir: &Path) -> SessionConfig {
    use seleniumbase_rs_plugin_browser::TargetBrowser;

    SessionConfig::builder()
        .session("ff-acct")
        .session_dir(dir)
        .browser(TargetBrowser::Firefox)
        .country("DE")
        .user_agent(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:157.0) Gecko/20100101 Firefox/157.0",
        )
        .proxy("http://eu.proxy.example:8080")
        .build()
        .expect("build Firefox session config")
}

#[test]
fn firefox_browser_session_passes_strict_webdriver_checks_and_uses_firefox_prefs() {
    let dir = tempfile::tempdir().expect("create tempdir");
    let cfg = firefox_test_config(dir.path());

    let plugin = BrowserSession::new(cfg.clone()).expect("create Firefox session");
    let ff_ctx = LaunchContext {
        engine: Engine::WebDriver,
        family: BrowserFamily::Firefox,
        headless: true,
        connecting: false,
    };
    let set = PluginSet::strict()
        .with(plugin)
        .expect("register Firefox session");
    set.check_with(&ff_ctx, &HostInfo::webdriver(BrowserFamily::Firefox))
        .expect("Firefox BrowserSession must pass strict WebDriver host checks");

    let plugin = BrowserSession::new(cfg).expect("create Firefox session for launch");
    let mut launch = LaunchSettings::default();
    block_on(plugin.before_launch(&mut launch)).expect("run Firefox before_launch");
    assert!(
        !launch.args.iter().any(|a| a.starts_with("--lang=")),
        "Firefox launch must not receive Chromium --lang switch: {:?}",
        launch.args
    );
    assert_eq!(
        launch.prefs.get("intl.accept_languages"),
        Some(&json!("de-DE"))
    );
    assert_eq!(
        launch.prefs.get("intl.locale.requested"),
        Some(&json!("de-DE"))
    );
    assert_eq!(launch.prefs.get("geo.enabled"), Some(&json!(true)));
    let geo_url = launch
        .prefs
        .get("geo.provider.network.url")
        .and_then(serde_json::Value::as_str)
        .expect("Firefox geolocation provider pref");
    assert!(
        geo_url.starts_with("data:application/json,") && geo_url.contains("\"lat\":"),
        "unexpected Firefox geolocation URL: {geo_url}"
    );
    assert_eq!(
        launch.prefs.get("general.useragent.override"),
        Some(&json!(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:157.0) Gecko/20100101 Firefox/157.0"
        ))
    );
    assert_eq!(
        launch.proxy.as_deref(),
        Some("http://eu.proxy.example:8080")
    );
}

#[test]
fn firefox_browser_session_persists_and_restores_web_storage_via_init_script() {
    use seleniumbase_rs_plugin_browser::TargetBrowser;

    let dir = tempfile::tempdir().expect("create tempdir");
    let plugin = BrowserSession::new(firefox_test_config(dir.path()))
        .expect("create Firefox session for storage test");
    let ff_browser = RecordingBrowser::of(Engine::WebDriver, BrowserFamily::Firefox);
    let ff_page = RecordingPage::on(Engine::WebDriver)
        .at("https://shop.example/ff")
        .evaluating(
            "localStorage",
            json!({
                "origin": "https://shop.example",
                "local_storage": { "lang": "de" },
                "session_storage": {}
            }),
        );
    block_on(plugin.on_browser(&ff_browser)).expect("run Firefox on_browser");
    block_on(plugin.on_page_created(&ff_page)).expect("run Firefox on_page_created");
    assert!(
        ff_page.calls().iter().any(|c| matches!(
            c,
            Call::InitScript(s) if s.contains("de-DE") && s.contains("Firefox/157.0")
        )),
        "Firefox WebDriver page should receive identity preload script: {:?}",
        ff_page.calls()
    );
    block_on(plugin.after_navigate(
        &ff_page,
        &NavOutcome::new("https://shop.example/ff").status(200),
    ))
    .expect("run Firefox after_navigate");
    let saved = block_on(plugin.save_profile(&ff_browser)).expect("save Firefox profile");
    assert_eq!(saved.cookies, 0);
    assert_eq!(saved.storage_origins, 1);
    assert_eq!(saved.tabs, 1);

    let _ = BrowserSession::for_firefox("ff-acct").expect("create for_firefox helper");
    let reloaded = BrowserSession::new(
        SessionConfig::builder()
            .session("ff-acct")
            .session_dir(dir.path())
            .browser(TargetBrowser::Firefox)
            .build()
            .expect("build reloaded Firefox config"),
    )
    .expect("create reloaded Firefox session");
    assert!(
        block_on(reloaded.load_profile(&ff_browser)).expect("load Firefox profile"),
        "Firefox profile should reload from disk"
    );
    let ff_page2 = RecordingPage::on(Engine::WebDriver);
    block_on(reloaded.on_page_created(&ff_page2)).expect("run restored on_page_created");
    assert!(
        ff_page2.calls().iter().any(|c| matches!(
            c,
            Call::InitScript(s) if s.contains("localStorage.setItem") && s.contains("lang")
        )),
        "Firefox page should restore saved Web Storage via init script"
    );
}

#[test]
fn safari_and_chromium_fork_aliases_configure_cleanly() {
    use seleniumbase_rs_plugin_browser::TargetBrowser;

    let safari = BrowserSession::for_safari("safari-acct")
        .expect("BrowserSession::for_safari should succeed");
    let safari_ctx = LaunchContext {
        engine: Engine::WebDriver,
        family: BrowserFamily::Safari,
        headless: false,
        connecting: false,
    };
    let set = PluginSet::strict()
        .with(safari)
        .expect("register plugin in PluginSet");
    set.check_with(&safari_ctx, &HostInfo::webdriver(BrowserFamily::Safari))
        .expect("Safari BrowserSession must pass strict WebDriver host checks");

    let safari_geo = BrowserSession::new(
        SessionConfig::builder()
            .browser(TargetBrowser::Safari)
            .country("US")
            .proxy("http://proxy.example:8080")
            .build()
            .expect("build instance"),
    )
    .expect("construct instance");
    let mut launch = LaunchSettings::default();
    block_on(safari_geo.before_launch(&mut launch)).expect("before_launch hook should succeed");
    assert!(
        launch.args.is_empty(),
        "Safari launch should add no Chromium args"
    );
    assert!(
        launch.prefs.is_empty(),
        "Safari launch should add no Firefox prefs"
    );
    assert!(launch.proxy.is_none());

    for alias in ["chrome", "chromium", "edge", "brave", "opera", "vivaldi"] {
        let configured =
            BrowserSession::configure(&json!({ "browser": alias })).expect("configure plugin");
        assert_eq!(configured.config().browser, TargetBrowser::Chromium);
    }
    assert_eq!(
        BrowserSession::configure(&json!({ "browser": "firefox" }))
            .expect("configure plugin")
            .config()
            .browser,
        TargetBrowser::Firefox
    );
    assert_eq!(
        BrowserSession::configure(&json!({ "browser": "safari" }))
            .expect("configure plugin")
            .config()
            .browser,
        TargetBrowser::Safari
    );
}

#[test]
fn user_data_dir_fingerprint_screen_and_option_specs_are_wired() {
    let dir = tempfile::tempdir().expect("tempdir");
    let profile_dir = dir.path().join("custom-profile");
    let cfg = SessionConfig::builder()
        .user_data_dir(&profile_dir)
        .fingerprint(json!({ "screen": { "width": 1280, "height": 720 } }))
        .build()
        .expect("valid browser config");

    let plugin = BrowserSession::new(cfg).expect("build BrowserSession");
    let meta = plugin.metadata();
    assert!(
        meta.capabilities.covers(&Capability::LaunchProfile),
        "user_data_dir must declare LaunchProfile"
    );
    assert!(
        meta.capabilities
            .covers(&Capability::Cdp("Emulation".into())),
        "fingerprint.screen must declare cdp:Emulation"
    );

    let set = PluginSet::strict()
        .with(plugin)
        .expect("strict browser set");
    let mut launch = LaunchSettings::default();
    block_on(set.before_launch(&mut launch)).expect("strict before_launch applies user_data_dir");
    assert_eq!(launch.user_data_dir(), Some(profile_dir.as_path()));

    let described = BrowserSession::describe();
    let names: Vec<&str> = described
        .options
        .iter()
        .map(|opt| opt.name.as_ref())
        .collect();
    for expected in [
        "user_data_dir",
        "fingerprint",
        "referrer_policy",
        "referrer_rules",
    ] {
        assert!(
            names.contains(&expected),
            "missing option_spec `{expected}` in {names:?}"
        );
    }
}
