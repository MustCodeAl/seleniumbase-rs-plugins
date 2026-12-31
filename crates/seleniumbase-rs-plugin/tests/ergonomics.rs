//! Integration tests for Wave 1 authoring ergonomics: `QuickPlugin`, `Capability` helpers,
//! `CapabilitySet` parsing/conversions, `LaunchContext` builders, and `PluginSetBuilder` chaining.

use std::borrow::Cow;
use std::collections::BTreeMap;

use seleniumbase_rs_plugin::prelude::{
    BrowserFamily, Capability, CapabilitySet, Engine, LaunchContext, LaunchSettings, NetRule,
    PluginError, PluginSet, QuickPlugin, RequestDecision, RequestFilter, RequestView, ResourceKind,
};
use seleniumbase_rs_plugin::{HostScope, ParseCapabilityError, RawKind};
use seleniumbase_rs_plugin_testing::{Call, RecordingPage, block_on, drive_request};

#[test]
fn quick_plugin_runs_under_strict_set_with_launch_args_init_scripts_and_rules() {
    let custom_header_rule = NetRule::set_headers(
        RequestFilter::any().url("https://api.example/*"),
        [("X-Trace-Id", "ergonomics-1")],
    );
    let plugin = QuickPlugin::new("quick-rules")
        .summary("Applies launch switches, init script, URL block, and request headers")
        .launch_arg("--lang=en-US")
        .init_script("window.__quickLoaded = true;")
        .block_url("https://tracker.example/*")
        .rule(custom_header_rule);

    let set = PluginSet::strict()
        .with(plugin)
        .expect("strict set should accept QuickPlugin with auto-derived metadata");
    set.check(&LaunchContext::cdp())
        .expect("QuickPlugin should pass strict compatibility and grant checks");

    let mut launch = LaunchSettings::default();
    block_on(set.before_launch(&mut launch)).expect("before_launch should succeed");
    assert_eq!(
        launch.args,
        ["--lang=en-US"],
        "QuickPlugin should append its declared launch switch"
    );

    let page = RecordingPage::new();
    block_on(set.on_page_created(&page)).expect("on_page_created should succeed");
    assert_eq!(
        page.calls(),
        [Call::InitScript("window.__quickLoaded = true;".into())],
        "QuickPlugin should register its init script on new pages"
    );

    let blocked_req = RequestView::new(
        "https://tracker.example/pixel.js",
        "GET",
        ResourceKind::Script,
    );
    assert!(
        matches!(
            drive_request(&set, blocked_req),
            RequestDecision::Block(ref reason) if reason.contains("quick-rules")
        ),
        "QuickPlugin block_url rule should block matching tracker requests"
    );

    let allowed_req = RequestView::new("https://api.example/v1/items", "GET", ResourceKind::Fetch);
    assert_eq!(
        drive_request(&set, allowed_req.clone()),
        RequestDecision::Continue,
        "non-blocked URLs should continue through on_request"
    );
    assert_eq!(
        set.extra_headers(&allowed_req),
        BTreeMap::from([(String::from("X-Trace-Id"), String::from("ergonomics-1"))]),
        "custom SetHeaders rule should attach headers to matching requests"
    );

    let audit = set.audit();
    let declared: Vec<Capability> = audit.iter().map(|row| row.capability.clone()).collect();
    assert!(
        declared.contains(&Capability::LaunchArgs)
            && declared.contains(&Capability::PageScript(HostScope::Everywhere))
            && declared.contains(&Capability::NetIntercept),
        "QuickPlugin audit should expose all auto-derived capabilities: {declared:?}"
    );
    assert!(
        audit.iter().all(|row| row.granted),
        "all auto-derived non-critical capabilities should be granted: {audit:?}"
    );
}

#[test]
fn quick_plugin_still_rejects_refused_switches() {
    let forbidden = QuickPlugin::new("bad-switch").launch_arg("--no-sandbox");
    let set = PluginSet::strict()
        .with(forbidden)
        .expect("registration itself succeeds before launch verification");

    let err = block_on(set.before_launch(&mut LaunchSettings::default()))
        .expect_err("REFUSED_SWITCHES must still reject forbidden switches from QuickPlugin");
    assert!(
        matches!(
            err,
            PluginError::Capability {
                ref plugin,
                ref capability,
                ..
            } if plugin == "bad-switch" && capability == "launch.args"
        ),
        "expected launch.args refusal for --no-sandbox, got {err:?}"
    );
}

#[test]
fn capability_cdp_and_bidi_constructors() {
    assert_eq!(
        Capability::cdp("Network"),
        Capability::Cdp(Cow::Borrowed("Network")),
        "Capability::cdp should construct the matching CDP domain variant"
    );
    assert_eq!(
        Capability::bidi("browsingContext"),
        Ok(Capability::Bidi("browsingContext")),
        "Capability::bidi should recognize known W3C BiDi modules"
    );
    assert_eq!(
        Capability::bidi("notAModule"),
        Err(ParseCapabilityError(String::from("bidi:notAModule"))),
        "Capability::bidi should reject unknown module names"
    );
}

#[test]
fn capability_set_parse_all_and_from_array() {
    let parsed = CapabilitySet::parse_all(["launch.args", "net.intercept"])
        .expect("valid capability strings should parse into a CapabilitySet");
    assert!(
        parsed.covers(&Capability::LaunchArgs),
        "parsed set should cover launch.args"
    );
    assert!(
        parsed.covers(&Capability::NetIntercept),
        "parsed set should cover net.intercept"
    );

    let err = CapabilitySet::parse_all(["launch.args", "not.a.real.capability"])
        .expect_err("unknown capability string must fail parse_all");
    assert_eq!(
        err,
        ParseCapabilityError(String::from("not.a.real.capability")),
        "parse_all should report the offending capability token"
    );

    let from_array = CapabilitySet::from([Capability::LaunchArgs]);
    assert!(
        from_array.covers(&Capability::LaunchArgs),
        "CapabilitySet::from([..]) should contain array elements"
    );
    assert!(
        !from_array.covers(&Capability::NetIntercept),
        "CapabilitySet::from([..]) should only contain provided elements"
    );
}

#[test]
fn launch_context_constructors_and_modifiers() {
    let cdp = LaunchContext::cdp();
    assert_eq!(
        cdp,
        LaunchContext {
            engine: Engine::Cdp,
            family: BrowserFamily::Chromium,
            headless: true,
            connecting: false,
        },
        "LaunchContext::cdp should default to headless Chromium launch"
    );

    let firefox = LaunchContext::webdriver(BrowserFamily::Firefox)
        .headless(false)
        .connecting(true);
    assert_eq!(
        firefox,
        LaunchContext {
            engine: Engine::WebDriver,
            family: BrowserFamily::Firefox,
            headless: false,
            connecting: true,
        },
        "LaunchContext::webdriver chain should configure family, headless, and connecting"
    );
}

#[test]
fn plugin_set_builder_chains_with_and_flexible_grants() {
    let alpha = QuickPlugin::new("alpha").launch_arg("--lang=en-US");
    let beta = QuickPlugin::new("beta").block_url("https://ads.example/*");
    let gamma = QuickPlugin::new("gamma").launch_arg("--no-sandbox");
    let delta = QuickPlugin::new("delta").init_script("window.__delta = 1;");

    let set = PluginSet::builder()
        .with(alpha)
        .with(beta)
        .trusted(gamma, [Capability::Raw(RawKind::Switches)])
        .grants(
            delta,
            CapabilitySet::from([Capability::PageScript(HostScope::Everywhere)]),
        )
        .build()
        .expect("PluginSet::builder chaining should build without error");
    assert_eq!(
        set.names(),
        ["alpha", "beta", "gamma", "delta"],
        "builder should preserve plugin registration order"
    );

    let mut launch = LaunchSettings::default();
    block_on(set.before_launch(&mut launch))
        .expect("trusted raw:switches grant should allow gamma's switch");
    assert_eq!(
        launch.args,
        ["--lang=en-US", "--no-sandbox"],
        "both alpha and trusted gamma switches should apply"
    );

    let raw_switches = [Capability::Raw(RawKind::Switches)];
    let direct_slice = PluginSet::strict()
        .with_trusted(
            QuickPlugin::new("slice-trusted").launch_arg("--no-sandbox"),
            raw_switches.as_slice(),
        )
        .expect("with_trusted should accept a slice");
    let direct_array = PluginSet::strict()
        .with_grants(
            QuickPlugin::new("array-grants").launch_arg("--lang=fr-FR"),
            [Capability::LaunchArgs],
        )
        .expect("with_grants should accept an array");
    let direct_set = PluginSet::strict()
        .with_grants(
            QuickPlugin::new("set-grants").launch_arg("--lang=de-DE"),
            CapabilitySet::from([Capability::LaunchArgs]),
        )
        .expect("with_grants should accept a CapabilitySet");

    assert_eq!(
        direct_slice.names(),
        ["slice-trusted"],
        "with_trusted slice registration should record plugin name"
    );
    assert_eq!(
        direct_array.names(),
        ["array-grants"],
        "with_grants array registration should record plugin name"
    );
    assert_eq!(
        direct_set.names(),
        ["set-grants"],
        "with_grants CapabilitySet registration should record plugin name"
    );

    let duplicate_err = PluginSet::builder()
        .with(QuickPlugin::new("dup"))
        .with(QuickPlugin::new("dup"))
        .build()
        .expect_err("duplicate plugin names should surface from builder::build");
    assert!(
        matches!(duplicate_err, PluginError::DuplicateName(ref name) if name == "dup"),
        "expected DuplicateName(\"dup\"), got {duplicate_err:?}"
    );
}
