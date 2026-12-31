//! A plugin cannot take the host down: its panics are caught, its hooks have
//! time limits, and the handles it gets refuse what the host owns.

use std::future::Future;
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use seleniumbase_rs_plugin::{
    BrowserHandle, Budgets, Capability, Category, LaunchSettings, Metadata, NavOutcome, Navigation,
    NetworkInterest, PageHandle, Plugin, PluginError, PluginSet, RequestDecision, RequestFilter,
    RequestView, ResourceKind, Result, TestInfo, TestOutcome, TestVerdict, async_trait,
};
use seleniumbase_rs_plugin::{
    ContextHandle, ContextSettings, HostScope, PathScope, RawKind, Seals, cdp_policy,
};
use seleniumbase_rs_plugin_testing::Call;
use seleniumbase_rs_plugin_testing::{ManualTimer, RecordingBrowser, RecordingPage, block_on};
use serde_json::{Value, json};

type Log = Arc<Mutex<Vec<String>>>;

/// What a hook of a [`Probe`] does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    /// Returns at once.
    Quiet,
    /// Triggers a panic inside the hook to test panic isolation.
    Panic,
    /// Never finishes.
    Hang,
}

/// A plugin whose hooks all behave the same way.
struct Probe {
    name: &'static str,
    mode: Mode,
    caps: Vec<Capability>,
    budgets: Budgets,
    verdict: Option<&'static str>,
    log: Log,
}

impl Probe {
    fn new(name: &'static str, mode: Mode, log: &Log) -> Self {
        Self {
            name,
            mode,
            caps: Vec::new(),
            budgets: Budgets::default(),
            verdict: None,
            log: Arc::clone(log),
        }
    }

    fn with(mut self, capability: Capability) -> Self {
        self.caps.push(capability);
        self
    }

    fn budgets(mut self, budgets: Budgets) -> Self {
        self.budgets = budgets;
        self
    }

    fn failing_tests(mut self, message: &'static str) -> Self {
        self.verdict = Some(message);
        self
    }

    async fn act(&self, hook: &str) {
        self.log
            .lock()
            .expect("lock probe log")
            .push(format!("{}:{hook}", self.name));
        match self.mode {
            Mode::Quiet => {}
            Mode::Panic => panic!("{hook} of {} panics (the test expects it)", self.name),
            Mode::Hang => std::future::pending::<()>().await,
        }
    }
}

#[async_trait]
impl Plugin for Probe {
    fn name(&self) -> &str {
        self.name
    }

    fn metadata(&self) -> Metadata {
        Metadata::new(Category::Core)
            .capabilities(self.caps.clone())
            .budget(self.budgets)
    }

    fn network(&self) -> NetworkInterest {
        NetworkInterest::none().intercept(RequestFilter::any())
    }

    async fn before_launch(&self, _launch: &mut LaunchSettings) -> Result<()> {
        self.act("before_launch").await;
        Ok(())
    }

    async fn on_browser(&self, _browser: &dyn BrowserHandle) -> Result<()> {
        self.act("on_browser").await;
        Ok(())
    }

    async fn on_page_created(&self, _page: &dyn PageHandle) -> Result<()> {
        self.act("on_page_created").await;
        Ok(())
    }

    async fn before_navigate(
        &self,
        _page: &dyn PageHandle,
        _navigation: &Navigation,
    ) -> Result<seleniumbase_rs_plugin::NavDecision> {
        self.act("before_navigate").await;
        Ok(seleniumbase_rs_plugin::NavDecision::Continue)
    }

    async fn after_navigate(&self, _page: &dyn PageHandle, _outcome: &NavOutcome) -> Result<()> {
        self.act("after_navigate").await;
        Ok(())
    }

    async fn on_request(&self, _request: &RequestView) -> Result<RequestDecision> {
        self.act("on_request").await;
        Ok(RequestDecision::Continue)
    }

    async fn on_test_end(
        &self,
        _test: &TestInfo,
        _outcome: &TestOutcome,
        _page: Option<&dyn PageHandle>,
    ) -> Result<TestVerdict> {
        self.act("on_test_end").await;
        Ok(self.verdict.map_or(TestVerdict::Keep, |message| {
            TestVerdict::Fail(message.into())
        }))
    }

    async fn before_close(&self, _browser: &dyn BrowserHandle) -> Result<()> {
        self.act("before_close").await;
        Ok(())
    }

    async fn on_close(&self) -> Result<()> {
        self.act("on_close").await;
        Ok(())
    }
}

fn log() -> Log {
    Log::default()
}

fn entries(log: &Log) -> Vec<String> {
    log.lock().expect("lock probe log").clone()
}

fn request() -> RequestView {
    RequestView::new("https://a.test/", "GET", ResourceKind::Document)
}

/// Polls once with a waker that does nothing, so a test can move a manual
/// timer between polls.
fn poll<F: Future>(future: &mut Pin<&mut F>) -> Poll<F::Output> {
    future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
}

fn set_of(probes: impl IntoIterator<Item = Probe>) -> PluginSet {
    probes.into_iter().fold(PluginSet::new(), |set, probe| {
        set.with(probe).expect("register probe")
    })
}

#[test]
fn a_panic_in_a_hook_becomes_panicked_and_names_the_plugin_and_the_hook() {
    let log = log();
    let set = set_of([Probe::new("boomer", Mode::Panic, &log)]);
    let page = RecordingPage::new();

    let error = block_on(set.on_page_created(&page)).expect_err("on page created should fail");

    assert!(
        matches!(&error, PluginError::Panicked { plugin, hook }
            if plugin == "boomer" && *hook == "on_page_created"),
        "{error:?}"
    );
    assert_eq!(
        error.to_string(),
        "plugin `boomer` panicked in `on_page_created`"
    );
}

#[test]
fn a_panic_stops_the_launch_hooks_like_any_error() {
    let log = log();
    let set = set_of([
        Probe::new("boomer", Mode::Panic, &log),
        Probe::new("after", Mode::Quiet, &log),
    ]);

    let launch = block_on(set.before_launch(&mut LaunchSettings::default()))
        .expect_err("before launch should fail");
    let browser =
        block_on(set.on_browser(&RecordingBrowser::new())).expect_err("on browser should fail");

    assert!(matches!(
        launch,
        PluginError::Panicked {
            hook: "before_launch",
            ..
        }
    ));
    assert!(matches!(
        browser,
        PluginError::Panicked {
            hook: "on_browser",
            ..
        }
    ));
    assert_eq!(
        entries(&log),
        ["boomer:before_launch", "boomer:on_browser"],
        "the plugin after the panic did not run"
    );
}

#[test]
fn a_panic_in_before_navigate_cancels_the_navigation() {
    let log = log();
    let set = set_of([Probe::new("boomer", Mode::Panic, &log)]);

    let error = block_on(set.before_navigate(
        &RecordingPage::new(),
        &Navigation::program("https://a.test/"),
    ))
    .expect_err("before navigate should fail");

    assert!(matches!(
        error,
        PluginError::Panicked {
            hook: "before_navigate",
            ..
        }
    ));
}

#[test]
fn a_panic_in_on_request_blocks_the_request() {
    let log = log();
    let set = set_of([Probe::new("boomer", Mode::Panic, &log).with(Capability::NetIntercept)]);

    let decision = block_on(set.on_request(&request()));

    let RequestDecision::Block(reason) = decision else {
        panic!("a request must not pass a plugin that panicked: {decision:?}");
    };
    assert!(
        reason.contains("boomer") && reason.contains("panicked"),
        "{reason}"
    );
}

#[test]
fn hooks_whose_errors_are_collected_survive_a_panic_and_run_the_others() {
    let log = log();
    let set = set_of([
        Probe::new("boomer", Mode::Panic, &log),
        Probe::new("steady", Mode::Quiet, &log),
    ]);
    let browser = RecordingBrowser::new();

    let closing = block_on(set.before_close(&browser));
    let closed = block_on(set.on_close());

    assert!(
        matches!(closing.as_slice(), [PluginError::Panicked { plugin, hook: "before_close" }] if plugin == "boomer")
    );
    assert!(
        matches!(closed.as_slice(), [PluginError::Panicked { plugin, hook: "on_close" }] if plugin == "boomer")
    );
    assert_eq!(
        entries(&log),
        [
            "boomer:before_close",
            "steady:before_close",
            "boomer:on_close",
            "steady:on_close"
        ]
    );
}

#[test]
fn a_panic_in_on_test_end_does_not_change_the_verdict_of_the_others() {
    let log = log();
    let set = set_of([
        Probe::new("boomer", Mode::Panic, &log).with(Capability::TestHooks),
        Probe::new("judge", Mode::Quiet, &log)
            .with(Capability::TestHooks)
            .failing_tests("too slow"),
    ]);

    let (verdict, failures) =
        block_on(set.on_test_end(&TestInfo::new("t"), &TestOutcome::Passed, None));

    assert_eq!(verdict, TestVerdict::Fail("too slow".into()));
    assert!(matches!(
        failures.as_slice(),
        [PluginError::Panicked {
            hook: "on_test_end",
            ..
        }]
    ));
}

#[test]
fn a_panic_is_caught_when_the_set_has_a_timer_too() {
    let log = log();
    let set = set_of([Probe::new("boomer", Mode::Panic, &log)])
        .into_builder()
        .timer(Arc::new(ManualTimer::new()))
        .build()
        .expect("build plugin set with timer");

    let error = block_on(set.on_page_created(&RecordingPage::new()))
        .expect_err("on page created should fail");

    assert!(matches!(error, PluginError::Panicked { .. }), "{error:?}");
}

type Seen = Arc<Mutex<Vec<Result<Value>>>>;

/// What an [`Actor`] tries with the handle a hook gives it.
#[derive(Clone)]
enum Act {
    Nothing,
    PageSend(&'static str, Value),
    BrowserSend(&'static str, Value),
    Navigate(&'static str),
    Evaluate,
    InitScript,
    BlockUrls,
    NewContext,
    NewPage,
    /// Opens a context, a tab in it, and sends `Fetch.enable` to that tab.
    ContextThenFetch,
}

/// A plugin that tries one thing with the handle of each hook and writes down
/// whether it was allowed.
struct Actor {
    name: &'static str,
    caps: Vec<Capability>,
    seals: Seals,
    act: Act,
    seen: Seen,
}

impl Actor {
    fn new(name: &'static str, act: Act, seen: &Seen) -> Self {
        Self {
            name,
            caps: Vec::new(),
            seals: Seals::empty(),
            act,
            seen: Arc::clone(seen),
        }
    }

    fn with(mut self, capability: Capability) -> Self {
        self.caps.push(capability);
        self
    }

    fn sealing_context_proxies(mut self) -> Self {
        self.seals = Seals::CONTEXT_PROXY;
        self
    }

    fn note(&self, result: Result<Value>) {
        self.seen.lock().expect("lock seen log").push(result);
    }

    async fn act_on_page(&self, page: &dyn PageHandle) {
        let result = match &self.act {
            Act::PageSend(method, params) => page.send(method, params.clone()).await,
            Act::Navigate(url) => page.navigate(url).await.map(|()| Value::Null),
            Act::Evaluate => page.evaluate("1 + 1").await,
            Act::InitScript => page
                .add_init_script("window.x = 1")
                .await
                .map(|()| Value::Null),
            Act::BlockUrls => page
                .block_urls(&["*.gif".to_owned()])
                .await
                .map(|()| Value::Null),
            _ => return,
        };
        self.note(result);
    }

    async fn act_on_browser(&self, browser: &dyn BrowserHandle) {
        let result = match &self.act {
            Act::BrowserSend(method, params) => browser.send(method, params.clone()).await,
            Act::NewContext => browser
                .new_context(ContextSettings::new())
                .await
                .map(|_| Value::Null),
            Act::NewPage => browser.new_page(None).await.map(|_| Value::Null),
            Act::ContextThenFetch => match browser.new_context(ContextSettings::new()).await {
                Ok(context) => match context.new_page(None).await {
                    Ok(page) => page.send("Fetch.enable", json!({})).await,
                    Err(error) => Err(error),
                },
                Err(error) => Err(error),
            },
            _ => return,
        };
        self.note(result);
    }

    async fn act_on_context(&self, context: &dyn ContextHandle) {
        if matches!(self.act, Act::NewPage) {
            self.note(context.new_page(None).await.map(|_| Value::Null));
        }
    }
}

#[async_trait]
impl Plugin for Actor {
    fn name(&self) -> &str {
        self.name
    }

    fn metadata(&self) -> Metadata {
        Metadata::new(Category::Core)
            .capabilities(self.caps.clone())
            .seal(self.seals)
    }

    async fn on_browser(&self, browser: &dyn BrowserHandle) -> Result<()> {
        self.act_on_browser(browser).await;
        Ok(())
    }

    async fn on_page_created(&self, page: &dyn PageHandle) -> Result<()> {
        self.act_on_page(page).await;
        Ok(())
    }

    async fn before_navigate(
        &self,
        page: &dyn PageHandle,
        _navigation: &Navigation,
    ) -> Result<seleniumbase_rs_plugin::NavDecision> {
        self.act_on_page(page).await;
        Ok(seleniumbase_rs_plugin::NavDecision::Continue)
    }

    async fn on_context_created(&self, context: &dyn ContextHandle) -> Result<()> {
        self.act_on_context(context).await;
        Ok(())
    }

    async fn before_close(&self, browser: &dyn BrowserHandle) -> Result<()> {
        self.act_on_browser(browser).await;
        Ok(())
    }

    async fn on_test_end(
        &self,
        _test: &TestInfo,
        _outcome: &TestOutcome,
        page: Option<&dyn PageHandle>,
    ) -> Result<TestVerdict> {
        if let Some(page) = page {
            self.act_on_page(page).await;
        }
        Ok(TestVerdict::Keep)
    }
}

fn one(actor: Actor) -> PluginSet {
    PluginSet::new().with(actor).expect("register actor")
}

fn raw_cdp(actor: Actor) -> PluginSet {
    PluginSet::new()
        .with_trusted(actor, &[Capability::Raw(RawKind::Cdp)])
        .expect("register trusted actor")
}

/// Drains every attempt an actor recorded.
fn drain_attempts(seen: &Seen) -> Vec<Result<Value>> {
    std::mem::take(&mut *seen.lock().expect("lock seen log"))
}

/// The single attempt an actor made, asserting it succeeded.
fn attempt_ok(seen: &Seen) -> Value {
    let mut all = drain_attempts(seen);
    assert_eq!(all.len(), 1, "the actor should have tried once");
    all.remove(0).expect("actor attempt should succeed")
}

/// The single attempt an actor made, asserting it failed.
fn attempt_err(seen: &Seen) -> PluginError {
    let mut all = drain_attempts(seen);
    assert_eq!(all.len(), 1, "the actor should have tried once");
    all.remove(0).expect_err("actor attempt should fail")
}

fn is_refusal(error: &PluginError, plugin: &str, what: &str) -> bool {
    matches!(error, PluginError::Capability { plugin: p, capability, .. }
        if p == plugin && capability == what)
}

#[test]
fn the_commands_the_host_owns_are_refused_even_to_a_plugin_with_raw_cdp() {
    for method in [
        "Fetch.enable",
        "Fetch.fulfillRequest",
        "fetch.disable",
        "Target.setAutoAttach",
        "Browser.close",
        "Browser.crash",
        "Browser.crashGpuProcess",
    ] {
        let seen = Seen::default();
        let page = RecordingPage::new();
        let set = raw_cdp(Actor::new("raw", Act::PageSend(method, json!({})), &seen));
        block_on(set.on_page_created(&page)).expect("on_page_created hook should succeed");
        let error = attempt_err(&seen);
        assert!(is_refusal(&error, "raw", method), "{method}: {error:?}");
        assert!(page.calls().is_empty(), "{method} reached the tab");

        let browser = RecordingBrowser::new();
        let set = raw_cdp(Actor::new(
            "raw",
            Act::BrowserSend(method, json!({})),
            &seen,
        ));
        block_on(set.on_browser(&browser)).expect("on_browser hook should succeed");
        let error = attempt_err(&seen);
        assert!(is_refusal(&error, "raw", method), "{method}: {error:?}");
        assert!(browser.calls().is_empty(), "{method} reached the browser");
    }
}

#[test]
fn a_command_needs_the_capability_the_table_names() {
    let network = Capability::Cdp("Network".into());
    let cases: [(&str, Value, Vec<Capability>, Option<&str>); 9] = [
        ("Network.enable", json!({}), vec![network.clone()], None),
        (
            "Network.getAllCookies",
            json!({}),
            vec![network.clone()],
            Some("cookies.read"),
        ),
        (
            "Network.getAllCookies",
            json!({}),
            vec![Capability::CookiesRead],
            None,
        ),
        (
            "DOM.getDocument",
            json!({}),
            vec![network.clone()],
            Some("cdp:DOM"),
        ),
        ("Unknown.thing", json!({}), vec![network], Some("raw:cdp")),
        (
            "Runtime.evaluate",
            json!({"expression": "1"}),
            Vec::new(),
            Some("page.evaluate"),
        ),
        (
            "Runtime.evaluate",
            json!({"expression": "1"}),
            vec![Capability::PageEvaluate],
            None,
        ),
        (
            "Network.clearBrowserCache",
            json!({}),
            Vec::new(),
            Some("storage.clear"),
        ),
        (
            "Network.getResponseBody",
            json!({}),
            Vec::new(),
            Some("net.bodies"),
        ),
    ];
    for (method, params, caps, refused) in cases {
        let seen = Seen::default();
        let mut actor = Actor::new("p", Act::PageSend(method, params), &seen);
        for capability in caps {
            actor = actor.with(capability);
        }
        let page = RecordingPage::new();
        block_on(one(actor).on_page_created(&page)).expect("on_page_created hook should succeed");
        match refused {
            None => {
                attempt_ok(&seen);
                assert_eq!(page.calls().len(), 1, "{method} was not sent");
            }
            Some(what) => {
                let error = attempt_err(&seen);
                assert!(is_refusal(&error, "p", what), "{method}: {error:?}");
                assert!(page.calls().is_empty(), "{method} was sent");
            }
        }
    }
}

#[test]
fn a_plugin_with_raw_cdp_may_send_what_the_table_would_refuse_others() {
    for method in ["Network.getAllCookies", "Unknown.thing", "Runtime.evaluate"] {
        let seen = Seen::default();
        let page = RecordingPage::new();
        let set = raw_cdp(Actor::new("raw", Act::PageSend(method, json!({})), &seen));
        block_on(set.on_page_created(&page)).expect("on_page_created hook should succeed");
        attempt_ok(&seen);
        assert_eq!(page.calls(), [Call::Send(method.into(), json!({}))]);
    }
}

#[test]
fn bidi_commands_require_bidi_capability_not_raw_cdp() {
    for (method, module) in [
        ("session.subscribe", "session"),
        ("emulation.setGeolocationOverride", "emulation"),
        ("browsingContext.navigate", "browsingContext"),
        ("script.evaluate", "script"),
        ("network.addIntercept", "network"),
        ("storage.getCookies", "storage"),
    ] {
        assert_eq!(
            cdp_policy::required(method, &json!({})),
            vec![Capability::Bidi(module)],
            "{method} should map to Capability::Bidi({module:?})"
        );

        let seen = Seen::default();
        let page = RecordingPage::new();
        let set = one(Actor::new("bidi", Act::PageSend(method, json!({})), &seen)
            .with(Capability::Bidi(module)));
        block_on(set.on_page_created(&page)).expect("dispatch on_page_created");
        attempt_ok(&seen);
        assert_eq!(page.calls(), [Call::Send(method.into(), json!({}))]);

        let denied_seen = Seen::default();
        let denied_page = RecordingPage::new();
        let raw_only = raw_cdp(Actor::new(
            "raw",
            Act::PageSend(method, json!({})),
            &denied_seen,
        ));
        block_on(raw_only.on_page_created(&denied_page)).expect("dispatch raw_only");
        let error = attempt_err(&denied_seen);
        assert!(
            is_refusal(&error, "raw", &format!("bidi:{module}")),
            "{method}: {error:?}"
        );
        assert!(
            denied_page.calls().is_empty(),
            "expected no page calls on denied request"
        );
    }
    assert!(cdp_policy::host_owned("session.end").is_some());
}

#[test]
fn a_raw_set_blocked_urls_becomes_block_urls() {
    let seen = Seen::default();
    let page = RecordingPage::new();
    let set = one(Actor::new(
        "blocker",
        Act::PageSend(
            "Network.setBlockedURLs",
            json!({"urls": ["*.png", "*.gif"]}),
        ),
        &seen,
    )
    .with(Capability::Cdp("Network".into())));

    block_on(set.on_page_created(&page)).expect("on_page_created hook should succeed");

    assert_eq!(attempt_ok(&seen), json!({}));
    assert_eq!(
        page.calls(),
        [Call::BlockUrls(vec!["*.png".into(), "*.gif".into()])],
        "the command itself was not sent"
    );
}

#[test]
fn a_malformed_set_blocked_urls_is_an_error_and_sends_nothing() {
    let seen = Seen::default();
    let page = RecordingPage::new();
    let set = one(Actor::new(
        "blocker",
        Act::PageSend("Network.setBlockedURLs", json!({"urls": [1, 2]})),
        &seen,
    )
    .with(Capability::Cdp("Network".into())));

    block_on(set.on_page_created(&page)).expect("on_page_created hook should succeed");

    let error = attempt_err(&seen);
    assert!(
        error.to_string().contains("`urls` array of strings"),
        "{error}"
    );
    assert!(
        page.calls().is_empty(),
        "expected no page calls on malformed command"
    );
}

/// A tab of an older host: it offers `send` and nothing that is new.
#[derive(Default)]
struct PlainPage {
    sent: Mutex<Vec<(String, Value)>>,
}

#[async_trait]
impl PageHandle for PlainPage {
    fn engine(&self) -> seleniumbase_rs_plugin::Engine {
        seleniumbase_rs_plugin::Engine::Cdp
    }
    async fn send(&self, method: &str, params: Value) -> Result<Value> {
        self.sent
            .lock()
            .expect("lock sent commands")
            .push((method.to_owned(), params));
        Ok(Value::Null)
    }
    async fn add_init_script(&self, _source: &str) -> Result<()> {
        Ok(())
    }
    async fn evaluate(&self, _expression: &str) -> Result<Value> {
        Ok(Value::Null)
    }
}

#[test]
fn a_tab_without_block_urls_gets_the_command_as_before() {
    let seen = Seen::default();
    let page = PlainPage::default();
    let params = json!({"urls": ["*.png"]});
    let set = one(Actor::new(
        "blocker",
        Act::PageSend("Network.setBlockedURLs", params.clone()),
        &seen,
    )
    .with(Capability::Cdp("Network".into())));

    block_on(set.on_page_created(&page)).expect("on_page_created hook should succeed");

    attempt_ok(&seen);
    assert_eq!(
        *page.sent.lock().expect("acquire mutex lock"),
        [("Network.setBlockedURLs".to_owned(), params)]
    );
}

#[test]
fn the_typed_page_methods_need_their_capabilities() {
    let cases: [(Act, Option<Capability>, &str); 8] = [
        (
            Act::Evaluate,
            Some(Capability::PageEvaluate),
            "page.evaluate",
        ),
        (
            Act::InitScript,
            Some(Capability::PageScript(HostScope::Everywhere)),
            "page.script:*",
        ),
        (
            Act::InitScript,
            Some(Capability::PageScript(HostScope::Hosts(vec![
                "a.test".into(),
            ]))),
            "page.script:*",
        ),
        (
            Act::Navigate("https://a.test/"),
            Some(Capability::PageNavigate),
            "page.navigate",
        ),
        (
            Act::BlockUrls,
            Some(Capability::NetIntercept),
            "net.intercept",
        ),
        (
            Act::BlockUrls,
            Some(Capability::Cdp("Network".into())),
            "net.intercept",
        ),
        (
            Act::BlockUrls,
            Some(Capability::CookiesRead),
            "net.intercept",
        ),
        (Act::Evaluate, None, "page.evaluate"),
    ];
    let allowed = [true, true, false, true, true, true, false, false];
    for ((act, capability, what), allowed) in cases.into_iter().zip(allowed) {
        let seen = Seen::default();
        let mut actor = Actor::new("typed", act, &seen);
        if let Some(capability) = capability.clone() {
            actor = actor.with(capability);
        }
        let page = RecordingPage::new();
        block_on(one(actor).on_page_created(&page)).expect("on_page_created hook should succeed");
        if allowed {
            attempt_ok(&seen);
            assert_eq!(
                page.calls().len(),
                1,
                "{capability:?} did not reach the tab"
            );
        } else {
            let error = attempt_err(&seen);
            assert!(
                is_refusal(&error, "typed", what),
                "{capability:?}: {error:?}"
            );
            assert!(
                page.calls().is_empty(),
                "expected no page calls when capability is denied"
            );
        }
    }
}

#[test]
fn navigate_inside_before_navigate_is_reentrant_and_nothing_is_sent() {
    for act in [
        Act::Navigate("https://b.test/"),
        Act::PageSend("Page.navigate", json!({"url": "https://b.test/"})),
    ] {
        let operation = match &act {
            Act::Navigate(_) => "navigate",
            _ => "Page.navigate",
        };
        let seen = Seen::default();
        let page = RecordingPage::new();
        let set = one(Actor::new("nav", act, &seen).with(Capability::PageNavigate));

        let navigation =
            block_on(set.before_navigate(&page, &Navigation::program("https://a.test/")))
                .expect("before_navigate hook should succeed");

        assert_eq!(navigation.url, "https://a.test/");
        let error = attempt_err(&seen);
        assert!(
            matches!(&error, PluginError::Reentrant { plugin, operation: found, hook }
                if plugin == "nav" && *found == operation && *hook == "before_navigate"),
            "{error:?}"
        );
        assert!(page.calls().is_empty(), "the navigation reached the tab");
    }
}

#[test]
fn navigate_is_fine_in_a_hook_that_does_not_run_before_navigate() {
    let seen = Seen::default();
    let page = RecordingPage::new();
    let set =
        one(Actor::new("nav", Act::Navigate("https://b.test/"), &seen)
            .with(Capability::PageNavigate));

    block_on(set.on_page_created(&page)).expect("on_page_created hook should succeed");

    attempt_ok(&seen);
    assert_eq!(page.calls(), [Call::Navigate("https://b.test/".into())]);
}

#[test]
fn opening_a_tab_inside_a_context_hook_is_reentrant() {
    let seen = Seen::default();
    let browser = RecordingBrowser::builder().contexts().build();
    let context =
        block_on(browser.new_context(ContextSettings::new())).expect("create browser context");
    let set = one(Actor::new("opener", Act::NewPage, &seen).with(Capability::Contexts));

    block_on(set.on_context_created(&*context)).expect("on_context_created hook should succeed");

    let error = attempt_err(&seen);
    assert!(
        matches!(&error, PluginError::Reentrant { plugin, operation: "new_page", hook }
            if plugin == "opener" && *hook == "on_context_created"),
        "{error:?}"
    );
    assert_eq!(browser.pages_made(), 0);
}

#[test]
fn a_browser_hook_may_open_contexts_with_the_capability_and_not_without() {
    for (granted, expected) in [(true, 1), (false, 0)] {
        let seen = Seen::default();
        let browser = RecordingBrowser::builder().contexts().build();
        let mut actor = Actor::new("opener", Act::NewContext, &seen);
        if granted {
            actor = actor.with(Capability::Contexts);
        }

        block_on(one(actor).on_browser(&browser)).expect("on_browser hook should succeed");

        if granted {
            attempt_ok(&seen);
        } else {
            let error = attempt_err(&seen);
            assert!(is_refusal(&error, "opener", "contexts"), "{error:?}");
        }
        assert_eq!(browser.contexts_made(), expected);
    }
}

#[test]
fn a_raw_context_with_a_proxy_needs_launch_proxy_and_yields_to_a_seal() {
    let proxied = json!({"proxyServer": "socks5://127.0.0.1:9050"});
    let actor = |seen: &Seen, with_proxy: bool| {
        let actor = Actor::new(
            "creator",
            Act::BrowserSend("Target.createBrowserContext", proxied.clone()),
            seen,
        )
        .with(Capability::Contexts);
        if with_proxy {
            actor.with(Capability::LaunchProxy)
        } else {
            actor
        }
    };

    let seen = Seen::default();
    let browser = RecordingBrowser::new();
    block_on(one(actor(&seen, false)).on_browser(&browser))
        .expect("on_browser hook should succeed");
    assert!(is_refusal(&attempt_err(&seen), "creator", "launch.proxy"));

    block_on(one(actor(&seen, true)).on_browser(&browser)).expect("on_browser hook should succeed");
    attempt_ok(&seen);
    assert_eq!(browser.calls().len(), 1);

    let sealer = Actor::new("tor", Act::Nothing, &seen).sealing_context_proxies();
    let set = PluginSet::new()
        .with(sealer)
        .expect("register plugin in PluginSet")
        .with(actor(&seen, true))
        .expect("register plugin in PluginSet");
    let browser = RecordingBrowser::new();
    block_on(set.on_browser(&browser)).expect("on_browser hook should succeed");
    let error = attempt_err(&seen);
    assert!(
        matches!(&error, PluginError::Sealed { field: "context.proxy", a, b }
            if a == "tor" && b == "creator"),
        "{error:?}"
    );
    assert!(
        browser.calls().is_empty(),
        "expected no browser calls when context proxy is sealed"
    );
}

#[test]
fn what_a_guarded_handle_opens_is_guarded_too() {
    let seen = Seen::default();
    let browser = RecordingBrowser::builder().contexts().build();
    let set = one(Actor::new("deep", Act::ContextThenFetch, &seen).with(Capability::Contexts));

    block_on(set.on_browser(&browser)).expect("on_browser hook should succeed");

    let error = attempt_err(&seen);
    assert!(is_refusal(&error, "deep", "Fetch.enable"), "{error:?}");
    assert_eq!(browser.contexts_made(), 1);
    assert!(
        browser.contexts()[0].pages()[0].calls().is_empty(),
        "Fetch.enable reached the tab"
    );
}

#[test]
fn the_page_of_on_test_end_and_the_browser_of_before_close_are_guarded() {
    let seen = Seen::default();
    let page = RecordingPage::new();
    let set = one(
        Actor::new("late", Act::PageSend("Fetch.enable", json!({})), &seen)
            .with(Capability::TestHooks),
    );
    let (verdict, failures) =
        block_on(set.on_test_end(&TestInfo::new("t"), &TestOutcome::Passed, Some(&page)));
    assert_eq!(verdict, TestVerdict::Keep);
    assert!(failures.is_empty());
    assert!(is_refusal(&attempt_err(&seen), "late", "Fetch.enable"));
    assert!(
        page.calls().is_empty(),
        "expected no page calls on denied on_test_end"
    );

    let browser = RecordingBrowser::new();
    let set = one(Actor::new(
        "late",
        Act::BrowserSend("Browser.close", json!({})),
        &seen,
    ));
    assert!(block_on(set.before_close(&browser)).is_empty());
    assert!(is_refusal(&attempt_err(&seen), "late", "Browser.close"));
    assert!(
        browser.calls().is_empty(),
        "expected no browser calls on denied before_close"
    );
}

#[test]
fn a_host_can_guard_a_handle_for_work_outside_the_hooks() {
    let seen = Seen::default();
    let set = one(Actor::new("task", Act::Nothing, &seen).with(Capability::PageNavigate));
    let page = RecordingPage::new();

    let guarded = set
        .guarded_page("task", &page)
        .expect("guarded page should succeed");
    let denied = block_on(guarded.send("Fetch.enable", json!({}))).expect_err("send should fail");
    block_on(guarded.navigate("https://a.test/")).expect("navigate page");

    assert!(is_refusal(&denied, "task", "Fetch.enable"), "{denied:?}");
    assert_eq!(page.calls(), [Call::Navigate("https://a.test/".into())]);
    assert!(matches!(
        set.guarded_page("nobody", &page),
        Err(PluginError::Config(_))
    ));
}

#[test]
fn the_policy_table_is_public_and_matches_the_adr() {
    let none = json!({});
    let proxied = json!({"proxyServer": "http://p:1"});
    assert_eq!(
        cdp_policy::required("Network.getCookies", &none),
        [Capability::CookiesRead]
    );
    assert_eq!(
        cdp_policy::required("Storage.setCookies", &none),
        [Capability::CookiesWrite]
    );
    assert_eq!(
        cdp_policy::required("Storage.clearDataForOrigin", &none),
        [Capability::StorageClear]
    );
    assert_eq!(
        cdp_policy::required("Page.addScriptToEvaluateOnNewDocument", &none),
        [Capability::PageScript(HostScope::Everywhere)]
    );
    assert_eq!(
        cdp_policy::required("Page.navigate", &none),
        [Capability::PageNavigate]
    );
    assert_eq!(
        cdp_policy::required("Target.createBrowserContext", &none),
        [Capability::Contexts]
    );
    assert_eq!(
        cdp_policy::required("Target.createBrowserContext", &proxied),
        [Capability::Contexts, Capability::LaunchProxy]
    );
    assert_eq!(
        cdp_policy::required("Browser.setDownloadBehavior", &none),
        [Capability::HostFsWrite(PathScope::RunOutput)]
    );
    assert_eq!(
        cdp_policy::required("Emulation.setDeviceMetricsOverride", &none),
        [Capability::Cdp("Emulation".into())]
    );
    for unknown in ["Nope.method", "NoDomain", "Network.", ".enable", ""] {
        assert_eq!(
            cdp_policy::required(unknown, &none),
            [Capability::Raw(RawKind::Cdp)],
            "{unknown:?}"
        );
    }
    assert!(cdp_policy::host_owned("Fetch.anything").is_some());
    assert!(cdp_policy::host_owned("FETCH.enable").is_some());
    assert!(cdp_policy::host_owned("Target.setAutoAttach").is_some());
    assert!(cdp_policy::host_owned("Browser.crash").is_some());
    assert!(cdp_policy::host_owned("Browser.getVersion").is_none());
    assert!(cdp_policy::host_owned("Target.createTarget").is_none());
}

#[test]
fn the_default_limits_are_the_documented_ones() {
    for (hook, seconds) in [
        ("before_launch", 30),
        ("on_test_end", 30),
        ("before_navigate", 5),
        ("on_request", 2),
        ("on_page_created", 10),
        ("on_browser", 10),
        ("before_close", 10),
        ("on_close", 10),
        ("after_navigate", 10),
        ("on_context_created", 10),
    ] {
        assert_eq!(
            Budgets::default_for(hook),
            Duration::from_secs(seconds),
            "{hook}"
        );
        assert_eq!(
            Budgets::default().limit_for(hook),
            Duration::from_secs(seconds)
        );
    }
}

#[test]
fn a_plugin_may_ask_for_another_limit_but_not_beyond_four_times_the_default() {
    let mut asks = Budgets::default();
    asks.on_request = Some(Duration::from_secs(3));
    asks.before_navigate = Some(Duration::from_secs(1_000));
    asks.on_test_end = Some(Duration::ZERO);
    asks.other = Some(Duration::from_secs(1));

    assert_eq!(asks.limit_for("on_request"), Duration::from_secs(3));
    assert_eq!(asks.limit_for("before_navigate"), Duration::from_secs(20));
    assert_eq!(
        asks.limit_for("on_test_end"),
        Duration::from_secs(30),
        "zero counts as not asking"
    );
    assert_eq!(asks.limit_for("after_navigate"), Duration::from_secs(1));
    assert_eq!(
        asks.limit_for("on_page_created"),
        Duration::from_secs(10),
        "on_page_created has a field of its own"
    );
}

#[test]
fn on_request_that_takes_two_seconds_fails_the_request() {
    let log = log();
    let timer = Arc::new(ManualTimer::new());
    let timer_clone = Arc::clone(&timer);
    let set = set_of([Probe::new("slow", Mode::Hang, &log).with(Capability::NetIntercept)])
        .into_builder()
        .timer(timer_clone)
        .build()
        .expect("build plugin set with timer");
    let request = request();

    let mut decision = pin!(set.on_request(&request));
    assert!(poll(&mut decision).is_pending());
    timer.advance(Duration::from_millis(1_999));
    assert!(poll(&mut decision).is_pending(), "one millisecond is left");
    timer.advance(Duration::from_millis(1));

    let Poll::Ready(RequestDecision::Block(reason)) = poll(&mut decision) else {
        panic!("the request was not blocked when the limit passed");
    };
    assert!(
        reason.contains("slow") && reason.contains("timed out"),
        "{reason}"
    );
}

#[test]
fn a_fast_on_request_is_not_cut_short_by_the_timer() {
    let log = log();
    let set = set_of([Probe::new("quick", Mode::Quiet, &log).with(Capability::NetIntercept)])
        .into_builder()
        .timer(Arc::new(ManualTimer::new()))
        .build()
        .expect("build plugin set with timer");

    assert_eq!(
        block_on(set.on_request(&request())),
        RequestDecision::Continue
    );
}

#[test]
fn a_slow_before_navigate_times_out_after_five_seconds() {
    let log = log();
    let timer = Arc::new(ManualTimer::new());
    let timer_clone = Arc::clone(&timer);
    let set = set_of([Probe::new("slow", Mode::Hang, &log)])
        .into_builder()
        .timer(timer_clone)
        .build()
        .expect("build plugin set with timer");
    let page = RecordingPage::new();
    let navigation = Navigation::program("https://a.test/");

    let mut result = pin!(set.before_navigate(&page, &navigation));
    assert!(poll(&mut result).is_pending());
    timer.advance(Duration::from_secs(5) - Duration::from_millis(1));
    assert!(poll(&mut result).is_pending());
    timer.advance(Duration::from_millis(1));

    let Poll::Ready(Err(error)) = poll(&mut result) else {
        panic!("the navigation was not cancelled when the limit passed");
    };
    assert!(matches!(error, PluginError::Timeout(limit) if limit == Duration::from_secs(5)));
}

#[test]
fn a_slow_on_test_end_times_out_after_thirty_seconds_and_keeps_the_verdict() {
    let log = log();
    let timer = Arc::new(ManualTimer::new());
    let timer_clone = Arc::clone(&timer);
    let set = set_of([Probe::new("slow", Mode::Hang, &log).with(Capability::TestHooks)])
        .into_builder()
        .timer(timer_clone)
        .build()
        .expect("build plugin set with timer");
    let test = TestInfo::new("t");

    let mut result = pin!(set.on_test_end(&test, &TestOutcome::Passed, None));
    assert!(poll(&mut result).is_pending());
    timer.advance(Duration::from_secs(29));
    assert!(poll(&mut result).is_pending());
    timer.advance(Duration::from_secs(1));

    let Poll::Ready((verdict, failures)) = poll(&mut result) else {
        panic!("on_test_end did not finish when the limit passed");
    };
    assert_eq!(verdict, TestVerdict::Keep);
    assert!(
        matches!(failures.as_slice(), [PluginError::Timeout(limit)] if *limit == Duration::from_secs(30))
    );
}

#[test]
fn the_other_hooks_get_ten_seconds_and_a_plugin_can_lower_its_own_limit() {
    let log = log();
    let mut asks = Budgets::default();
    asks.on_page_created = Some(Duration::from_secs(1));
    for (probe, limit) in [
        (Probe::new("slow", Mode::Hang, &log), 10),
        (Probe::new("impatient", Mode::Hang, &log).budgets(asks), 1),
    ] {
        let timer = Arc::new(ManualTimer::new());
        let timer_clone = Arc::clone(&timer);
        let set = set_of([probe])
            .into_builder()
            .timer(timer_clone)
            .build()
            .expect("build plugin set with timer");
        let page = RecordingPage::new();

        let mut result = pin!(set.on_page_created(&page));
        assert!(poll(&mut result).is_pending());
        timer.advance(
            Duration::from_secs(limit)
                .checked_sub(Duration::from_millis(1))
                .expect("limit is at least 1ms"),
        );
        assert!(poll(&mut result).is_pending());
        timer.advance(Duration::from_millis(1));

        let Poll::Ready(Err(error)) = poll(&mut result) else {
            panic!("on_page_created did not stop after {limit} s");
        };
        assert!(
            matches!(error, PluginError::Timeout(found) if found == Duration::from_secs(limit)),
            "{error:?}"
        );
    }
}

#[test]
fn without_a_timer_nothing_times_out() {
    let log = log();
    let set = set_of([Probe::new("quick", Mode::Quiet, &log)]);

    block_on(set.on_page_created(&RecordingPage::new()))
        .expect("on_page_created hook should succeed");
    block_on(set.before_navigate(
        &RecordingPage::new(),
        &Navigation::program("https://a.test/"),
    ))
    .expect("before_navigate hook should succeed");

    assert_eq!(
        entries(&log),
        ["quick:on_page_created", "quick:before_navigate"]
    );
}

// The questions a plugin can ask the browser it gets in `on_browser`:
// `extension_workers` and `clock`. The guarded handle must pass the host's
// answers on, or the trait defaults would hide them.

mod host_queries {
    use super::*;
    use seleniumbase_rs_plugin::{Clock, ExtensionWorker};

    #[derive(Default)]
    enum SeenClock {
        #[default]
        Unrecorded,
        Recorded(Option<Clock>),
    }

    impl SeenClock {
        fn recorded(&self) -> Option<&Clock> {
            match self {
                Self::Unrecorded => panic!("expected `on_browser` to record a clock query"),
                Self::Recorded(clock) => clock.as_ref(),
            }
        }
    }

    /// What `Asker` saw in its `on_browser`.
    #[derive(Default)]
    struct Seen {
        workers: Option<Result<Vec<ExtensionWorker>>>,
        clock: SeenClock,
    }

    /// A plugin that asks the browser handle for the workers and the clock.
    struct Asker {
        caps: Vec<Capability>,
        seen: Arc<Mutex<Seen>>,
    }

    impl Asker {
        fn new(caps: Vec<Capability>) -> (Self, Arc<Mutex<Seen>>) {
            let seen = Arc::new(Mutex::new(Seen::default()));
            (
                Self {
                    caps,
                    seen: Arc::clone(&seen),
                },
                seen,
            )
        }
    }

    #[async_trait]
    impl Plugin for Asker {
        fn name(&self) -> &'static str {
            "asker"
        }

        fn metadata(&self) -> Metadata {
            Metadata::new(Category::Core).capabilities(self.caps.clone())
        }

        async fn on_browser(&self, browser: &dyn BrowserHandle) -> Result<()> {
            let workers = browser.extension_workers().await;
            let clock = browser.clock();
            let mut seen = self.seen.lock().expect("lock seen host queries");
            seen.workers = Some(workers);
            seen.clock = SeenClock::Recorded(clock);
            Ok(())
        }
    }

    fn worker() -> ExtensionWorker {
        ExtensionWorker::new("abcdefgh", "chrome-extension://abcdefgh/sw.js")
    }

    #[test]
    fn a_worker_knows_its_extension_and_script() {
        let worker = worker();
        assert_eq!(worker.id, "abcdefgh");
        assert_eq!(worker.url, "chrome-extension://abcdefgh/sw.js");
    }

    #[test]
    fn a_plugin_that_loads_extensions_gets_the_hosts_workers() {
        let (asker, seen) = Asker::new(vec![Capability::LaunchExtensions]);
        let set = PluginSet::new()
            .with(asker)
            .expect("register plugin in PluginSet");
        let browser = RecordingBrowser::builder()
            .workers(vec![vec![worker()]])
            .build();

        block_on(set.on_browser(&browser)).expect("on_browser hook should succeed");

        let seen = seen.lock().expect("acquire mutex lock");
        assert_eq!(
            seen.workers
                .as_ref()
                .expect("expected Some value")
                .as_ref()
                .expect("expected Some value"),
            &[worker()]
        );
        assert_eq!(browser.calls(), [Call::ExtensionWorkers]);
    }

    #[test]
    fn a_plugin_that_does_not_load_extensions_is_refused_before_the_host_is_asked() {
        let (asker, seen) = Asker::new(Vec::new());
        let set = PluginSet::new()
            .with(asker)
            .expect("register plugin in PluginSet");
        let browser = RecordingBrowser::builder()
            .workers(vec![vec![worker()]])
            .build();

        block_on(set.on_browser(&browser)).expect("on_browser hook should succeed");

        let seen = seen.lock().expect("acquire mutex lock");
        let error = seen
            .workers
            .as_ref()
            .expect("expected Some value")
            .as_ref()
            .expect_err("as ref should fail");
        assert!(
            matches!(error, PluginError::Capability { capability, .. } if capability == "launch.extensions"),
            "{error:?}"
        );
        assert!(
            browser.calls().is_empty(),
            "the host never saw the question"
        );
    }

    #[test]
    fn a_host_without_the_query_says_it_is_not_supported() {
        let (asker, seen) = Asker::new(vec![Capability::LaunchExtensions]);
        let set = PluginSet::new()
            .with(asker)
            .expect("register plugin in PluginSet");
        let browser = RecordingBrowser::new();

        block_on(set.on_browser(&browser)).expect("on_browser hook should succeed");

        let seen = seen.lock().expect("acquire mutex lock");
        let error = seen
            .workers
            .as_ref()
            .expect("expected Some value")
            .as_ref()
            .expect_err("as ref should fail");
        assert!(
            matches!(error, PluginError::NotSupported(what) if what == "extension_workers"),
            "{error:?}"
        );
    }

    #[test]
    fn the_snapshots_of_the_fake_come_one_per_call_and_the_last_repeats() {
        let browser = RecordingBrowser::builder()
            .workers(vec![Vec::new(), vec![worker()]])
            .build();
        assert!(
            block_on(browser.extension_workers())
                .expect("extension workers should succeed")
                .is_empty(),
            "expected empty initial worker snapshot"
        );
        assert_eq!(
            block_on(browser.extension_workers()).expect("extension workers should succeed"),
            [worker()]
        );
        assert_eq!(
            block_on(browser.extension_workers()).expect("extension workers should succeed"),
            [worker()]
        );
        assert_eq!(browser.calls(), vec![Call::ExtensionWorkers; 3]);
    }

    #[test]
    fn a_plugin_with_the_clock_capability_gets_the_sets_clock() {
        let (asker, seen) = Asker::new(vec![Capability::Clock]);
        let timer = Arc::new(ManualTimer::new());
        let timer_clone = Arc::clone(&timer);
        let set = PluginSet::new()
            .with(asker)
            .expect("register plugin in PluginSet")
            .into_builder()
            .timer(timer_clone)
            .build()
            .expect("build plugin set with timer");

        block_on(set.on_browser(&RecordingBrowser::new())).expect("on_browser hook should succeed");

        let seen = seen.lock().expect("acquire mutex lock");
        let clock = seen.clock.recorded().expect("a clock");
        assert_eq!(clock.now_ms(), seen_timer_ms(&timer));
        timer.advance(Duration::from_secs(2));
        assert_eq!(clock.now_ms(), seen_timer_ms(&timer));
    }

    fn seen_timer_ms(timer: &ManualTimer) -> u64 {
        use seleniumbase_rs_plugin::Timer;
        timer.now_ms()
    }

    #[test]
    fn without_the_clock_capability_or_a_timer_there_is_no_clock() {
        let (asker, seen) = Asker::new(Vec::new());
        let set = PluginSet::new()
            .with(asker)
            .expect("register plugin in PluginSet")
            .into_builder()
            .timer(Arc::new(ManualTimer::new()))
            .build()
            .expect("build plugin set with timer");
        block_on(set.on_browser(&RecordingBrowser::new())).expect("on_browser hook should succeed");
        assert!(
            seen.lock()
                .expect("acquire mutex lock")
                .clock
                .recorded()
                .is_none()
        );

        let (asker, seen) = Asker::new(vec![Capability::Clock]);
        let set = PluginSet::new()
            .with(asker)
            .expect("register plugin in PluginSet");
        block_on(set.on_browser(&RecordingBrowser::new())).expect("on_browser hook should succeed");
        assert!(
            seen.lock()
                .expect("acquire mutex lock")
                .clock
                .recorded()
                .is_none()
        );
    }

    #[test]
    fn a_host_clock_is_used_when_the_set_has_no_timer_and_only_for_a_plugin_that_holds_clock() {
        let timer = Arc::new(ManualTimer::new());
        let host_clock = Clock::new(timer);

        let (asker, seen) = Asker::new(vec![Capability::Clock]);
        let set = PluginSet::new()
            .with(asker)
            .expect("register plugin in PluginSet");
        let browser = RecordingBrowser::builder().clock(host_clock).build();
        block_on(set.on_browser(&browser)).expect("on_browser hook should succeed");
        assert!(
            seen.lock()
                .expect("acquire mutex lock")
                .clock
                .recorded()
                .is_some()
        );

        let (asker, seen) = Asker::new(Vec::new());
        let set = PluginSet::new()
            .with(asker)
            .expect("register plugin in PluginSet");
        block_on(set.on_browser(&browser)).expect("on_browser hook should succeed");
        assert!(
            seen.lock()
                .expect("acquire mutex lock")
                .clock
                .recorded()
                .is_none()
        );
    }

    #[test]
    fn a_raw_handle_has_no_clock_by_default() {
        assert!(RecordingBrowser::new().clock().is_none());
    }
}
