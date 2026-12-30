//! A plugin written against 0.1.0, before metadata, capabilities and the new
//! hooks, still compiles and runs, and the new dispatchers leave it alone.

use seleniumbase_rs_plugin::{
    BrowserFamily, Engine, LaunchContext, NavOutcome, Navigation, PageHandle, Plugin, PluginError,
    PluginSet, ProtocolEvent, RequestDecision, RequestView, Requirements, ResourceKind,
    ResponseView, Result, TestInfo, TestOutcome, TestVerdict, async_trait,
};
use seleniumbase_rs_plugin_testing::{Call, RecordingBrowser, RecordingPage, block_on};
use serde_json::json;

/// The `block-resources` plugin as shipped with 0.1.0: only the original
/// hooks, no `metadata`, no `Configurable`.
struct BlockResources {
    patterns: Vec<String>,
}

#[async_trait]
impl Plugin for BlockResources {
    fn name(&self) -> &'static str {
        "block-resources"
    }

    fn requirements(&self) -> Requirements {
        Requirements::CHROMIUM_ONLY
    }

    async fn on_page_created(&self, page: &dyn PageHandle) -> Result<()> {
        page.send("Network.enable", json!({})).await?;
        page.send("Network.setBlockedURLs", json!({ "urls": self.patterns }))
            .await?;
        Ok(())
    }
}

fn set() -> PluginSet {
    PluginSet::new()
        .with(BlockResources {
            patterns: vec!["*.png".to_owned()],
        })
        .expect("build legacy plugin set")
}

#[test]
fn a_0_1_0_plugin_still_runs_its_hooks() {
    let page = RecordingPage::new();
    block_on(set().on_page_created(&page)).expect("on_page_created hook should succeed");
    // The guard turns the plugin's raw `Network.setBlockedURLs` into `block_urls`,
    // so that the host keeps one list for the tab instead of the last one sent.
    assert_eq!(
        page.calls(),
        [
            Call::Send("Network.enable".into(), json!({})),
            Call::BlockUrls(vec!["*.png".into()]),
        ]
    );
    set()
        .check(&LaunchContext {
            engine: Engine::Cdp,
            family: BrowserFamily::Chromium,
            headless: true,
            connecting: false,
        })
        .expect("plugin compatibility check should succeed");
}

#[test]
fn the_new_hooks_do_nothing_for_it() {
    let set = set();
    let page = RecordingPage::new();
    let browser = RecordingBrowser::new();
    let nav = Navigation::program("https://a.test/");
    assert_eq!(
        block_on(set.before_navigate(&page, &nav)).expect("before_navigate hook should succeed"),
        nav
    );
    assert!(block_on(set.after_navigate(&page, &NavOutcome::new("https://a.test/"))).is_empty());
    assert!(set.interest().is_empty());
    assert!(
        set.protocol_events().is_empty(),
        "expected no protocol events"
    );
    let request = RequestView::new("https://a.test/i.png", "GET", ResourceKind::Image);
    assert_eq!(
        block_on(set.on_request(&request)),
        RequestDecision::Continue
    );
    assert!(block_on(set.on_response(&ResponseView::new(&request, 200, "image/png"))).is_empty());
    assert!(set.extra_headers(&request).is_empty());
    assert!(
        block_on(set.on_protocol_event(&browser, &ProtocolEvent::new("Log.entryAdded", json!({}))))
            .is_empty()
    );
    let test = TestInfo::new("t");
    assert!(block_on(set.on_test_start(&test)).is_empty());
    let (verdict, failures) = block_on(set.on_test_end(&test, &TestOutcome::Passed, Some(&page)));
    assert_eq!((verdict, failures.len()), (TestVerdict::Keep, 0));
    assert!(block_on(set.before_close(&browser)).is_empty());
    assert_eq!(page.calls(), []);
    assert_eq!(browser.calls(), []);
    assert!(set.task_names().is_empty(), "expected no task names");
    assert!(matches!(
        set.task("block-resources")
            .err()
            .expect("expected Err result"),
        PluginError::Config(_)
    ));
    assert!(set.job_runner("block-resources").is_err());
}

#[test]
fn for_launch_and_duplicate_names_still_work() {
    let set = set();
    let fresh = set.for_launch();
    assert_eq!(fresh.names(), set.names());
    let grown = set
        .with(BlockResources {
            patterns: Vec::new(),
        })
        .expect_err("duplicate plugin name should fail");
    assert!(matches!(grown, PluginError::DuplicateName(_)));
}

#[test]
fn legacy_plugin_emits_deprecation_warning_once_in_non_strict_set() {
    use std::fmt::Write as _;
    use std::sync::{Arc, Mutex};
    use tracing::Subscriber;

    #[derive(Default)]
    struct WarningCapture {
        warnings: Arc<Mutex<Vec<String>>>,
    }

    struct MsgVisitor<'a>(&'a mut String);
    impl tracing::field::Visit for MsgVisitor<'_> {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            if field.name() == "message" {
                let _ = write!(self.0, "{value:?}");
            }
        }
    }

    impl Subscriber for WarningCapture {
        fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
            *metadata.level() <= tracing::Level::WARN
        }
        fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            if *event.metadata().level() == tracing::Level::WARN {
                let mut msg = String::new();
                event.record(&mut MsgVisitor(&mut msg));
                self.warnings.lock().expect("acquire mutex lock").push(msg);
            }
        }
        fn enter(&self, _span: &tracing::span::Id) {}
        fn exit(&self, _span: &tracing::span::Id) {}
    }

    let warnings = Arc::new(Mutex::new(Vec::new()));
    let subscriber = WarningCapture {
        warnings: Arc::clone(&warnings),
    };
    let _guard = tracing::subscriber::set_default(subscriber);

    let set = set();
    let page = RecordingPage::new();
    block_on(set.on_page_created(&page)).expect("on_page_created hook should succeed");
    block_on(set.on_page_created(&page)).expect("on_page_created hook should succeed");
    set.check(&LaunchContext {
        engine: Engine::Cdp,
        family: BrowserFamily::Chromium,
        headless: true,
        connecting: false,
    })
    .expect("plugin compatibility check should succeed");

    let captured = warnings.lock().expect("acquire mutex lock");
    assert_eq!(
        captured.len(),
        1,
        "expected exactly 1 deprecation warning: {captured:?}"
    );
    assert!(
        captured[0].contains("Metadata::legacy()"),
        "{:?}",
        captured[0]
    );
}
