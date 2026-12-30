//! The batcher's task against the plugin API's fakes: no browser.

use std::time::Duration;

use seleniumbase_rs_plugin::{
    Capability, CapabilitySet, Configurable, ContextSettings, NoPrompt, Plugin, PluginError,
    PluginSet, TaskContext,
};
use seleniumbase_rs_plugin_batcher::Batcher;
use seleniumbase_rs_plugin_fetcher::Fetcher;
use seleniumbase_rs_plugin_testing::{Call, RecordingBrowser};
use serde_json::{Value, json};

use crate::support::{Mode, Plain, Rig, Worker, batcher, indexes, jobs, poll_once, set_with};

fn config_error(result: Result<Value, PluginError>) -> String {
    match result {
        Err(ref error) if error.is_config() => {
            error.config_message().unwrap_or_default().to_owned()
        }
        other => panic!("expected a configuration error, got {other:?}"),
    }
}

#[test]
fn ten_jobs_at_concurrency_two_write_ten_records_and_never_hold_more_than_two_tabs() {
    let worker = Worker::new("worker", Mode::Echo);
    let set = set_with(&json!({ "runner": "worker" }), &[&worker]);
    let rig = Rig::new();
    let summary = rig.run(&set, &jobs(10, 3)).expect("run operation");
    assert_eq!(
        (
            summary["total"].as_u64(),
            summary["ok"].as_u64(),
            summary["failed"].as_u64(),
            summary["skipped"].as_u64(),
            summary["retried"].as_u64(),
            summary["chunks"].as_u64(),
        ),
        (Some(10), Some(10), Some(0), Some(0), Some(0), Some(1))
    );
    assert_eq!(summary["jobs"].as_array().map(Vec::len), Some(10));
    assert_eq!(summary["chunk_metrics"].as_array().map(Vec::len), Some(1));
    assert_eq!(summary["chunk_metrics"][0]["ok"], 10);

    let lines = rig.sink.lines();
    assert_eq!(lines.len(), 10);
    let mut seen = indexes(&lines);
    seen.sort_unstable();
    assert_eq!(seen, (0..10).collect::<Vec<_>>());
    for line in &lines {
        assert_eq!(line["chunk"], 0);
        assert_eq!(line["outcome"]["status"], "ok");
        assert_eq!(line["outcome"]["attempts"], 1);
        assert_eq!(line["outcome"]["result"]["echo"], line["job"]);
    }

    assert_eq!(rig.browser.max_live_pages(), 2);
    assert!(rig.browser.max_live_contexts() <= 2);
    assert_eq!(rig.browser.max_live_contexts(), 1);
    assert_eq!(rig.browser.pages_made(), 10);
    assert_eq!(rig.browser.live_pages(), 0);
    assert_eq!(rig.browser.live_contexts(), 0);
    assert_eq!(worker.total(), 10);
}

#[test]
fn the_number_of_tabs_at_work_follows_concurrency_and_the_number_of_jobs() {
    for (width, count, expected) in [(1, 6, 1), (3, 12, 3), (4, 12, 4), (8, 3, 3), (32, 40, 32)] {
        let worker = Worker::new("worker", Mode::Echo);
        let set = set_with(
            &json!({ "runner": "worker", "concurrency": width, "chunk_size": 100 }),
            &[&worker],
        );
        let rig = Rig::new();
        rig.run(&set, &jobs(count, 4)).expect("run operation");
        assert_eq!(
            rig.browser.max_live_pages(),
            expected,
            "concurrency {width}, {count} jobs"
        );
        assert_eq!(
            u64::try_from(rig.sink.lines().len()).expect("sink length fits in u64"),
            count
        );
        assert_eq!(rig.browser.live_pages(), 0);
    }
}

#[test]
fn a_chunk_is_a_context_of_its_own_and_chunks_run_one_after_the_other() {
    let worker = Worker::new("worker", Mode::Echo);
    let set = set_with(
        &json!({ "runner": "worker", "chunk_size": 3, "ordered": true }),
        &[&worker],
    );
    let rig = Rig::new();
    let summary = rig.run(&set, &jobs(7, 2)).expect("run operation");
    assert_eq!(summary["chunks"], 3);
    assert_eq!(rig.browser.contexts_made(), 3);
    assert_eq!(rig.browser.max_live_contexts(), 1);
    assert_eq!(rig.browser.live_contexts(), 0);

    let lines = rig.sink.lines();
    let chunks: Vec<u64> = lines
        .iter()
        .map(|l| l["chunk"].as_u64().expect("JSON value should be u64"))
        .collect();
    assert_eq!(chunks, [0, 0, 0, 1, 1, 1, 2]);
    assert_eq!(indexes(&lines), [0, 1, 2, 3, 4, 5, 6]);

    let contexts = rig.browser.contexts();
    let sizes: Vec<usize> = contexts.iter().map(|c| c.pages().len()).collect();
    assert_eq!(sizes, [3, 3, 1]);
    assert!(
        contexts
            .iter()
            .all(seleniumbase_rs_plugin_testing::FakeContext::disposed)
    );
    let made = rig
        .browser
        .calls()
        .into_iter()
        .filter(|call| matches!(call, Call::NewContext(_)))
        .count();
    assert_eq!(made, 3);
    assert!(
        contexts
            .iter()
            .all(|c| *c.settings() == ContextSettings::new())
    );
}

#[test]
fn records_come_in_the_order_the_jobs_finish_unless_ordered_asks_for_the_input_order() {
    let input = json!({ "jobs": [
        { "n": 0, "yields": 6 }, { "n": 1, "yields": 0 }, { "n": 2, "yields": 0 },
    ]});
    for (ordered, expected) in [(false, vec![1, 2, 0]), (true, vec![0, 1, 2])] {
        let worker = Worker::new("worker", Mode::Echo);
        let set = set_with(
            &json!({ "runner": "worker", "concurrency": 2, "ordered": ordered }),
            &[&worker],
        );
        let rig = Rig::new();
        rig.run(&set, &input).expect("run operation");
        assert_eq!(indexes(&rig.sink.lines()), expected, "ordered = {ordered}");
    }
}

#[test]
fn a_failing_job_is_tried_again_up_to_retries_and_the_record_says_how_often() {
    let input = jobs(1, 0);
    for (retries, ok, attempts) in [(2_u32, true, 3_usize), (1, false, 2), (0, false, 1)] {
        let worker = Worker::new("worker", Mode::FailTimes(2));
        let set = set_with(
            &json!({ "runner": "worker", "retries": retries, "backoff_ms": 0 }),
            &[&worker],
        );
        let rig = Rig::new();
        let summary = rig.run(&set, &input).expect("run operation");
        let line = &rig.sink.lines()[0];
        assert_eq!(line["outcome"]["attempts"], attempts, "retries {retries}");
        assert_eq!(worker.total(), attempts);
        assert_eq!(summary["retried"], attempts - 1);
        if ok {
            assert_eq!(line["outcome"]["status"], "ok");
            assert_eq!(line["outcome"]["result"]["tries"], 3);
            assert_eq!(summary["ok"], 1);
        } else {
            assert_eq!(line["outcome"]["status"], "failed");
            assert!(
                line["outcome"]["error"]
                    .as_str()
                    .expect("JSON value should be a string")
                    .contains(&format!("ERR_CONNECTION_RESET (try {attempts})")),
                "{line}"
            );
            assert!(line["outcome"].get("denied").is_none());
            assert_eq!(summary["failed"], 1);
        }
        assert_eq!(rig.browser.pages_made(), attempts);
        assert_eq!(rig.browser.live_pages(), 0);
    }
}

#[test]
fn a_job_a_plugin_denied_is_never_tried_again() {
    for (mode, text) in [
        (Mode::Cancelled, "cancelled by plugin policy"),
        (Mode::Blocked, "ERR_BLOCKED_BY_CLIENT"),
    ] {
        let worker = Worker::new("worker", Mode::Echo);
        let denying = Worker::new("denier", mode);
        let set = set_with(
            &json!({ "runner": "denier", "retries": 3, "backoff_ms": 0 }),
            &[&worker, &denying],
        );
        let rig = Rig::new();
        let summary = rig.run(&set, &jobs(2, 0)).expect("run operation");
        assert_eq!(denying.total(), 2, "{text}: one try for each job");
        let lines = rig.sink.lines();
        for line in &lines {
            assert_eq!(line["outcome"]["status"], "failed");
            assert_eq!(line["outcome"]["attempts"], 1);
            assert_eq!(line["outcome"]["denied"], true);
            assert!(
                line["outcome"]["error"]
                    .as_str()
                    .expect("JSON value should be a string")
                    .contains(text)
            );
        }
        assert_eq!(summary["failed"], 2);
        assert_eq!(summary["retried"], 0);
    }
}

#[test]
fn a_bad_job_is_a_failed_line_and_is_not_tried_again() {
    let set = PluginSet::strict()
        .with(batcher(&json!({ "retries": 3, "backoff_ms": 0 })))
        .expect("register plugin in PluginSet");
    let rig = Rig::new();
    let input = json!({ "jobs": [
        { "url": "ftp://a.test/" }, { "link": "https://a.test/" }, { "url": "https://a.test/ok" },
    ]});
    let summary = rig.run(&set, &input).expect("run operation");
    assert_eq!(summary["failed"], 2);
    assert_eq!(summary["ok"], 1);
    assert_eq!(summary["retried"], 0);
    let mut lines = rig.sink.lines();
    lines.sort_by_key(|l| l["index"].as_u64());
    assert!(
        lines[0]["outcome"]["error"]
            .as_str()
            .expect("JSON value should be a string")
            .contains("not an http or https")
    );
    assert!(
        lines[1]["outcome"]["error"]
            .as_str()
            .expect("JSON value should be a string")
            .contains("bad job")
    );
    assert_eq!(lines[2]["outcome"]["status"], "ok");
    assert!(lines.iter().all(|l| l["outcome"]["attempts"] == 1));
    assert_eq!(rig.browser.live_pages(), 0);
}

#[test]
fn a_missing_capability_ends_the_run_and_still_closes_the_context_and_its_tabs() {
    let worker = Worker::new("worker", Mode::Capability);
    let set = set_with(&json!({ "runner": "worker", "retries": 3 }), &[&worker]);
    let rig = Rig::new();
    let error = rig.run(&set, &jobs(6, 1)).expect_err("run should fail");
    assert!(
        matches!(&error, PluginError::Capability { capability, .. } if capability == "page.navigate"),
        "{error:?}"
    );
    assert!(
        rig.sink.lines().is_empty(),
        "expected no sink lines on missing capability"
    );
    assert_eq!(rig.browser.live_contexts(), 0);
    assert_eq!(rig.browser.live_pages(), 0);
    assert!(rig.browser.contexts()[0].disposed());
}

#[test]
fn the_pause_before_a_retry_doubles_by_the_clock() {
    let worker = Worker::new("worker", Mode::FailTimes(9));
    let set = set_with(
        &json!({ "runner": "worker", "retries": 3, "backoff_ms": 100, "concurrency": 1 }),
        &[&worker],
    );
    let rig = Rig::new();
    let input = jobs(1, 0);
    let cx = TaskContext::new(&rig.browser, &input, &rig.sink, &set, &rig.clock, &NoPrompt);
    let mut run = std::pin::pin!(set.task("batcher").expect("run plugin task").run(&cx));

    assert!(poll_once(&mut run).is_pending());
    assert_eq!(worker.total(), 1, "first try, then a pause of 100 ms");
    rig.timer.advance(Duration::from_millis(99));
    assert!(poll_once(&mut run).is_pending());
    assert_eq!(worker.total(), 1);
    rig.timer.advance(Duration::from_millis(1));
    assert!(poll_once(&mut run).is_pending());
    assert_eq!(worker.total(), 2, "second try, then 200 ms");
    rig.timer.advance(Duration::from_millis(199));
    assert!(poll_once(&mut run).is_pending());
    assert_eq!(worker.total(), 2);
    rig.timer.advance(Duration::from_millis(1));
    assert!(poll_once(&mut run).is_pending());
    assert_eq!(worker.total(), 3, "third try, then 400 ms");
    rig.timer.advance(Duration::from_millis(400));
    let summary = match poll_once(&mut run) {
        std::task::Poll::Ready(summary) => summary.expect("build summary"),
        std::task::Poll::Pending => panic!("the fourth try is the last"),
    };
    assert_eq!(worker.total(), 4);
    assert_eq!(summary["failed"], 1);
    assert_eq!(summary["retried"], 3);
}

#[test]
fn a_job_that_never_answers_is_cut_off_at_the_time_limit_and_its_tab_is_closed() {
    for (retries, attempts) in [(0_u8, 1_u64), (1, 2)] {
        let worker = Worker::new("worker", Mode::Stuck);
        let set = set_with(
            &json!({ "runner": "worker", "job_timeout_secs": 5, "retries": retries, "backoff_ms": 0 }),
            &[&worker],
        );
        let rig = Rig::new();
        let input = jobs(1, 0);
        let cx = TaskContext::new(&rig.browser, &input, &rig.sink, &set, &rig.clock, &NoPrompt);
        let mut run = std::pin::pin!(set.task("batcher").expect("run plugin task").run(&cx));

        assert!(poll_once(&mut run).is_pending());
        assert_eq!(rig.browser.live_pages(), 1);
        rig.timer.advance(Duration::from_secs(4));
        assert!(poll_once(&mut run).is_pending(), "one second left");
        let mut finished = None;
        for _ in 0..attempts {
            rig.timer.advance(Duration::from_secs(5));
            if let std::task::Poll::Ready(summary) = poll_once(&mut run) {
                finished = Some(summary.expect("build summary"));
            }
        }
        let summary = finished.expect("the run ended");
        assert_eq!(summary["failed"], 1);
        assert_eq!(summary["retried"], attempts - 1);
        let line = &rig.sink.lines()[0];
        assert_eq!(line["outcome"]["attempts"], attempts);
        assert_eq!(line["outcome"]["error"], "timed out after 5s");
        assert_eq!(rig.browser.live_pages(), 0);
        let pages = rig.browser.contexts()[0].pages();
        assert_eq!(
            u64::try_from(pages.len()).expect("page count fits in u64"),
            attempts
        );
        assert!(pages.iter().all(|page| page.calls().contains(&Call::Close)));
    }
}

#[test]
fn a_run_with_more_jobs_than_max_jobs_or_a_bad_input_opens_no_context() {
    let worker = Worker::new("worker", Mode::Echo);
    let set = set_with(&json!({ "runner": "worker", "max_jobs": 3 }), &[&worker]);
    let cases = [
        (jobs(4, 0), "batcher: too many jobs"),
        (json!({}), "needs `jobs`"),
        (Value::Null, "needs `jobs`"),
        (json!({ "jobs": [] }), "empty"),
        (json!({ "jobs": "a.test" }), "bad task input"),
        (json!({ "jobs": [1], "urls": ["a"] }), "bad task input"),
    ];
    for (input, expected) in cases {
        let rig = Rig::new();
        let message = config_error(rig.run(&set, &input));
        assert!(message.contains(expected), "{input}: {message}");
        assert_eq!(rig.browser.contexts_made(), 0);
        assert!(
            rig.sink.lines().is_empty(),
            "expected no sink lines for invalid task input"
        );
    }
    Rig::new().run(&set, &jobs(3, 0)).expect("run operation");
}

#[test]
fn a_browser_that_cannot_make_a_context_fails_the_run_before_any_job() {
    let worker = Worker::new("worker", Mode::Echo);
    let set = set_with(&json!({ "runner": "worker" }), &[&worker]);
    let rig = Rig::with_browser(
        RecordingBrowser::builder()
            .contexts()
            .build()
            .failing("new_context"),
    );
    let error = rig.run(&set, &jobs(3, 0)).expect_err("run should fail");
    assert!(error.to_string().contains("new_context failed"), "{error}");
    assert_eq!(worker.total(), 0);
    assert!(
        rig.sink.lines().is_empty(),
        "expected no sink lines when new_context fails"
    );
    // A browser that offers no contexts at all says so.
    let plain = Rig::with_browser(RecordingBrowser::new());
    let error = plain.run(&set, &jobs(1, 0)).expect_err("run should fail");
    assert!(matches!(error, PluginError::NotSupported(_)), "{error:?}");
}

#[test]
fn the_open_runner_opens_each_address_and_records_its_title_and_url() {
    let set = PluginSet::strict()
        .with(batcher(&json!({ "ordered": true })))
        .expect("register plugin in PluginSet");
    let rig = Rig::new();
    let input =
        json!({ "jobs": [{ "url": "https://a.test/1" }, { "url": "https://b.test/2?q=1" }] });
    let summary = rig.run(&set, &input).expect("run operation");
    assert_eq!(summary["ok"], 2);
    let lines = rig.sink.lines();
    assert_eq!(
        lines[0]["outcome"]["result"],
        json!({ "title": "", "url": "https://a.test/1" })
    );
    assert_eq!(
        lines[1]["outcome"]["result"],
        json!({ "title": "", "url": "https://b.test/2?q=1" })
    );
    let mut opened = Vec::new();
    for page in rig.browser.contexts()[0].pages() {
        match page.calls().as_slice() {
            [
                Call::Navigate(url),
                Call::Evaluate(script),
                Call::Url,
                Call::Close,
            ] => {
                assert_eq!(script, "document.title");
                opened.push(url.clone());
            }
            other => panic!("unexpected calls: {other:?}"),
        }
    }
    opened.sort();
    assert_eq!(opened, ["https://a.test/1", "https://b.test/2?q=1"]);
}

#[test]
fn a_runner_by_name_is_found_in_the_set_or_the_run_does_not_start() {
    let rig = Rig::new();
    let alone = PluginSet::strict()
        .with(batcher(&json!({ "runner": "ghost" })))
        .expect("register plugin in PluginSet");
    let message = config_error(rig.run(&alone, &jobs(1, 0)));
    assert!(message.contains("runner `ghost`"), "{message}");

    let set = PluginSet::strict()
        .with(batcher(&json!({ "runner": "plain" })))
        .expect("register plugin in PluginSet")
        .with(Plain)
        .expect("register plugin in PluginSet");
    let message = config_error(rig.run(&set, &jobs(1, 0)));
    assert!(
        message.contains("runner `plain`") && message.contains("offers no job runner"),
        "{message}"
    );
    assert_eq!(rig.browser.contexts_made(), 0);
}

#[test]
fn the_runner_of_another_plugin_gets_the_tab_with_that_plugins_capabilities_only() {
    let worker = Worker::new("worker", Mode::Evaluate);
    let set = set_with(&json!({ "runner": "worker" }), &[&worker]);
    let rig = Rig::new();
    rig.run(&set, &jobs(1, 0)).expect("run operation");
    assert_eq!(
        rig.sink.lines()[0]["outcome"]["result"],
        json!({ "value": null })
    );

    let mut grants = CapabilitySet::new();
    grants.insert(Capability::PageNavigate);
    let worker_plugin: std::sync::Arc<dyn Plugin> = worker;
    let set = PluginSet::strict()
        .with(batcher(&json!({ "runner": "worker" })))
        .expect("register plugin in PluginSet")
        .with_grants_shared(worker_plugin, grants)
        .expect("with grants shared should succeed");
    let rig = Rig::new();
    let error = rig.run(&set, &jobs(1, 0)).expect_err("run should fail");
    assert!(
        matches!(&error, PluginError::Capability { plugin, capability, .. }
            if plugin == "worker" && capability == "page.evaluate"),
        "{error:?}"
    );
    assert_eq!(rig.browser.live_pages(), 0);
    assert_eq!(rig.browser.live_contexts(), 0);
}

#[test]
fn the_fetcher_is_reached_by_name_and_its_tab_visits_the_site_first() {
    let fetcher = Fetcher::configure(&Value::Null).expect("configure plugin");
    let set = PluginSet::strict()
        .with(batcher(&json!({ "runner": "fetcher", "retries": 0 })))
        .expect("register plugin in PluginSet")
        .with(fetcher)
        .expect("register plugin in PluginSet");
    assert!(set.job_runner("fetcher").is_ok());
    let rig = Rig::new();
    let input = json!({ "jobs": [{ "url": "https://a.test/api/1" }] });
    let summary = rig.run(&set, &input).expect("run operation");
    assert_eq!(summary["failed"], 1);
    let error = rig.sink.lines()[0]["outcome"]["error"]
        .as_str()
        .expect("JSON value should be a string")
        .to_owned();
    assert!(
        error.contains("fetcher: unexpected reply from the page"),
        "{error}"
    );
    let calls = rig.browser.contexts()[0].pages()[0].calls();
    assert_eq!(calls[0], Call::Navigate("https://a.test/".into()));
    assert!(matches!(&calls[1], Call::Evaluate(script) if script.contains("https://a.test/api/1")));
    assert_eq!(calls[2], Call::Close);
}

#[test]
fn warm_up_visits_the_site_of_a_job_when_asked_and_not_otherwise() {
    let cases = [
        (json!({ "runner": "worker" }), vec![]),
        (
            json!({ "runner": "worker", "warm_up": true }),
            vec!["https://a.test/"],
        ),
        (json!({ "runner": "worker", "warm_up": false }), vec![]),
    ];
    for (options, expected) in cases {
        let worker = Worker::new("worker", Mode::Echo);
        let set = set_with(&options, &[&worker]);
        let rig = Rig::new();
        rig.run(
            &set,
            &json!({ "jobs": [{ "n": 0, "url": "https://A.test/page?x=1" }] }),
        )
        .expect("run operation");
        let navigations: Vec<String> = rig.browser.contexts()[0].pages()[0]
            .calls()
            .into_iter()
            .filter_map(|call| match call {
                Call::Navigate(url) => Some(url),
                _ => None,
            })
            .collect();
        assert_eq!(navigations, expected, "{options}");
    }
    let worker = Worker::new("worker", Mode::Echo);
    let set = set_with(&json!({ "runner": "worker", "warm_up": true }), &[&worker]);
    let rig = Rig::new();
    let summary = rig
        .run(
            &set,
            &json!({ "jobs": [{ "n": 0, "url": "file:///etc/hosts" }, { "n": 1 }] }),
        )
        .expect("run operation");
    assert_eq!(
        (summary["failed"].as_u64(), summary["ok"].as_u64()),
        (Some(1), Some(1))
    );
    assert_eq!(worker.total(), 1);
}

#[test]
fn the_task_is_found_by_name_and_does_nothing_until_it_is_polled() {
    let worker = Worker::new("worker", Mode::Echo);
    let set = set_with(&json!({ "runner": "worker" }), &[&worker]);
    assert_eq!(set.task_names(), ["batcher"]);
    let rig = Rig::new();
    let input = jobs(2, 0);
    let cx = TaskContext::new(&rig.browser, &input, &rig.sink, &set, &rig.clock, &NoPrompt);
    drop(set.task("batcher").expect("run plugin task").run(&cx));
    assert_eq!(rig.browser.contexts_made(), 0);
    assert_eq!(worker.total(), 0);
}

#[test]
fn run_at_epoch_and_cron_jitter_and_rate_limit_work_and_emit_metrics() {
    let worker = Worker::new("worker", Mode::FailTimes(1));
    let set = set_with(
        &json!({
            "runner": "worker",
            "retries": 1,
            "backoff_ms": 10,
            "jitter_ms": 20,
            "rate_limit_per_sec": 100
        }),
        &[&worker],
    );
    assert!(
        <Batcher as Configurable>::describe()
            .capabilities
            .covers(&Capability::JobRunner)
    );

    let rig = Rig::new();
    let input = json!({
        "jobs": [
            { "n": 0, "run_at": 1_000_000_000_i64 },
            { "n": 1, "run_at": "*/5 * * * *" }
        ]
    });
    let past_only = json!({
        "jobs": [
            { "n": 0, "run_at": 1_000_000_000_i64 },
            { "n": 1 }
        ]
    });
    let cx = TaskContext::new(
        &rig.browser,
        &past_only,
        &rig.sink,
        &set,
        &rig.clock,
        &NoPrompt,
    );
    let mut run = std::pin::pin!(set.task("batcher").expect("run plugin task").run(&cx));
    let mut summary = None;
    for _ in 0..20 {
        match poll_once(&mut run) {
            std::task::Poll::Ready(res) => {
                summary = Some(res.expect("expected Ok response"));
                break;
            }
            std::task::Poll::Pending => {
                rig.timer.advance(Duration::from_millis(50));
            }
        }
    }
    let summary = summary.expect("scheduled batcher run should complete");
    assert_eq!(summary["total"], 2);
    assert_eq!(summary["ok"], 2);
    assert_eq!(summary["retried"], 2);
    assert_eq!(summary["jobs"].as_array().map(Vec::len), Some(2));
    assert_eq!(summary["chunk_metrics"].as_array().map(Vec::len), Some(1));
    assert!(input["jobs"][1]["run_at"].is_string());
}

#[test]
fn qps_per_host_and_429_retry_after_pace_per_host() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::Poll;

    use seleniumbase_rs_plugin::{Category, JobRunner, Metadata, PageHandle, async_trait};

    struct RateLimitOnceRunner {
        calls: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl Plugin for RateLimitOnceRunner {
        fn name(&self) -> &'static str {
            "rl"
        }

        fn metadata(&self) -> Metadata {
            Metadata::new(Category::Core).capability(Capability::JobRunner)
        }

        fn job_runner(&self) -> Option<&dyn JobRunner> {
            Some(self)
        }
    }

    #[async_trait]
    impl JobRunner for RateLimitOnceRunner {
        async fn run_job(&self, _page: &dyn PageHandle, job: &Value) -> Result<Value, PluginError> {
            let call_index = self.calls.fetch_add(1, Ordering::SeqCst);
            if call_index == 0
                && job["url"]
                    .as_str()
                    .is_some_and(|url| url.contains("shop.example"))
            {
                Ok(json!({
                    "status": 429,
                    "headers": { "Retry-After": "2" }
                }))
            } else {
                Ok(json!({ "status": 200, "url": job["url"] }))
            }
        }
    }

    let calls = Arc::new(AtomicUsize::new(0));
    let runner = RateLimitOnceRunner {
        calls: Arc::clone(&calls),
    };
    let rig = Rig::new();
    let batch = Batcher::configure(&json!({
        "runner": "rl",
        "retries": 1,
        "qps_per_host": 1,
        "concurrency": 1,
        "warm_up": false
    }))
    .expect("configure plugin");
    let plugin_set = PluginSet::strict()
        .with(runner)
        .expect("register plugin in PluginSet")
        .with(batch)
        .expect("register plugin in PluginSet");
    let input = json!({
        "jobs": [
            { "url": "https://shop.example/a" }
        ]
    });
    let cx = TaskContext::new(
        &rig.browser,
        &input,
        &rig.sink,
        &plugin_set,
        &rig.clock,
        &NoPrompt,
    );
    let mut run = std::pin::pin!(
        plugin_set
            .task("batcher")
            .expect("run plugin task")
            .run(&cx)
    );
    assert!(
        poll_once(&mut run).is_pending(),
        "expected 2s Retry-After cooldown"
    );
    rig.timer.advance(Duration::from_secs(2));
    let Poll::Ready(res) = poll_once(&mut run) else {
        panic!("expected batcher run to finish after Retry-After");
    };
    let summary = res.expect("expected Ok response");
    assert_eq!(summary["ok"], 1);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}
