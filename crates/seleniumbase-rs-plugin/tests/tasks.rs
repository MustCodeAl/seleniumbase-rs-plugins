//! Tasks, job runners, the clock and the timer.

use std::sync::Arc;
use std::time::Duration;

use seleniumbase_rs_plugin::{
    ArtifactWriter, Capability, Category, Clock, DirArtifactWriter, JobRunner,
    MemoryArtifactWriter, Metadata, NoPrompt, NullSink, PageHandle, Plugin, PluginError, PluginSet,
    Prompt, Result, Sink, Task, TaskContext, Timer, async_trait, validate_artifact_path,
};
use seleniumbase_rs_plugin_testing::{
    Call, ManualTimer, RecordingBrowser, RecordingPage, VecSink, block_on,
};
use serde_json::{Value, json};

/// A plugin with a task that records its input and runs a job through another
/// plugin's runner.
struct Worker {
    name: &'static str,
    with_task: bool,
    caps: Vec<Capability>,
}

impl Worker {
    fn new(name: &'static str) -> Self {
        Self {
            name,
            with_task: true,
            caps: vec![Capability::Task],
        }
    }
}

#[async_trait]
impl Plugin for Worker {
    fn name(&self) -> &str {
        self.name
    }
    fn metadata(&self) -> Metadata {
        Metadata::new(Category::Core).capabilities(self.caps.clone())
    }
    fn task(&self) -> Option<&dyn Task> {
        if self.with_task { Some(self) } else { None }
    }
    fn job_runner(&self) -> Option<&dyn JobRunner> {
        Some(self)
    }
}

#[async_trait]
impl Task for Worker {
    async fn run(&self, cx: &TaskContext<'_>) -> Result<Value> {
        cx.sink().record(&json!({"started": cx.input()}))?;
        let page = RecordingPage::new();
        let echoed = cx
            .plugins()
            .job_runner(self.name)?
            .run_job(&page, &json!({"url": "https://x.test/"}))
            .await?;
        cx.sink().record(&echoed)?;
        let stuck = cx
            .clock()
            .timeout(Duration::from_secs(30), std::future::pending::<()>())
            .await;
        Ok(json!({"timed_out": stuck.is_err(), "browser": cx.browser().id().as_str()}))
    }
}

#[async_trait]
impl JobRunner for Worker {
    async fn run_job(&self, page: &dyn PageHandle, job: &Value) -> Result<Value> {
        page.navigate(job["url"].as_str().unwrap_or_default())
            .await?;
        Ok(json!({"at": page.url().await?}))
    }
}

#[test]
fn a_task_gets_the_browser_input_sink_plugins_and_clock() {
    let set = PluginSet::new()
        .with(Worker::new("worker"))
        .expect("register plugin in PluginSet");
    let timer = Arc::new(ManualTimer::new());
    let timer_clone = Arc::clone(&timer);
    let clock = Clock::new(timer_clone);
    let browser = RecordingBrowser::new();
    let sink = VecSink::new();
    let input = json!({"depth": 2});
    let cx = TaskContext::new(&browser, &input, &sink, &set, &clock, &NoPrompt);
    let task = set.task("worker").expect("run plugin task");
    // The task waits on the clock for thirty seconds; the helper moves time on
    // whenever the task is pending, so its time limit runs out.
    let run = task.run(&cx);
    let mut run = std::pin::pin!(run);
    let summary = poll_with_timer(&mut run, &timer);
    assert_eq!(
        summary.expect("build summary"),
        json!({"timed_out": true, "browser": "unknown"})
    );
    assert_eq!(
        sink.lines(),
        [
            json!({"started": {"depth": 2}}),
            json!({"at": "https://x.test/"})
        ]
    );
}

/// Polls `future`; whenever it is pending, moves the timer an hour on.
fn poll_with_timer<T>(
    future: &mut std::pin::Pin<&mut impl std::future::Future<Output = T>>,
    timer: &ManualTimer,
) -> T {
    use std::task::{Context, Poll, Waker};
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..100 {
        if let Poll::Ready(value) = future.as_mut().poll(&mut cx) {
            return value;
        }
        timer.advance(Duration::from_secs(3600));
    }
    panic!("the task never finished");
}

#[test]
fn task_lookup_explains_each_way_it_can_fail() {
    let set = PluginSet::new()
        .with(Worker::new("worker"))
        .expect("register plugin in PluginSet")
        .with(Worker {
            with_task: false,
            ..Worker::new("no-task")
        })
        .expect("register plugin in PluginSet")
        .with(Worker {
            caps: Vec::new(),
            ..Worker::new("no-cap")
        })
        .expect("register plugin in PluginSet");
    assert!(set.task("worker").is_ok());
    let missing = set.task("ghost").err().expect("expected Err result");
    assert!(
        matches!(&missing, PluginError::Config(m) if m.contains("`ghost`")),
        "{missing:?}"
    );
    let none = set.task("no-task").err().expect("expected Err result");
    assert!(
        matches!(&none, PluginError::Config(m) if m.contains("offers no task")),
        "{none:?}"
    );
    let denied = set.task("no-cap").err().expect("expected Err result");
    assert!(
        matches!(&denied, PluginError::Capability { capability, .. } if capability == "task"),
        "{denied:?}"
    );
    assert_eq!(set.task_names(), ["worker", "no-cap"]);
}

#[test]
fn a_job_runner_is_found_by_plugin_name() {
    let set = PluginSet::new()
        .with(Worker::new("worker"))
        .expect("register plugin in PluginSet");
    let page = RecordingPage::new();
    let result = block_on(
        set.job_runner("worker")
            .expect("build job runner")
            .run_job(&page, &json!({"url": "https://y.test/"})),
    )
    .expect("run batcher job");
    assert_eq!(result, json!({"at": "https://y.test/"}));
    assert_eq!(
        page.calls(),
        [Call::Navigate("https://y.test/".into()), Call::Url]
    );
    assert!(set.job_runner("ghost").is_err());
}

#[test]
fn a_set_refuses_a_task_its_plugin_did_not_declare_a_capability_for() {
    use seleniumbase_rs_plugin::{BrowserFamily, Engine, LaunchContext};
    let launch = LaunchContext {
        engine: Engine::Cdp,
        family: BrowserFamily::Chromium,
        headless: true,
        connecting: false,
    };
    let set = PluginSet::new()
        .with(Worker {
            caps: Vec::new(),
            ..Worker::new("no-cap")
        })
        .expect("register plugin in PluginSet");
    let error = set.check(&launch).expect_err("check should fail");
    assert!(
        matches!(&error, PluginError::Capability { capability, .. } if capability == "task"),
        "{error:?}"
    );
    PluginSet::new()
        .with(Worker::new("worker"))
        .expect("register plugin in PluginSet")
        .check(&launch)
        .expect("plugin compatibility check should succeed");
}

#[test]
fn the_sink_and_prompt_defaults_do_nothing_or_refuse() {
    NullSink.record(&json!({})).expect("record entry");
    let error =
        block_on(NoPrompt.wait("sign in", &RecordingPage::new())).expect_err("wait should fail");
    assert!(matches!(error, PluginError::NotSupported(_)), "{error:?}");
}

#[test]
fn the_clock_times_out_a_future_and_lets_a_finished_one_through() {
    let timer = Arc::new(ManualTimer::new());
    let timer_clone = Arc::clone(&timer);
    let clock = Clock::new(timer_clone);
    let quick = clock.timeout(Duration::from_secs(5), async { 7 });
    assert_eq!(block_on(quick).expect("quick should succeed"), 7);
    let stuck = clock.timeout(Duration::from_secs(5), std::future::pending::<u8>());
    timer.advance(Duration::from_secs(4));
    timer.advance(Duration::from_secs(1));
    let error = block_on(stuck).expect_err("stuck should fail");
    assert!(
        matches!(error, PluginError::Timeout(d) if d == Duration::from_secs(5)),
        "{error:?}"
    );
    assert_eq!(error.to_string(), "timed out after 5s");
}

#[test]
fn a_sleep_ends_when_the_timer_reaches_it_and_now_follows_the_timer() {
    use std::task::{Context, Poll, Waker};

    let timer = ManualTimer::new();
    let before = timer.now_ms();
    let mut sleep = timer.sleep(Duration::from_secs(2));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(sleep.as_mut().poll(&mut cx).is_pending());
    timer.advance(Duration::from_millis(1999));
    assert!(sleep.as_mut().poll(&mut cx).is_pending());
    timer.advance(Duration::from_millis(1));
    assert_eq!(sleep.as_mut().poll(&mut cx), Poll::Ready(()));
    assert_eq!(timer.now_ms() - before, 2000);
    assert_eq!(
        timer.sleep(Duration::ZERO).as_mut().poll(&mut cx),
        Poll::Ready(())
    );
}

#[test]
fn task_context_artifacts_enforces_capability_and_path_safety() {
    let set = PluginSet::new()
        .with(Worker {
            caps: vec![Capability::Task, Capability::ArtifactsWrite],
            ..Worker::new("writer")
        })
        .expect("register plugin in PluginSet")
        .with(Worker::new("no-cap"))
        .expect("register plugin in PluginSet");
    let timer = Arc::new(ManualTimer::new());
    let clock = Clock::new(timer);
    let browser = RecordingBrowser::new();
    let sink = VecSink::new();
    let input = Value::Null;

    let without_writer = TaskContext::new(&browser, &input, &sink, &set, &clock, &NoPrompt);
    assert!(!without_writer.has_artifacts());
    assert!(matches!(
        without_writer
            .artifacts("writer")
            .err()
            .expect("expected Err result"),
        PluginError::NotSupported(_)
    ));
    assert!(matches!(
        without_writer.artifacts("no-cap").err().expect("expected Err result"),
        PluginError::Capability { capability, .. } if capability == "artifacts.write"
    ));

    let mem = Arc::new(MemoryArtifactWriter::new());
    let mem_clone = Arc::clone(&mem);
    let with_writer = TaskContext::new(&browser, &input, &sink, &set, &clock, &NoPrompt)
        .with_artifacts(mem_clone);
    assert!(with_writer.has_artifacts());
    let writer = with_writer
        .artifacts("writer")
        .expect("artifacts should succeed");
    writer
        .write("nested/report.json", br#"{"ok":1}"#)
        .expect("write file");
    assert_eq!(
        mem.get("nested/report.json")
            .expect("entry should be present"),
        br#"{"ok":1}"#
    );

    for bad in [
        "",
        ".",
        "..",
        "../escape",
        "/etc/passwd",
        "a/../../b",
        "a\0b",
        "a\\b",
    ] {
        assert!(
            validate_artifact_path(bad).is_err(),
            "expected invalid path `{bad}`"
        );
        assert!(writer.write(bad, b"x").is_err(), "{bad}");
    }

    let dir = tempfile::tempdir().expect("create temp directory");
    let dir_writer = DirArtifactWriter::new(dir.path());
    dir_writer
        .write("sub/out.txt", b"hello")
        .expect("write file");
    assert_eq!(
        std::fs::read(dir.path().join("sub/out.txt")).expect("read file bytes"),
        b"hello"
    );
    assert!(dir_writer.write("../escape.txt", b"bad").is_err());
}
