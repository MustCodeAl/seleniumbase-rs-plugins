//! Fakes shared by the batcher's tests: a plugin with a job runner whose
//! behaviour a test picks, and a rig that runs the batcher's task against the
//! plugin API's fake browser.

#![expect(
    dead_code,
    reason = "shared test helpers used across multiple integration test binaries"
)]

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use seleniumbase_rs_plugin::{
    Capability, Category, Clock, Configurable, JobRunner, Metadata, NoPrompt, PageHandle, Plugin,
    PluginError, PluginSet, Result, Sink, TaskContext, async_trait,
};
use seleniumbase_rs_plugin_batcher::Batcher;
use seleniumbase_rs_plugin_testing::{ManualTimer, RecordingBrowser, VecSink, block_on};
use serde_json::{Value, json};

/// Gives the other futures a turn: pending once, then ready.
pub(crate) struct YieldNow(bool);

pub(crate) fn yield_now() -> YieldNow {
    YieldNow(false)
}

impl Future for YieldNow {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.0 {
            Poll::Ready(())
        } else {
            self.0 = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

/// What a [`Worker`] does with a job.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Mode {
    /// Answers `{"echo": job}`.
    Echo,
    /// Fails with a browser error for the first `n` tries of a job, then
    /// answers `{"echo": job, "tries": tries}`.
    FailTimes(usize),
    /// Fails, with a browser error, every job whose `n` is odd.
    FailOdd,
    /// Fails like a navigation a plugin cancelled.
    Cancelled,
    /// Fails like a request a plugin blocked.
    Blocked,
    /// Fails because the plugin lacks a capability.
    Capability,
    /// Never answers.
    Stuck,
    /// Evaluates a script in the tab it got and answers `{"value": ...}`.
    Evaluate,
}

/// A plugin with a job runner. A job is `{"n": id, "yields": k}`: the runner
/// gives the other jobs `k` turns before it acts.
pub(crate) struct Worker {
    name: &'static str,
    mode: Mode,
    tries: Mutex<HashMap<u64, usize>>,
    total: AtomicUsize,
}

impl Worker {
    pub(crate) fn new(name: &'static str, mode: Mode) -> Arc<Self> {
        Arc::new(Self {
            name,
            mode,
            tries: Mutex::default(),
            total: AtomicUsize::new(0),
        })
    }

    /// How often the runner was called.
    pub(crate) fn total(&self) -> usize {
        self.total.load(Ordering::SeqCst)
    }

    /// How often the runner was called for the job `job_index`.
    pub(crate) fn tries_of(&self, job_index: u64) -> usize {
        seleniumbase_rs_plugin::lock_unpoisoned(&self.tries)
            .get(&job_index)
            .copied()
            .unwrap_or(0)
    }
}

#[async_trait]
impl Plugin for Worker {
    fn name(&self) -> &str {
        self.name
    }

    fn metadata(&self) -> Metadata {
        Metadata::new(Category::Core)
            .capabilities([Capability::PageEvaluate, Capability::PageNavigate])
    }

    fn job_runner(&self) -> Option<&dyn JobRunner> {
        Some(self)
    }
}

#[async_trait]
impl JobRunner for Worker {
    async fn run_job(&self, page: &dyn PageHandle, job: &Value) -> Result<Value> {
        self.total.fetch_add(1, Ordering::SeqCst);
        let job_index = job["n"].as_u64().unwrap_or(0);
        let tries = {
            let mut tries = seleniumbase_rs_plugin::lock_unpoisoned(&self.tries);
            let entry = tries.entry(job_index).or_default();
            *entry += 1;
            *entry
        };
        for _ in 0..job["yields"].as_u64().unwrap_or(0) {
            yield_now().await;
        }
        match self.mode {
            Mode::FailTimes(failures) if tries <= failures => Err(PluginError::other(format!(
                "net::ERR_CONNECTION_RESET (try {tries})"
            ))),
            Mode::FailTimes(_) => Ok(json!({ "echo": job, "tries": tries })),
            Mode::FailOdd if job_index % 2 == 1 => Err(PluginError::other("net::ERR_FAILED")),
            Mode::Echo | Mode::FailOdd => Ok(json!({ "echo": job })),
            Mode::Cancelled => Err(PluginError::NavigationCancelled {
                plugin: "policy".into(),
                url: "https://a.test/".into(),
                reason: "not allowed".into(),
            }),
            Mode::Blocked => Err(PluginError::other(
                "navigation failed: net::ERR_BLOCKED_BY_CLIENT",
            )),
            Mode::Capability => Err(PluginError::Capability {
                plugin: self.name.into(),
                capability: "page.navigate".into(),
                reason: "not granted".into(),
            }),
            Mode::Stuck => std::future::pending().await,
            Mode::Evaluate => page
                .evaluate("1 + 1")
                .await
                .map(|value| json!({ "value": value })),
        }
    }
}

/// A plugin without a job runner.
pub(crate) struct Plain;

#[async_trait]
impl Plugin for Plain {
    fn name(&self) -> &'static str {
        "plain"
    }

    fn metadata(&self) -> Metadata {
        Metadata::new(Category::Core)
    }
}

/// The batcher built from `options`.
pub(crate) fn batcher(options: &Value) -> Batcher {
    Batcher::configure(options).expect("configure test batcher")
}

/// A strict set with the batcher and the workers.
#[expect(
    clippy::needless_pass_by_value,
    reason = "test helper accepts owned json!(...) values across call sites"
)]
pub(crate) fn set_with(options: Value, workers: &[&Arc<Worker>]) -> PluginSet {
    let mut set = PluginSet::strict()
        .with(batcher(&options))
        .expect("register batcher");
    for worker in workers {
        let worker_clone = Arc::clone(*worker);
        let plugin: Arc<dyn Plugin> = worker_clone;
        set = set.with_shared(plugin).expect("register worker plugin");
    }
    set
}

/// `count` jobs `{"n": i, "yields": yields, "url": ...}`.
pub(crate) fn jobs(count: u64, yields: u64) -> Value {
    json!({ "jobs": (0..count)
        .map(|n| json!({ "n": n, "yields": yields, "url": format!("https://a.test/{n}") }))
        .collect::<Vec<_>>() })
}

/// The `index` of each line, in the order they were written.
pub(crate) fn indexes(lines: &[Value]) -> Vec<u64> {
    lines
        .iter()
        .map(|line| line["index"].as_u64().expect("numeric job index"))
        .collect()
}

/// A fake browser that counts contexts and tabs, a sink, and a clock that
/// moves when a test says so.
pub(crate) struct Rig {
    pub(crate) browser: RecordingBrowser,
    pub(crate) sink: VecSink,
    pub(crate) timer: Arc<ManualTimer>,
    pub(crate) clock: Clock,
}

impl Rig {
    pub(crate) fn new() -> Self {
        Self::with_browser(RecordingBrowser::builder().contexts().build())
    }

    pub(crate) fn with_browser(browser: RecordingBrowser) -> Self {
        let timer = Arc::new(ManualTimer::new());
        let timer_clone = Arc::clone(&timer);
        Self {
            browser,
            sink: VecSink::new(),
            clock: Clock::new(timer_clone),
            timer,
        }
    }

    /// Runs the batcher's task to the end. The fakes never wait, so no time
    /// has to pass.
    pub(crate) fn run(&self, set: &PluginSet, input: &Value) -> Result<Value> {
        self.run_with(set, input, &self.sink)
    }

    pub(crate) fn run_with(
        &self,
        set: &PluginSet,
        input: &Value,
        sink: &dyn Sink,
    ) -> Result<Value> {
        let cx = TaskContext::new(&self.browser, input, sink, set, &self.clock, &NoPrompt);
        block_on(
            set.task("batcher")
                .expect("batcher task registered")
                .run(&cx),
        )
    }
}

/// Polls `future` once with a waker that does nothing.
pub(crate) fn poll_once<F: Future + ?Sized>(future: &mut Pin<&mut F>) -> Poll<F::Output> {
    future
        .as_mut()
        .poll(&mut Context::from_waker(std::task::Waker::noop()))
}
