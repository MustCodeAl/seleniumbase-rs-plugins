//! The task: the jobs go to a browser context in chunks, a few tabs work at a
//! time, and every job ends as one line for the sink.

use std::pin::Pin;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use futures_util::stream::{self, Stream, StreamExt};
use seleniumbase_rs_plugin::{
    BrowserHandle, ContextHandle, ContextSettings, JobRunner, PageHandle, PluginError, Result,
    TaskContext,
};
use serde_json::{Value, json};

use crate::config::BatcherConfig;
use crate::config::NAME;
use crate::job::{self, Failure, Finished, Next};
use crate::pace::{HostQueue, extract_host, parse_retry_after};
use crate::resume::ResumeLog;
use crate::schedule::{MonotonicScheduleAnchor, RunAt};

/// Who does the work of a job.
enum Runner<'a> {
    /// The built-in runner: open the URL, record its title.
    Open,
    /// The job runner of another plugin of the set.
    Plugin {
        name: &'a str,
        runner: &'a dyn JobRunner,
    },
}

/// A job that still has to run: its place in the input, the job and its name
/// in the resume file.
struct Pending<'a> {
    index: usize,
    job: &'a Value,
    key: String,
}

/// What the summary counts.
#[derive(Default)]
struct Tally {
    ok: u64,
    failed: u64,
    skipped: u64,
    retried: u64,
    chunks: u64,
    jobs: Vec<Value>,
    chunk_metrics: Vec<Value>,
}

/// Runs the task `cx` describes with the options `config`.
pub(crate) async fn run(config: &BatcherConfig, cx: &TaskContext<'_>) -> Result<Value> {
    let jobs = job::parse_jobs(cx.input(), config.max_jobs)?;
    let runner = if config.opens() {
        Runner::Open
    } else {
        let runner = cx.plugins().job_runner(&config.runner).map_err(|error| {
            PluginError::config_source(format!("batcher: runner `{}`", config.runner), error)
        })?;
        Runner::Plugin {
            name: &config.runner,
            runner,
        }
    };
    let mut resume = match config.resume_file.as_ref() {
        Some(path) => Some(ResumeLog::open_async(path.clone()).await?),
        None => None,
    };
    let mut tally = Tally::default();
    let mut pending = Vec::with_capacity(jobs.len());
    for (index, job) in jobs.iter().enumerate() {
        // Validate `run_at` schedules upfront so invalid jobs fail before launching any browser context.
        let _ = RunAt::from_job(job)?;
        let key = job::job_key(&config.runner, job);
        if resume.as_ref().is_some_and(|log| log.is_done(&key)) {
            tally.skipped += 1;
            cx.sink().record(&job::skipped_line(index, job))?;
            tally.jobs.push(json!({
                "chunk": Value::Null,
                "index": index,
                "status": "skipped",
                "attempts": 0,
                "duration_ms": 0,
            }));
        } else {
            pending.push(Pending { index, job, key });
        }
    }

    let anchor = MonotonicScheduleAnchor::now();
    let host_queue = config.qps_per_host.map(|qps| {
        HostQueue::new(
            usize::try_from(qps).unwrap_or(usize::MAX),
            Duration::from_secs(1),
        )
    });
    let run = Run {
        config,
        cx,
        runner,
        anchor,
        next_rate_slot: Mutex::new(None),
        host_queue,
    };
    let browser = cx.plugins().guarded_browser(NAME, cx.browser())?;
    for (number, chunk) in pending.chunks(config.chunk_size).enumerate() {
        let context = browser.new_context(ContextSettings::new()).await?;
        tally.chunks += 1;
        let done = run
            .chunk(&*context, number, chunk, &mut resume, &mut tally)
            .await;
        // Dispose the context unconditionally because this run owns it even if the chunk fails.
        if context.dispose().await.is_err() {
            // Best-effort cleanup because this run owns the context even when the chunk fails.
        }
        done?;
    }
    Ok(json!({
        "total": jobs.len(),
        "ok": tally.ok,
        "failed": tally.failed,
        "skipped": tally.skipped,
        "retried": tally.retried,
        "chunks": tally.chunks,
        "jobs": tally.jobs,
        "chunk_metrics": tally.chunk_metrics,
    }))
}

/// The options, the task's context and the runner, shared by every job.
struct Run<'a, 'cx> {
    config: &'a BatcherConfig,
    cx: &'a TaskContext<'cx>,
    runner: Runner<'a>,
    anchor: MonotonicScheduleAnchor,
    next_rate_slot: Mutex<Option<Instant>>,
    host_queue: Option<HostQueue>,
}

impl Run<'_, '_> {
    /// Enforce `rate_limit_per_sec` if configured, pacing attempts without holding a lock across `.await`.
    async fn pace_rate_limit(&self) {
        let Some(rps) = self.config.rate_limit_per_sec else {
            return;
        };
        let interval = Duration::from_secs_f64(1.0 / f64::from(rps));
        let wait = {
            let mut slot = seleniumbase_rs_plugin::lock_unpoisoned(&self.next_rate_slot);
            let now = Instant::now();
            let target = match *slot {
                Some(next) if next > now => next,
                _ => now,
            };
            *slot = Some(target + interval);
            target.saturating_duration_since(now)
        };
        if !wait.is_zero() {
            self.cx.clock().sleep(wait).await;
        }
    }

    /// Runs the jobs of one chunk in `context`, at most `concurrency` at a
    /// time, and writes their lines as they finish (or, with `ordered`, in the
    /// order of the input).
    ///
    /// A job that fails is a line, not an error. An error ends the chunk: a
    /// missing capability, a sink that cannot write, a resume file that cannot
    /// be written.
    async fn chunk(
        &self,
        context: &dyn ContextHandle,
        number: usize,
        chunk: &[Pending<'_>],
        resume: &mut Option<ResumeLog>,
        tally: &mut Tally,
    ) -> Result<()> {
        let chunk_started = Instant::now();
        let mut chunk_ok = 0_u64;
        let mut chunk_failed = 0_u64;
        let mut chunk_retried = 0_u64;
        let jobs = stream::iter(chunk).map(|pending| self.job(context, number, pending));
        let width = self.config.concurrency;
        let mut finished: Pin<Box<dyn Stream<Item = Result<Finished>> + Send + '_>> =
            if self.config.ordered {
                Box::pin(jobs.buffered(width))
            } else {
                Box::pin(jobs.buffer_unordered(width))
            };
        while let Some(done) = finished.next().await {
            let done = done?;
            self.cx.sink().record(&done.line())?;
            let retries = done.retries();
            tally.retried += retries;
            chunk_retried += retries;
            let status = if done.is_ok() {
                tally.ok += 1;
                chunk_ok += 1;
                "ok"
            } else {
                tally.failed += 1;
                chunk_failed += 1;
                "failed"
            };
            tally.jobs.push(json!({
                "chunk": done.chunk,
                "index": done.index,
                "status": status,
                "attempts": done.attempts,
                "duration_ms": done.duration_ms,
            }));
            if !done.is_ok() {
                continue;
            }
            // Record resume progress only after the sink line so a crash in between retries the job.
            if let (Some(log), Ok(at)) = (
                resume.as_mut(),
                chunk.binary_search_by_key(&done.index, |pending| pending.index),
            ) {
                log.mark_async(&chunk[at].key, done.index).await?;
            }
        }
        tally.chunk_metrics.push(json!({
            "chunk": number,
            "total": chunk.len(),
            "ok": chunk_ok,
            "failed": chunk_failed,
            "retried": chunk_retried,
            "duration_ms": u64::try_from(chunk_started.elapsed().as_millis()).unwrap_or(u64::MAX),
        }));
        Ok(())
    }

    /// Runs one job, honoring any `run_at` schedule and retrying after jittered backoff.
    async fn job(
        &self,
        context: &dyn ContextHandle,
        number: usize,
        pending: &Pending<'_>,
    ) -> Result<Finished> {
        if let Some(run_at) = RunAt::from_job(pending.job)? {
            self.anchor.wait_for(self.cx.clock(), &run_at).await;
        }
        let host = pending
            .job
            .get("url")
            .and_then(Value::as_str)
            .map(extract_host);
        let job_started = Instant::now();
        let mut attempts = 0_u32;
        let answer = loop {
            attempts += 1;
            self.pace_rate_limit().await;
            if let (Some(queue), Some(host)) = (&self.host_queue, host.as_deref()) {
                queue.acquire(host, self.cx.clock().clone()).await;
            }
            let error = match self.attempt(context, pending.job).await {
                Ok(result) => {
                    const HTTP_TOO_MANY_REQUESTS: u64 = 429;
                    if let (Some(queue), Some(host)) = (&self.host_queue, host.as_deref())
                        && result.get("status").and_then(Value::as_u64)
                            == Some(HTTP_TOO_MANY_REQUESTS)
                        && attempts <= u32::from(self.config.retries)
                    {
                        let retry_after = retry_after_from_value(&result);
                        queue.record_rate_limit(host, self.cx.clock().now_ms(), retry_after);
                        continue;
                    }
                    break Ok(result);
                }
                Err(error) => error,
            };
            match job::next_step(&error) {
                Next::Abort => return Err(error),
                Next::Retry if attempts <= u32::from(self.config.retries) => {
                    const SPLITMIX64_GAMMA: u64 = 0x9e37_79b9_7f4a_7c15;
                    let entropy = u64::try_from(pending.index)
                        .unwrap_or(u64::MAX)
                        .wrapping_mul(SPLITMIX64_GAMMA);
                    self.cx
                        .clock()
                        .sleep(self.config.backoff_with_jitter(attempts, entropy))
                        .await;
                }
                _ => {
                    break Err(Failure {
                        denied: job::is_denial(&error),
                        message: error.to_string(),
                    });
                }
            }
        };
        Ok(Finished {
            chunk: number,
            index: pending.index,
            job: pending.job.clone(),
            attempts,
            duration_ms: u64::try_from(job_started.elapsed().as_millis()).unwrap_or(u64::MAX),
            answer,
        })
    }

    /// One try: a new tab, the runner under the time limit, the tab closed.
    async fn attempt(&self, context: &dyn ContextHandle, job: &Value) -> Result<Value> {
        let page = context.new_page(None).await?;
        let timed = self
            .cx
            .clock()
            .timeout(self.config.job_timeout(), self.work(&*page, job))
            .await;
        // Close the tab unconditionally because this attempt owns it even on error or timeout.
        if page.close().await.is_err() {
            // Best-effort cleanup because this attempt owns the tab even on error or timeout.
        }
        timed.and_then(|inner| inner)
    }

    /// The work of a job in `page`. A plugin's runner gets the tab as that
    /// plugin sees it, with its capabilities and no more.
    async fn work(&self, page: &dyn PageHandle, job: &Value) -> Result<Value> {
        match &self.runner {
            Runner::Open => job::open(page, job).await,
            Runner::Plugin { name, runner } => {
                if self.config.warms_up() {
                    job::warm_up(page, job).await?;
                }
                let guarded = self.cx.plugins().guarded_page(name, page)?;
                runner.run_job(&guarded, job).await
            }
        }
    }
}

fn retry_after_from_value(value: &Value) -> Option<Duration> {
    if let Some(secs) = value.get("retry_after_secs").and_then(Value::as_u64) {
        return Some(Duration::from_secs(secs));
    }
    let headers = value.get("headers").and_then(Value::as_object)?;
    let pairs: Vec<(String, String)> = headers
        .iter()
        .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_owned())))
        .collect();
    parse_retry_after(&pairs)
}
