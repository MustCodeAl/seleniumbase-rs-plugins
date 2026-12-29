//! Adaptive concurrency pool (`AutoscaledPool`) with token-bucket rate limiting
//! and automatic scale-up / scale-down under error or HTTP `429` pressure.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use seleniumbase_rs_plugin::{PluginError, Result};
use serde::{Deserialize, Serialize};

const DEFAULT_MIN_CONCURRENCY: usize = 1;
const DEFAULT_MAX_CONCURRENCY: usize = 10;
const DEFAULT_DESIRED_CONCURRENCY: usize = 2;
const DEFAULT_ERROR_RATE_THRESHOLD: f64 = 0.15;
const OUTCOME_WINDOW_LEN: usize = 20;
pub(crate) const SECONDS_PER_MINUTE: f64 = 60.0;

/// Concurrency bounds, rate-limiting budget, and adaptive scaling thresholds for [`AutoscaledPool`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ConcurrencySettings {
    /// Minimum concurrency floor (must be `>= 1`).
    pub min_concurrency: usize,
    /// Maximum concurrency ceiling (must be `>= min_concurrency`).
    pub max_concurrency: usize,
    /// Initial target concurrency (`min_concurrency..=max_concurrency`).
    pub desired_concurrency: usize,
    /// Optional token-bucket ceiling on task starts per minute.
    pub max_tasks_per_minute: Option<u32>,
    /// Increment applied when scaling concurrency up on sustained clean completions.
    pub scale_up_step: usize,
    /// Decrement applied when scaling concurrency down on error or `429` pressure.
    pub scale_down_step: usize,
    /// Recent failure ratio (`0.0..=1.0`) above which concurrency scales down.
    pub error_rate_threshold: f64,
}

impl Default for ConcurrencySettings {
    fn default() -> Self {
        Self {
            min_concurrency: DEFAULT_MIN_CONCURRENCY,
            max_concurrency: DEFAULT_MAX_CONCURRENCY,
            desired_concurrency: DEFAULT_DESIRED_CONCURRENCY,
            max_tasks_per_minute: None,
            scale_up_step: 1,
            scale_down_step: 1,
            error_rate_threshold: DEFAULT_ERROR_RATE_THRESHOLD,
        }
    }
}

impl ConcurrencySettings {
    /// Creates default [`ConcurrencySettings`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets `min_concurrency`, `desired_concurrency`, and `max_concurrency`.
    #[must_use]
    pub const fn with_bounds(mut self, min: usize, desired: usize, max: usize) -> Self {
        self.min_concurrency = min;
        self.desired_concurrency = desired;
        self.max_concurrency = max;
        self
    }

    /// Enables token-bucket rate limiting at `max_tasks_per_minute`.
    #[must_use]
    pub const fn with_max_tasks_per_minute(mut self, max_tasks_per_minute: u32) -> Self {
        self.max_tasks_per_minute = Some(max_tasks_per_minute);
        self
    }

    /// Sets the recent error-rate threshold (`(0.0, 1.0]`) that triggers scale-down.
    #[must_use]
    pub const fn with_error_rate_threshold(mut self, threshold: f64) -> Self {
        self.error_rate_threshold = threshold;
        self
    }

    /// Validates all concurrency bounds and rate-limit settings.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::Config`] when any bound or threshold is out of range.
    pub fn validate(&self) -> Result<()> {
        if self.min_concurrency == 0 {
            return Err(PluginError::Config(
                "crawler: min_concurrency must be at least 1".to_owned(),
            ));
        }
        if self.max_concurrency < self.min_concurrency {
            return Err(PluginError::Config(
                "crawler: max_concurrency must be >= min_concurrency".to_owned(),
            ));
        }
        if self.desired_concurrency < self.min_concurrency
            || self.desired_concurrency > self.max_concurrency
        {
            return Err(PluginError::Config(
                "crawler: desired_concurrency must lie within min_concurrency..=max_concurrency"
                    .to_owned(),
            ));
        }
        if self.scale_up_step == 0 || self.scale_down_step == 0 {
            return Err(PluginError::Config(
                "crawler: scale_up_step and scale_down_step must be at least 1".to_owned(),
            ));
        }
        if self.max_tasks_per_minute == Some(0) {
            return Err(PluginError::Config(
                "crawler: max_tasks_per_minute must be > 0 when set".to_owned(),
            ));
        }
        if !self.error_rate_threshold.is_finite()
            || self.error_rate_threshold <= 0.0
            || self.error_rate_threshold > 1.0
        {
            return Err(PluginError::Config(
                "crawler: error_rate_threshold must be finite and in (0.0, 1.0]".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Outcome reported when releasing a completed task back to [`AutoscaledPool`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TaskOutcome {
    /// Task finished cleanly.
    Succeeded,
    /// Target signaled rate limiting (for example HTTP `429 Too Many Requests`).
    RateLimited,
    /// Task failed due to network, browser, or server error.
    Failed,
}

/// Decision returned by [`AutoscaledPool::try_acquire`] or [`AutoscaledPool::try_acquire_at`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AcquireDecision {
    /// A slot and rate-limit token were granted.
    Granted {
        /// Active in-flight tasks after granting this slot.
        active: usize,
        /// Current adaptive target concurrency.
        desired: usize,
    },
    /// Active tasks already reached the current `desired` concurrency limit.
    AtCapacity {
        /// Active in-flight tasks.
        active: usize,
        /// Current adaptive target concurrency.
        desired: usize,
    },
    /// Token bucket is empty; caller should wait `retry_after` before trying again.
    RateLimited {
        /// Estimated wait duration until one token becomes available.
        retry_after: Duration,
    },
}

#[derive(Clone, Debug)]
struct TokenBucket {
    tokens: f64,
    capacity: f64,
    refill_per_sec: f64,
    last_refill: Instant,
}

impl TokenBucket {
    fn new(max_tasks_per_minute: u32, now: Instant) -> Self {
        let per_min = f64::from(max_tasks_per_minute);
        let refill_per_sec = per_min / SECONDS_PER_MINUTE;
        let capacity = refill_per_sec.max(1.0);
        Self {
            tokens: capacity,
            capacity,
            refill_per_sec,
            last_refill: now,
        }
    }

    fn refill(&mut self, now: Instant) {
        if now <= self.last_refill {
            return;
        }
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.refill_per_sec).min(self.capacity);
        self.last_refill = now;
    }

    fn try_take(&mut self, now: Instant) -> std::result::Result<(), Duration> {
        self.refill(now);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            Ok(())
        } else {
            let deficit = (1.0 - self.tokens).max(0.0);
            let wait_secs = deficit / self.refill_per_sec;
            let wait = Duration::try_from_secs_f64(wait_secs).unwrap_or(Duration::from_secs(1));
            Err(wait)
        }
    }
}

/// Adaptive worker pool tracking in-flight concurrency, token-bucket throughput
/// ceilings, and automatic scale-up/scale-down under error or `429` pressure.
#[derive(Clone, Debug)]
pub struct AutoscaledPool {
    origin: Instant,
    settings: ConcurrencySettings,
    desired_concurrency: usize,
    active_tasks: usize,
    bucket: Option<TokenBucket>,
    recent: VecDeque<TaskOutcome>,
    consecutive_successes: usize,
}

impl AutoscaledPool {
    /// Creates a validated [`AutoscaledPool`] anchored at `Instant::now()`.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::Config`] if `settings` fails validation.
    pub fn new(settings: ConcurrencySettings) -> Result<Self> {
        Self::new_at(settings, Instant::now())
    }

    /// Creates a validated [`AutoscaledPool`] anchored at an explicit `now` timestamp
    /// (useful for deterministic offline tests).
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::Config`] if `settings` fails validation.
    pub fn new_at(settings: ConcurrencySettings, now: Instant) -> Result<Self> {
        settings.validate()?;
        let desired_concurrency = settings.desired_concurrency;
        let bucket = settings
            .max_tasks_per_minute
            .map(|rpm| TokenBucket::new(rpm, now));
        Ok(Self {
            origin: now,
            settings,
            desired_concurrency,
            active_tasks: 0,
            bucket,
            recent: VecDeque::with_capacity(OUTCOME_WINDOW_LEN),
            consecutive_successes: 0,
        })
    }

    /// Attempts to acquire one concurrency slot and rate-limit token at `Instant::now()`.
    pub fn try_acquire(&mut self) -> AcquireDecision {
        self.try_acquire_at(Instant::now())
    }

    /// Attempts to acquire one concurrency slot and rate-limit token at `elapsed` after pool creation.
    pub fn try_acquire_after(&mut self, elapsed: Duration) -> AcquireDecision {
        self.try_acquire_at(self.origin + elapsed)
    }

    /// Attempts to acquire one concurrency slot and rate-limit token at timestamp `now`.
    pub fn try_acquire_at(&mut self, now: Instant) -> AcquireDecision {
        if self.active_tasks >= self.desired_concurrency {
            return AcquireDecision::AtCapacity {
                active: self.active_tasks,
                desired: self.desired_concurrency,
            };
        }
        if let Some(bucket) = &mut self.bucket
            && let Err(retry_after) = bucket.try_take(now)
        {
            return AcquireDecision::RateLimited { retry_after };
        }
        self.active_tasks += 1;
        AcquireDecision::Granted {
            active: self.active_tasks,
            desired: self.desired_concurrency,
        }
    }

    /// Releases an in-flight task slot and adapts [`Self::desired_concurrency`] based
    /// on `outcome`.
    pub fn release(&mut self, outcome: TaskOutcome) {
        self.active_tasks = self.active_tasks.saturating_sub(1);
        if self.recent.len() == OUTCOME_WINDOW_LEN {
            self.recent.pop_front();
        }
        self.recent.push_back(outcome);

        match outcome {
            TaskOutcome::RateLimited => {
                self.consecutive_successes = 0;
                self.scale_down();
            }
            TaskOutcome::Failed => {
                self.consecutive_successes = 0;
                if self.recent_error_ratio() > self.settings.error_rate_threshold {
                    self.scale_down();
                }
            }
            TaskOutcome::Succeeded => {
                self.consecutive_successes += 1;
                let has_recent_rate_limit = self.recent.contains(&TaskOutcome::RateLimited);
                if !has_recent_rate_limit
                    && self.consecutive_successes >= self.desired_concurrency
                    && self.recent_error_ratio() <= self.settings.error_rate_threshold * 0.5
                {
                    self.consecutive_successes = 0;
                    self.scale_up();
                }
            }
        }
    }

    fn recent_error_ratio(&self) -> f64 {
        if self.recent.is_empty() {
            return 0.0;
        }
        let failures = self
            .recent
            .iter()
            .filter(|outcome| **outcome != TaskOutcome::Succeeded)
            .count();
        let fail_f = f64::from(u32::try_from(failures).unwrap_or(u32::MAX));
        let total_f = f64::from(u32::try_from(self.recent.len()).unwrap_or(u32::MAX));
        fail_f / total_f
    }

    fn scale_down(&mut self) {
        self.desired_concurrency = self
            .desired_concurrency
            .saturating_sub(self.settings.scale_down_step)
            .max(self.settings.min_concurrency);
    }

    fn scale_up(&mut self) {
        self.desired_concurrency = self
            .desired_concurrency
            .saturating_add(self.settings.scale_up_step)
            .min(self.settings.max_concurrency);
    }

    /// Current adaptive concurrency target.
    #[must_use]
    pub const fn desired_concurrency(&self) -> usize {
        self.desired_concurrency
    }

    /// Number of tasks currently executing.
    #[must_use]
    pub const fn active_tasks(&self) -> usize {
        self.active_tasks
    }

    /// Remaining open concurrency slots before reaching [`Self::desired_concurrency`].
    #[must_use]
    pub const fn available_slots(&self) -> usize {
        self.desired_concurrency.saturating_sub(self.active_tasks)
    }

    /// Underlying [`ConcurrencySettings`].
    #[must_use]
    pub const fn settings(&self) -> &ConcurrencySettings {
        &self.settings
    }
}
