//! Crawlee-inspired crawl telemetry and error-class histogram ([`CrawlStatistics`]).

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::autoscaled::SECONDS_PER_MINUTE;

fn u64_to_f64(value: u64) -> f64 {
    const SHIFT_32: f64 = 4_294_967_296.0;
    let high = u32::try_from(value >> 32).unwrap_or(u32::MAX);
    let low = u32::try_from(value & 0xFFFF_FFFF).unwrap_or(u32::MAX);
    f64::from(high) * SHIFT_32 + f64::from(low)
}

fn duration_ms_u64(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// Serializable point-in-time snapshot produced by [`CrawlStatistics::snapshot`].
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct CrawlStatisticsSnapshot {
    /// Number of requests completed successfully.
    pub requests_finished: u64,
    /// Number of requests that failed permanently.
    pub requests_failed: u64,
    /// Number of retry attempts recorded across all requests.
    pub requests_retries: u64,
    /// Total completed requests (`requests_finished + requests_failed`).
    pub requests_total: u64,
    /// Elapsed crawl duration in milliseconds since statistics started.
    pub elapsed_ms: u64,
    /// Average request throughput expressed in requests per minute.
    pub requests_per_minute: f64,
    /// Mean request execution duration in milliseconds across all completed requests.
    pub avg_duration_ms: f64,
    /// Histogram mapping normalized error class names to occurrence counts.
    pub error_classes: BTreeMap<String, u64>,
}

/// Live crawl metrics collector tracking throughput, latency, retries, and error classes.
#[derive(Clone, Debug)]
pub struct CrawlStatistics {
    started_at: Instant,
    requests_finished: u64,
    requests_failed: u64,
    requests_retries: u64,
    total_duration_ms: u64,
    error_classes: BTreeMap<String, u64>,
}

impl Default for CrawlStatistics {
    fn default() -> Self {
        Self::new()
    }
}

impl CrawlStatistics {
    /// Creates a new [`CrawlStatistics`] collector anchored at `Instant::now()`.
    #[must_use]
    pub fn new() -> Self {
        Self::started_at(Instant::now())
    }

    /// Creates a new [`CrawlStatistics`] collector anchored at an explicit `started_at`
    /// timestamp (useful for deterministic unit tests).
    #[must_use]
    pub const fn started_at(started_at: Instant) -> Self {
        Self {
            started_at,
            requests_finished: 0,
            requests_failed: 0,
            requests_retries: 0,
            total_duration_ms: 0,
            error_classes: BTreeMap::new(),
        }
    }

    /// Records a successfully completed request with execution `duration`.
    pub fn record_finished(&mut self, duration: Duration) {
        self.requests_finished = self.requests_finished.saturating_add(1);
        self.total_duration_ms = self
            .total_duration_ms
            .saturating_add(duration_ms_u64(duration));
    }

    /// Records a retryable attempt classified under `error_class`.
    pub fn record_retry(&mut self, error_class: impl Into<String>) {
        self.requests_retries = self.requests_retries.saturating_add(1);
        let counter = self.error_classes.entry(error_class.into()).or_insert(0);
        *counter = counter.saturating_add(1);
    }

    /// Records a permanently failed request classified under `error_class` with `duration`.
    pub fn record_failed(&mut self, error_class: impl Into<String>, duration: Duration) {
        self.requests_failed = self.requests_failed.saturating_add(1);
        self.total_duration_ms = self
            .total_duration_ms
            .saturating_add(duration_ms_u64(duration));
        let counter = self.error_classes.entry(error_class.into()).or_insert(0);
        *counter = counter.saturating_add(1);
    }

    /// Number of successfully finished requests.
    #[must_use]
    pub const fn requests_finished(&self) -> u64 {
        self.requests_finished
    }

    /// Number of permanently failed requests.
    #[must_use]
    pub const fn requests_failed(&self) -> u64 {
        self.requests_failed
    }

    /// Number of recorded retry attempts.
    #[must_use]
    pub const fn requests_retries(&self) -> u64 {
        self.requests_retries
    }

    /// Total terminal requests (`requests_finished + requests_failed`).
    #[must_use]
    pub const fn requests_total(&self) -> u64 {
        self.requests_finished.saturating_add(self.requests_failed)
    }

    /// Mean execution duration in milliseconds across all terminal requests.
    #[must_use]
    pub fn avg_duration_ms(&self) -> f64 {
        let total = self.requests_total();
        if total == 0 {
            0.0
        } else {
            u64_to_f64(self.total_duration_ms) / u64_to_f64(total)
        }
    }

    /// Average throughput in requests per minute measured up to `Instant::now()`.
    #[must_use]
    pub fn requests_per_minute(&self) -> f64 {
        self.requests_per_minute_at(Instant::now())
    }

    /// Average throughput in requests per minute measured up to timestamp `now`.
    #[must_use]
    pub fn requests_per_minute_at(&self, now: Instant) -> f64 {
        if now <= self.started_at {
            return 0.0;
        }
        let elapsed_secs = now.duration_since(self.started_at).as_secs_f64();
        if elapsed_secs <= 0.0 {
            0.0
        } else {
            u64_to_f64(self.requests_total()) * (SECONDS_PER_MINUTE / elapsed_secs)
        }
    }

    /// Error-class histogram counting every retry and terminal failure by class name.
    #[must_use]
    pub const fn error_classes(&self) -> &BTreeMap<String, u64> {
        &self.error_classes
    }

    /// Produces a serializable [`CrawlStatisticsSnapshot`] at `Instant::now()`.
    #[must_use]
    pub fn snapshot(&self) -> CrawlStatisticsSnapshot {
        self.snapshot_at(Instant::now())
    }

    /// Produces a serializable [`CrawlStatisticsSnapshot`] at `elapsed` after statistics started.
    #[must_use]
    pub fn snapshot_after(&self, elapsed: Duration) -> CrawlStatisticsSnapshot {
        self.snapshot_at(self.started_at + elapsed)
    }

    /// Produces a serializable [`CrawlStatisticsSnapshot`] at an explicit timestamp `now`.
    #[must_use]
    pub fn snapshot_at(&self, now: Instant) -> CrawlStatisticsSnapshot {
        let elapsed = now.saturating_duration_since(self.started_at);
        CrawlStatisticsSnapshot {
            requests_finished: self.requests_finished,
            requests_failed: self.requests_failed,
            requests_retries: self.requests_retries,
            requests_total: self.requests_total(),
            elapsed_ms: duration_ms_u64(elapsed),
            requests_per_minute: self.requests_per_minute_at(now),
            avg_duration_ms: self.avg_duration_ms(),
            error_classes: self.error_classes.clone(),
        }
    }

    /// Serializes the current [`CrawlStatisticsSnapshot`] into a [`serde_json::Value`].
    ///
    /// # Errors
    ///
    /// Returns [`serde_json::Error`] if JSON serialization fails.
    pub fn to_json(&self) -> std::result::Result<Value, serde_json::Error> {
        serde_json::to_value(self.snapshot())
    }
}
