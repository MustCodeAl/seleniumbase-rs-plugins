//! Time-based job scheduling (`run_at` as UTC epoch or 5-field cron) anchored to a monotonic clock.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use seleniumbase_rs_plugin::{Clock, PluginError, Result};
use serde_json::Value;

/// Parsed schedule target for a batcher job.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RunAt {
    /// Absolute UTC timestamp in milliseconds since Unix epoch.
    EpochMs(u64),
    /// Standard 5-field UTC cron expression (`min hour dom month dow`).
    Cron(CronExpr),
}

impl RunAt {
    /// Parses a job's optional `"run_at"` field (UTC epoch seconds/ms or 5-field cron string).
    pub(crate) fn from_job(job: &Value) -> Result<Option<Self>> {
        let Some(raw) = job.get("run_at") else {
            return Ok(None);
        };
        if raw.is_null() {
            return Ok(None);
        }
        if let Some(n) = raw.as_u64() {
            let ms = if n < 10_000_000_000 {
                n.saturating_mul(1000)
            } else {
                n
            };
            return Ok(Some(Self::EpochMs(ms)));
        }
        if let Some(s) = raw.as_str() {
            let trimmed = s.trim();
            if let Ok(n) = trimmed.parse::<u64>() {
                let ms = if n < 10_000_000_000 {
                    n.saturating_mul(1000)
                } else {
                    n
                };
                return Ok(Some(Self::EpochMs(ms)));
            }
            return Ok(Some(Self::Cron(CronExpr::parse(trimmed)?)));
        }
        Err(PluginError::Config(
            "batcher: `run_at` must be a UTC Unix timestamp or 5-field cron expression".into(),
        ))
    }

    /// Computes the target UTC timestamp in milliseconds relative to `now_ms`.
    #[must_use]
    pub(crate) fn target_epoch_ms(&self, now_ms: u64) -> u64 {
        match self {
            Self::EpochMs(ms) => *ms,
            Self::Cron(expr) => expr.next_after_ms(now_ms),
        }
    }
}

/// Monotonic anchor converting wall-clock `run_at` targets into drift-free `Clock::sleep` delays.
#[derive(Clone, Copy, Debug)]
pub(crate) struct MonotonicScheduleAnchor {
    anchor_epoch_ms: u64,
    anchor_instant: Instant,
}

impl MonotonicScheduleAnchor {
    /// Anchors current UTC epoch ms against `Instant::now()`.
    #[must_use]
    pub(crate) fn now() -> Self {
        let anchor_epoch_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        Self {
            anchor_epoch_ms,
            anchor_instant: Instant::now(),
        }
    }

    /// Returns current monotonic-derived UTC epoch milliseconds without sleep drift.
    #[must_use]
    pub(crate) fn current_epoch_ms(self) -> u64 {
        let elapsed_ms =
            u64::try_from(self.anchor_instant.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.anchor_epoch_ms.saturating_add(elapsed_ms)
    }

    /// Waits on `clock` until `run_at` is reached, using monotonic elapsed math to avoid drift.
    pub(crate) async fn wait_for(self, clock: &Clock, run_at: &RunAt) {
        let now_ms = self.current_epoch_ms();
        let target_ms = run_at.target_epoch_ms(now_ms);
        if target_ms > now_ms {
            clock.sleep(Duration::from_millis(target_ms - now_ms)).await;
        }
    }
}

/// Standard 5-field UTC cron expression (`minute hour day_of_month month day_of_week`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CronExpr {
    minutes: Vec<u8>,
    hours: Vec<u8>,
    days: Vec<u8>,
    months: Vec<u8>,
    weekdays: Vec<u8>,
}

impl CronExpr {
    pub(crate) fn parse(expr: &str) -> Result<Self> {
        let parts: Vec<&str> = expr.split_whitespace().collect();
        if parts.len() != 5 {
            return Err(PluginError::Config(format!(
                "batcher: invalid cron expression `{expr}` (expected 5 fields)"
            )));
        }
        Ok(Self {
            minutes: parse_field(parts[0], 0, 59)?,
            hours: parse_field(parts[1], 0, 23)?,
            days: parse_field(parts[2], 1, 31)?,
            months: parse_field(parts[3], 1, 12)?,
            weekdays: parse_field(parts[4], 0, 6)?,
        })
    }

    /// Next matching UTC minute boundary strictly >= `now_ms`, in epoch milliseconds.
    #[must_use]
    pub(crate) fn next_after_ms(&self, now_ms: u64) -> u64 {
        let mut secs = (now_ms / 1000).saturating_add(59) / 60 * 60;
        // Scan up to 1 year + 1 day of minutes (527,040 steps max, fast bit/vec check).
        for _ in 0..527_040 {
            let (month, day, hour, minute, weekday) = decompose_utc_minute(secs);
            if self.months.contains(&month)
                && self.days.contains(&day)
                && self.weekdays.contains(&weekday)
                && self.hours.contains(&hour)
                && self.minutes.contains(&minute)
            {
                return secs.saturating_mul(1000);
            }
            secs = secs.saturating_add(60);
        }
        now_ms
    }
}

fn parse_field(field: &str, min: u8, max: u8) -> Result<Vec<u8>> {
    let mut values = Vec::new();
    for part in field.split(',') {
        let (range_part, step) = match part.split_once('/') {
            Some((r, s)) => {
                let step = s.parse::<u8>().map_err(|_| {
                    PluginError::Config(format!("batcher: invalid cron step `{s}`"))
                })?;
                if step == 0 {
                    return Err(PluginError::Config("batcher: cron step cannot be 0".into()));
                }
                (r, step)
            }
            None => (part, 1),
        };
        let (start, end) = if range_part == "*" {
            (min, max)
        } else if let Some((a, b)) = range_part.split_once('-') {
            let start = a
                .parse::<u8>()
                .map_err(|_| PluginError::Config(format!("batcher: invalid cron value `{a}`")))?;
            let end = b
                .parse::<u8>()
                .map_err(|_| PluginError::Config(format!("batcher: invalid cron value `{b}`")))?;
            if start < min || end > max || start > end {
                return Err(PluginError::Config(format!(
                    "batcher: cron range `{range_part}` out of bounds ({min}..={max})"
                )));
            }
            (start, end)
        } else {
            let single = range_part.parse::<u8>().map_err(|_| {
                PluginError::Config(format!("batcher: invalid cron value `{range_part}`"))
            })?;
            let normalized = if max == 6 && single == 7 { 0 } else { single };
            if normalized < min || normalized > max {
                return Err(PluginError::Config(format!(
                    "batcher: cron value `{single}` out of bounds ({min}..={max})"
                )));
            }
            (normalized, normalized)
        };
        let mut v = start;
        while v <= end {
            if !values.contains(&v) {
                values.push(v);
            }
            v = v.saturating_add(step);
        }
    }
    Ok(values)
}

/// Howard Hinnant civil-from-days algorithm in UTC (`1970-01-01` = Thursday = 4).
fn decompose_utc_minute(epoch_secs: u64) -> (u8, u8, u8, u8, u8) {
    let total_mins = epoch_secs / 60;
    let minute = (total_mins % 60) as u8;
    let total_hours = total_mins / 60;
    let hour = (total_hours % 24) as u8;
    let days = (total_hours / 24) as i64;
    let weekday = ((days + 4).rem_euclid(7)) as u8;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let _year = y + i64::from(m <= 2);
    (m as u8, d as u8, hour, minute, weekday)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_epoch_seconds_and_millis() {
        assert_eq!(
            RunAt::from_job(&json!({"url": "https://a.test", "run_at": 1_800_000_000})).unwrap(),
            Some(RunAt::EpochMs(1_800_000_000_000))
        );
        assert_eq!(
            RunAt::from_job(&json!({"url": "https://a.test", "run_at": 1_800_000_000_123_u64}))
                .unwrap(),
            Some(RunAt::EpochMs(1_800_000_000_123))
        );
    }

    #[test]
    fn parses_cron_and_computes_next_utc_tick() {
        let run_at = RunAt::from_job(&json!({"url": "https://a.test", "run_at": "*/15 * * * *"}))
            .unwrap()
            .expect("cron");
        // 2026-01-01T00:05:00Z = 1767225900s -> next */15 tick is 00:15:00Z (+600s)
        let now_ms = 1_767_225_900_000_u64;
        assert_eq!(run_at.target_epoch_ms(now_ms), now_ms + 600_000);
    }
}
