//! Time-based job scheduling (`run_at` as UTC epoch or 5-field cron) anchored to a monotonic clock.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use seleniumbase_rs_plugin::{Clock, PluginError, Result};
use serde_json::Value;

const EPOCH_SECONDS_THRESHOLD: u64 = 10_000_000_000;
const MS_PER_SECOND: u64 = 1_000;
const SECONDS_PER_MINUTE: u64 = 60;
const MAX_MINUTE_OF_HOUR: u8 = 59;
const MAX_HOUR_OF_DAY: u8 = 23;
const MAX_DAY_OF_MONTH: u8 = 31;
const MAX_MONTH_OF_YEAR: u8 = 12;
const MAX_WEEKDAY: u8 = 6;
const SUNDAY_ALIAS_WEEKDAY: u8 = 7;
const CRON_FIELD_COUNT: usize = 5;
const MAX_CRON_SEARCH_MINUTES: usize = 527_040;
const HOURS_PER_DAY: u64 = 24;
const DAYS_PER_WEEK: i64 = 7;
const UNIX_EPOCH_WEEKDAY_OFFSET: i64 = 4;
const CIVIL_EPOCH_DAY_SHIFT: i64 = 719_468;
const DAYS_PER_ERA: i64 = 146_097;
const DAYS_PER_FOUR_YEARS: i64 = 1_460;
const DAYS_PER_CENTURY: i64 = 36_524;
const DAYS_PER_ERA_MINUS_ONE: i64 = 146_096;
const DAYS_PER_COMMON_YEAR: i64 = 365;
const YEARS_PER_LEAP_CYCLE: i64 = 4;
const YEARS_PER_CENTURY: i64 = 100;
const FIVE_MONTH_CYCLE_DAYS: i64 = 153;
const MARCH_CYCLE_MONTHS: i64 = 5;
const MARCH_BASED_MONTH_CUTOFF: i64 = 10;
const MARCH_TO_JAN_OFFSET: i64 = 3;
const JAN_FEB_WRAP_OFFSET: i64 = -9;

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
        Self::parse_value(raw)
    }

    /// Parses a raw `"run_at"` JSON value (UTC epoch seconds/ms or 5-field cron string).
    pub(crate) fn parse_value(raw: &Value) -> Result<Option<Self>> {
        if raw.is_null() {
            return Ok(None);
        }
        if let Some(timestamp) = raw.as_u64() {
            let ms = if timestamp < EPOCH_SECONDS_THRESHOLD {
                timestamp.saturating_mul(MS_PER_SECOND)
            } else {
                timestamp
            };
            return Ok(Some(Self::EpochMs(ms)));
        }
        if let Some(raw_str) = raw.as_str() {
            let trimmed = raw_str.trim();
            if let Ok(timestamp) = trimmed.parse::<u64>() {
                let ms = if timestamp < EPOCH_SECONDS_THRESHOLD {
                    timestamp.saturating_mul(MS_PER_SECOND)
                } else {
                    timestamp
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
            .map_or(0, |elapsed| {
                u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
            });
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
        let [
            minute_field,
            hour_field,
            day_field,
            month_field,
            weekday_field,
        ] = parts.as_slice()
        else {
            return Err(PluginError::Config(format!(
                "batcher: invalid cron expression `{expr}` (expected {CRON_FIELD_COUNT} fields)"
            )));
        };
        Ok(Self {
            minutes: parse_field(minute_field, 0, MAX_MINUTE_OF_HOUR)?,
            hours: parse_field(hour_field, 0, MAX_HOUR_OF_DAY)?,
            days: parse_field(day_field, 1, MAX_DAY_OF_MONTH)?,
            months: parse_field(month_field, 1, MAX_MONTH_OF_YEAR)?,
            weekdays: parse_field(weekday_field, 0, MAX_WEEKDAY)?,
        })
    }

    /// Next matching UTC minute boundary strictly >= `now_ms`, in epoch milliseconds.
    #[must_use]
    pub(crate) fn next_after_ms(&self, now_ms: u64) -> u64 {
        let mut secs = (now_ms / MS_PER_SECOND).saturating_add(u64::from(MAX_MINUTE_OF_HOUR))
            / SECONDS_PER_MINUTE
            * SECONDS_PER_MINUTE;
        for _ in 0..MAX_CRON_SEARCH_MINUTES {
            let (month, day, hour, minute, weekday) = decompose_utc_minute(secs);
            if self.months.contains(&month)
                && self.days.contains(&day)
                && self.weekdays.contains(&weekday)
                && self.hours.contains(&hour)
                && self.minutes.contains(&minute)
            {
                return secs.saturating_mul(MS_PER_SECOND);
            }
            secs = secs.saturating_add(SECONDS_PER_MINUTE);
        }
        now_ms
    }
}

fn parse_field(field: &str, min: u8, max: u8) -> Result<Vec<u8>> {
    let mut values = Vec::new();
    for part in field.split(',') {
        let (range_part, step) = match part.split_once('/') {
            Some((range_expr, step_expr)) => {
                let step = step_expr.parse::<u8>().map_err(|_| {
                    PluginError::Config(format!("batcher: invalid cron step `{step_expr}`"))
                })?;
                if step == 0 {
                    return Err(PluginError::Config("batcher: cron step cannot be 0".into()));
                }
                (range_expr, step)
            }
            None => (part, 1),
        };
        let (start, end) = if range_part == "*" {
            (min, max)
        } else if let Some((start_str, end_str)) = range_part.split_once('-') {
            let start = start_str.parse::<u8>().map_err(|_| {
                PluginError::Config(format!("batcher: invalid cron value `{start_str}`"))
            })?;
            let end = end_str.parse::<u8>().map_err(|_| {
                PluginError::Config(format!("batcher: invalid cron value `{end_str}`"))
            })?;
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
            let normalized = if max == MAX_WEEKDAY && single == SUNDAY_ALIAS_WEEKDAY {
                0
            } else {
                single
            };
            if normalized < min || normalized > max {
                return Err(PluginError::Config(format!(
                    "batcher: cron value `{single}` out of bounds ({min}..={max})"
                )));
            }
            (normalized, normalized)
        };
        let mut current = start;
        while current <= end {
            if !values.contains(&current) {
                values.push(current);
            }
            current = current.saturating_add(step);
        }
    }
    Ok(values)
}

/// Howard Hinnant civil-from-days algorithm in UTC (`1970-01-01` = Thursday = 4).
fn decompose_utc_minute(epoch_secs: u64) -> (u8, u8, u8, u8, u8) {
    let total_mins = epoch_secs / SECONDS_PER_MINUTE;
    let minute = u8::try_from(total_mins % SECONDS_PER_MINUTE).unwrap_or(0);
    let total_hours = total_mins / SECONDS_PER_MINUTE;
    let hour = u8::try_from(total_hours % HOURS_PER_DAY).unwrap_or(0);
    let days = i64::try_from(total_hours / HOURS_PER_DAY).unwrap_or(i64::MAX);
    let weekday =
        u8::try_from((days + UNIX_EPOCH_WEEKDAY_OFFSET).rem_euclid(DAYS_PER_WEEK)).unwrap_or(0);

    let shifted_days = days + CIVIL_EPOCH_DAY_SHIFT;
    let day_of_era = shifted_days.rem_euclid(DAYS_PER_ERA);
    let year_of_era = (day_of_era - day_of_era / DAYS_PER_FOUR_YEARS
        + day_of_era / DAYS_PER_CENTURY
        - day_of_era / DAYS_PER_ERA_MINUS_ONE)
        / DAYS_PER_COMMON_YEAR;
    let day_of_year = day_of_era
        - (DAYS_PER_COMMON_YEAR * year_of_era + year_of_era / YEARS_PER_LEAP_CYCLE
            - year_of_era / YEARS_PER_CENTURY);
    let march_month = (MARCH_CYCLE_MONTHS * day_of_year + 2) / FIVE_MONTH_CYCLE_DAYS;
    let day = day_of_year - (FIVE_MONTH_CYCLE_DAYS * march_month + 2) / MARCH_CYCLE_MONTHS + 1;
    let month = march_month
        + if march_month < MARCH_BASED_MONTH_CUTOFF {
            MARCH_TO_JAN_OFFSET
        } else {
            JAN_FEB_WRAP_OFFSET
        };
    (
        u8::try_from(month).unwrap_or(1),
        u8::try_from(day).unwrap_or(1),
        hour,
        minute,
        weekday,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_epoch_seconds_and_millis() {
        assert_eq!(
            RunAt::from_job(&json!({"url": "https://a.test", "run_at": 1_800_000_000}))
                .expect("RunAt::from_job should succeed"),
            Some(RunAt::EpochMs(1_800_000_000_000))
        );
        assert_eq!(
            RunAt::from_job(&json!({"url": "https://a.test", "run_at": 1_800_000_000_123_u64}))
                .expect("RunAt::from_job should succeed"),
            Some(RunAt::EpochMs(1_800_000_000_123))
        );
    }

    #[test]
    fn parses_cron_and_computes_next_utc_tick() {
        let run_at = RunAt::from_job(&json!({"url": "https://a.test", "run_at": "*/15 * * * *"}))
            .expect("RunAt::from_job should succeed")
            .expect("cron");
        let now_ms = 1_767_225_900_000_u64;
        assert_eq!(run_at.target_epoch_ms(now_ms), now_ms + 600_000);
    }
}
