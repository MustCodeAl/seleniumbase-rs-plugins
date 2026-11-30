//! Rate-limit-aware per-host scheduling (`HostQueue`) with `Retry-After` cooldowns.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use seleniumbase_rs_plugin::Clock;

/// Maximum number of hosts tracked concurrently before resetting oldest entries.
pub const MAX_PACED_HOSTS: usize = 4096;

#[derive(Debug, Default)]
struct HostState {
    window_starts_ms: VecDeque<u64>,
    cooldown_until_ms: Option<u64>,
}

/// Per-host QPS pacer with `429` / `Retry-After` cooldown support, distinct
/// from proxy rotation. Uses [`Clock::now_ms`] and [`Clock::sleep`] so tests
/// with `ManualTimer` run deterministically without wall-clock sleeps.
#[derive(Clone, Debug)]
pub struct HostQueue {
    calls: usize,
    window_ms: u64,
    hosts: Arc<Mutex<HashMap<String, HostState>>>,
}

impl HostQueue {
    /// Allow at most `calls` starts per host within each `window`.
    #[must_use]
    pub fn new(calls: usize, window: Duration) -> Self {
        let window_ms = u64::try_from(window.as_millis()).unwrap_or(u64::MAX).max(1);
        Self {
            calls: calls.max(1),
            window_ms,
            hosts: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Wait for any active host cooldown and acquire a QPS slot using `clock`.
    pub async fn acquire(&self, host: &str, clock: Clock) {
        loop {
            let wait = {
                let mut map = self.hosts.lock().unwrap_or_else(PoisonError::into_inner);
                if !map.contains_key(host) && map.len() >= MAX_PACED_HOSTS {
                    map.clear();
                }
                let now_ms = clock.now_ms();
                let state = map.entry(host.to_owned()).or_default();

                if let Some(deadline_ms) = state.cooldown_until_ms {
                    if deadline_ms > now_ms {
                        Some(Duration::from_millis(deadline_ms - now_ms))
                    } else {
                        state.cooldown_until_ms = None;
                        self.reserve_slot(state, now_ms)
                    }
                } else {
                    self.reserve_slot(state, now_ms)
                }
            };

            match wait {
                Some(delay) if !delay.is_zero() => clock.sleep(delay).await,
                _ => return,
            }
        }
    }

    fn reserve_slot(&self, state: &mut HostState, now_ms: u64) -> Option<Duration> {
        while let Some(&front) = state.window_starts_ms.front() {
            if now_ms.saturating_sub(front) >= self.window_ms {
                state.window_starts_ms.pop_front();
            } else {
                break;
            }
        }
        if state.window_starts_ms.len() < self.calls {
            state.window_starts_ms.push_back(now_ms);
            None
        } else {
            let oldest = state.window_starts_ms.front().copied().unwrap_or(now_ms);
            let until = oldest.saturating_add(self.window_ms);
            Some(Duration::from_millis(until.saturating_sub(now_ms).max(1)))
        }
    }

    /// Record a `429` / rate-limit signal for `host`, backing off for
    /// `retry_after` (defaulting to 5 seconds when omitted).
    pub fn record_rate_limit(&self, host: &str, now_ms: u64, retry_after: Option<Duration>) {
        let wait_ms = retry_after
            .map_or(5_000, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .max(1);
        let deadline_ms = now_ms.saturating_add(wait_ms);
        let mut map = self.hosts.lock().unwrap_or_else(PoisonError::into_inner);
        if !map.contains_key(host) && map.len() >= MAX_PACED_HOSTS {
            map.clear();
        }
        let state = map.entry(host.to_owned()).or_default();
        if state
            .cooldown_until_ms
            .is_none_or(|existing| deadline_ms > existing)
        {
            state.cooldown_until_ms = Some(deadline_ms);
        }
    }

    /// Number of hosts currently tracked (for diagnostics/tests).
    #[must_use]
    pub fn tracked_hosts(&self) -> usize {
        self.hosts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

/// Extract lowercase `host[:port]` from an HTTP/HTTPS URL.
#[must_use]
pub fn extract_host(url: &str) -> String {
    let after_scheme = url.split_once("://").map_or(url, |(_, rest)| rest);
    after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

/// Parse a numeric `Retry-After` header (in seconds) from response headers.
#[must_use]
pub fn parse_retry_after(headers: &[(String, String)]) -> Option<Duration> {
    headers.iter().find_map(|(k, v)| {
        if k.eq_ignore_ascii_case("retry-after") {
            v.trim().parse::<u64>().ok().map(Duration::from_secs)
        } else {
            None
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use seleniumbase_rs_plugin_testing::{ManualTimer, block_on};
    use std::sync::Arc;
    use std::task::{Context, Poll, Waker};

    #[test]
    fn host_queue_paces_qps_and_enforces_retry_after() {
        assert_eq!(
            parse_retry_after(&[("Retry-After".into(), "4".into())]),
            Some(Duration::from_secs(4))
        );
        assert_eq!(
            parse_retry_after(&[("content-type".into(), "text/html".into())]),
            None
        );
        assert_eq!(
            extract_host("HTTPS://Shop.Example.com:8443/items?x=1#top"),
            "shop.example.com:8443"
        );

        let timer = Arc::new(ManualTimer::new());
        let clock = Clock::new(timer.clone());
        let queue = HostQueue::new(1, Duration::from_secs(1));

        block_on(queue.acquire("shop.example", clock.clone()));
        assert_eq!(queue.tracked_hosts(), 1);

        // Second request within the same 1s window pauses until window elapses.
        let mut fut = Box::pin(queue.acquire("shop.example", clock.clone()));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(fut.as_mut().poll(&mut cx).is_pending());
        timer.advance(Duration::from_secs(1));
        assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Ready(())));

        // Cooldown from 429 Retry-After delays acquisition.
        queue.record_rate_limit("shop.example", clock.now_ms(), Some(Duration::from_secs(3)));
        let mut cooled = Box::pin(queue.acquire("shop.example", clock));
        assert!(cooled.as_mut().poll(&mut cx).is_pending());
        timer.advance(Duration::from_secs(3));
        assert!(matches!(cooled.as_mut().poll(&mut cx), Poll::Ready(())));
    }
}
