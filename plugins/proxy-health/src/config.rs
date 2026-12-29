//! Configuration, health states, signals, and egress ledger types for `proxy-health`.

use antibot_detector::challenge::DEFAULT_CHALLENGE_MARKERS;
use serde::{Deserialize, Serialize};

const DEFAULT_BAN_THRESHOLD: u32 = 3;
const DEFAULT_BASE_BACKOFF_MS: u64 = 5_000;
const DEFAULT_MAX_BACKOFF_MS: u64 = 300_000;
const HTTP_STATUS_FORBIDDEN: u16 = 403;
const HTTP_STATUS_TOO_MANY_REQUESTS: u16 = 429;
const HTTP_STATUS_SERVICE_UNAVAILABLE: u16 = 503;

/// Health state of a single proxy endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ProxyHealthStatus {
    /// Proxy is healthy and eligible for immediate selection.
    Healthy,
    /// Proxy is degraded and backing off until `cooldown_until_epoch_ms`.
    Degraded {
        /// Consecutive failure count.
        failures: u32,
        /// Monotonic/epoch deadline in milliseconds when cooldown expires.
        cooldown_until_epoch_ms: u64,
    },
    /// Proxy is banned until `cooldown_until_epoch_ms`.
    Banned {
        /// Total ban count.
        bans: u32,
        /// Deadline in milliseconds when ban expires.
        cooldown_until_epoch_ms: u64,
    },
}

/// Signal observed from a response or navigation outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignalKind {
    /// Observed an unhealthy HTTP status code (e.g., 403, 429, 503).
    HttpStatus(u16),
    /// Observed a bot-challenge or block page marker in the body.
    ChallengePage,
    /// Observed a request timeout.
    Timeout,
    /// Observed a network-level failure (`Outcome::Failed`).
    NetworkFailed,
    /// Observed a denied/blocked outcome (`Outcome::Blocked`).
    Denied,
}

/// Configuration for [`ProxyHealth`](crate::ProxyHealth).
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct ProxyHealthConfig {
    /// Candidate proxy URLs managed by the plugin.
    pub proxies: Vec<String>,
    /// Failures before a proxy transitions to `Degraded`.
    pub degrade_threshold: u32,
    /// Failures before a proxy transitions to `Banned`.
    pub ban_threshold: u32,
    /// Initial backoff in milliseconds.
    pub base_backoff_ms: u64,
    /// Maximum backoff in milliseconds.
    pub max_backoff_ms: u64,
    /// HTTP status codes treated as unhealthy signals.
    pub bad_statuses: Vec<u16>,
    /// Case-insensitive body substrings treated as challenge/block signals.
    pub challenge_markers: Vec<String>,
}

impl Default for ProxyHealthConfig {
    fn default() -> Self {
        Self {
            proxies: Vec::new(),
            degrade_threshold: 1,
            ban_threshold: DEFAULT_BAN_THRESHOLD,
            base_backoff_ms: DEFAULT_BASE_BACKOFF_MS,
            max_backoff_ms: DEFAULT_MAX_BACKOFF_MS,
            bad_statuses: vec![
                HTTP_STATUS_FORBIDDEN,
                HTTP_STATUS_TOO_MANY_REQUESTS,
                HTTP_STATUS_SERVICE_UNAVAILABLE,
            ],
            challenge_markers: DEFAULT_CHALLENGE_MARKERS
                .iter()
                .map(|marker| (*marker).to_owned())
                .collect(),
        }
    }
}

/// Redacted per-response egress ledger entry recorded by [`ProxyHealth`](crate::ProxyHealth).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct EgressLedgerEntry {
    /// Request URL.
    pub url: String,
    /// HTTP status code (`0` on transport failure or block).
    pub status: u16,
    /// Proxy URL with credentials redacted.
    pub proxy: String,
    /// Timestamp in Unix epoch milliseconds.
    pub timestamp_epoch_ms: u64,
    /// Resulting proxy health status after this response.
    pub status_after: ProxyHealthStatus,
}
