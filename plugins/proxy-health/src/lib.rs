//! Observes network responses, tracks per-proxy health and ban backoff,
//! rotates healthy proxies into [`ContextSettings::proxy`], and binds/swaps
//! proxies per saved profile without discarding session state.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use seleniumbase_rs_plugin::{
    Capability, Category, Configurable, ContextSettings, Metadata, NetworkInterest, Outcome,
    Plugin, PluginError, RequestFilter, ResponseView, Result, async_trait,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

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

/// Configuration for [`ProxyHealth`].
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

const DEFAULT_BAN_THRESHOLD: u32 = 3;
const DEFAULT_BASE_BACKOFF_MS: u64 = 5_000;
const DEFAULT_MAX_BACKOFF_MS: u64 = 300_000;
const HTTP_STATUS_FORBIDDEN: u16 = 403;
const HTTP_STATUS_TOO_MANY_REQUESTS: u16 = 429;
const HTTP_STATUS_SERVICE_UNAVAILABLE: u16 = 503;
const MAX_BACKOFF_SHIFT: u32 = 16;
const MAX_OBSERVED_BODY_BYTES: usize = 16 * 1024;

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
            challenge_markers: vec![
                "cf-browser-verification".into(),
                "attention required".into(),
                "access denied".into(),
                "captcha".into(),
            ],
        }
    }
}

#[derive(Debug, Clone, Default)]
struct ProxyRecord {
    failures: u32,
    bans: u32,
    cooldown_until_epoch_ms: u64,
    last_signal: Option<SignalKind>,
}

impl ProxyRecord {
    fn status(&self, now_ms: u64, ban_threshold: u32, degrade_threshold: u32) -> ProxyHealthStatus {
        if self.cooldown_until_epoch_ms > now_ms && self.failures >= ban_threshold {
            ProxyHealthStatus::Banned {
                bans: self.bans,
                cooldown_until_epoch_ms: self.cooldown_until_epoch_ms,
            }
        } else if self.cooldown_until_epoch_ms > now_ms && self.failures >= degrade_threshold {
            ProxyHealthStatus::Degraded {
                failures: self.failures,
                cooldown_until_epoch_ms: self.cooldown_until_epoch_ms,
            }
        } else {
            ProxyHealthStatus::Healthy
        }
    }
}

/// Maximum number of per-response ledger entries kept in memory.
pub const MAX_LEDGER_ENTRIES: usize = 4_096;

/// Redacted per-response egress ledger entry recorded by [`ProxyHealth`].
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

#[derive(Debug, Default)]
struct State {
    cursor: usize,
    active_proxy: Option<String>,
    records: BTreeMap<String, ProxyRecord>,
    profile_proxies: BTreeMap<String, String>,
    ledger: VecDeque<EgressLedgerEntry>,
}

/// Plugin that tracks proxy health, applies exponential backoff on bans,
/// attaches healthy proxies to new browser contexts, and supports swapping
/// a saved profile's proxy without losing the profile session.
#[derive(Debug, Clone)]
pub struct ProxyHealth {
    config: ProxyHealthConfig,
    challenge_markers_lower: Vec<Vec<u8>>,
    state: Arc<Mutex<State>>,
}

impl Default for ProxyHealth {
    fn default() -> Self {
        Self::new(ProxyHealthConfig::default())
    }
}

impl ProxyHealth {
    /// Construct a [`ProxyHealth`] plugin with `config`.
    #[must_use]
    pub fn new(config: ProxyHealthConfig) -> Self {
        let mut state = State::default();
        for proxy in &config.proxies {
            state.records.entry(proxy.clone()).or_default();
        }
        let challenge_markers_lower = config
            .challenge_markers
            .iter()
            .map(|marker| marker.to_ascii_lowercase().into_bytes())
            .collect();
        Self {
            config,
            challenge_markers_lower,
            state: Arc::new(Mutex::new(state)),
        }
    }

    /// Record a negative signal for `proxy` at `now_ms`, updating its backoff/ban state.
    pub fn record_signal_at(&self, proxy: &str, signal: SignalKind, now_ms: u64) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        self.apply_signal_locked(&mut state.records, proxy, signal, now_ms);
    }

    /// Record a successful response for `proxy`, clearing its consecutive failures.
    pub fn record_success(&self, proxy: &str) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        Self::apply_success_locked(&mut state.records, proxy);
    }

    fn apply_signal_locked(
        &self,
        records: &mut BTreeMap<String, ProxyRecord>,
        proxy: &str,
        signal: SignalKind,
        now_ms: u64,
    ) {
        let record = records.entry(proxy.to_owned()).or_default();
        record.last_signal = Some(signal);
        record.failures = record.failures.saturating_add(1);
        let shift = record.failures.saturating_sub(1).min(MAX_BACKOFF_SHIFT);
        let backoff = self
            .config
            .base_backoff_ms
            .saturating_mul(1_u64 << shift)
            .min(self.config.max_backoff_ms);
        record.cooldown_until_epoch_ms = now_ms.saturating_add(backoff);
        if record.failures >= self.config.ban_threshold {
            record.bans = record.bans.saturating_add(1);
        }
    }

    fn apply_success_locked(records: &mut BTreeMap<String, ProxyRecord>, proxy: &str) {
        if let Some(record) = records.get_mut(proxy) {
            record.failures = 0;
            record.cooldown_until_epoch_ms = 0;
        }
    }

    /// Returns the most recent negative [`SignalKind`] observed for `proxy`, if any.
    #[must_use]
    pub fn last_signal(&self, proxy: &str) -> Option<SignalKind> {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.records.get(proxy).and_then(|rec| rec.last_signal)
    }

    /// Inspect the current health status of `proxy` at `now_ms`.
    #[must_use]
    pub fn status_at(&self, proxy: &str, now_ms: u64) -> ProxyHealthStatus {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state
            .records
            .get(proxy)
            .map_or(ProxyHealthStatus::Healthy, |rec| {
                rec.status(
                    now_ms,
                    self.config.ban_threshold,
                    self.config.degrade_threshold,
                )
            })
    }

    /// Select the next healthy proxy (or least-recently-cooled if all are in backoff) at `now_ms`.
    #[must_use]
    pub fn next_healthy_at(&self, now_ms: u64) -> Option<String> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let len = self.config.proxies.len();
        if len == 0 {
            return None;
        }
        for offset in 0..len {
            let idx = (state.cursor + offset) % len;
            let candidate = &self.config.proxies[idx];
            let status = state
                .records
                .get(candidate)
                .map_or(ProxyHealthStatus::Healthy, |r| {
                    r.status(
                        now_ms,
                        self.config.ban_threshold,
                        self.config.degrade_threshold,
                    )
                });
            if matches!(status, ProxyHealthStatus::Healthy) {
                state.cursor = (idx + 1) % len;
                state.active_proxy = Some(candidate.clone());
                return Some(candidate.clone());
            }
        }
        let fallback = self
            .config
            .proxies
            .iter()
            .min_by_key(|p| {
                state
                    .records
                    .get(*p)
                    .map_or(0, |r| r.cooldown_until_epoch_ms)
            })
            .cloned();
        state.active_proxy.clone_from(&fallback);
        fallback
    }

    /// Bind a saved profile `name` to a specific `proxy`.
    pub fn bind_profile(&self, profile: impl Into<String>, proxy: impl Into<String>) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.profile_proxies.insert(profile.into(), proxy.into());
    }

    /// Return the proxy currently bound to `profile`.
    #[must_use]
    pub fn proxy_for_profile(&self, profile: &str) -> Option<String> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .profile_proxies
            .get(profile)
            .cloned()
    }

    /// Swap the proxy bound to `profile` to another healthy proxy without losing
    /// the profile name or its session binding.
    #[must_use]
    pub fn swap_proxy_for_profile(&self, profile: &str, now_ms: u64) -> Option<String> {
        let current = self.proxy_for_profile(profile);
        let len = self.config.proxies.len();
        if len == 0 {
            return None;
        }
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let mut picked = None;
        for offset in 0..len {
            let idx = (state.cursor + offset) % len;
            let candidate = &self.config.proxies[idx];
            if current.as_deref() == Some(candidate.as_str()) && len > 1 {
                continue;
            }
            let status = state
                .records
                .get(candidate)
                .map_or(ProxyHealthStatus::Healthy, |r| {
                    r.status(
                        now_ms,
                        self.config.ban_threshold,
                        self.config.degrade_threshold,
                    )
                });
            if matches!(status, ProxyHealthStatus::Healthy) {
                state.cursor = (idx + 1) % len;
                picked = Some(candidate.clone());
                break;
            }
        }
        if let Some(ref next) = picked {
            state
                .profile_proxies
                .insert(profile.to_owned(), next.clone());
        }
        picked
    }

    /// Snapshot the per-response egress ledger (proxy credentials redacted).
    #[must_use]
    pub fn ledger(&self) -> Vec<EgressLedgerEntry> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .ledger
            .iter()
            .cloned()
            .collect()
    }

    /// Drain and return all entries from the per-response egress ledger.
    #[must_use]
    pub fn drain_ledger(&self) -> Vec<EgressLedgerEntry> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        Vec::from(std::mem::take(&mut state.ledger))
    }

    fn classify_response(&self, response: &ResponseView<'_>) -> Option<SignalKind> {
        match &response.outcome {
            Outcome::Failed => return Some(SignalKind::NetworkFailed),
            Outcome::Blocked { .. } => return Some(SignalKind::Denied),
            _ => {}
        }
        if self.config.bad_statuses.contains(&response.status) {
            return Some(SignalKind::HttpStatus(response.status));
        }
        if let Some(body) = response.body
            && self
                .challenge_markers_lower
                .iter()
                .any(|marker| contains_ascii_ignore_case(body, marker))
        {
            return Some(SignalKind::ChallengePage);
        }
        None
    }

    fn push_ledger_locked(
        &self,
        records: &BTreeMap<String, ProxyRecord>,
        ledger: &mut VecDeque<EgressLedgerEntry>,
        url: &str,
        status: u16,
        proxy: &str,
        now_ms: u64,
    ) {
        let status_after = records
            .get(proxy)
            .map_or(ProxyHealthStatus::Healthy, |record| {
                record.status(
                    now_ms,
                    self.config.ban_threshold,
                    self.config.degrade_threshold,
                )
            });
        if ledger.len() >= MAX_LEDGER_ENTRIES {
            ledger.pop_front();
        }
        ledger.push_back(EgressLedgerEntry {
            url: url.to_owned(),
            status,
            proxy: redact_proxy(proxy),
            timestamp_epoch_ms: now_ms,
            status_after,
        });
    }
}

fn contains_ascii_ignore_case(haystack: &[u8], needle: &[u8]) -> bool {
    let Some((&first, rest)) = needle.split_first() else {
        return true;
    };
    if needle.len() > haystack.len() {
        return false;
    }
    let limit = haystack.len() - needle.len();
    for start in 0..=limit {
        if haystack[start].eq_ignore_ascii_case(&first)
            && haystack[start + 1..start + needle.len()].eq_ignore_ascii_case(rest)
        {
            return true;
        }
    }
    false
}

fn redact_proxy(raw: &str) -> String {
    let Some((scheme, rest)) = raw.split_once("://") else {
        return "<redacted>".to_owned();
    };
    match rest.rsplit_once('@') {
        Some((_, host)) => format!("{scheme}://***@{host}"),
        None => raw.to_owned(),
    }
}

impl Configurable for ProxyHealth {
    const NAME: &'static str = "proxy-health";

    fn describe() -> Metadata {
        Metadata::new(Category::Environment)
            .version(env!("CARGO_PKG_VERSION"))
            .summary("Tracks proxy health, bans failing endpoints with backoff, and swaps proxies per profile.")
            .capabilities([Capability::NetObserve, Capability::Contexts])
    }

    fn configure(config: &Value) -> Result<Self> {
        let cfg: ProxyHealthConfig = if config.is_null() {
            ProxyHealthConfig::default()
        } else {
            serde_json::from_value(config.clone())
                .map_err(|e| PluginError::config_source("proxy-health: invalid config", e))?
        };
        if cfg.degrade_threshold == 0 || cfg.ban_threshold < cfg.degrade_threshold {
            return Err(PluginError::Config(
                "proxy-health: require 0 < degrade_threshold <= ban_threshold".into(),
            ));
        }
        Ok(Self::new(cfg))
    }
}

#[async_trait]
impl Plugin for ProxyHealth {
    fn name(&self) -> &str {
        Self::NAME
    }

    fn network(&self) -> NetworkInterest {
        NetworkInterest::none().observe(RequestFilter::any().max_body(MAX_OBSERVED_BODY_BYTES))
    }

    async fn before_context(&self, settings: &mut ContextSettings) -> Result<()> {
        if settings.proxy.is_none()
            && let Some(proxy) = self.next_healthy_at(epoch_ms())
        {
            settings.proxy = Some(proxy);
        }
        Ok(())
    }

    async fn on_response(&self, response: &ResponseView<'_>) -> Result<()> {
        let signal = self.classify_response(response);
        let now = epoch_ms();
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let state = &mut *guard;
        let Some(proxy) = state.active_proxy.as_deref() else {
            return Ok(());
        };
        if let Some(kind) = signal {
            self.apply_signal_locked(&mut state.records, proxy, kind, now);
        } else {
            Self::apply_success_locked(&mut state.records, proxy);
        }
        self.push_ledger_locked(
            &state.records,
            &mut state.ledger,
            &response.request.url,
            response.status,
            proxy,
            now,
        );
        Ok(())
    }
}

fn epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use seleniumbase_rs_plugin::{CapabilitySet, PluginSet, RequestView, ResourceKind};
    use seleniumbase_rs_plugin_testing::drive_response;

    use super::*;

    #[test]
    fn degrades_bans_rotates_and_swaps_profile_proxy() {
        let plugin = ProxyHealth::new(ProxyHealthConfig {
            proxies: vec![
                "http://alice:hunter2@p1.example:8080".into(),
                "http://bob:secret9@p2.example:8080".into(),
            ],
            degrade_threshold: 1,
            ban_threshold: 2,
            base_backoff_ms: 1_000,
            max_backoff_ms: 10_000,
            ..ProxyHealthConfig::default()
        });

        assert_eq!(
            plugin.next_healthy_at(100),
            Some("http://alice:hunter2@p1.example:8080".into())
        );
        plugin.bind_profile("acct-1", "http://alice:hunter2@p1.example:8080");

        let caps = CapabilitySet::from_iter([Capability::NetObserve, Capability::Contexts]);
        let set = PluginSet::new().with_grants(plugin.clone(), caps).unwrap();

        let req = RequestView::new("https://target.example/", "GET", ResourceKind::Document);
        let resp = ResponseView::new(&req, 429, "text/html");
        assert!(drive_response(&set, resp).is_empty());
        assert!(matches!(
            plugin.status_at("http://alice:hunter2@p1.example:8080", epoch_ms()),
            ProxyHealthStatus::Degraded { .. }
        ));
        let entries = plugin.drain_ledger();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].status, 429);
        assert_eq!(entries[0].proxy, "http://***@p1.example:8080");

        let swapped = plugin.swap_proxy_for_profile("acct-1", epoch_ms());
        assert_eq!(swapped, Some("http://bob:secret9@p2.example:8080".into()));
        assert_eq!(
            plugin.proxy_for_profile("acct-1"),
            Some("http://bob:secret9@p2.example:8080".into())
        );
    }

    #[test]
    fn ascii_case_insensitive_search_handles_edges() {
        assert!(contains_ascii_ignore_case(b"anything", b""));
        assert!(!contains_ascii_ignore_case(b"", b"a"));
        assert!(contains_ascii_ignore_case(
            b"<html>Attention Required!</html>",
            b"attention required"
        ));
        assert!(contains_ascii_ignore_case(b"CAPTCHA", b"captcha"));
        assert!(!contains_ascii_ignore_case(b"captch", b"captcha"));
    }
}
