//! Crawlee-inspired rotating session pool with error scoring and blocked-status retirement.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Default pool capacity when not customized.
pub const DEFAULT_MAX_POOL_SIZE: usize = 20;
/// Default maximum requests a session may execute before automatic retirement.
pub const DEFAULT_MAX_USAGE_COUNT: u32 = 50;
/// Default error score ceiling triggering session retirement.
pub const DEFAULT_MAX_ERROR_SCORE: f64 = 3.0;
/// Default error score decay applied on each successful request.
pub const DEFAULT_ERROR_SCORE_DECREMENT: f64 = 0.5;
/// Default HTTP status codes that immediately mark a session as blocked.
pub const DEFAULT_BLOCKED_STATUS_CODES: [u16; 3] = [401, 403, 429];

/// Lifecycle state of a [`CrawlSession`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum SessionState {
    /// Session is healthy and eligible for request rotation.
    #[default]
    Active,
    /// Session encountered an anti-bot/auth block status (`401`, `403`, `429`, etc.).
    Blocked,
    /// Session exceeded its usage or error budget or was explicitly retired.
    Retired,
}

/// Configuration for [`SessionPool`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionPoolConfig {
    /// Maximum number of concurrent active sessions maintained by the pool.
    pub max_pool_size: usize,
    /// Maximum number of uses before a session retires.
    pub max_usage_count: u32,
    /// Error score threshold at or above which a session retires.
    pub max_error_score: f64,
    /// Amount subtracted from [`CrawlSession::error_score`] on [`CrawlSession::mark_good`].
    pub error_score_decrement: f64,
    /// HTTP status codes that immediately transition a session to [`SessionState::Blocked`].
    pub blocked_status_codes: Vec<u16>,
}

impl Default for SessionPoolConfig {
    fn default() -> Self {
        Self {
            max_pool_size: DEFAULT_MAX_POOL_SIZE,
            max_usage_count: DEFAULT_MAX_USAGE_COUNT,
            max_error_score: DEFAULT_MAX_ERROR_SCORE,
            error_score_decrement: DEFAULT_ERROR_SCORE_DECREMENT,
            blocked_status_codes: DEFAULT_BLOCKED_STATUS_CODES.to_vec(),
        }
    }
}

impl SessionPoolConfig {
    /// Creates a default [`SessionPoolConfig`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the maximum active pool size (clamped to at least `1`).
    #[must_use]
    pub fn with_max_pool_size(mut self, max_pool_size: usize) -> Self {
        self.max_pool_size = max_pool_size.max(1);
        self
    }

    /// Sets the maximum request count per session before retirement (clamped to at least `1`).
    #[must_use]
    pub fn with_max_usage_count(mut self, max_usage_count: u32) -> Self {
        self.max_usage_count = max_usage_count.max(1);
        self
    }

    /// Sets the error score threshold at or above which a session retires.
    #[must_use]
    pub fn with_max_error_score(mut self, max_error_score: f64) -> Self {
        self.max_error_score = if max_error_score.is_finite() && max_error_score > 0.0 {
            max_error_score
        } else {
            DEFAULT_MAX_ERROR_SCORE
        };
        self
    }

    /// Replaces the list of HTTP status codes that mark a session as blocked.
    #[must_use]
    pub fn with_blocked_status_codes(mut self, codes: impl IntoIterator<Item = u16>) -> Self {
        self.blocked_status_codes = codes.into_iter().collect();
        self
    }
}

/// An isolated crawl identity carrying cookies, metadata, usage counters, and health state.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct CrawlSession {
    /// Unique identifier within its [`SessionPool`].
    pub id: String,
    /// Session-scoped cookie jar (`name -> value`).
    pub cookies: BTreeMap<String, String>,
    /// Arbitrary JSON metadata bound to this session (e.g., proxy stickiness or auth state).
    pub user_data: Value,
    /// Total requests executed with this session.
    pub usage_count: u32,
    /// Current accumulated error score.
    pub error_score: f64,
    /// Maximum error score permitted before retirement.
    pub max_error_score: f64,
    /// Maximum usage count permitted before retirement.
    pub max_usage_count: u32,
    /// Current session lifecycle state.
    pub state: SessionState,
    error_score_decrement: f64,
}

impl fmt::Debug for CrawlSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CrawlSession")
            .field("id", &self.id)
            .field("cookie_count", &self.cookies.len())
            .field("user_data", &self.user_data)
            .field("usage_count", &self.usage_count)
            .field("error_score", &self.error_score)
            .field("max_error_score", &self.max_error_score)
            .field("max_usage_count", &self.max_usage_count)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

impl CrawlSession {
    /// Creates a fresh [`SessionState::Active`] session with the given identifier and limits.
    #[must_use]
    pub fn new(id: impl Into<String>, max_usage_count: u32, max_error_score: f64) -> Self {
        Self {
            id: id.into(),
            cookies: BTreeMap::new(),
            user_data: Value::Object(Map::new()),
            usage_count: 0,
            error_score: 0.0,
            max_error_score,
            max_usage_count,
            state: SessionState::Active,
            error_score_decrement: DEFAULT_ERROR_SCORE_DECREMENT,
        }
    }

    /// Returns `true` when the session is active and within its usage and error budgets.
    #[must_use]
    pub fn is_usable(&self) -> bool {
        self.state == SessionState::Active
            && self.usage_count < self.max_usage_count
            && self.error_score < self.max_error_score
    }

    /// Inserts or updates a cookie on this session.
    pub fn set_cookie(&mut self, name: impl Into<String>, value: impl Into<String>) {
        self.cookies.insert(name.into(), value.into());
    }

    /// Records a successful request: decrements `error_score` (floor `0.0`),
    /// increments `usage_count`, and retires the session if `max_usage_count` is reached.
    pub fn mark_good(&mut self) {
        self.usage_count = self.usage_count.saturating_add(1);
        self.error_score = (self.error_score - self.error_score_decrement).max(0.0);
        if self.state == SessionState::Active && self.usage_count >= self.max_usage_count {
            self.state = SessionState::Retired;
        }
    }

    /// Records a failed request: increments `error_score` by `1.0` and `usage_count` by `1`,
    /// retiring the session if either budget is reached.
    pub fn mark_bad(&mut self) {
        self.usage_count = self.usage_count.saturating_add(1);
        self.error_score += 1.0;
        if self.state == SessionState::Active
            && (self.error_score >= self.max_error_score
                || self.usage_count >= self.max_usage_count)
        {
            self.state = SessionState::Retired;
        }
    }

    /// Explicitly marks this session as [`SessionState::Retired`].
    pub const fn retire(&mut self) {
        self.state = SessionState::Retired;
    }

    /// Marks this session as [`SessionState::Blocked`].
    pub const fn mark_blocked(&mut self) {
        self.state = SessionState::Blocked;
    }

    /// Transitions the session to [`SessionState::Blocked`] if `status_code` appears
    /// in `blocked_codes`, returning `true` when blocked.
    pub fn retire_on_blocked_status(&mut self, status_code: u16, blocked_codes: &[u16]) -> bool {
        if blocked_codes.contains(&status_code) {
            self.state = SessionState::Blocked;
            true
        } else {
            false
        }
    }
}

/// Pool of rotating [`CrawlSession`] instances with automatic replacement of blocked
/// or retired sessions.
#[derive(Clone, Debug)]
pub struct SessionPool {
    config: SessionPoolConfig,
    sessions: Vec<CrawlSession>,
    cursor: usize,
    next_id: u64,
    retired_total: usize,
    blocked_total: usize,
}

impl Default for SessionPool {
    fn default() -> Self {
        Self::new(SessionPoolConfig::default())
    }
}

impl SessionPool {
    /// Creates a new [`SessionPool`] governed by `config`.
    #[must_use]
    pub fn new(mut config: SessionPoolConfig) -> Self {
        config.max_pool_size = config.max_pool_size.max(1);
        config.max_usage_count = config.max_usage_count.max(1);
        Self {
            config,
            sessions: Vec::new(),
            cursor: 0,
            next_id: 1,
            retired_total: 0,
            blocked_total: 0,
        }
    }

    /// Returns the pool configuration.
    #[must_use]
    pub const fn config(&self) -> &SessionPoolConfig {
        &self.config
    }

    fn create_session(&mut self) -> CrawlSession {
        let id = format!("session-{}", self.next_id);
        self.next_id = self.next_id.saturating_add(1);
        let mut session =
            CrawlSession::new(id, self.config.max_usage_count, self.config.max_error_score);
        session.error_score_decrement = self.config.error_score_decrement;
        session
    }

    /// Acquires the next usable [`CrawlSession`], rotating round-robin across active
    /// sessions and transparently replacing retired or blocked slots.
    pub fn get_session(&mut self) -> &mut CrawlSession {
        if self.sessions.len() < self.config.max_pool_size {
            let fresh = self.create_session();
            self.sessions.push(fresh);
            let idx = self.sessions.len() - 1;
            self.cursor = (idx + 1) % self.sessions.len();
            return &mut self.sessions[idx];
        }

        let len = self.sessions.len();
        for offset in 0..len {
            let idx = (self.cursor + offset) % len;
            if self.sessions[idx].is_usable() {
                self.cursor = (idx + 1) % len;
                return &mut self.sessions[idx];
            }
        }

        let replace_idx = self.cursor % len;
        self.sessions[replace_idx] = self.create_session();
        self.cursor = (replace_idx + 1) % len;
        &mut self.sessions[replace_idx]
    }

    /// Looks up a currently tracked session by its `id`.
    #[must_use]
    pub fn get_session_by_id(&mut self, id: &str) -> Option<&mut CrawlSession> {
        self.sessions.iter_mut().find(|session| session.id == id)
    }

    /// Marks the session identified by `session_id` as good; returns `true` if found.
    pub fn mark_good(&mut self, session_id: &str) -> bool {
        let Some(session) = self.sessions.iter_mut().find(|s| s.id == session_id) else {
            return false;
        };
        let was_active = session.state == SessionState::Active;
        session.mark_good();
        if was_active && session.state == SessionState::Retired {
            self.retired_total += 1;
        }
        true
    }

    /// Marks the session identified by `session_id` as bad; returns `true` if found.
    pub fn mark_bad(&mut self, session_id: &str) -> bool {
        let Some(session) = self.sessions.iter_mut().find(|s| s.id == session_id) else {
            return false;
        };
        let was_active = session.state == SessionState::Active;
        session.mark_bad();
        if was_active && session.state == SessionState::Retired {
            self.retired_total += 1;
        }
        true
    }

    /// Explicitly retires the session identified by `session_id`; returns `true` if found.
    pub fn retire(&mut self, session_id: &str) -> bool {
        let Some(session) = self.sessions.iter_mut().find(|s| s.id == session_id) else {
            return false;
        };
        if session.state == SessionState::Active {
            self.retired_total += 1;
        }
        session.retire();
        true
    }

    /// Records an HTTP response `status_code` for `session_id`, immediately marking
    /// the session [`SessionState::Blocked`] on configured block codes (`401`, `403`,
    /// `429`), calling `mark_bad` on `5xx`, and `mark_good` on `2xx`/`3xx`.
    pub fn record_status(&mut self, session_id: &str, status_code: u16) -> Option<SessionState> {
        let blocked_codes = &self.config.blocked_status_codes;
        let session = self.sessions.iter_mut().find(|s| s.id == session_id)?;
        let was_active = session.state == SessionState::Active;
        if session.retire_on_blocked_status(status_code, blocked_codes) {
            if was_active {
                self.blocked_total += 1;
            }
            return Some(session.state);
        }
        if status_code >= 500 {
            session.mark_bad();
        } else if (200..400).contains(&status_code) {
            session.mark_good();
        }
        if was_active && session.state == SessionState::Retired {
            self.retired_total += 1;
        }
        Some(session.state)
    }

    /// Number of currently active, usable sessions in the pool.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.sessions.iter().filter(|s| s.is_usable()).count()
    }

    /// Cumulative number of sessions that transitioned to [`SessionState::Retired`].
    #[must_use]
    pub const fn retired_count(&self) -> usize {
        self.retired_total
    }

    /// Cumulative number of sessions that transitioned to [`SessionState::Blocked`].
    #[must_use]
    pub const fn blocked_count(&self) -> usize {
        self.blocked_total
    }

    /// Total number of sessions ever minted by this pool.
    #[must_use]
    pub const fn total_created(&self) -> u64 {
        self.next_id.saturating_sub(1)
    }
}
