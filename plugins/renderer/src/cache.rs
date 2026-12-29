//! Thread-safe bounded TTL response cache for prerendered HTML snapshots.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use seleniumbase_rs_plugin::lock_unpoisoned;
use serde::{Deserialize, Serialize};

use crate::meta::PrerenderHeader;

/// Default response cache time-to-live in seconds (5 minutes).
pub const DEFAULT_CACHE_TTL_SECS: u64 = 300;
/// Default maximum number of cached URLs kept in memory.
pub const DEFAULT_CACHE_MAX_ENTRIES: usize = 512;
/// Default HTTP status codes eligible for response caching.
pub const DEFAULT_CACHEABLE_STATUSES: [u16; 5] = [200, 301, 302, 404, 410];

/// Whether a prerender request reads from and writes to [`PrerenderCache`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum CacheMode {
    /// Serve cached snapshots when fresh and store cacheable renders.
    #[default]
    Enabled,
    /// Skip cache lookup and force a fresh render (still updating the cache if cacheable).
    Bypass,
}

/// Whether a prerender response was served from cache or rendered fresh.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum CacheStatus {
    /// Response came from a fresh entry in [`PrerenderCache`].
    Hit,
    /// Response was rendered by the backend.
    Miss,
}

impl CacheStatus {
    /// Uppercase HTTP header value for `X-Prerender-Cache`.
    #[must_use]
    pub const fn as_header_value(self) -> &'static str {
        match self {
            Self::Hit => "HIT",
            Self::Miss => "MISS",
        }
    }

    /// Lowercase JSON status string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hit => "hit",
            Self::Miss => "miss",
        }
    }
}

/// Cached prerender snapshot returned on a cache hit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedPage {
    /// Rendered HTML document.
    pub html: String,
    /// Final URL after any client or server redirects.
    pub final_url: String,
    /// Effective HTTP status code (from `<meta name="prerender-status-code">` or `200`).
    pub status_code: u16,
    /// Validated HTTP response headers extracted from `<meta name="prerender-header">`.
    pub headers: Vec<PrerenderHeader>,
    /// Original render latency in milliseconds.
    pub elapsed_ms: u64,
}

/// Result of querying [`PrerenderCache`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CacheLookup {
    /// Fresh cached snapshot was found.
    Hit(Arc<CachedPage>),
    /// No fresh entry was found for the requested URL.
    Miss,
}

/// Configuration controlling [`PrerenderCache`] TTL, capacity, and cacheable statuses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CacheConfig {
    /// How long each cached snapshot stays fresh.
    pub ttl: Duration,
    /// Maximum number of URLs retained simultaneously (`0` disables caching).
    pub max_entries: usize,
    /// HTTP status codes permitted to enter the cache.
    pub cacheable_statuses: Vec<u16>,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            ttl: Duration::from_secs(DEFAULT_CACHE_TTL_SECS),
            max_entries: DEFAULT_CACHE_MAX_ENTRIES,
            cacheable_statuses: DEFAULT_CACHEABLE_STATUSES.to_vec(),
        }
    }
}

impl CacheConfig {
    /// Creates a default [`CacheConfig`] (5-minute TTL, 512 max entries).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the cache entry time-to-live.
    #[must_use]
    pub const fn with_ttl(mut self, ttl: Duration) -> Self {
        self.ttl = ttl;
        self
    }

    /// Sets the maximum number of cached URLs (`0` disables caching).
    #[must_use]
    pub const fn with_max_entries(mut self, max_entries: usize) -> Self {
        self.max_entries = max_entries;
        self
    }

    /// Replaces the list of HTTP status codes eligible for caching.
    #[must_use]
    pub fn with_cacheable_statuses(mut self, statuses: impl IntoIterator<Item = u16>) -> Self {
        self.cacheable_statuses = statuses.into_iter().collect();
        self
    }
}

/// Point-in-time metrics reported by [`PrerenderCache::stats`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheStats {
    /// Number of cache hits served.
    pub hits: u64,
    /// Number of cache misses (including expired lookups).
    pub misses: u64,
    /// Number of entries removed due to TTL expiration or capacity eviction.
    pub evictions: u64,
    /// Current number of entries stored in the cache.
    pub entries: usize,
}

#[derive(Clone, Debug)]
struct CacheEntry {
    page: Arc<CachedPage>,
    expires_at: Instant,
    last_access: u64,
}

#[derive(Debug, Default)]
struct CacheState {
    entries: BTreeMap<String, CacheEntry>,
    access_seq: u64,
    hits: u64,
    misses: u64,
    evictions: u64,
}

/// Thread-safe bounded TTL response cache for prerendered pages.
#[derive(Debug)]
pub struct PrerenderCache {
    config: CacheConfig,
    created_at: Instant,
    state: Mutex<CacheState>,
}

impl Default for PrerenderCache {
    fn default() -> Self {
        Self::new(CacheConfig::default())
    }
}

impl PrerenderCache {
    /// Creates a new [`PrerenderCache`] governed by `config`.
    #[must_use]
    pub fn new(config: CacheConfig) -> Self {
        Self {
            config,
            created_at: Instant::now(),
            state: Mutex::new(CacheState::default()),
        }
    }

    /// Returns the cache configuration.
    #[must_use]
    pub const fn config(&self) -> &CacheConfig {
        &self.config
    }

    /// Returns the monotonic creation instant of this cache for offset-based lookups.
    #[must_use]
    pub const fn epoch(&self) -> Instant {
        self.created_at
    }

    /// Returns `true` when a response with `status_code` and `headers` is eligible for caching.
    #[must_use]
    pub fn is_cacheable(&self, status_code: u16, headers: &[PrerenderHeader]) -> bool {
        if self.config.max_entries == 0 || self.config.ttl.is_zero() {
            return false;
        }
        if !self.config.cacheable_statuses.contains(&status_code) {
            return false;
        }
        for header in headers {
            if header.name.eq_ignore_ascii_case("cache-control")
                && header.value.split(',').map(str::trim).any(|directive| {
                    directive.eq_ignore_ascii_case("no-store")
                        || directive.eq_ignore_ascii_case("private")
                })
            {
                return false;
            }
        }
        true
    }

    /// Looks up `key` using `Instant::now()`.
    #[must_use]
    pub fn get(&self, key: &str) -> CacheLookup {
        self.get_at(key, Instant::now())
    }

    /// Looks up `key` at an explicit monotonic timestamp `now` (for deterministic tests).
    #[must_use]
    pub fn get_at(&self, key: &str, now: Instant) -> CacheLookup {
        let mut state = lock_unpoisoned(&self.state);
        let expired = state
            .entries
            .get(key)
            .is_some_and(|entry| now >= entry.expires_at);
        if expired {
            state.entries.remove(key);
            state.evictions = state.evictions.saturating_add(1);
            state.misses = state.misses.saturating_add(1);
            return CacheLookup::Miss;
        }
        let next_seq = state.access_seq.saturating_add(1);
        if let Some(entry) = state.entries.get_mut(key) {
            entry.last_access = next_seq;
            let page = Arc::clone(&entry.page);
            state.access_seq = next_seq;
            state.hits = state.hits.saturating_add(1);
            CacheLookup::Hit(page)
        } else {
            state.misses = state.misses.saturating_add(1);
            CacheLookup::Miss
        }
    }

    /// Inserts `page` under `key` at `Instant::now()` if cacheable. Returns `true` if stored.
    pub fn insert(&self, key: impl Into<String>, page: impl Into<Arc<CachedPage>>) -> bool {
        self.insert_at(key, page, Instant::now())
    }

    /// Inserts `page` under `key` at an explicit timestamp `now` if cacheable.
    /// Returns `true` if stored, or `false` if skipped by cacheability policy.
    pub fn insert_at(
        &self,
        key: impl Into<String>,
        page: impl Into<Arc<CachedPage>>,
        now: Instant,
    ) -> bool {
        let page = page.into();
        if !self.is_cacheable(page.status_code, &page.headers) {
            return false;
        }
        let key = key.into();
        let mut state = lock_unpoisoned(&self.state);

        if !state.entries.contains_key(&key) && state.entries.len() >= self.config.max_entries {
            // Purge expired entries first before considering capacity eviction.
            let expired_keys: Vec<String> = state
                .entries
                .iter()
                .filter(|(_, entry)| now >= entry.expires_at)
                .map(|(k, _)| k.clone())
                .collect();
            for expired_key in expired_keys {
                state.entries.remove(&expired_key);
                state.evictions = state.evictions.saturating_add(1);
            }

            if state.entries.len() >= self.config.max_entries
                && let Some(lru_key) = state
                    .entries
                    .iter()
                    .min_by_key(|(_, entry)| entry.last_access)
                    .map(|(k, _)| k.clone())
            {
                state.entries.remove(&lru_key);
                state.evictions = state.evictions.saturating_add(1);
            }
        }

        state.access_seq = state.access_seq.saturating_add(1);
        let seq = state.access_seq;
        let expires_at = now + self.config.ttl;
        state.entries.insert(
            key,
            CacheEntry {
                page,
                expires_at,
                last_access: seq,
            },
        );
        true
    }

    /// Removes a single cached URL, returning `true` if an entry was present.
    pub fn invalidate(&self, key: &str) -> bool {
        let mut state = lock_unpoisoned(&self.state);
        state.entries.remove(key).is_some()
    }

    /// Clears all entries from the cache without resetting lifetime hit/miss counters.
    pub fn clear(&self) {
        let mut state = lock_unpoisoned(&self.state);
        let removed = u64::try_from(state.entries.len()).unwrap_or(u64::MAX);
        state.entries.clear();
        state.evictions = state.evictions.saturating_add(removed);
    }

    /// Returns a snapshot of cache hit, miss, eviction, and entry counts.
    #[must_use]
    pub fn stats(&self) -> CacheStats {
        let state = lock_unpoisoned(&self.state);
        CacheStats {
            hits: state.hits,
            misses: state.misses,
            evictions: state.evictions,
            entries: state.entries.len(),
        }
    }
}
