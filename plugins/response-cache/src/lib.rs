//! Persistent disk-backed response cache plugin (`"response-cache"`) with
//! normalized URL and `(url, fingerprint_bucket, proxy_bucket)` keys, TTL
//! expiration, atomic `0600` writes, and a 4 MiB entry cap.

mod store;

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use seleniumbase_rs_plugin::{
    Capability, Category, Configurable, FulfilledResponse, Metadata, NetworkInterest, Outcome,
    Plugin, PluginError, RequestDecision, RequestFilter, RequestView, ResponseView, Result,
    async_trait,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use store::now_epoch_s;
pub use store::{CachedResponse, MAX_CACHE_ENTRY_BYTES, ResponseCacheError, ResponseCacheStore};

const DEFAULT_TTL_SECS: u64 = 300;
const HTTP_CACHEABLE_START: u16 = 200;
const HTTP_CACHEABLE_END: u16 = 400;

/// Configuration for [`ResponseCache`].
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct ResponseCacheConfig {
    /// Cache directory on disk.
    pub cache_dir: PathBuf,
    /// Time-to-live in seconds.
    pub ttl_secs: u64,
    /// URL glob patterns to cache on `2xx` responses (default `["*"]`).
    pub url_patterns: Vec<String>,
    /// Maximum body size in bytes per response observed.
    pub max_body_bytes: usize,
    /// Optional fingerprint bucket identifier included in cache keys.
    pub fingerprint_bucket: Option<String>,
    /// Optional proxy bucket identifier included in cache keys.
    pub proxy_bucket: Option<String>,
    /// When `true`, `on_request` fulfills live requests that already have a valid
    /// non-expired entry in [`ResponseCacheStore`] in-flight without hitting the
    /// network. Default `false`.
    pub block_on_cache_hit: bool,
}

impl Default for ResponseCacheConfig {
    fn default() -> Self {
        Self {
            cache_dir: PathBuf::from("saved_cache"),
            ttl_secs: DEFAULT_TTL_SECS,
            url_patterns: vec!["*".to_owned()],
            max_body_bytes: MAX_CACHE_ENTRY_BYTES,
            fingerprint_bucket: None,
            proxy_bucket: None,
            block_on_cache_hit: false,
        }
    }
}

/// Snapshot of [`ResponseCache`] hit, miss, and store counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct CacheStats {
    /// Number of [`ResponseCache::lookup`] calls that returned a fresh entry.
    pub hits: u64,
    /// Number of [`ResponseCache::lookup`] calls that missed or saw an expired entry.
    pub misses: u64,
    /// Number of responses persisted to disk by [`ResponseCache::on_response`].
    pub stores: u64,
}

#[derive(Debug, Default)]
struct ResponseCacheCounters {
    hits: AtomicU64,
    misses: AtomicU64,
    stores: AtomicU64,
}

/// Plugin wrapper (`"response-cache"`) observing successful HTTP responses and
/// writing them to [`ResponseCacheStore`].
#[derive(Debug, Clone)]
pub struct ResponseCache {
    config: ResponseCacheConfig,
    store: ResponseCacheStore,
    counters: Arc<ResponseCacheCounters>,
}

impl Default for ResponseCache {
    fn default() -> Self {
        Self::new(ResponseCacheConfig::default())
    }
}

impl ResponseCache {
    /// Construct a [`ResponseCache`] plugin with `config`.
    #[must_use]
    pub fn new(config: ResponseCacheConfig) -> Self {
        let store = ResponseCacheStore::new(
            config.cache_dir.clone(),
            Duration::from_secs(config.ttl_secs),
        );
        Self {
            config,
            store,
            counters: Arc::default(),
        }
    }

    /// Borrow the underlying [`ResponseCacheStore`].
    #[must_use]
    pub fn store(&self) -> &ResponseCacheStore {
        &self.store
    }

    /// Look up a non-expired cached response for `url` using the configured buckets,
    /// updating [`CacheStats`].
    ///
    /// # Errors
    ///
    /// Returns [`ResponseCacheError`] on read, size-cap, or JSON parse failure.
    pub fn lookup(
        &self,
        url: &str,
    ) -> std::result::Result<Option<CachedResponse>, ResponseCacheError> {
        let key = self.cache_key(url);
        let hit = self.store.get_normalized_at(&key, now_epoch_s())?;
        if hit.is_some() {
            self.counters.hits.fetch_add(1, Ordering::Relaxed);
        } else {
            self.counters.misses.fetch_add(1, Ordering::Relaxed);
        }
        Ok(hit)
    }

    /// Snapshot hit, miss, and store counts recorded by this plugin instance.
    #[must_use]
    pub fn stats(&self) -> CacheStats {
        CacheStats {
            hits: self.counters.hits.load(Ordering::Relaxed),
            misses: self.counters.misses.load(Ordering::Relaxed),
            stores: self.counters.stores.load(Ordering::Relaxed),
        }
    }

    fn cache_key(&self, url: &str) -> String {
        match (&self.config.fingerprint_bucket, &self.config.proxy_bucket) {
            (Some(fp), Some(px)) => ResponseCacheStore::normalize_bucket_key(url, fp, px),
            (Some(fp), None) => ResponseCacheStore::normalize_bucket_key(url, fp, "direct"),
            (None, Some(px)) => ResponseCacheStore::normalize_bucket_key(url, "default", px),
            (None, None) => ResponseCacheStore::normalize_key(url),
        }
    }
}

impl Configurable for ResponseCache {
    const NAME: &'static str = "response-cache";

    fn describe() -> Metadata {
        Metadata::new(Category::Core)
            .version(env!("CARGO_PKG_VERSION"))
            .summary("Persistent 0600 disk-backed response cache and URL deduplication plugin.")
            .capabilities([Capability::NetObserve, Capability::NetBodies])
            .optional(Capability::NetIntercept)
            .optional(Capability::NetFulfill)
    }

    fn configure(config: &Value) -> Result<Self> {
        let cfg: ResponseCacheConfig = if config.is_null() {
            ResponseCacheConfig::default()
        } else {
            serde_json::from_value(config.clone())
                .map_err(|e| PluginError::config_source("response-cache: invalid config", e))?
        };
        if cfg.max_body_bytes == 0 || cfg.max_body_bytes > MAX_CACHE_ENTRY_BYTES {
            return Err(PluginError::Config(format!(
                "response-cache: max_body_bytes must be between 1 and {MAX_CACHE_ENTRY_BYTES}"
            )));
        }
        Ok(Self::new(cfg))
    }
}

#[async_trait]
impl Plugin for ResponseCache {
    fn name(&self) -> &str {
        Self::NAME
    }

    fn metadata(&self) -> Metadata {
        let mut meta = Self::describe();
        if self.config.block_on_cache_hit {
            meta = meta
                .capability(Capability::NetIntercept)
                .capability(Capability::NetFulfill);
        }
        meta
    }

    fn network(&self) -> NetworkInterest {
        let mut interest = NetworkInterest::none();
        for pat in &self.config.url_patterns {
            let filter = RequestFilter::any()
                .url(pat.clone())
                .max_body(self.config.max_body_bytes);
            interest = interest.observe(filter.clone());
            if self.config.block_on_cache_hit {
                interest = interest.intercept(filter);
            }
        }
        interest
    }

    async fn on_request(&self, request: &RequestView) -> Result<RequestDecision> {
        if !self.config.block_on_cache_hit {
            return Ok(RequestDecision::Continue);
        }
        let key = self.cache_key(&request.url);
        let now_s = now_epoch_s();
        if !self.store.maybe_fresh_at(&key, now_s) {
            self.counters.misses.fetch_add(1, Ordering::Relaxed);
            return Ok(RequestDecision::Continue);
        }
        let store = self.store.clone();
        let hit = tokio::task::spawn_blocking(move || store.get_normalized_at(&key, now_s))
            .await
            .map_err(|e| PluginError::with_source("response-cache: lookup worker failed", e))?
            .map_err(PluginError::from_source)?;
        if let Some(cached) = hit {
            self.counters.hits.fetch_add(1, Ordering::Relaxed);
            return Ok(RequestDecision::Fulfill(FulfilledResponse::new(
                cached.status,
                cached.headers,
                cached.body.into_bytes(),
            )));
        }
        self.counters.misses.fetch_add(1, Ordering::Relaxed);
        Ok(RequestDecision::Continue)
    }

    async fn on_response(&self, response: &ResponseView<'_>) -> Result<()> {
        if response.outcome != Outcome::Ok
            || !(HTTP_CACHEABLE_START..HTTP_CACHEABLE_END).contains(&response.status)
        {
            return Ok(());
        }
        let Some(bytes) = response.body else {
            return Ok(());
        };
        let key = self.cache_key(&response.request.url);
        let body = String::from_utf8_lossy(bytes).into_owned();
        let headers = vec![("content-type".to_owned(), response.mime.to_owned())];
        let store = self.store.clone();
        let status = response.status;
        tokio::task::spawn_blocking(move || {
            store.put_normalized_at(key, status, headers, body, now_epoch_s())
        })
        .await
        .map_err(|e| PluginError::with_source("response-cache: cache worker failed", e))?
        .map_err(PluginError::from_source)?;
        self.counters.stores.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use seleniumbase_rs_plugin::{CapabilitySet, PluginSet, RequestView, ResourceKind};
    use seleniumbase_rs_plugin_testing::{drive_request, drive_response};

    use super::*;

    #[test]
    fn normalizes_dedups_caches_and_observes_responses_in_plugin() {
        assert_eq!(
            ResponseCacheStore::normalize_key("HTTPS://Example.COM/a?b=2&a=1#frag"),
            "https://example.com/a?a=1&b=2"
        );
        let deduped = ResponseCacheStore::dedup_urls(&[
            "https://example.com/p?b=2&a=1",
            "https://EXAMPLE.COM/p?a=1&b=2#top",
            "https://example.com/q",
        ]);
        assert_eq!(deduped.len(), 2);

        let dir = tempfile::tempdir().expect("create temp directory");
        let plugin = ResponseCache::new(ResponseCacheConfig {
            cache_dir: dir.path().to_path_buf(),
            ttl_secs: 60,
            fingerprint_bucket: Some("fp-mac".into()),
            proxy_bucket: Some("de-1".into()),
            ..ResponseCacheConfig::default()
        });
        let caps = CapabilitySet::from_iter([Capability::NetObserve, Capability::NetBodies]);
        let set = PluginSet::new()
            .with_grants(plugin.clone(), caps)
            .expect("register plugin with grants");

        let req = RequestView::new(
            "https://example.com/items?z=9&a=1",
            "GET",
            ResourceKind::Fetch,
        );
        let resp = ResponseView::new(&req, 200, "application/json").body(br#"{"ok":true}"#);
        assert!(drive_response(&set, resp).is_empty());
        assert_eq!(plugin.stats().stores, 1);

        let hit = plugin
            .store()
            .get_bucketed("https://EXAMPLE.COM/items?a=1&z=9", "fp-mac", "de-1")
            .expect("get bucketed should succeed")
            .expect("cached entry should be present");
        assert_eq!(hit.body, r#"{"ok":true}"#);
        assert!(
            plugin
                .store()
                .get_bucketed("https://example.com/items?a=1&z=9", "fp-win", "de-1")
                .expect("get bucketed should succeed")
                .is_none()
        );

        let cached = plugin
            .lookup("https://EXAMPLE.COM/items?a=1&z=9")
            .expect("lookup entry")
            .expect("cached entry should be present");
        assert_eq!(cached.body, r#"{"ok":true}"#);
        assert!(
            plugin
                .lookup("https://example.com/missing")
                .expect("lookup entry")
                .is_none()
        );
        assert_eq!(
            plugin.stats(),
            CacheStats {
                hits: 1,
                misses: 1,
                stores: 1,
            }
        );
    }

    #[test]
    fn block_on_cache_hit_short_circuits_cached_requests_in_strict_set() {
        let dir = tempfile::tempdir().expect("create temp directory");
        let plugin = ResponseCache::new(ResponseCacheConfig {
            cache_dir: dir.path().to_path_buf(),
            ttl_secs: 60,
            block_on_cache_hit: true,
            ..ResponseCacheConfig::default()
        });
        let set = PluginSet::strict()
            .with(plugin.clone())
            .expect("register plugin in PluginSet");

        let miss_req =
            RequestView::new("https://example.com/data.json", "GET", ResourceKind::Fetch);
        assert_eq!(
            drive_request(&set, miss_req.clone()),
            RequestDecision::Continue
        );
        assert_eq!(plugin.stats().misses, 1);

        let resp = ResponseView::new(&miss_req, 200, "application/json").body(br#"{"cached":1}"#);
        assert!(drive_response(&set, resp).is_empty());
        assert_eq!(plugin.stats().stores, 1);

        let hit_decision = drive_request(&set, miss_req.clone());
        assert_eq!(
            hit_decision,
            RequestDecision::Fulfill(FulfilledResponse::new(
                200,
                vec![("content-type".to_owned(), "application/json".to_owned())],
                br#"{"cached":1}"#.to_vec(),
            ))
        );
        assert_eq!(plugin.stats().hits, 1);

        let without_fulfill = PluginSet::new()
            .with_grants(
                plugin,
                CapabilitySet::from_iter([
                    Capability::NetObserve,
                    Capability::NetBodies,
                    Capability::NetIntercept,
                ]),
            )
            .expect("register plugin with grants");
        let denied = drive_request(&without_fulfill, miss_req);
        assert!(
            matches!(&denied, RequestDecision::Block(msg) if msg.contains("net.fulfill")),
            "{denied:?}"
        );
    }
}
