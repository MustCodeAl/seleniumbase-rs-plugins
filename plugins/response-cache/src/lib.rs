//! Persistent disk-backed response cache plugin (`"response-cache"`) with
//! normalized URL and `(url, fingerprint_bucket, proxy_bucket)` keys, TTL
//! expiration, atomic `0600` writes, and a 4 MiB entry cap.

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use seleniumbase_rs_plugin::{
    Capability, Category, Configurable, Metadata, NetworkInterest, Outcome, Plugin, PluginError,
    RequestFilter, ResponseView, Result, async_trait,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tempfile::NamedTempFile;
use thiserror::Error;

/// Maximum serialized size of a single cached response entry (4 MiB).
pub const MAX_CACHE_ENTRY_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_TTL_SECS: u64 = 300;
const HTTP_CACHEABLE_START: u16 = 200;
const HTTP_CACHEABLE_END: u16 = 400;
const FNV1A_128_OFFSET_BASIS: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
const FNV1A_128_PRIME: u128 = 0x0000_0000_0100_0000_0000_0000_0000_013b;
#[cfg(unix)]
const CACHE_FILE_MODE: u32 = 0o600;

/// Errors returned by [`ResponseCacheStore`].
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ResponseCacheError {
    /// Filesystem I/O failed.
    #[error("response cache I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// JSON serialization or deserialization failed.
    #[error("response cache format error: {0}")]
    Json(#[from] serde_json::Error),
    /// Entry exceeded [`MAX_CACHE_ENTRY_BYTES`].
    #[error("response cache entry exceeds {MAX_CACHE_ENTRY_BYTES} bytes ({size} bytes)")]
    TooLarge {
        /// Actual serialized size in bytes.
        size: usize,
    },
}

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
        }
    }
}

/// A cached HTTP/browser response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CachedResponse {
    /// Normalized URL or bucketed key.
    pub url: String,
    /// HTTP status code.
    pub status: u16,
    /// Response headers.
    pub headers: Vec<(String, String)>,
    /// Response body.
    pub body: String,
    /// Unix epoch seconds when written.
    pub stored_at_epoch_s: u64,
}

/// Persistent disk-backed response cache store and URL deduplicator.
#[derive(Debug, Clone)]
pub struct ResponseCacheStore {
    dir: PathBuf,
    ttl: Duration,
}

impl ResponseCacheStore {
    /// Create or open a [`ResponseCacheStore`] rooted at `dir` with entry `ttl`.
    #[must_use]
    pub fn new(dir: impl Into<PathBuf>, ttl: Duration) -> Self {
        Self {
            dir: dir.into(),
            ttl,
        }
    }

    /// Normalize a URL into a canonical cache key (lowercase scheme/host,
    /// strip fragment, sort query parameters).
    #[must_use]
    pub fn normalize_key(url: &str) -> String {
        let without_frag = url.split('#').next().unwrap_or(url);
        let (base, query) = without_frag
            .split_once('?')
            .map_or((without_frag, None), |(b, q)| (b, Some(q)));
        let normalized_base = if let Some((scheme, rest)) = base.split_once("://") {
            let (host, path) = rest.split_once('/').map_or((rest, ""), |(h, p)| (h, p));
            if path.is_empty() {
                format!(
                    "{}://{}",
                    scheme.to_ascii_lowercase(),
                    host.to_ascii_lowercase()
                )
            } else {
                format!(
                    "{}://{}/{}",
                    scheme.to_ascii_lowercase(),
                    host.to_ascii_lowercase(),
                    path
                )
            }
        } else {
            base.to_owned()
        };
        let Some(query_str) = query else {
            return normalized_base;
        };
        let mut pairs: Vec<&str> = query_str.split('&').filter(|p| !p.is_empty()).collect();
        pairs.sort_unstable();
        if pairs.is_empty() {
            normalized_base
        } else {
            format!("{normalized_base}?{}", pairs.join("&"))
        }
    }

    /// Normalize `(url, fingerprint_bucket, proxy_bucket)` into an isolated cache key.
    #[must_use]
    pub fn normalize_bucket_key(url: &str, fingerprint_bucket: &str, proxy_bucket: &str) -> String {
        format!(
            "{}::fp={}::px={}",
            Self::normalize_key(url),
            fingerprint_bucket,
            proxy_bucket
        )
    }

    /// Deduplicate a slice of URLs by their normalized cache keys, preserving order.
    #[must_use]
    pub fn dedup_urls(urls: &[&str]) -> Vec<String> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::with_capacity(urls.len());
        for &url in urls {
            if seen.insert(Self::normalize_key(url)) {
                out.push(url.to_owned());
            }
        }
        out
    }

    /// Read a non-expired cached response for `url`.
    ///
    /// # Errors
    ///
    /// Returns [`ResponseCacheError`] on read, cap, or parse failure.
    pub fn get(
        &self,
        url: &str,
    ) -> std::result::Result<Option<CachedResponse>, ResponseCacheError> {
        self.get_at(url, now_epoch_s())
    }

    /// Read a non-expired cached response keyed by `(url, fingerprint_bucket, proxy_bucket)`.
    ///
    /// # Errors
    ///
    /// Returns [`ResponseCacheError`] on read, cap, or parse failure.
    pub fn get_bucketed(
        &self,
        url: &str,
        fingerprint_bucket: &str,
        proxy_bucket: &str,
    ) -> std::result::Result<Option<CachedResponse>, ResponseCacheError> {
        let key = Self::normalize_bucket_key(url, fingerprint_bucket, proxy_bucket);
        self.get_normalized_at(&key, now_epoch_s())
    }

    /// Read a non-expired cached response for `url` at explicit epoch timestamp `now_s`.
    ///
    /// # Errors
    ///
    /// Returns [`ResponseCacheError`] on read, cap, or parse failure.
    pub fn get_at(
        &self,
        url: &str,
        now_s: u64,
    ) -> std::result::Result<Option<CachedResponse>, ResponseCacheError> {
        let key = Self::normalize_key(url);
        self.get_normalized_at(&key, now_s)
    }

    fn get_normalized_at(
        &self,
        key: &str,
        now_s: u64,
    ) -> std::result::Result<Option<CachedResponse>, ResponseCacheError> {
        let path = self.path_for_normalized_key(key);
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err.into()),
        };
        if bytes.len() > MAX_CACHE_ENTRY_BYTES {
            return Err(ResponseCacheError::TooLarge { size: bytes.len() });
        }
        let entry: CachedResponse = serde_json::from_slice(&bytes)?;
        if now_s.saturating_sub(entry.stored_at_epoch_s) > self.ttl.as_secs() {
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(err.into()),
            }
            return Ok(None);
        }
        Ok(Some(entry))
    }

    /// Atomically persist a response for `url` with `0600` permissions.
    ///
    /// # Errors
    ///
    /// Returns [`ResponseCacheError`] if entry exceeds 4 MiB or I/O fails.
    pub fn put(
        &self,
        url: &str,
        status: u16,
        headers: Vec<(String, String)>,
        body: impl Into<String>,
    ) -> std::result::Result<PathBuf, ResponseCacheError> {
        self.put_at(url, status, headers, body, now_epoch_s())
    }

    /// Atomically persist a response keyed by `(url, fingerprint_bucket, proxy_bucket)`.
    ///
    /// # Errors
    ///
    /// Returns [`ResponseCacheError`] on cap or I/O failure.
    pub fn put_bucketed(
        &self,
        url: &str,
        fingerprint_bucket: &str,
        proxy_bucket: &str,
        status: u16,
        headers: Vec<(String, String)>,
        body: impl Into<String>,
    ) -> std::result::Result<PathBuf, ResponseCacheError> {
        let key = Self::normalize_bucket_key(url, fingerprint_bucket, proxy_bucket);
        self.put_normalized_at(key, status, headers, body, now_epoch_s())
    }

    /// Atomically persist a response at explicit epoch timestamp `now_s`.
    ///
    /// # Errors
    ///
    /// Returns [`ResponseCacheError`] on cap or I/O failure.
    pub fn put_at(
        &self,
        url: &str,
        status: u16,
        headers: Vec<(String, String)>,
        body: impl Into<String>,
        now_s: u64,
    ) -> std::result::Result<PathBuf, ResponseCacheError> {
        let key = Self::normalize_key(url);
        self.put_normalized_at(key, status, headers, body, now_s)
    }

    fn put_normalized_at(
        &self,
        key: String,
        status: u16,
        headers: Vec<(String, String)>,
        body: impl Into<String>,
        now_s: u64,
    ) -> std::result::Result<PathBuf, ResponseCacheError> {
        fs::create_dir_all(&self.dir)?;
        let target = self.path_for_normalized_key(&key);
        let entry = CachedResponse {
            url: key,
            status,
            headers,
            body: body.into(),
            stored_at_epoch_s: now_s,
        };
        let bytes = serde_json::to_vec(&entry)?;
        if bytes.len() > MAX_CACHE_ENTRY_BYTES {
            return Err(ResponseCacheError::TooLarge { size: bytes.len() });
        }
        write_atomic_0600(&self.dir, &target, &bytes)?;
        Ok(target)
    }

    fn path_for_normalized_key(&self, key: &str) -> PathBuf {
        self.dir
            .join(format!("{:032x}.json", fnv1a_128(key.as_bytes())))
    }
}

/// Plugin wrapper (`"response-cache"`) observing successful HTTP responses and
/// writing them to [`ResponseCacheStore`].
#[derive(Debug, Clone)]
pub struct ResponseCache {
    config: ResponseCacheConfig,
    store: ResponseCacheStore,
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
        Self { config, store }
    }

    /// Borrow the underlying [`ResponseCacheStore`].
    #[must_use]
    pub fn store(&self) -> &ResponseCacheStore {
        &self.store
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

    fn network(&self) -> NetworkInterest {
        let mut interest = NetworkInterest::none();
        for pat in &self.config.url_patterns {
            interest = interest.observe(
                RequestFilter::any()
                    .url(pat.clone())
                    .max_body(self.config.max_body_bytes),
            );
        }
        interest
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
        Ok(())
    }
}

fn fnv1a_128(bytes: &[u8]) -> u128 {
    let mut hash = FNV1A_128_OFFSET_BASIS;
    for &byte in bytes {
        hash ^= u128::from(byte);
        hash = hash.wrapping_mul(FNV1A_128_PRIME);
    }
    hash
}

fn now_epoch_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(unix)]
fn set_mode_0600(file: &fs::File) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    file.set_permissions(fs::Permissions::from_mode(CACHE_FILE_MODE))
}

#[cfg(not(unix))]
fn set_mode_0600(_file: &fs::File) -> std::io::Result<()> {
    Ok(())
}

fn write_atomic_0600(dir: &Path, target: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut tmp = NamedTempFile::new_in(dir)?;
    set_mode_0600(tmp.as_file())?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(target).map_err(|e| e.error)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use seleniumbase_rs_plugin::{CapabilitySet, PluginSet, RequestView, ResourceKind};
    use seleniumbase_rs_plugin_testing::drive_response;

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

        let dir = tempfile::tempdir().unwrap();
        let plugin = ResponseCache::new(ResponseCacheConfig {
            cache_dir: dir.path().to_path_buf(),
            ttl_secs: 60,
            fingerprint_bucket: Some("fp-mac".into()),
            proxy_bucket: Some("de-1".into()),
            ..ResponseCacheConfig::default()
        });
        let caps = CapabilitySet::from_iter([Capability::NetObserve, Capability::NetBodies]);
        let set = PluginSet::new().with_grants(plugin.clone(), caps).unwrap();

        let req = RequestView::new(
            "https://example.com/items?z=9&a=1",
            "GET",
            ResourceKind::Fetch,
        );
        let resp = ResponseView::new(&req, 200, "application/json").body(br#"{"ok":true}"#);
        assert!(drive_response(&set, resp).is_empty());

        let hit = plugin
            .store()
            .get_bucketed("https://EXAMPLE.COM/items?a=1&z=9", "fp-mac", "de-1")
            .unwrap()
            .unwrap();
        assert_eq!(hit.body, r#"{"ok":true}"#);
        assert!(
            plugin
                .store()
                .get_bucketed("https://example.com/items?a=1&z=9", "fp-win", "de-1")
                .unwrap()
                .is_none()
        );
    }
}
