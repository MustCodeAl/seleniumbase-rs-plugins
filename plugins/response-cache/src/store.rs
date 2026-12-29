//! Persistent disk-backed response cache store and URL deduplication.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use seleniumbase_rs_plugin::{PrivateFilePolicy, lock_unpoisoned, write_atomic_private};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum serialized size of a single cached response entry (4 MiB).
pub const MAX_CACHE_ENTRY_BYTES: usize = 4 * 1024 * 1024;
const FNV1A_128_OFFSET_BASIS: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
const FNV1A_128_PRIME: u128 = 0x0000_0000_0100_0000_0000_0000_0000_013b;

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
    dir_ready: Arc<AtomicBool>,
    index: Arc<Mutex<HashMap<u128, Option<u64>>>>,
}

impl ResponseCacheStore {
    /// Create or open a [`ResponseCacheStore`] rooted at `dir` with entry `ttl`.
    #[must_use]
    pub fn new(dir: impl Into<PathBuf>, ttl: Duration) -> Self {
        let dir = dir.into();
        let mut initial = HashMap::new();
        let mut dir_exists = false;
        if let Ok(entries) = fs::read_dir(&dir) {
            dir_exists = true;
            for entry in entries.flatten() {
                let name = entry.file_name();
                if let Some(stem) = name.to_str().and_then(|s| s.strip_suffix(".json"))
                    && stem.len() == 32
                    && let Ok(hash) = u128::from_str_radix(stem, 16)
                {
                    initial.insert(hash, None);
                }
            }
        }
        Self {
            dir,
            ttl,
            dir_ready: Arc::new(AtomicBool::new(dir_exists)),
            index: Arc::new(Mutex::new(initial)),
        }
    }

    pub(crate) fn maybe_fresh_at(&self, key: &str, now_s: u64) -> bool {
        let hash = fnv1a_128(key.as_bytes());
        let mut index = lock_unpoisoned(&self.index);
        match index.get(&hash).copied() {
            None => false,
            Some(None) => true,
            Some(Some(stored_at)) => {
                if now_s.saturating_sub(stored_at) > self.ttl.as_secs() {
                    index.remove(&hash);
                    false
                } else {
                    true
                }
            }
        }
    }

    fn ensure_dir(&self) -> io::Result<()> {
        if !self.dir_ready.load(Ordering::Acquire) {
            fs::create_dir_all(&self.dir)?;
            self.dir_ready.store(true, Ordering::Release);
        }
        Ok(())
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

    pub(crate) fn get_normalized_at(
        &self,
        key: &str,
        now_s: u64,
    ) -> std::result::Result<Option<CachedResponse>, ResponseCacheError> {
        let hash = fnv1a_128(key.as_bytes());
        let cached_ts = {
            let index = lock_unpoisoned(&self.index);
            let Some(&ts) = index.get(&hash) else {
                return Ok(None);
            };
            ts
        };
        let path = self.path_for_hash(hash);
        let meta = match fs::metadata(&path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                lock_unpoisoned(&self.index).remove(&hash);
                return Ok(None);
            }
            Err(err) => return Err(err.into()),
        };
        let file_len = usize::try_from(meta.len()).unwrap_or(usize::MAX);
        if file_len > MAX_CACHE_ENTRY_BYTES {
            return Err(ResponseCacheError::TooLarge { size: file_len });
        }
        if let Some(stored_at) = cached_ts
            && now_s.saturating_sub(stored_at) > self.ttl.as_secs()
        {
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(err.into()),
            }
            lock_unpoisoned(&self.index).remove(&hash);
            return Ok(None);
        }
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                lock_unpoisoned(&self.index).remove(&hash);
                return Ok(None);
            }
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
            lock_unpoisoned(&self.index).remove(&hash);
            return Ok(None);
        }
        lock_unpoisoned(&self.index).insert(hash, Some(entry.stored_at_epoch_s));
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

    pub(crate) fn put_normalized_at(
        &self,
        key: String,
        status: u16,
        headers: Vec<(String, String)>,
        body: impl Into<String>,
        now_s: u64,
    ) -> std::result::Result<PathBuf, ResponseCacheError> {
        self.ensure_dir()?;
        let hash = fnv1a_128(key.as_bytes());
        let target = self.path_for_hash(hash);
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
        write_atomic_private(&self.dir, &target, &bytes, PrivateFilePolicy::BestEffort)?;
        lock_unpoisoned(&self.index).insert(hash, Some(now_s));
        Ok(target)
    }

    fn path_for_hash(&self, hash: u128) -> PathBuf {
        self.dir.join(format!("{hash:032x}.json"))
    }
}

pub(crate) fn now_epoch_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn fnv1a_128(bytes: &[u8]) -> u128 {
    let mut hash = FNV1A_128_OFFSET_BASIS;
    for &byte in bytes {
        hash ^= u128::from(byte);
        hash = hash.wrapping_mul(FNV1A_128_PRIME);
    }
    hash
}
