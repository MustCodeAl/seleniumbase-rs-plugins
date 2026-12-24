//! Persistent disk-backed response cache store and URL deduplication.

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;
use thiserror::Error;

/// Maximum serialized size of a single cached response entry (4 MiB).
pub const MAX_CACHE_ENTRY_BYTES: usize = 4 * 1024 * 1024;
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

    pub(crate) fn get_normalized_at(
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

    pub(crate) fn put_normalized_at(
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
