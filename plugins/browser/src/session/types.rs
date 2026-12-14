//! Container snapshot types, redacted storage wrappers, and URL/time helpers.

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::ProfileReferrerRule;

use super::cookies::Cookie;

pub(crate) const MAX_COOKIES: usize = 5_000;
pub(crate) const MAX_TABS: usize = 32;
pub(crate) const MAX_ORIGINS: usize = 128;

/// Persisted identity metadata bound to a container.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ContainerIdentity {
    /// ISO 3166-1 alpha-2 country code.
    pub country: Option<String>,
    /// BCP 47 locale tag.
    pub locale: Option<String>,
    /// IANA timezone name.
    pub timezone: Option<String>,
    /// Geolocation `[latitude, longitude]`.
    pub geolocation: Option<[f64; 2]>,
    /// User-Agent string override.
    pub user_agent: Option<String>,
    /// Index of the sticky proxy last bound to this container.
    pub proxy_index: Option<usize>,
    /// Serialized browser `Fingerprint` JSON bound to this container profile.
    pub fingerprint: Option<Value>,
    /// Persistent Chrome `user-data-dir` path associated with this profile.
    pub user_data_dir: Option<PathBuf>,
    /// Default `Referrer-Policy` header associated with this profile.
    pub referrer_policy: Option<String>,
    /// Per-URL referrer override rules associated with this profile.
    pub referrer_rules: Vec<ProfileReferrerRule>,
}

/// Persisted Web Storage entries for a single origin (`https://example.com`).
/// Values are credentials and omitted from `Debug`.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OriginStorage {
    /// `window.localStorage` key/value pairs.
    pub local_storage: BTreeMap<String, String>,
    /// `window.sessionStorage` key/value pairs.
    pub session_storage: BTreeMap<String, String>,
}

impl fmt::Debug for OriginStorage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OriginStorage")
            .field("local_keys", &self.local_storage.len())
            .field("session_keys", &self.session_storage.len())
            .finish()
    }
}

/// Full containerized session snapshot persisted to disk.
#[derive(Clone, Default)]
pub(crate) struct ContainerSnapshot {
    pub(crate) saved_at_ms: u64,
    pub(crate) expires_at_ms: Option<u64>,
    pub(crate) cookies: Vec<Cookie>,
    pub(crate) storage: BTreeMap<String, OriginStorage>,
    pub(crate) tabs: Vec<String>,
    pub(crate) identity: ContainerIdentity,
}

impl fmt::Debug for ContainerSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContainerSnapshot")
            .field("saved_at_ms", &self.saved_at_ms)
            .field("expires_at_ms", &self.expires_at_ms)
            .field("cookies", &self.cookies.len())
            .field("storage_origins", &self.storage.len())
            .field("tabs", &self.tabs.len())
            .field("identity", &self.identity)
            .finish()
    }
}

impl ContainerSnapshot {
    /// Returns whether this snapshot has passed its TTL (`expires_at_ms`) or `ttl_secs`.
    pub(crate) fn is_expired(&self, now_ms: u64, ttl_secs: Option<u64>) -> bool {
        if let Some(exp) = self.expires_at_ms
            && now_ms >= exp
        {
            return true;
        }
        if let Some(ttl) = ttl_secs
            && self.saved_at_ms > 0
        {
            const MILLIS_PER_SEC: u64 = 1_000;
            let deadline = self
                .saved_at_ms
                .saturating_add(ttl.saturating_mul(MILLIS_PER_SEC));
            if now_ms >= deadline {
                return true;
            }
        }
        false
    }

    /// Generates an init script that hydrates `localStorage` and `sessionStorage`
    /// for matching origins before any page script runs.
    pub(crate) fn storage_init_script(&self) -> Option<String> {
        if self.storage.is_empty() {
            return None;
        }
        let payload = serde_json::to_string(&self.storage).ok()?;
        Some(format!(
            "(() => {{\
               try {{\
                 const map = {payload};\
                 const entry = map[window.location.origin];\
                 if (!entry) return;\
                 if (entry.local_storage) {{\
                   for (const [k, v] of Object.entries(entry.local_storage)) {{\
                     if (window.localStorage.getItem(k) === null) window.localStorage.setItem(k, v);\
                   }}\
                 }}\
                 if (entry.session_storage) {{\
                   for (const [k, v] of Object.entries(entry.session_storage)) {{\
                     if (window.sessionStorage.getItem(k) === null) window.sessionStorage.setItem(k, v);\
                   }}\
                 }}\
               }} catch (_) {{}}\
             }})();"
        ))
    }
}

pub(crate) fn unix_millis() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis()),
    )
    .unwrap_or(u64::MAX)
}

pub(crate) fn is_http_url(url: &str) -> bool {
    let lower = url.trim().to_ascii_lowercase();
    (lower.starts_with("http://") || lower.starts_with("https://"))
        && !url.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// Summary returned after saving a container snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SaveSummary {
    /// Container name.
    pub session: String,
    /// Number of cookies persisted.
    pub cookies: usize,
    /// Number of origins with persisted Web Storage.
    pub storage_origins: usize,
    /// Number of open tab URLs persisted.
    pub tabs: usize,
}
