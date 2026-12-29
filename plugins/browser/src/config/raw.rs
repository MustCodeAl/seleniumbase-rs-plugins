//! Raw deserialization layer for [`SessionConfig`](super::SessionConfig).

use std::fmt;
use std::path::PathBuf;

use serde::Deserialize;
use serde::de::{self, Deserializer, SeqAccess, Visitor};

#[cfg(feature = "crx")]
use crate::crx::CrxConfig;

use super::types::{RotationMode, TargetBrowser};
use super::validate::ProfileReferrerRule;

struct StringList;

impl<'de> Visitor<'de> for StringList {
    type Value = Vec<String>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a comma-separated string or a list of strings")
    }

    fn visit_str<E: de::Error>(self, text: &str) -> std::result::Result<Self::Value, E> {
        let text = text.trim();
        if text.is_empty() {
            return Ok(Vec::new());
        }
        Ok(text.split(',').map(|part| part.trim().to_owned()).collect())
    }

    fn visit_seq<A: SeqAccess<'de>>(
        self,
        mut seq: A,
    ) -> std::result::Result<Self::Value, A::Error> {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element::<String>()? {
            items.push(item);
        }
        Ok(items)
    }
}

fn string_list<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Vec<String>, D::Error> {
    deserializer.deserialize_any(StringList)
}

const fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct RawSessionConfig {
    #[serde(alias = "container")]
    pub(super) session: Option<String>,
    pub(super) browser: TargetBrowser,
    pub(super) save_on_close: bool,
    pub(super) session_dir: Option<PathBuf>,
    #[serde(default = "default_true")]
    pub(super) restore_tabs: bool,
    pub(super) ttl_secs: Option<u64>,
    pub(super) country: Option<String>,
    pub(super) locale: Option<String>,
    pub(super) timezone: Option<String>,
    pub(super) geolocation: Option<[f64; 2]>,
    pub(super) user_agent: Option<String>,
    pub(super) fingerprint: Option<serde_json::Value>,
    pub(super) user_data_dir: Option<PathBuf>,
    pub(super) referrer_policy: Option<String>,
    pub(super) referrer_rules: Vec<ProfileReferrerRule>,
    #[serde(deserialize_with = "string_list")]
    pub(super) proxies: Vec<String>,
    pub(super) rotation: RotationMode,
    pub(super) interactive: bool,
    pub(super) pause_message: Option<String>,
    #[cfg(feature = "crx")]
    pub(super) crx: Option<CrxConfig>,
    #[cfg(feature = "crx")]
    #[serde(deserialize_with = "crate::crx::config::paths")]
    pub(super) crx_zip: Vec<PathBuf>,
    #[cfg(feature = "crx")]
    #[serde(deserialize_with = "crate::crx::config::paths")]
    pub(super) extension_zip: Vec<PathBuf>,
    #[cfg(feature = "crx")]
    #[serde(deserialize_with = "crate::crx::config::paths")]
    pub(super) crx_dir: Vec<PathBuf>,
    #[cfg(feature = "crx")]
    #[serde(deserialize_with = "crate::crx::config::paths")]
    pub(super) extension_dir: Vec<PathBuf>,
    #[cfg(feature = "crx")]
    #[serde(alias = "wait_for_extension_workers")]
    pub(super) wait_for_workers: Option<bool>,
    #[cfg(feature = "crx")]
    #[serde(alias = "extension_worker_timeout_secs")]
    pub(super) worker_timeout_secs: Option<u64>,
    #[cfg(feature = "crx")]
    pub(super) require_manifest_v3: Option<bool>,
}

impl Default for RawSessionConfig {
    fn default() -> Self {
        Self {
            session: None,
            browser: TargetBrowser::default(),
            save_on_close: false,
            session_dir: None,
            restore_tabs: true,
            ttl_secs: None,
            country: None,
            locale: None,
            timezone: None,
            geolocation: None,
            user_agent: None,
            fingerprint: None,
            user_data_dir: None,
            referrer_policy: None,
            referrer_rules: Vec::new(),
            proxies: Vec::new(),
            rotation: RotationMode::default(),
            interactive: false,
            pause_message: None,
            #[cfg(feature = "crx")]
            crx: None,
            #[cfg(feature = "crx")]
            crx_zip: Vec::new(),
            #[cfg(feature = "crx")]
            extension_zip: Vec::new(),
            #[cfg(feature = "crx")]
            crx_dir: Vec::new(),
            #[cfg(feature = "crx")]
            extension_dir: Vec::new(),
            #[cfg(feature = "crx")]
            wait_for_workers: None,
            #[cfg(feature = "crx")]
            worker_timeout_secs: None,
            #[cfg(feature = "crx")]
            require_manifest_v3: None,
        }
    }
}

#[cfg(feature = "crx")]
pub(super) fn resolve_crx(raw: &mut RawSessionConfig) -> Option<CrxConfig> {
    let has_any = raw.crx.is_some()
        || !raw.crx_zip.is_empty()
        || !raw.extension_zip.is_empty()
        || !raw.crx_dir.is_empty()
        || !raw.extension_dir.is_empty()
        || raw.wait_for_workers.is_some()
        || raw.worker_timeout_secs.is_some()
        || raw.require_manifest_v3.is_some();
    if !has_any {
        return None;
    }
    let mut cfg = raw.crx.take().unwrap_or_default();
    cfg.extension_zip.extend(std::mem::take(&mut raw.crx_zip));
    cfg.extension_zip
        .extend(std::mem::take(&mut raw.extension_zip));
    cfg.extension_dir.extend(std::mem::take(&mut raw.crx_dir));
    cfg.extension_dir
        .extend(std::mem::take(&mut raw.extension_dir));
    if let Some(wait) = raw.wait_for_workers {
        cfg.wait_for_workers = wait;
    }
    if let Some(timeout) = raw.worker_timeout_secs {
        cfg.worker_timeout_secs = Some(timeout);
    }
    if let Some(require_v3) = raw.require_manifest_v3 {
        cfg.require_manifest_v3 = require_v3;
    }
    Some(cfg)
}
