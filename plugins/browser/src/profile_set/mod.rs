//! Bulk persistent profile provisioning (`ProfileSet`) with explicit
//! anti-collision identity bucketing across `(user_agent, canvas, webgl,
//! timezone, screen)`, optional per-profile proxies, `user_data_dir`s,
//! referrer policies, and atomic `0600` persistence.

mod allocator;

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Component, Path, PathBuf};

use seleniumbase_rs_plugin::{PluginError, Result};

use crate::config::{ProfileReferrerRule, RotationMode, check_referrer_policy};
use crate::geo;
use crate::identity;
use crate::session;

pub use allocator::{BucketSignature, ProfileEntry};

/// Bulk-provisioned set of distinct browser profiles with anti-collision checks across
/// `(user_agent, canvas, webgl, timezone, screen)`, optional proxies, `user_data_dir`s,
/// and reusable referrer policies.
#[derive(Clone)]
pub struct ProfileSet {
    entries: Vec<ProfileEntry>,
    session_dir: Option<PathBuf>,
    save_on_close: bool,
    ttl_secs: Option<u64>,
    encryption_key: Option<[u8; 32]>,
}

impl fmt::Debug for ProfileSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProfileSet")
            .field("count", &self.entries.len())
            .field("session_dir", &self.session_dir)
            .field("save_on_close", &self.save_on_close)
            .field("ttl_secs", &self.ttl_secs)
            .field("encrypted", &self.encryption_key.is_some())
            .finish()
    }
}

impl ProfileSet {
    /// Provision `count` distinct persistent profiles (`"{prefix}-{i}"`) seeded from
    /// `base_seed`, ensuring unique `(user_agent, canvas, webgl, timezone, screen)` buckets.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::Config`] if `prefix` is invalid or collision-free provisioning fails.
    pub fn provision(prefix: &str, count: usize, base_seed: u64) -> Result<Self> {
        let entries = allocator::provision_entries(prefix, count, base_seed)?;
        Ok(Self {
            entries,
            session_dir: None,
            save_on_close: true,
            ttl_secs: None,
            encryption_key: None,
        })
    }

    /// Borrow all provisioned profile entries.
    #[must_use]
    pub fn entries(&self) -> &[ProfileEntry] {
        &self.entries
    }

    /// Assign proxies from `proxies` round-robin to each provisioned profile.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::Config`] if any proxy URL fails validation.
    pub fn with_proxies<I, S>(mut self, proxies: I) -> Result<Self>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let list: Vec<String> = proxies
            .into_iter()
            .map(|proxy| {
                let raw = proxy.as_ref().trim().to_owned();
                geo::validate_proxy_url(&raw)?;
                Ok(raw)
            })
            .collect::<Result<Vec<_>>>()?;

        if !list.is_empty() {
            for (idx, entry) in self.entries.iter_mut().enumerate() {
                entry.config.proxies.push(list[idx % list.len()].clone());
                entry.config.rotation = RotationMode::Sticky;
                entry.config.normalize_and_check()?;
            }
        }
        Ok(self)
    }

    /// Attach a dedicated persistent `user_data_dir` (`<root>/<name>.userdata`)
    /// to every provisioned profile.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::Config`] if `root` contains NUL or `..` segments.
    pub fn with_user_data_dirs(mut self, root: impl AsRef<Path>) -> Result<Self> {
        let root = root.as_ref();
        let text = root.to_string_lossy();
        if text.trim().is_empty()
            || text.contains('\0')
            || root.components().any(|c| matches!(c, Component::ParentDir))
        {
            return Err(PluginError::Config(
                "browser: `user_data_dir` root must be non-empty without NUL or `..`".into(),
            ));
        }
        for entry in &mut self.entries {
            entry.config.user_data_dir = Some(root.join(format!("{}.userdata", entry.name)));
            entry.config.normalize_and_check()?;
        }
        Ok(self)
    }

    /// Configure the directory storing each profile's JSON snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::Config`] if `dir` is invalid.
    pub fn with_session_dir(mut self, dir: impl Into<PathBuf>) -> Result<Self> {
        let dir = dir.into();
        for entry in &mut self.entries {
            entry.config.session_dir = Some(dir.clone());
            entry.config.normalize_and_check()?;
        }
        self.session_dir = Some(dir);
        Ok(self)
    }

    /// Enable AES-256-GCM at-rest encryption for all profiles in this set.
    #[must_use]
    pub fn with_encryption_key(mut self, key: [u8; 32]) -> Self {
        for entry in &mut self.entries {
            entry.config.encryption_key = Some(key);
        }
        self.encryption_key = Some(key);
        self
    }

    /// Apply a default `Referrer-Policy` across every profile in the set.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::Config`] if `policy` is unknown.
    pub fn with_referrer_policy(mut self, policy: impl AsRef<str>) -> Result<Self> {
        let normalized = check_referrer_policy(policy.as_ref())?;
        for entry in &mut self.entries {
            entry.config.referrer_policy = Some(normalized.clone());
        }
        Ok(self)
    }

    /// Apply per-URL referrer override rules across every profile in the set.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::Config`] if any rule fails validation.
    pub fn with_referrer_rules(
        mut self,
        rules: impl IntoIterator<Item = ProfileReferrerRule>,
    ) -> Result<Self> {
        let rules: Vec<ProfileReferrerRule> = rules.into_iter().collect();
        for rule in &rules {
            rule.check()?;
        }
        for entry in &mut self.entries {
            entry.config.referrer_rules.clone_from(&rules);
        }
        Ok(self)
    }

    /// Apply container TTL expiration across every profile in the set.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::Config`] if `ttl_secs` is out of range.
    pub fn with_ttl_secs(mut self, ttl_secs: u64) -> Result<Self> {
        for entry in &mut self.entries {
            entry.config.ttl_secs = Some(ttl_secs);
            entry.config.normalize_and_check()?;
        }
        self.ttl_secs = Some(ttl_secs);
        Ok(self)
    }

    /// Persist all provisioned profile identities atomically (`0600`, encrypted when
    /// [`with_encryption_key`](Self::with_encryption_key) is set).
    ///
    /// # Errors
    ///
    /// Returns [`PluginError`] if any profile file cannot be written.
    pub fn save_all(&self) -> Result<Vec<PathBuf>> {
        let mut paths = Vec::with_capacity(self.entries.len());
        let now_ms = session::unix_millis();
        for entry in &self.entries {
            let store = session::Store::from_parts(
                &entry.name,
                entry.config.session_dir.as_deref(),
                self.encryption_key,
            )?;
            let expires_at_ms = entry
                .config
                .ttl_secs
                .map(|ttl| now_ms.saturating_add(ttl.saturating_mul(session::MS_PER_SECOND)));
            let mut identity = identity::merge_identity(&entry.config, None);
            identity.proxy_index = (!entry.config.proxies.is_empty()).then_some(0);
            if identity.fingerprint.as_ref() != Some(&entry.fingerprint) {
                identity.fingerprint = Some(entry.fingerprint.clone());
            }
            let snapshot = session::ContainerSnapshot {
                saved_at_ms: now_ms,
                expires_at_ms,
                cookies: Vec::new(),
                storage: BTreeMap::new(),
                tabs: Vec::new(),
                identity,
            };
            store.write(&snapshot)?;
            paths.push(store.file().to_path_buf());
        }
        Ok(paths)
    }
}
