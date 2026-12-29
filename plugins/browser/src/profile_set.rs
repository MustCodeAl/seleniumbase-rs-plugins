//! Bulk persistent profile provisioning (`ProfileSet`) with explicit
//! anti-collision identity bucketing across `(user_agent, canvas, webgl,
//! timezone, screen)`, optional per-profile proxies, `user_data_dir`s,
//! referrer policies, and atomic `0600` persistence.

use std::collections::BTreeSet;
use std::fmt;
use std::path::{Component, Path, PathBuf};

use seleniumbase_rs_plugin::{PluginError, Result};
use serde_json::{Value, json};

use crate::config::{ProfileReferrerRule, RotationMode, SessionConfig, check_name};
use crate::geo;
use crate::session::{self, ContainerIdentity};

const USER_AGENTS: [&str; 6] = [
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.0.0 Safari/537.36",
];

const SCREENS: [(u32, u32, f64); 8] = [
    (1920, 1080, 1.0),
    (1440, 900, 2.0),
    (2560, 1440, 1.0),
    (1536, 864, 1.25),
    (1680, 1050, 1.0),
    (1366, 768, 1.0),
    (1280, 800, 2.0),
    (2560, 1600, 2.0),
];

const WEBGL_PROFILES: [(&str, &str); 8] = [
    (
        "Google Inc. (Apple)",
        "ANGLE (Apple, ANGLE Metal Renderer: Apple M2, Unspecified Version)",
    ),
    (
        "Google Inc. (Apple)",
        "ANGLE (Apple, ANGLE Metal Renderer: Apple M3 Pro, Unspecified Version)",
    ),
    (
        "Google Inc. (NVIDIA)",
        "ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 Direct3D11 vs_5_0 ps_5_0)",
    ),
    (
        "Google Inc. (NVIDIA)",
        "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0)",
    ),
    (
        "Google Inc. (AMD)",
        "ANGLE (AMD, AMD Radeon RX 7800 XT Direct3D11 vs_5_0 ps_5_0)",
    ),
    (
        "Google Inc. (Intel)",
        "ANGLE (Intel, Intel(R) UHD Graphics 770 Direct3D11 vs_5_0 ps_5_0)",
    ),
    (
        "Google Inc. (AMD)",
        "ANGLE (AMD, AMD Radeon Graphics (radeonsi, navi31), OpenGL 4.6)",
    ),
    (
        "Google Inc. (Intel)",
        "ANGLE (Intel, Mesa Intel(R) Iris(R) Xe Graphics, OpenGL 4.6)",
    ),
];

const CANVAS_BUCKET_COUNT: usize = 32;
const MAX_BUCKET_ATTEMPTS: u64 = 128;
const STRICT_SPREAD_ATTEMPT_LIMIT: u64 = 64;
const PROFILE_INDEX_MIX_STEP: u64 = 0x9e37;
const CANVAS_SHIFT_BITS: u32 = 7;
const WEBGL_SHIFT_BITS: u32 = 13;
const GEO_SHIFT_BITS: u32 = 19;
const SCREEN_SHIFT_BITS: u32 = 25;
const SPLITMIX_INCREMENT: u64 = 0x9e37_79b9_7f4a_7c15;
const SPLITMIX_SHIFT_FIRST: u32 = 30;
const SPLITMIX_MULT_FIRST: u64 = 0xbf58_476d_1ce4_e5b9;
const SPLITMIX_SHIFT_SECOND: u32 = 27;
const SPLITMIX_MULT_SECOND: u64 = 0x94d0_49bb_1331_11eb;
const SPLITMIX_SHIFT_FINAL: u32 = 31;

/// Explicit anti-collision bucket signature over `(user_agent, canvas, webgl,
/// timezone, screen)`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct BucketSignature {
    /// Browser `User-Agent` bucket.
    pub user_agent: String,
    /// Canvas noise bucket identifier.
    pub canvas: String,
    /// WebGL vendor/renderer bucket.
    pub webgl: String,
    /// IANA timezone bucket.
    pub timezone: String,
    /// Viewport/screen dimensions bucket (`"WxH@DPR"`).
    pub screen: String,
}

/// One provisioned persistent browser profile produced by [`ProfileSet::provision`].
#[derive(Clone)]
#[non_exhaustive]
pub struct ProfileEntry {
    /// Profile/container session name (`"{prefix}-{idx}"`).
    pub name: String,
    /// Validated plugin configuration for launching a [`BrowserSession`](crate::BrowserSession).
    pub config: SessionConfig,
    /// Serialized fingerprint identity metadata stored with the profile.
    pub fingerprint: Value,
    /// Collision-checked identity bucket tuple.
    pub buckets: BucketSignature,
}

impl fmt::Debug for ProfileEntry {
    /// Redacts proxy credentials and encryption key via [`SessionConfig`].
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProfileEntry")
            .field("name", &self.name)
            .field("config", &self.config)
            .field("buckets", &self.buckets)
            .finish_non_exhaustive()
    }
}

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
        check_name(prefix).map_err(|msg| PluginError::config_source("browser", msg))?;
        let geos = geo::catalog();
        let mut entries = Vec::with_capacity(count);
        let mut tracker = ProvisionTracker::default();

        for idx in 0..count {
            let name = format!("{prefix}-{idx}");
            check_name(&name).map_err(|msg| PluginError::config_source("browser", msg))?;
            let entry = tracker.allocate_entry(name, idx, count, base_seed, geos)?;
            entries.push(entry);
        }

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
                let proxy = list[idx % list.len()].clone();
                entry.config = entry
                    .config
                    .clone()
                    .into_builder()
                    .proxies([proxy])
                    .rotation(RotationMode::Sticky)
                    .build()?;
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
            let folder = root.join(format!("{}.userdata", entry.name));
            entry.config = entry
                .config
                .clone()
                .into_builder()
                .user_data_dir(folder)
                .build()?;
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
            entry.config = entry
                .config
                .clone()
                .into_builder()
                .session_dir(dir.clone())
                .build()?;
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
    pub fn with_referrer_policy(mut self, policy: impl Into<String>) -> Result<Self> {
        let policy = policy.into();
        for entry in &mut self.entries {
            entry.config = entry
                .config
                .clone()
                .into_builder()
                .referrer_policy(policy.clone())
                .build()?;
        }
        Ok(self)
    }

    /// Apply per-URL referrer override rules across every profile in the set.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::Config`] if any rule fails validation.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "public builder signature accepts owned Vec<ProfileReferrerRule> for caller convenience"
    )]
    pub fn with_referrer_rules(mut self, rules: Vec<ProfileReferrerRule>) -> Result<Self> {
        for entry in &mut self.entries {
            entry.config = entry
                .config
                .clone()
                .into_builder()
                .referrer_rules(rules.clone())
                .build()?;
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
            entry.config = entry
                .config
                .clone()
                .into_builder()
                .ttl_secs(ttl_secs)
                .build()?;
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
                entry.name.clone(),
                entry.config.session_dir.clone(),
                self.encryption_key,
            )?;
            let expires_at_ms = entry
                .config
                .ttl_secs
                .map(|ttl| now_ms.saturating_add(ttl.saturating_mul(crate::MS_PER_SECOND)));
            let identity = ContainerIdentity {
                country: entry.config.country.clone(),
                locale: entry.config.effective_locale().map(str::to_owned),
                timezone: entry.config.effective_timezone().map(str::to_owned),
                geolocation: entry
                    .config
                    .effective_geolocation()
                    .map(|(lat, lon)| [lat, lon]),
                user_agent: entry.config.user_agent.clone(),
                proxy_index: if entry.config.proxies.is_empty() {
                    None
                } else {
                    Some(0)
                },
                fingerprint: Some(entry.fingerprint.clone()),
                user_data_dir: entry.config.user_data_dir.clone(),
                referrer_policy: entry.config.referrer_policy.clone(),
                referrer_rules: entry.config.referrer_rules.clone(),
            };
            let snapshot = session::ContainerSnapshot {
                saved_at_ms: now_ms,
                expires_at_ms,
                cookies: Vec::new(),
                storage: std::collections::BTreeMap::new(),
                tabs: Vec::new(),
                identity,
            };
            store.write(&snapshot)?;
            paths.push(store.file().to_path_buf());
        }
        Ok(paths)
    }
}

#[derive(Default)]
struct ProvisionTracker {
    buckets: BTreeSet<BucketSignature>,
    canvas: BTreeSet<String>,
    ua_tz: BTreeSet<(usize, usize)>,
}

impl ProvisionTracker {
    fn allocate_entry(
        &mut self,
        name: String,
        idx: usize,
        count: usize,
        base_seed: u64,
        geos: &[geo::GeoProfile],
    ) -> Result<ProfileEntry> {
        let idx_u64 = u64::try_from(idx).unwrap_or(u64::MAX);
        for attempt in 0_u64..MAX_BUCKET_ATTEMPTS {
            let mix = splitmix64(
                base_seed.wrapping_add(idx_u64.wrapping_mul(PROFILE_INDEX_MIX_STEP) + attempt),
            );
            let ua_idx = pick_index(mix, USER_AGENTS.len());
            let canvas_idx = pick_index(mix >> CANVAS_SHIFT_BITS, CANVAS_BUCKET_COUNT);
            let webgl_idx = pick_index(mix >> WEBGL_SHIFT_BITS, WEBGL_PROFILES.len());
            let geo_idx = pick_index(mix >> GEO_SHIFT_BITS, geos.len());
            let screen_idx = pick_index(mix >> SCREEN_SHIFT_BITS, SCREENS.len());

            let ua = USER_AGENTS[ua_idx];
            let canvas_bucket = format!("canvas-{canvas_idx:02}");
            let (vendor, renderer) = WEBGL_PROFILES[webgl_idx];
            let webgl_bucket = format!("{vendor}|{renderer}");
            let geo_prof = geos[geo_idx];
            let (width, height, dpr) = SCREENS[screen_idx];
            let screen_bucket = format!("{width}x{height}@{dpr}");

            let buckets = BucketSignature {
                user_agent: ua.to_owned(),
                canvas: canvas_bucket.clone(),
                webgl: webgl_bucket,
                timezone: geo_prof.timezone.to_owned(),
                screen: screen_bucket,
            };

            // Enforce distinct canvas and (ua, tz) buckets for small batches so fingerprints do not cluster, falling back to full 5-tuple uniqueness when saturated.
            let strict_spread =
                count <= CANVAS_BUCKET_COUNT && attempt < STRICT_SPREAD_ATTEMPT_LIMIT;
            if strict_spread
                && (self.canvas.contains(&canvas_bucket) || self.ua_tz.contains(&(ua_idx, geo_idx)))
            {
                continue;
            }

            if self.buckets.insert(buckets.clone()) {
                self.canvas.insert(canvas_bucket.clone());
                self.ua_tz.insert((ua_idx, geo_idx));

                let fp = json!({
                    "seed": mix,
                    "user_agent": ua,
                    "locale": geo_prof.locale,
                    "timezone": geo_prof.timezone,
                    "geolocation": {
                        "latitude": geo_prof.latitude,
                        "longitude": geo_prof.longitude,
                    },
                    "screen": {
                        "width": width,
                        "height": height,
                        "pixel_ratio": dpr,
                    },
                    "canvas": {
                        "bucket": canvas_bucket,
                        "noise": canvas_idx + 1,
                    },
                    "webgl": {
                        "vendor": vendor,
                        "renderer": renderer,
                    },
                });

                let config = SessionConfig::builder()
                    .session(&name)
                    .save_on_close(/* save = */ true)
                    .country(geo_prof.country)
                    .locale(geo_prof.locale)
                    .timezone(geo_prof.timezone)
                    .geolocation(geo_prof.latitude, geo_prof.longitude)
                    .user_agent(ua)
                    .fingerprint(fp.clone())
                    .build()?;

                return Ok(ProfileEntry {
                    name,
                    config,
                    fingerprint: fp,
                    buckets,
                });
            }
        }

        Err(PluginError::Config(format!(
            "browser: unable to allocate collision-free identity buckets for {count} profiles"
        )))
    }
}

fn pick_index(value: u64, len: usize) -> usize {
    let len_u64 = u64::try_from(len).unwrap_or(u64::MAX);
    usize::try_from(value % len_u64).unwrap_or(0)
}

fn splitmix64(mut state: u64) -> u64 {
    state = state.wrapping_add(SPLITMIX_INCREMENT);
    state = (state ^ (state >> SPLITMIX_SHIFT_FIRST)).wrapping_mul(SPLITMIX_MULT_FIRST);
    state = (state ^ (state >> SPLITMIX_SHIFT_SECOND)).wrapping_mul(SPLITMIX_MULT_SECOND);
    state ^ (state >> SPLITMIX_SHIFT_FINAL)
}
