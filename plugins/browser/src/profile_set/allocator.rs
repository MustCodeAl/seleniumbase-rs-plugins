//! Deterministic anti-collision identity bucket allocation for bulk browser profiles.

use std::collections::BTreeSet;
use std::fmt;

use seleniumbase_rs_plugin::{PluginError, Result};
use serde_json::{Value, json};

use crate::config::{SaveOnClose, SessionConfig, check_name};
use crate::geo;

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

/// One provisioned persistent browser profile produced by [`ProfileSet::provision`](super::ProfileSet::provision).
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

type BucketKey = (usize, usize, usize, &'static str, usize);

#[derive(Default)]
struct ProvisionTracker {
    buckets: BTreeSet<BucketKey>,
    canvas: BTreeSet<usize>,
    ua_tz: BTreeSet<(usize, usize)>,
}

struct Candidate {
    mix: u64,
    ua: &'static str,
    canvas_idx: usize,
    vendor: &'static str,
    renderer: &'static str,
    geo: geo::GeoProfile,
    screen: (u32, u32, f64),
}

/// Allocates `count` collision-checked [`ProfileEntry`] values named `"{prefix}-{idx}"`.
pub(super) fn provision_entries(
    prefix: &str,
    count: usize,
    base_seed: u64,
) -> Result<Vec<ProfileEntry>> {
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

    Ok(entries)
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
            let geo_prof = geos[geo_idx];

            // Enforce distinct canvas and (ua, tz) buckets for small batches so fingerprints do not cluster, falling back to full 5-tuple uniqueness when saturated.
            let strict_spread =
                count <= CANVAS_BUCKET_COUNT && attempt < STRICT_SPREAD_ATTEMPT_LIMIT;
            if strict_spread
                && (self.canvas.contains(&canvas_idx) || self.ua_tz.contains(&(ua_idx, geo_idx)))
            {
                continue;
            }

            let key: BucketKey = (ua_idx, canvas_idx, webgl_idx, geo_prof.timezone, screen_idx);
            if self.buckets.insert(key) {
                self.canvas.insert(canvas_idx);
                self.ua_tz.insert((ua_idx, geo_idx));

                let (vendor, renderer) = WEBGL_PROFILES[webgl_idx];
                return build_entry(
                    name,
                    &Candidate {
                        mix,
                        ua: USER_AGENTS[ua_idx],
                        canvas_idx,
                        vendor,
                        renderer,
                        geo: geo_prof,
                        screen: SCREENS[screen_idx],
                    },
                );
            }
        }

        Err(PluginError::Config(format!(
            "browser: unable to allocate collision-free identity buckets for {count} profiles"
        )))
    }
}

fn build_entry(name: String, candidate: &Candidate) -> Result<ProfileEntry> {
    let (width, height, dpr) = candidate.screen;
    let canvas_bucket = format!("canvas-{:02}", candidate.canvas_idx);
    let fingerprint = json!({
        "seed": candidate.mix,
        "user_agent": candidate.ua,
        "locale": candidate.geo.locale,
        "timezone": candidate.geo.timezone,
        "geolocation": {
            "latitude": candidate.geo.latitude,
            "longitude": candidate.geo.longitude,
        },
        "screen": {
            "width": width,
            "height": height,
            "pixel_ratio": dpr,
        },
        "canvas": {
            "bucket": &canvas_bucket,
            "noise": candidate.canvas_idx + 1,
        },
        "webgl": {
            "vendor": candidate.vendor,
            "renderer": candidate.renderer,
        },
    });
    let buckets = BucketSignature {
        user_agent: candidate.ua.to_owned(),
        canvas: canvas_bucket,
        webgl: format!("{}|{}", candidate.vendor, candidate.renderer),
        timezone: candidate.geo.timezone.to_owned(),
        screen: format!("{width}x{height}@{dpr}"),
    };
    let config = SessionConfig::builder()
        .session(&name)
        .save_on_close(SaveOnClose::Enabled)
        .country(candidate.geo.country)
        .locale(candidate.geo.locale)
        .timezone(candidate.geo.timezone)
        .geolocation(candidate.geo.latitude, candidate.geo.longitude)
        .user_agent(candidate.ua)
        .fingerprint(fingerprint.clone())
        .build()?;

    Ok(ProfileEntry {
        name,
        config,
        fingerprint,
        buckets,
    })
}

fn pick_index(value: u64, len: usize) -> usize {
    let Some(len_u64) = u64::try_from(len).ok().filter(|bound| *bound > 0) else {
        return 0;
    };
    usize::try_from(value % len_u64).unwrap_or(0)
}

fn splitmix64(mut state: u64) -> u64 {
    state = state.wrapping_add(SPLITMIX_INCREMENT);
    state = (state ^ (state >> SPLITMIX_SHIFT_FIRST)).wrapping_mul(SPLITMIX_MULT_FIRST);
    state = (state ^ (state >> SPLITMIX_SHIFT_SECOND)).wrapping_mul(SPLITMIX_MULT_SECOND);
    state ^ (state >> SPLITMIX_SHIFT_FINAL)
}
