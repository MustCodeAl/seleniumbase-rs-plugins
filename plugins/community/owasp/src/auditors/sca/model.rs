//! Semantic version parser and passive SCA result models.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::types::Finding;

/// Parsed semantic version `(major, minor, patch)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SemVer {
    /// Major component.
    pub major: u64,
    /// Minor component.
    pub minor: u64,
    /// Patch component.
    pub patch: u64,
}

impl SemVer {
    /// Parses a version string such as `"3.4.1"`, `"v4.17.15"`, or `"18.2.0-rc.1"`.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let cleaned = raw.trim().trim_start_matches('v').trim_start_matches('V');
        let core = cleaned.split(['-', '+']).next()?;
        let mut parts = core.split('.');
        let major = parts.next()?.parse::<u64>().ok()?;
        let minor = parts
            .next()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let patch = parts
            .next()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        Some(Self {
            major,
            minor,
            patch,
        })
    }

    /// Tuple convenience constructor.
    #[must_use]
    pub const fn new(major: u64, minor: u64, patch: u64) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// Lifecycle/advisory status of a detected client-side library.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ComponentStatus {
    /// No known passive EOL or vulnerable version advisory matched.
    Current,
    /// Older branch with recommended upgrade.
    Outdated,
    /// Known vulnerable or End-of-Life version range.
    VulnerableOrEol,
}

/// Client-side library and version identified passively from DOM, URLs, headers, or globals.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DetectedComponent {
    /// Normalized library name (e.g. `jquery`, `lodash`, `react`, `angular`, `bootstrap`, `vue`).
    pub name: String,
    /// Raw detected version string.
    pub version: String,
    /// Parsed semantic version when available.
    pub semver: Option<SemVer>,
    /// Where the library version was observed (script URL, global variable, DOM attribute, or header).
    pub source: String,
    /// Advisory status.
    pub status: ComponentStatus,
    /// Passive advisory note if outdated/EOL.
    pub advisory: Option<String>,
}

/// Output of passive client-side SCA inspection.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ScaResult {
    /// All detected client-side libraries.
    pub components: Vec<DetectedComponent>,
    /// OWASP `A06:2021` findings for outdated or EOL client libraries.
    pub findings: Vec<Finding>,
}
