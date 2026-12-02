//! Shared OWASP PTK engine enumeration and JSON array helpers.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{OwaspError, Result};

/// PTK scanning engine classification for passive findings and modules.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum PtkEngine {
    /// Passive dynamic analysis of HTTP traffic and responses.
    DastPassive,
    /// Passive client-side static JavaScript/DOM analysis.
    SastPassive,
    /// Passive in-browser runtime sink/taint observation.
    IastPassive,
    /// Passive software composition analysis of client-side libraries.
    Sca,
    /// Generic passive security observation.
    #[default]
    Passive,
}

impl PtkEngine {
    /// Canonical snake_case engine identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DastPassive => "dast_passive",
            Self::SastPassive => "sast_passive",
            Self::IastPassive => "iast_passive",
            Self::Sca => "sca",
            Self::Passive => "passive",
        }
    }
}

impl fmt::Display for PtkEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PtkEngine {
    type Err = OwaspError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "dast_passive" | "dast-passive" | "dast" => Ok(Self::DastPassive),
            "sast_passive" | "sast-passive" | "sast" => Ok(Self::SastPassive),
            "iast_passive" | "iast-passive" | "iast" => Ok(Self::IastPassive),
            "sca" => Ok(Self::Sca),
            "passive" => Ok(Self::Passive),
            other => Err(OwaspError::Config(format!("unknown PTK engine `{other}`"))),
        }
    }
}

pub(crate) fn string_array(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}
