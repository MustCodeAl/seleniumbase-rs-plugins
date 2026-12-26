//! Shared OWASP PTK engine enumeration and JSON array helpers.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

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

/// Optional passive match predicates extracted from a PTK `modules.json` rule entry.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct PtkRuleMatcher {
    /// Case-insensitive URL substring predicate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url_contains: Option<String>,
    /// Case-insensitive HTTP header name predicate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_name: Option<String>,
    /// Optional case-insensitive substring required inside the matched header value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_contains: Option<String>,
    /// Case-insensitive substring matched against response body or DOM HTML.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_contains: Option<String>,
}

impl PtkRuleMatcher {
    /// Returns `true` when at least one passive predicate is configured.
    #[must_use]
    pub const fn has_predicates(&self) -> bool {
        self.url_contains.is_some()
            || self.header_name.is_some()
            || self.header_contains.is_some()
            || self.body_contains.is_some()
    }
}

pub(crate) fn parse_rule_matcher(obj: &Map<String, Value>) -> PtkRuleMatcher {
    let src = obj.get("match").and_then(Value::as_object).unwrap_or(obj);
    PtkRuleMatcher {
        url_contains: str_field(src, "url_contains")
            .or_else(|| str_field(src, "urlContains"))
            .or_else(|| str_field(src, "urlPattern")),
        header_name: str_field(src, "header")
            .or_else(|| str_field(src, "header_name"))
            .or_else(|| str_field(src, "headerName")),
        header_contains: str_field(src, "header_contains")
            .or_else(|| str_field(src, "headerContains")),
        body_contains: str_field(src, "body_contains")
            .or_else(|| str_field(src, "bodyContains"))
            .or_else(|| str_field(src, "contains"))
            .or_else(|| str_field(src, "pattern")),
    }
}

pub(crate) fn str_field(obj: &Map<String, Value>, key: &str) -> Option<String> {
    obj.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|val| !val.is_empty())
        .map(str::to_owned)
}
