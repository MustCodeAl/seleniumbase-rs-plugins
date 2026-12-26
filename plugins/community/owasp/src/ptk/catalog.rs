//! OWASP PTK passive rule catalog parser and CWE normalization helpers.

use std::fs;
use std::path::Path;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::{OwaspError, Result};
use crate::types::Severity;

use super::types::{PtkEngine, PtkRuleMatcher, parse_rule_matcher, str_field, string_array};

const MAX_MODULES_BYTES: u64 = 16 * 1024 * 1024;

/// Taxonomy and remediation metadata attached to a PTK module or rule.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct PtkModuleMetadata {
    /// Severity declared in `modules.json`.
    pub severity: Option<Severity>,
    /// OWASP Top 10 reference string (e.g. `A05:2021`).
    pub owasp: Option<String>,
    /// MITRE CWE code or URL (normalized to `CWE-<id>` when numeric).
    pub cwe: Option<String>,
    /// OWASP WSTG reference string (e.g. `WSTG-CONF-07`).
    pub wstg: Option<String>,
    /// Human-readable description.
    pub description: Option<String>,
    /// Defensive remediation instructions.
    pub remediation: Option<String>,
    /// Extra classification tags.
    pub tags: Vec<String>,
}

/// A single passive rule inside a [`PtkModule`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct PtkRuleDefinition {
    /// Rule identifier.
    pub id: String,
    /// Rule display name.
    pub name: String,
    /// Whether this rule is strictly passive (non-intrusive).
    pub passive: bool,
    /// Optional rule-level metadata overriding the parent module.
    pub metadata: PtkModuleMetadata,
    /// Optional passive match predicates evaluated against observed traffic and DOM snapshots.
    #[serde(default)]
    pub matcher: PtkRuleMatcher,
}

/// A PTK module entry parsed from `modules.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct PtkModule {
    /// Module identifier (for example `no-inner-outer-html` or `passive-headers`).
    pub id: String,
    /// Module display name.
    pub name: String,
    /// PTK engine associated with this module.
    pub engine: PtkEngine,
    /// Whether this module runs strictly in passive mode (non-intrusive).
    pub passive: bool,
    /// Module taxonomy and documentation metadata.
    pub metadata: PtkModuleMetadata,
    /// Child rules belonging to this module.
    pub rules: Vec<PtkRuleDefinition>,
}

/// Parsed catalog of OWASP PTK `modules.json` definitions.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct PtkModuleCatalog {
    /// Optional catalog version from `modules.json`.
    pub version: Option<String>,
    /// All parsed modules before passive filtering.
    pub modules: Vec<PtkModule>,
}

impl PtkModuleCatalog {
    /// Reads and parses a PTK `modules.json` file from disk.
    ///
    /// # Errors
    ///
    /// Returns [`OwaspError::Io`] or [`OwaspError::Json`] if reading or parsing fails.
    pub fn from_file(path: &Path) -> Result<Self> {
        let meta = fs::metadata(path).map_err(|source| OwaspError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if meta.len() > MAX_MODULES_BYTES {
            return Err(OwaspError::Config(format!(
                "PTK modules file `{}` exceeds 16 MiB limit",
                path.display()
            )));
        }
        let raw = fs::read_to_string(path).map_err(|source| OwaspError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Self::from_json_str(&raw)
    }

    /// Parses PTK `modules.json` supporting both array-root and object-root layouts.
    ///
    /// # Errors
    ///
    /// Returns [`OwaspError::Json`] or [`OwaspError::Config`] if the JSON structure is invalid.
    pub fn from_json_str(raw: &str) -> Result<Self> {
        let trimmed = raw.strip_prefix('\u{FEFF}').unwrap_or(raw);
        let value: Value = serde_json::from_str(trimmed).map_err(|source| OwaspError::Json {
            context: "parsing PTK modules.json".to_owned(),
            source,
        })?;
        Self::from_value(&value)
    }

    /// Parses a [`PtkModuleCatalog`] from a pre-parsed JSON [`Value`].
    ///
    /// # Errors
    ///
    /// Returns [`OwaspError::Config`] if the root is neither an array nor an object with
    /// `modules` or `rules`.
    pub fn from_value(value: &Value) -> Result<Self> {
        match value {
            Value::Array(items) => {
                let modules = items
                    .iter()
                    .enumerate()
                    .map(|(idx, item)| parse_module(item, idx))
                    .collect::<Result<Vec<_>>>()?;
                Ok(Self {
                    version: None,
                    modules,
                })
            }
            Value::Object(obj) => {
                let version = obj
                    .get("version")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                let items = obj
                    .get("modules")
                    .or_else(|| obj.get("rules"))
                    .and_then(Value::as_array)
                    .ok_or_else(|| {
                        OwaspError::Config(
                            "PTK modules.json object must contain a `modules` or `rules` array"
                                .to_owned(),
                        )
                    })?;
                let modules = items
                    .iter()
                    .enumerate()
                    .map(|(idx, item)| parse_module(item, idx))
                    .collect::<Result<Vec<_>>>()?;
                Ok(Self { version, modules })
            }
            _ => Err(OwaspError::Config(
                "PTK modules.json must be a JSON array or object".to_owned(),
            )),
        }
    }

    /// Returns only modules marked passive (excluding active attack/fuzz modules).
    #[must_use]
    pub fn passive_modules(&self) -> Vec<&PtkModule> {
        self.modules.iter().filter(|m| m.passive).collect()
    }

    /// Returns all passive rules across passive modules.
    #[must_use]
    pub fn passive_rules(&self) -> Vec<(&PtkModule, &PtkRuleDefinition)> {
        let mut out = Vec::new();
        for module in self.passive_modules() {
            for rule in &module.rules {
                if rule.passive {
                    out.push((module, rule));
                }
            }
        }
        out
    }
}

fn parse_module(value: &Value, index: usize) -> Result<PtkModule> {
    let obj = value.as_object().ok_or_else(|| {
        OwaspError::Config(format!("PTK module entry #{index} must be a JSON object"))
    })?;
    let id = str_field(obj, "id")
        .or_else(|| str_field(obj, "module_id"))
        .unwrap_or_else(|| format!("ptk-module-{index}"));
    let name = str_field(obj, "name").unwrap_or_else(|| id.clone());
    let passive = is_passive_entry(obj);
    let engine = str_field(obj, "engine")
        .or_else(|| str_field(obj, "type"))
        .and_then(|raw| PtkEngine::from_str(&raw).ok())
        .unwrap_or(if passive {
            PtkEngine::SastPassive
        } else {
            PtkEngine::Passive
        });
    let metadata = parse_metadata(obj);
    let module_posture = if passive {
        RulePosture::Passive
    } else {
        RulePosture::Active
    };
    let rules = obj
        .get("rules")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .enumerate()
                .map(|(r_idx, r_val)| parse_rule(r_val, &id, module_posture, r_idx))
                .collect::<Result<Vec<_>>>()
        })
        .transpose()?
        .unwrap_or_default();

    Ok(PtkModule {
        id,
        name,
        engine,
        passive,
        metadata,
        rules,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RulePosture {
    Passive,
    Active,
}

impl RulePosture {
    const fn is_passive(self) -> bool {
        matches!(self, Self::Passive)
    }
}

fn parse_rule(
    value: &Value,
    module_id: &str,
    module_posture: RulePosture,
    index: usize,
) -> Result<PtkRuleDefinition> {
    let obj = value.as_object().ok_or_else(|| {
        OwaspError::Config(format!(
            "PTK rule entry #{index} in module `{module_id}` must be a JSON object"
        ))
    })?;
    let id = str_field(obj, "id").unwrap_or_else(|| format!("{module_id}-rule-{index}"));
    let name = str_field(obj, "name").unwrap_or_else(|| id.clone());
    let passive = if obj.contains_key("mode")
        || obj.contains_key("type")
        || obj.contains_key("passive")
        || obj.contains_key("active")
    {
        is_passive_entry(obj)
    } else {
        module_posture.is_passive()
    };
    let metadata = parse_metadata(obj);
    let matcher = parse_rule_matcher(obj);
    Ok(PtkRuleDefinition {
        id,
        name,
        passive,
        metadata,
        matcher,
    })
}

pub(crate) fn is_passive_entry(obj: &Map<String, Value>) -> bool {
    if let Some(flag) = obj.get("passive").and_then(Value::as_bool) {
        return flag;
    }
    if let Some(flag) = obj.get("active").and_then(Value::as_bool) {
        return !flag;
    }
    for key in ["mode", "type", "scan_mode", "scanMode"] {
        if let Some(val) = obj.get(key).and_then(Value::as_str) {
            let lower = val.trim().to_ascii_lowercase();
            if lower.contains("active") && !lower.contains("passive") {
                return false;
            }
            if lower == "attack" || lower == "fuzz" || lower == "exploit" {
                return false;
            }
            if lower.contains("passive") || lower == "sast" || lower == "sca" {
                return true;
            }
        }
    }
    // PTK SAST/SCA modules default to passive client-side inspection unless marked active.
    true
}

pub(crate) fn parse_metadata(obj: &Map<String, Value>) -> PtkModuleMetadata {
    let meta_obj = obj
        .get("metadata")
        .and_then(Value::as_object)
        .unwrap_or(obj);
    let tax_obj = meta_obj
        .get("taxonomy")
        .and_then(Value::as_object)
        .unwrap_or(meta_obj);

    let severity = str_field(tax_obj, "effective_severity")
        .or_else(|| str_field(tax_obj, "effectiveSeverity"))
        .or_else(|| str_field(tax_obj, "severity"))
        .or_else(|| str_field(obj, "severity"))
        .and_then(|s| Severity::from_str(&s).ok());
    let owasp = str_field(tax_obj, "owasp")
        .or_else(|| str_field(meta_obj, "owasp"))
        .or_else(|| str_field(obj, "owasp"));
    let cwe = str_field(tax_obj, "cwe")
        .or_else(|| str_field(tax_obj, "CWE"))
        .or_else(|| str_field(meta_obj, "cwe"))
        .or_else(|| str_field(meta_obj, "CWE"))
        .or_else(|| str_field(obj, "cwe"))
        .map(|raw| normalize_cwe_string(&raw));
    let wstg = str_field(tax_obj, "wstg")
        .or_else(|| str_field(meta_obj, "wstg"))
        .or_else(|| str_field(obj, "wstg"));
    let description = str_field(meta_obj, "description").or_else(|| str_field(obj, "description"));
    let remediation = str_field(meta_obj, "remediation").or_else(|| str_field(obj, "remediation"));
    let tags = string_array(meta_obj.get("tags").or_else(|| tax_obj.get("tags")));

    PtkModuleMetadata {
        severity,
        owasp,
        cwe,
        wstg,
        description,
        remediation,
        tags,
    }
}

/// Normalizes `"79"`, `"CWE-79"`, or `"https://cwe.mitre.org/data/definitions/79.html"` into
/// `"CWE-79"`.
#[must_use]
pub fn normalize_cwe_string(raw: &str) -> String {
    if let Some(num) = parse_cwe_number(raw) {
        return format!("CWE-{num}");
    }
    raw.trim().to_owned()
}

/// Extracts a numeric CWE ID from `"CWE-79"`, `"79"`, or a MITRE CWE definition URL.
#[must_use]
pub fn parse_cwe_number(raw: &str) -> Option<u32> {
    let trimmed = raw.trim();
    if let Ok(num) = trimmed.parse::<u32>() {
        return Some(num);
    }
    let upper = trimmed.to_ascii_uppercase();
    if let Some(rest) = upper.strip_prefix("CWE-") {
        let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
        if let Ok(num) = digits.parse::<u32>() {
            return Some(num);
        }
    }
    if let Some(pos) = trimmed.rfind('/') {
        let tail = &trimmed[pos + 1..];
        let digits: String = tail.chars().take_while(char::is_ascii_digit).collect();
        if let Ok(num) = digits.parse::<u32>() {
            return Some(num);
        }
    }
    None
}
