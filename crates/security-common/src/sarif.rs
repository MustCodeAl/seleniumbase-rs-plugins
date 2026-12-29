//! Shared SARIF v2.1.0 report builder and FNV-1a 64-bit fingerprint hashing
//! used by `seleniumbase-rs-plugin-zap` and `seleniumbase-rs-plugin-owasp`.

use serde_json::{Map, Value, json};

/// SARIF v2.1.0 JSON Schema URL.
pub const SARIF_SCHEMA_URL: &str = "https://json.schemastore.org/sarif-2.1.0.json";

const FNV1A_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Tool driver metadata embedded in a SARIF v2.1.0 `runs[0].tool.driver` object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SarifDriver<'a> {
    /// Human-readable tool name.
    pub name: &'a str,
    /// Tool semantic version string.
    pub version: &'a str,
    /// Project documentation or homepage URL.
    pub information_uri: &'a str,
    /// When `Some(value)`, emit `"invocations": [{ "executionSuccessful": value }]`.
    pub execution_successful: Option<bool>,
}

/// Inputs for building a SARIF v2.1.0 `reportingDescriptor` (rule) object.
#[derive(Clone, Debug)]
pub struct SarifRuleSpec<'a> {
    /// Stable rule identifier.
    pub id: &'a str,
    /// Rule display name and short description text.
    pub name: &'a str,
    /// Detailed rule description (falls back to `name` when empty).
    pub full_description: &'a str,
    /// Plain-text remediation or solution guidance.
    pub help_text: &'a str,
    /// Markdown heading label (e.g. `"Solution"` or `"Remediation"`).
    pub help_label: &'a str,
    /// SARIF default level (`"error"`, `"warning"`, or `"note"`).
    pub level: &'a str,
    /// Extra rule `properties` JSON object (tags, security-severity, CWE, etc.).
    pub properties: Value,
}

/// Inputs for building a SARIF v2.1.0 `result` object.
#[derive(Clone, Debug)]
pub struct SarifResultSpec<'a> {
    /// Rule identifier matching an entry in `runs[0].tool.driver.rules`.
    pub rule_id: &'a str,
    /// Zero-based index of the rule in `runs[0].tool.driver.rules`.
    pub rule_index: usize,
    /// SARIF severity level (`"error"`, `"warning"`, or `"note"`).
    pub level: &'a str,
    /// Human-readable result message text.
    pub message: &'a str,
    /// Artifact/location URI (typically page URL or `"about:blank"`).
    pub uri: &'a str,
    /// Logical location `kind` (e.g. `"url"` or auditor name).
    pub logical_kind: &'a str,
    /// Seed string hashed with 64-bit FNV-1a into `partialFingerprints.primaryLocationLineHash`.
    pub fingerprint_seed: &'a str,
    /// Extra result `properties` JSON object.
    pub properties: Value,
}

const fn resolve_full_description<'a>(spec: &SarifRuleSpec<'a>) -> &'a str {
    if spec.full_description.is_empty() {
        spec.name
    } else {
        spec.full_description
    }
}

fn build_rule_help(spec: &SarifRuleSpec<'_>) -> Value {
    json!({
        "text": spec.help_text,
        "markdown": format!("**{}:** {}", spec.help_label, spec.help_text),
    })
}

/// Builds a SARIF v2.1.0 `reportingDescriptor` (rule) JSON object.
#[must_use]
pub fn build_sarif_rule(spec: &SarifRuleSpec<'_>) -> Value {
    let full_desc = resolve_full_description(spec);
    json!({
        "id": spec.id,
        "name": spec.name,
        "shortDescription": { "text": spec.name },
        "fullDescription": { "text": full_desc },
        "help": build_rule_help(spec),
        "defaultConfiguration": {
            "level": spec.level,
        },
        "properties": spec.properties,
    })
}

fn build_result_location(spec: &SarifResultSpec<'_>) -> Value {
    json!({
        "physicalLocation": {
            "artifactLocation": { "uri": spec.uri }
        },
        "logicalLocations": [{
            "name": spec.uri,
            "kind": spec.logical_kind
        }]
    })
}

/// Builds a SARIF v2.1.0 `result` JSON object with a deterministic FNV-1a fingerprint.
#[must_use]
pub fn build_sarif_result(spec: &SarifResultSpec<'_>) -> Value {
    json!({
        "ruleId": spec.rule_id,
        "ruleIndex": spec.rule_index,
        "level": spec.level,
        "message": { "text": spec.message },
        "locations": [build_result_location(spec)],
        "partialFingerprints": {
            "primaryLocationLineHash": fnv1a_hex(spec.fingerprint_seed)
        },
        "properties": spec.properties,
    })
}

fn build_tool_descriptor(driver: &SarifDriver<'_>, rules: Vec<Value>) -> Value {
    json!({
        "driver": {
            "name": driver.name,
            "version": driver.version,
            "informationUri": driver.information_uri,
            "rules": Value::Array(rules),
        }
    })
}

fn build_invocations(execution_successful: Option<bool>) -> Option<Value> {
    execution_successful.map(|successful| json!([{ "executionSuccessful": successful }]))
}

/// Assembles a complete SARIF v2.1.0 envelope around `driver`, `rules`, and `results`.
#[must_use]
pub fn build_sarif_report(
    driver: SarifDriver<'_>,
    rules: Vec<Value>,
    results: Vec<Value>,
) -> Value {
    let mut run = Map::new();
    run.insert("tool".to_owned(), build_tool_descriptor(&driver, rules));
    if let Some(invocations) = build_invocations(driver.execution_successful) {
        run.insert("invocations".to_owned(), invocations);
    }
    run.insert("results".to_owned(), Value::Array(results));

    json!({
        "$schema": SARIF_SCHEMA_URL,
        "version": "2.1.0",
        "runs": [Value::Object(run)],
    })
}

fn fnv1a_hex(input: &str) -> String {
    let mut hash: u64 = FNV1A_OFFSET_BASIS;
    for byte in input.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(FNV1A_PRIME);
    }
    format!("{hash:016x}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fnv1a_hex_matches_known_64bit_vector() {
        assert_eq!(fnv1a_hex(""), "cbf29ce484222325");
        assert_eq!(fnv1a_hex("a"), "af63dc4c8601ec8c");
    }

    #[test]
    fn sarif_report_envelope_includes_optional_invocations() {
        let rule = build_sarif_rule(&SarifRuleSpec {
            id: "R-1",
            name: "Sample Rule",
            full_description: "",
            help_text: "Fix it",
            help_label: "Solution",
            level: "warning",
            properties: json!({ "tags": ["security"] }),
        });
        let result = build_sarif_result(&SarifResultSpec {
            rule_id: "R-1",
            rule_index: 0,
            level: "warning",
            message: "Sample Rule",
            uri: "https://example.com/",
            logical_kind: "url",
            fingerprint_seed: "R-1|https://example.com/",
            properties: json!({}),
        });
        let report = build_sarif_report(
            SarifDriver {
                name: "test-tool",
                version: "0.1.0",
                information_uri: "https://example.com/",
                execution_successful: Some(true),
            },
            vec![rule],
            vec![result],
        );
        assert_eq!(report["version"], "2.1.0");
        assert_eq!(report["$schema"], SARIF_SCHEMA_URL);
        assert_eq!(
            report["runs"][0]["invocations"][0]["executionSuccessful"],
            true
        );
        assert_eq!(
            report["runs"][0]["tool"]["driver"]["rules"][0]["fullDescription"]["text"],
            "Sample Rule"
        );
    }
}
