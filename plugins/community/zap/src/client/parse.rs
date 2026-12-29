//! ZAP REST JSON response decoders and alert payload parsers.

use std::collections::BTreeMap;

use seleniumbase_rs_security_common::proxy::{is_success_status, truncate_preview};
use serde_json::Value;

use crate::error::{Result, ZapError};
use crate::report::{ZapAlert, ZapConfidence, ZapRisk};

use super::types::ZapImportResult;

pub(super) async fn decode_zap_json_response(
    endpoint: &str,
    resp: reqwest::Response,
) -> Result<Value> {
    let status = resp.status().as_u16();
    let text = resp.text().await?;
    if !is_success_status(status) {
        return Err(ZapError::ApiStatus {
            endpoint: endpoint.to_owned(),
            status,
            body: truncate_preview(&text),
        });
    }
    let parsed: Value = serde_json::from_str(&text)?;
    if let (Some(code), Some(message)) = (
        parsed.get("code").and_then(Value::as_str),
        parsed.get("message").and_then(Value::as_str),
    ) {
        return Err(ZapError::ApiResponse {
            endpoint: endpoint.to_owned(),
            message: format!("{code}: {message}"),
        });
    }
    Ok(parsed)
}

pub(super) fn parse_import_result(endpoint: &str, value: &Value) -> Result<ZapImportResult> {
    let result = value
        .get("Result")
        .or_else(|| value.get("result"))
        .and_then(Value::as_str)
        .ok_or_else(|| ZapError::ApiResponse {
            endpoint: endpoint.to_owned(),
            message: "missing `Result` field".to_owned(),
        })?;
    Ok(ZapImportResult {
        result: result.to_owned(),
    })
}

pub(super) fn parse_u64_field(endpoint: &str, value: &Value, field: &'static str) -> Result<u64> {
    let raw = value.get(field).ok_or_else(|| ZapError::ApiResponse {
        endpoint: endpoint.to_owned(),
        message: format!("missing `{field}` field"),
    })?;
    if let Some(num) = raw.as_u64() {
        return Ok(num);
    }
    if let Some(text) = raw.as_str() {
        return text
            .trim()
            .parse::<u64>()
            .map_err(|source| ZapError::InvalidInteger {
                endpoint: endpoint.to_owned(),
                field,
                value: text.to_owned(),
                source,
            });
    }
    Err(ZapError::ApiResponse {
        endpoint: endpoint.to_owned(),
        message: format!("`{field}` must be a string or unsigned integer"),
    })
}

pub(super) fn parse_string_or_u64_field(
    endpoint: &str,
    value: &Value,
    field: &str,
) -> Result<String> {
    let raw = value.get(field).ok_or_else(|| ZapError::ApiResponse {
        endpoint: endpoint.to_owned(),
        message: format!("missing `{field}` field"),
    })?;
    if let Some(text) = raw.as_str()
        && !text.trim().is_empty()
    {
        return Ok(text.trim().to_owned());
    }
    if let Some(num) = raw.as_u64() {
        return Ok(num.to_string());
    }
    Err(ZapError::ApiResponse {
        endpoint: endpoint.to_owned(),
        message: format!("`{field}` must be a non-empty string or integer"),
    })
}

pub(super) fn parse_alert_value(value: &Value) -> ZapAlert {
    let field_str = |primary: &str, fallback: &str| -> String {
        value
            .get(primary)
            .or_else(|| value.get(fallback))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned()
    };
    let single_str = |key: &str| -> String {
        value
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned()
    };
    let tags = value
        .get("tags")
        .and_then(Value::as_object)
        .map_or_default(|map| {
            map.iter()
                .map(|(tag_key, tag_val)| {
                    let rendered = tag_val
                        .as_str()
                        .map_or_else(|| tag_val.to_string(), str::to_owned);
                    (tag_key.clone(), rendered)
                })
                .collect::<BTreeMap<String, String>>()
        });

    ZapAlert {
        plugin_id: single_str("pluginId"),
        alert_ref: field_str("alertRef", "pluginId"),
        name: field_str("name", "alert"),
        risk: ZapRisk::parse_zap(&single_str("risk")),
        confidence: ZapConfidence::parse_zap(&single_str("confidence")),
        url: single_str("url"),
        method: single_str("method"),
        param: single_str("param"),
        evidence: single_str("evidence"),
        description: single_str("description"),
        solution: single_str("solution"),
        reference: single_str("reference"),
        cwe_id: parse_optional_positive_u32(value.get("cweid")),
        wasc_id: parse_optional_positive_u32(value.get("wascid")),
        tags,
    }
}

fn parse_optional_positive_u32(value: Option<&Value>) -> Option<u32> {
    let raw = value?;
    if let Some(num) = raw.as_u64() {
        return u32::try_from(num).ok().filter(|parsed| *parsed > 0);
    }
    raw.as_str()?
        .trim()
        .parse::<i64>()
        .ok()
        .and_then(|signed| u32::try_from(signed).ok())
        .filter(|parsed| *parsed > 0)
}
