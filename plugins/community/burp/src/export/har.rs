//! HAR 1.2 JSON serialization for captured HTTP exchanges.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde_json::{Value, json};
use url::Url;

use crate::error::Result;

use super::item::BurpHttpItem;

const HTTP_CRLF_HEADER_SEP: &[u8] = b"\r\n\r\n";
const HTTP_LF_HEADER_SEP: &[u8] = b"\n\n";

/// Exports captured [`BurpHttpItem`] exchanges into a HAR 1.2 JSON [`Value`].
#[must_use]
pub fn export_har_1_2(items: &[BurpHttpItem]) -> Value {
    let entries: Vec<Value> = items.iter().map(encode_har_entry).collect();

    json!({
        "log": {
            "version": "1.2",
            "creator": {
                "name": "seleniumbase-rs-plugin-burp",
                "version": env!("CARGO_PKG_VERSION"),
            },
            "entries": entries,
        }
    })
}

/// Serializes captured [`BurpHttpItem`] exchanges into pretty-printed HAR 1.2 JSON.
///
/// # Errors
///
/// Returns [`BurpError::Json`](crate::BurpError::Json) if serialization fails.
pub fn export_har_1_2_pretty(items: &[BurpHttpItem]) -> Result<String> {
    Ok(serde_json::to_string_pretty(&export_har_1_2(items))?)
}

fn encode_har_entry(item: &BurpHttpItem) -> Value {
    let (req_headers, req_body) = parse_raw_http_headers_and_body(&item.request);
    let (resp_headers, resp_body) = parse_raw_http_headers_and_body(&item.response);
    let req_header_values: Vec<Value> = req_headers
        .iter()
        .map(|(name, value)| json!({ "name": name, "value": value }))
        .collect();
    let resp_header_values: Vec<Value> = resp_headers
        .iter()
        .map(|(name, value)| json!({ "name": name, "value": value }))
        .collect();
    let query_string: Vec<Value> = Url::parse(&item.url).map_or_default(|parsed| {
        parsed
            .query_pairs()
            .map(|(key, value)| json!({ "name": key, "value": value }))
            .collect()
    });

    let (resp_text, resp_encoding) = match std::str::from_utf8(resp_body) {
        Ok(text) => (text.to_owned(), None),
        Err(_) => (BASE64_STANDARD.encode(resp_body), Some("base64")),
    };
    let mut content = json!({
        "size": resp_body.len(),
        "mimeType": item.mime_type,
        "text": resp_text,
    });
    if let Some(encoding) = resp_encoding
        && let Some(obj) = content.as_object_mut()
    {
        obj.insert("encoding".to_owned(), Value::String(encoding.to_owned()));
    }

    let mut request_obj = json!({
        "method": item.method,
        "url": item.url,
        "httpVersion": "HTTP/1.1",
        "cookies": [],
        "headers": req_header_values,
        "queryString": query_string,
        "headersSize": -1,
        "bodySize": req_body.len(),
    });
    if !req_body.is_empty()
        && let Some(obj) = request_obj.as_object_mut()
    {
        let req_mime = req_headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
            .map_or("application/octet-stream", |(_, val)| val.as_str());
        let req_text = String::from_utf8(req_body.to_vec())
            .unwrap_or_else(|_| BASE64_STANDARD.encode(req_body));
        obj.insert(
            "postData".to_owned(),
            json!({
                "mimeType": req_mime,
                "text": req_text,
            }),
        );
    }

    json!({
        "startedDateTime": item.time,
        "time": 0,
        "request": request_obj,
        "response": {
            "status": item.status,
            "statusText": "",
            "httpVersion": "HTTP/1.1",
            "cookies": [],
            "headers": resp_header_values,
            "content": content,
            "redirectURL": "",
            "headersSize": -1,
            "bodySize": resp_body.len(),
        },
        "cache": {},
        "timings": { "send": 0, "wait": 0, "receive": 0 },
        "comment": item.comment,
    })
}

fn parse_raw_http_headers_and_body(raw: &[u8]) -> (Vec<(String, String)>, &[u8]) {
    let split = raw
        .windows(HTTP_CRLF_HEADER_SEP.len())
        .position(|window| window == HTTP_CRLF_HEADER_SEP)
        .map(|pos| (pos, HTTP_CRLF_HEADER_SEP.len()))
        .or_else(|| {
            raw.windows(HTTP_LF_HEADER_SEP.len())
                .position(|window| window == HTTP_LF_HEADER_SEP)
                .map(|pos| (pos, HTTP_LF_HEADER_SEP.len()))
        });

    let (head_bytes, body_bytes) = match split {
        Some((pos, sep_len)) => (&raw[..pos], &raw[pos + sep_len..]),
        None => (raw, &[][..]),
    };
    let head = String::from_utf8_lossy(head_bytes);
    let mut headers = Vec::new();
    for line in head.lines().skip(1) {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_owned(), value.trim().to_owned()));
        }
    }
    (headers, body_bytes)
}
