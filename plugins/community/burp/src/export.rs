//! Burp Suite XML, HAR 1.2 JSON, and Netscape HTTP Cookie File exporters.

use std::fmt::Write as _;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Url;

use crate::error::{BurpError, Result};

/// Default Burp Suite version attribute emitted on `<items>` roots.
pub const DEFAULT_BURP_VERSION: &str = "2024.11";
/// Header line required by the Netscape HTTP Cookie File format.
pub const NETSCAPE_COOKIE_HEADER: &str = "# Netscape HTTP Cookie File";

const DEFAULT_HTTP_PORT: u16 = 80;
const DEFAULT_HTTPS_PORT: u16 = 443;
const HTTP_CRLF_HEADER_SEP: &[u8] = b"\r\n\r\n";
const HTTP_LF_HEADER_SEP: &[u8] = b"\n\n";

/// One captured HTTP request/response exchange suitable for Burp XML and HAR 1.2 export.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct BurpHttpItem {
    /// Human-readable timestamp (e.g. `"Mon Dec 23 20:00:00 UTC 2026"` or ISO-8601).
    pub time: String,
    /// Full request URL (`https://example.test/api/v1?x=1`).
    pub url: String,
    /// Target host name or IP address.
    pub host: String,
    /// Optional resolved IP address recorded in `<host ip="...">`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_ip: Option<String>,
    /// Target TCP port.
    pub port: u16,
    /// Protocol scheme (`"http"` or `"https"`).
    pub protocol: String,
    /// HTTP method (`"GET"`, `"POST"`, etc.).
    pub method: String,
    /// Request path plus optional query string (`"/api/v1?x=1"`).
    pub path: String,
    /// Optional file extension without leading dot (`"json"`, `"js"`, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extension: Option<String>,
    /// Raw HTTP request bytes (request line, headers, CRLF, optional body).
    pub request: Vec<u8>,
    /// HTTP response status code.
    pub status: u16,
    /// Response MIME type (for example `"application/json"` or `"HTML"`).
    pub mime_type: String,
    /// Raw HTTP response bytes (status line, headers, CRLF, body).
    pub response: Vec<u8>,
    /// Optional analyst comment attached to the Burp item.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub comment: String,
}

impl BurpHttpItem {
    /// Constructs a [`BurpHttpItem`] by deriving `host`, `port`, `protocol`, `path`, and
    /// `extension` from `url`.
    ///
    /// # Errors
    ///
    /// Returns [`BurpError::InvalidUrl`] when `url` cannot be parsed or
    /// [`BurpError::InvalidConfig`] when `url` is not an HTTP(S) URL with a host.
    pub fn from_exchange(
        time: impl Into<String>,
        method: impl Into<String>,
        url: &str,
        request: Vec<u8>,
        status: u16,
        mime_type: impl Into<String>,
        response: Vec<u8>,
    ) -> Result<Self> {
        let parsed = crate::config::validate_http_url(url, "invalid Burp item URL")?;
        let protocol = parsed.scheme().to_owned();
        let host = parsed
            .host_str()
            .ok_or_else(|| BurpError::InvalidConfig("Burp item URL missing host".to_owned()))?
            .to_owned();
        let port = parsed
            .port_or_known_default()
            .unwrap_or(if protocol == "https" {
                DEFAULT_HTTPS_PORT
            } else {
                DEFAULT_HTTP_PORT
            });
        let path = match parsed.query() {
            Some(query) => format!("{}?{query}", parsed.path()),
            None => parsed.path().to_owned(),
        };
        let extension = parsed
            .path_segments()
            .and_then(|mut segments| segments.next_back())
            .and_then(|segment| segment.rsplit_once('.'))
            .map(|(_, ext)| ext.to_owned())
            .filter(|ext| !ext.is_empty());

        Ok(Self {
            time: time.into(),
            url: url.to_owned(),
            host,
            host_ip: None,
            port,
            protocol,
            method: method.into(),
            path,
            extension,
            request,
            status,
            mime_type: mime_type.into(),
            response,
            comment: String::new(),
        })
    }

    /// Sets the optional host IP attribute emitted on `<host ip="...">`.
    #[must_use]
    pub fn with_host_ip(mut self, ip: impl Into<String>) -> Self {
        self.host_ip = Some(ip.into());
        self
    }

    /// Attaches an analyst comment to this item.
    #[must_use]
    pub fn with_comment(mut self, comment: impl Into<String>) -> Self {
        self.comment = comment.into();
        self
    }
}

/// Collection of [`BurpHttpItem`] entries serialized as Burp Suite XML (`<items>`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct BurpXmlExport {
    /// Burp Suite version string written to `<items burpVersion="...">`.
    pub burp_version: String,
    /// Export timestamp written to `<items exportTime="...">`.
    pub export_time: String,
    /// Captured HTTP request/response items.
    pub items: Vec<BurpHttpItem>,
}

impl BurpXmlExport {
    /// Creates a new [`BurpXmlExport`] with the given export timestamp and items.
    #[must_use]
    pub fn new(export_time: impl Into<String>, items: Vec<BurpHttpItem>) -> Self {
        Self {
            burp_version: DEFAULT_BURP_VERSION.to_owned(),
            export_time: export_time.into(),
            items,
        }
    }

    /// Overrides the `burpVersion` root XML attribute.
    #[must_use]
    pub fn with_burp_version(mut self, version: impl Into<String>) -> Self {
        self.burp_version = version.into();
        self
    }

    /// Serializes this export into Burp Suite `<items>` XML with base64 request/response payloads
    /// and properly escaped XML text and attributes.
    #[must_use]
    pub fn to_xml(&self) -> String {
        let mut xml = String::new();
        let _ = writeln!(xml, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>");
        let _ = writeln!(
            xml,
            "<items burpVersion=\"{}\" exportTime=\"{}\">",
            escape_xml_attr(&self.burp_version),
            escape_xml_attr(&self.export_time)
        );
        for item in &self.items {
            let _ = writeln!(xml, "  <item>");
            let _ = writeln!(xml, "    <time>{}</time>", escape_xml_text(&item.time));
            let _ = writeln!(xml, "    <url>{}</url>", escape_xml_text(&item.url));
            match &item.host_ip {
                Some(ip) if !ip.is_empty() => {
                    let _ = writeln!(
                        xml,
                        "    <host ip=\"{}\">{}</host>",
                        escape_xml_attr(ip),
                        escape_xml_text(&item.host)
                    );
                }
                _ => {
                    let _ = writeln!(xml, "    <host>{}</host>", escape_xml_text(&item.host));
                }
            }
            let _ = writeln!(xml, "    <port>{}</port>", item.port);
            let _ = writeln!(
                xml,
                "    <protocol>{}</protocol>",
                escape_xml_text(&item.protocol)
            );
            let _ = writeln!(
                xml,
                "    <method>{}</method>",
                escape_xml_text(&item.method)
            );
            let _ = writeln!(xml, "    <path>{}</path>", escape_xml_text(&item.path));
            let ext = item.extension.as_deref().unwrap_or("null");
            let _ = writeln!(xml, "    <extension>{}</extension>", escape_xml_text(ext));
            let req_b64 = BASE64_STANDARD.encode(&item.request);
            let _ = writeln!(xml, "    <request base64=\"true\">{req_b64}</request>");
            let _ = writeln!(xml, "    <status>{}</status>", item.status);
            let _ = writeln!(
                xml,
                "    <responselength>{}</responselength>",
                item.response.len()
            );
            let _ = writeln!(
                xml,
                "    <mimetype>{}</mimetype>",
                escape_xml_text(&item.mime_type)
            );
            let resp_b64 = BASE64_STANDARD.encode(&item.response);
            let _ = writeln!(xml, "    <response base64=\"true\">{resp_b64}</response>");
            let _ = writeln!(
                xml,
                "    <comment>{}</comment>",
                escape_xml_text(&item.comment)
            );
            let _ = writeln!(xml, "  </item>");
        }
        let _ = writeln!(xml, "</items>");
        xml
    }

    /// Parses Burp Suite `<items>` XML produced by [`Self::to_xml`] or Burp's "Save items" export.
    ///
    /// # Errors
    ///
    /// Returns [`BurpError::InvalidXml`] or [`BurpError::InvalidBase64`] on malformed XML or payloads.
    pub fn from_xml(xml: &str) -> Result<Self> {
        let items_open_start = xml
            .find("<items")
            .ok_or_else(|| BurpError::InvalidXml("missing <items> root element".to_owned()))?;
        let items_open_end_rel = xml[items_open_start..]
            .find('>')
            .ok_or_else(|| BurpError::InvalidXml("unterminated <items> opening tag".to_owned()))?;
        let items_open_tag = &xml[items_open_start..items_open_start + items_open_end_rel + 1];
        let burp_version = extract_attr(items_open_tag, "burpVersion")
            .map(unescape_xml)
            .unwrap_or_else(|| DEFAULT_BURP_VERSION.to_owned());
        let export_time = extract_attr(items_open_tag, "exportTime")
            .map(unescape_xml)
            .unwrap_or_default();

        let body_start = items_open_start + items_open_end_rel + 1;
        let body_end = xml[body_start..]
            .rfind("</items>")
            .map(|offset| body_start + offset)
            .ok_or_else(|| BurpError::InvalidXml("missing </items> closing tag".to_owned()))?;
        let mut cursor = &xml[body_start..body_end];
        let mut items = Vec::new();

        while let Some(item_start) = cursor.find("<item>") {
            let after_open = &cursor[item_start + "<item>".len()..];
            let item_end = after_open
                .find("</item>")
                .ok_or_else(|| BurpError::InvalidXml("missing </item> closing tag".to_owned()))?;
            let block = &after_open[..item_end];
            items.push(parse_item_block(block)?);
            cursor = &after_open[item_end + "</item>".len()..];
        }

        Ok(Self {
            burp_version,
            export_time,
            items,
        })
    }
}

/// Exports captured [`BurpHttpItem`] exchanges into a HAR 1.2 JSON [`Value`].
#[must_use]
pub fn export_har_1_2(items: &[BurpHttpItem]) -> Value {
    let entries: Vec<Value> = items
        .iter()
        .map(|item| {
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
            let query_string: Vec<Value> = Url::parse(&item.url)
                .ok()
                .map(|parsed| {
                    parsed
                        .query_pairs()
                        .map(|(key, value)| json!({ "name": key, "value": value }))
                        .collect()
                })
                .unwrap_or_default();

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
        })
        .collect();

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
/// Returns [`BurpError::Json`] if serialization fails.
pub fn export_har_1_2_pretty(items: &[BurpHttpItem]) -> Result<String> {
    Ok(serde_json::to_string_pretty(&export_har_1_2(items))?)
}

/// Whether a cookie applies to subdomains of its domain.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum CookieSubdomainScope {
    /// Cookie applies to subdomains (`TRUE` in Netscape column 2).
    #[default]
    IncludeSubdomains,
    /// Host-only cookie (`FALSE` in Netscape column 2).
    HostOnly,
}

/// Transport security requirement of a cookie.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum CookieTransport {
    /// Cookie requires HTTPS (`TRUE` in Netscape column 4).
    #[default]
    SecureOnly,
    /// Cookie may travel over plain HTTP (`FALSE` in Netscape column 4).
    AnyScheme,
}

/// One browser cookie exported in Netscape HTTP Cookie File format.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct NetscapeCookie {
    /// Cookie domain (leading `.` when [`CookieSubdomainScope::IncludeSubdomains`]).
    pub domain: String,
    /// Whether subdomains match this cookie.
    pub subdomain_scope: CookieSubdomainScope,
    /// Cookie URL path (for example `"/"`).
    pub path: String,
    /// Whether the `Secure` flag is set.
    pub transport: CookieTransport,
    /// Unix timestamp in seconds (`0` for session cookies).
    pub expires_epoch_secs: i64,
    /// Cookie name.
    pub name: String,
    /// Cookie value.
    pub value: String,
    /// Optional `HttpOnly` prefix (`#HttpOnly_` per curl/Netscape extension).
    #[serde(default)]
    pub http_only: bool,
}

impl NetscapeCookie {
    /// Constructs a new secure session cookie on `domain` and `path`.
    #[must_use]
    pub fn new(
        domain: impl Into<String>,
        path: impl Into<String>,
        name: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        Self {
            domain: domain.into(),
            subdomain_scope: CookieSubdomainScope::IncludeSubdomains,
            path: path.into(),
            transport: CookieTransport::SecureOnly,
            expires_epoch_secs: 0,
            name: name.into(),
            value: value.into(),
            http_only: false,
        }
    }

    /// Sets subdomain matching scope.
    #[must_use]
    pub const fn with_subdomain_scope(mut self, scope: CookieSubdomainScope) -> Self {
        self.subdomain_scope = scope;
        self
    }

    /// Sets transport security mode.
    #[must_use]
    pub const fn with_transport(mut self, transport: CookieTransport) -> Self {
        self.transport = transport;
        self
    }

    /// Sets cookie expiry timestamp in Unix seconds.
    #[must_use]
    pub const fn with_expires_epoch_secs(mut self, expires: i64) -> Self {
        self.expires_epoch_secs = expires;
        self
    }

    /// Marks the cookie as `HttpOnly` (emitted with the `#HttpOnly_` prefix).
    #[must_use]
    pub const fn mark_http_only(mut self) -> Self {
        self.http_only = true;
        self
    }
}

/// Renders `cookies` in the standard tab-separated Netscape HTTP Cookie File format.
#[must_use]
pub fn export_netscape_cookies(cookies: &[NetscapeCookie]) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{NETSCAPE_COOKIE_HEADER}");
    let _ = writeln!(out, "# Generated by seleniumbase-rs-plugin-burp");
    let _ = writeln!(out);
    for cookie in cookies {
        let domain_prefix = if cookie.http_only { "#HttpOnly_" } else { "" };
        let include_subdomains = match cookie.subdomain_scope {
            CookieSubdomainScope::IncludeSubdomains => "TRUE",
            CookieSubdomainScope::HostOnly => "FALSE",
        };
        let secure = match cookie.transport {
            CookieTransport::SecureOnly => "TRUE",
            CookieTransport::AnyScheme => "FALSE",
        };
        let clean_domain = sanitize_cookie_field(&cookie.domain);
        let clean_path = sanitize_cookie_field(&cookie.path);
        let clean_name = sanitize_cookie_field(&cookie.name);
        let clean_value = sanitize_cookie_field(&cookie.value);
        let _ = writeln!(
            out,
            "{domain_prefix}{clean_domain}\t{include_subdomains}\t{clean_path}\t{secure}\t{}\t{clean_name}\t{clean_value}",
            cookie.expires_epoch_secs
        );
    }
    out
}

fn sanitize_cookie_field(raw: &str) -> String {
    raw.chars()
        .filter(|ch| !matches!(ch, '\t' | '\r' | '\n'))
        .collect()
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

fn escape_xml_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\0' => {}
            other => out.push(other),
        }
    }
    out
}

fn escape_xml_attr(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\0' => {}
            other => out.push(other),
        }
    }
    out
}

fn unescape_xml(raw: &str) -> String {
    raw.replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&gt;", ">")
        .replace("&lt;", "<")
        .replace("&amp;", "&")
}

fn extract_attr<'xml>(open_tag: &'xml str, attr_name: &str) -> Option<&'xml str> {
    let pattern = format!("{attr_name}=\"");
    let start = open_tag.find(&pattern)? + pattern.len();
    let rest = &open_tag[start..];
    let end = rest.find('"')?;
    Some(&rest[..end])
}

fn extract_tag<'xml>(block: &'xml str, tag: &str) -> Result<(String, &'xml str)> {
    let prefix = format!("<{tag}");
    let mut search_from = 0usize;
    let open_start = loop {
        let rel = block[search_from..]
            .find(&prefix)
            .ok_or_else(|| BurpError::InvalidXml(format!("missing <{tag}> element")))?;
        let candidate = search_from + rel;
        let boundary = block.as_bytes().get(candidate + prefix.len()).copied();
        if matches!(boundary, Some(b'>' | b' ' | b'\t' | b'\r' | b'\n' | b'/')) {
            break candidate;
        }
        search_from = candidate + prefix.len();
    };
    let after_prefix = &block[open_start + prefix.len()..];
    let open_end_rel = after_prefix
        .find('>')
        .ok_or_else(|| BurpError::InvalidXml(format!("unterminated <{tag}> tag")))?;
    let open_tag = &block[open_start..open_start + prefix.len() + open_end_rel + 1];
    if open_tag.ends_with("/>") {
        return Ok((open_tag.to_owned(), ""));
    }
    let inner_start = open_start + prefix.len() + open_end_rel + 1;
    let closing = format!("</{tag}>");
    let inner_end_rel = block[inner_start..]
        .find(&closing)
        .ok_or_else(|| BurpError::InvalidXml(format!("missing </{tag}> closing tag")))?;
    let inner = &block[inner_start..inner_start + inner_end_rel];
    Ok((open_tag.to_owned(), inner))
}

fn parse_item_block(block: &str) -> Result<BurpHttpItem> {
    let (_, time_raw) = extract_tag(block, "time")?;
    let (_, url_raw) = extract_tag(block, "url")?;
    let (host_tag, host_raw) = extract_tag(block, "host")?;
    let (_, port_raw) = extract_tag(block, "port")?;
    let (_, protocol_raw) = extract_tag(block, "protocol")?;
    let (_, method_raw) = extract_tag(block, "method")?;
    let (_, path_raw) = extract_tag(block, "path")?;
    let (_, ext_raw) = extract_tag(block, "extension")?;
    let (req_tag, req_raw) = extract_tag(block, "request")?;
    let (_, status_raw) = extract_tag(block, "status")?;
    let (_, mime_raw) = extract_tag(block, "mimetype")?;
    let (resp_tag, resp_raw) = extract_tag(block, "response")?;
    let (_, comment_raw) = extract_tag(block, "comment")?;

    let port = port_raw
        .trim()
        .parse::<u16>()
        .map_err(|source| BurpError::InvalidXmlInt {
            tag: "port",
            value: port_raw.to_owned(),
            source,
        })?;
    let status = status_raw
        .trim()
        .parse::<u16>()
        .map_err(|source| BurpError::InvalidXmlInt {
            tag: "status",
            value: status_raw.to_owned(),
            source,
        })?;

    let request = decode_payload_tag(&req_tag, req_raw)?;
    let response = decode_payload_tag(&resp_tag, resp_raw)?;
    let ext_unescaped = unescape_xml(ext_raw);
    let extension = if ext_unescaped.is_empty() || ext_unescaped == "null" {
        None
    } else {
        Some(ext_unescaped)
    };

    Ok(BurpHttpItem {
        time: unescape_xml(time_raw),
        url: unescape_xml(url_raw),
        host: unescape_xml(host_raw),
        host_ip: extract_attr(&host_tag, "ip").map(unescape_xml),
        port,
        protocol: unescape_xml(protocol_raw),
        method: unescape_xml(method_raw),
        path: unescape_xml(path_raw),
        extension,
        request,
        status,
        mime_type: unescape_xml(mime_raw),
        response,
        comment: unescape_xml(comment_raw),
    })
}

fn decode_payload_tag(open_tag: &str, inner: &str) -> Result<Vec<u8>> {
    let is_base64 =
        extract_attr(open_tag, "base64").is_some_and(|val| val.eq_ignore_ascii_case("true"));
    if is_base64 {
        let compact: String = inner.chars().filter(|ch| !ch.is_whitespace()).collect();
        Ok(BASE64_STANDARD.decode(compact)?)
    } else {
        Ok(unescape_xml(inner).into_bytes())
    }
}
