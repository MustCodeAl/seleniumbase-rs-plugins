//! Burp Suite `<items>` XML serializer and parser.

use std::fmt::Write as _;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde::{Deserialize, Serialize};

use crate::error::{BurpError, Result};

use super::item::BurpHttpItem;

/// Default Burp Suite version attribute emitted on `<items>` roots.
pub const DEFAULT_BURP_VERSION: &str = "2024.11";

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
        let items_open_tag = &xml[items_open_start..=(items_open_start + items_open_end_rel)];
        let burp_version = extract_attr(items_open_tag, "burpVersion")
            .map_or_else(|| DEFAULT_BURP_VERSION.to_owned(), unescape_xml);
        let export_time = extract_attr(items_open_tag, "exportTime").map_or_default(unescape_xml);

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
    let open_tag = &block[open_start..=(open_start + prefix.len() + open_end_rel)];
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
