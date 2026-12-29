//! HTML `<meta name="prerender-status-code">` and `<meta name="prerender-header">`
//! directive extraction plus optional executable `<script>` stripping.

use serde::{Deserialize, Serialize};

use crate::policy::{is_forbidden_response_header, validate_header_pair};

/// Whether executable `<script>` elements are stripped from prerendered HTML output.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum ScriptStripping {
    /// Leave `<script>` elements untouched.
    #[default]
    Preserve,
    /// Remove executable `<script>` elements while preserving `application/ld+json` and
    /// `application/json` structured data blocks.
    Strip,
}

/// Validated HTTP response header extracted from `<meta name="prerender-header">`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrerenderHeader {
    /// Validated HTTP header name.
    pub name: String,
    /// Validated HTTP header value.
    pub value: String,
}

/// Directives extracted from `<meta name="prerender-*">` tags inside rendered HTML.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetaDirectives {
    /// Optional HTTP status override from `<meta name="prerender-status-code" content="...">`.
    pub status_code: Option<u16>,
    /// Validated HTTP response headers from `<meta name="prerender-header" content="Name: Value">`.
    pub headers: Vec<PrerenderHeader>,
}

/// Scans `html` for `<meta name="prerender-status-code">` and `<meta name="prerender-header">`
/// directives while ignoring HTML comments and raw `<script>` / `<style>` element bodies.
#[must_use]
pub fn parse_meta_directives(html: &str) -> MetaDirectives {
    let mut directives = MetaDirectives::default();
    let bytes = html.as_bytes();
    let len = bytes.len();
    let mut idx = 0;

    while idx < len {
        let Some(lt_rel) = bytes[idx..].iter().position(|&b| b == b'<') else {
            break;
        };
        idx += lt_rel;

        if html[idx..].starts_with("<!--") {
            idx = skip_comment(html, idx);
            continue;
        }

        let Some((tag_name, attr_start, tag_end)) = parse_opening_tag(html, idx) else {
            idx += 1;
            continue;
        };

        if tag_name.eq_ignore_ascii_case("script") {
            idx = skip_raw_element(html, tag_end, "</script");
            continue;
        }
        if tag_name.eq_ignore_ascii_case("style") {
            idx = skip_raw_element(html, tag_end, "</style");
            continue;
        }

        if tag_name.eq_ignore_ascii_case("meta") {
            let attrs = parse_attributes(&html[attr_start..tag_end]);
            let name = find_attr(&attrs, "name").map(decode_basic_entities);
            let content = find_attr(&attrs, "content").map(decode_basic_entities);
            if let (Some(name), Some(content)) = (name, content) {
                apply_meta_directive(&name, &content, &mut directives);
            }
        }

        idx = tag_end;
    }

    directives
}

/// Removes executable `<script>` blocks from `html` while retaining JSON-LD
/// (`type="application/ld+json"`) and data (`type="application/json"`) script blocks.
#[must_use]
pub fn strip_executable_scripts(html: &str) -> String {
    let bytes = html.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut idx = 0;
    let mut copy_from = 0;

    while idx < len {
        let Some(lt_rel) = bytes[idx..].iter().position(|&b| b == b'<') else {
            break;
        };
        idx += lt_rel;

        if html[idx..].starts_with("<!--") {
            idx = skip_comment(html, idx);
            continue;
        }

        let Some((tag_name, attr_start, tag_end)) = parse_opening_tag(html, idx) else {
            idx += 1;
            continue;
        };

        if tag_name.eq_ignore_ascii_case("script") {
            let attrs = parse_attributes(&html[attr_start..tag_end]);
            let keep_json = find_attr(&attrs, "type").is_some_and(|raw_type| {
                let media_type = raw_type.split(';').next().unwrap_or_default().trim();
                media_type.eq_ignore_ascii_case("application/ld+json")
                    || media_type.eq_ignore_ascii_case("application/json")
            });
            let block_end = skip_raw_element(html, tag_end, "</script");
            if !keep_json {
                out.push_str(&html[copy_from..idx]);
                copy_from = block_end;
            }
            idx = block_end;
        } else {
            idx = tag_end;
        }
    }

    out.push_str(&html[copy_from..]);
    out
}

fn apply_meta_directive(name: &str, content: &str, directives: &mut MetaDirectives) {
    let trimmed_name = name.trim();
    if trimmed_name.eq_ignore_ascii_case("prerender-status-code") {
        if directives.status_code.is_none()
            && let Ok(code) = content.trim().parse::<u16>()
            && (100..=599).contains(&code)
        {
            directives.status_code = Some(code);
        }
    } else if trimmed_name.eq_ignore_ascii_case("prerender-header")
        && let Some((raw_header_name, raw_header_value)) = content.split_once(':')
    {
        let header_name = raw_header_name.trim();
        let header_value = raw_header_value.trim();
        if !is_forbidden_response_header(header_name)
            && validate_header_pair(header_name, header_value).is_ok()
        {
            directives.headers.push(PrerenderHeader {
                name: header_name.to_owned(),
                value: header_value.to_owned(),
            });
        }
    }
}

fn skip_comment(html: &str, start: usize) -> usize {
    html[start + 4..]
        .find("-->")
        .map_or(html.len(), |end_rel| start + 4 + end_rel + 3)
}

fn skip_raw_element(html: &str, after_open_tag: usize, closing_prefix: &str) -> usize {
    let bytes = html.as_bytes();
    let prefix = closing_prefix.as_bytes();
    let prefix_len = prefix.len();
    let len = bytes.len();
    let mut idx = after_open_tag;

    while idx < len {
        let Some(lt_rel) = bytes[idx..].iter().position(|&b| b == b'<') else {
            return len;
        };
        let candidate = idx + lt_rel;
        let after_name = candidate + prefix_len;
        if after_name <= len && bytes[candidate..after_name].eq_ignore_ascii_case(prefix) {
            let next_byte = bytes.get(after_name).copied();
            if next_byte.is_none_or(|b| b == b'>' || b.is_ascii_whitespace() || b == b'/') {
                return bytes[after_name..]
                    .iter()
                    .position(|&b| b == b'>')
                    .map_or(len, |gt_rel| after_name + gt_rel + 1);
            }
            idx = after_name;
        } else {
            idx = candidate + 1;
        }
    }

    len
}

/// Parses an HTML opening tag starting at `start` (where `html.as_bytes()[start] == b'<'`).
/// Returns `(tag_name, attributes_start, tag_end_exclusive)`.
fn parse_opening_tag(html: &str, start: usize) -> Option<(&str, usize, usize)> {
    let bytes = html.as_bytes();
    let len = bytes.len();
    let name_start = start + 1;
    if name_start >= len || !bytes[name_start].is_ascii_alphabetic() {
        return None;
    }
    let mut idx = name_start;
    while idx < len
        && (bytes[idx].is_ascii_alphanumeric() || bytes[idx] == b'-' || bytes[idx] == b':')
    {
        idx += 1;
    }
    let tag_name = &html[name_start..idx];
    let attr_start = idx;
    let mut quote: Option<u8> = None;
    while idx < len {
        let byte = bytes[idx];
        match quote {
            Some(q) if byte == q => quote = None,
            None if byte == b'"' || byte == b'\'' => quote = Some(byte),
            None if byte == b'>' => return Some((tag_name, attr_start, idx + 1)),
            Some(_) | None => {}
        }
        idx += 1;
    }
    None
}

fn parse_attributes(slice: &str) -> Vec<(&str, &str)> {
    let bytes = slice.as_bytes();
    let len = bytes.len();
    let mut idx = 0;
    let mut attrs = Vec::new();

    while idx < len {
        let ws_start = idx;
        while idx < len && bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        let preceded_by_ws = idx > ws_start;
        if idx >= len || bytes[idx] == b'>' {
            break;
        }
        if bytes[idx] == b'/' {
            idx += 1;
            continue;
        }
        let name_start = idx;
        while idx < len
            && !bytes[idx].is_ascii_whitespace()
            && !matches!(bytes[idx], b'=' | b'>' | b'/' | b'"' | b'\'')
        {
            idx += 1;
        }
        let attr_name = &slice[name_start..idx];
        let mut after_name = idx;
        while after_name < len && bytes[after_name].is_ascii_whitespace() {
            after_name += 1;
        }
        if after_name < len && bytes[after_name] == b'=' {
            idx = after_name + 1;
            while idx < len && bytes[idx].is_ascii_whitespace() {
                idx += 1;
            }
            let value = if idx < len && (bytes[idx] == b'"' || bytes[idx] == b'\'') {
                let quote = bytes[idx];
                idx += 1;
                let val_start = idx;
                while idx < len && bytes[idx] != quote {
                    idx += 1;
                }
                let val = &slice[val_start..idx];
                if idx < len {
                    idx += 1;
                }
                val
            } else {
                let val_start = idx;
                while idx < len
                    && !bytes[idx].is_ascii_whitespace()
                    && !matches!(bytes[idx], b'>' | b'/')
                {
                    idx += 1;
                }
                &slice[val_start..idx]
            };
            if preceded_by_ws && !attr_name.is_empty() {
                attrs.push((attr_name, value));
            }
        } else if name_start == idx {
            idx += 1;
        }
    }

    attrs
}

fn find_attr<'a>(attrs: &[(&'a str, &'a str)], wanted: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(wanted))
        .map(|(_, value)| *value)
}

fn decode_basic_entities(raw: &str) -> String {
    raw.replace("&amp;", "&")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
}
