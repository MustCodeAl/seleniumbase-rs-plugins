//! Lightweight zero-panic HTML parser returning extracted elements for [`DomSnapshot`](super::snapshot::DomSnapshot).

use super::types::{AnchorElement, PasswordField, ResourceRef, ScriptElement, StylesheetElement};

#[derive(Default)]
pub(crate) struct ParsedDom {
    pub(crate) scripts: Vec<ScriptElement>,
    pub(crate) stylesheets: Vec<StylesheetElement>,
    pub(crate) links: Vec<AnchorElement>,
    pub(crate) active_elements: Vec<ResourceRef>,
    pub(crate) passive_elements: Vec<ResourceRef>,
    pub(crate) password_inputs: Vec<PasswordField>,
    pub(crate) comments: Vec<String>,
    pub(crate) ng_version: Option<String>,
}

/// Lightweight deterministic HTML tag/comment/script extractor for offline HTML auditing.
pub(crate) fn parse_html(html: &str) -> ParsedDom {
    let mut snap = ParsedDom::default();
    let lower = html.to_ascii_lowercase();
    let mut pos = 0;

    while pos < html.len() {
        let Some(rel_lt) = html[pos..].find('<') else {
            break;
        };
        let lt = pos + rel_lt;

        if html[lt..].starts_with("<!--") {
            let start = lt + "<!--".len();
            if let Some(rel_end) = html[start..].find("-->") {
                snap.comments.push(html[start..start + rel_end].to_owned());
                pos = start + rel_end + "-->".len();
                continue;
            }
            break;
        }

        let Some(rel_gt) = html[lt..].find('>') else {
            break;
        };
        let gt = lt + rel_gt;
        let tag_body = &html[lt + 1..gt];
        let trimmed = tag_body.trim();
        if trimmed.starts_with('/') || trimmed.starts_with('!') {
            pos = gt + 1;
            continue;
        }

        let tag_name_end = trimmed
            .find(|c: char| c.is_ascii_whitespace() || c == '/')
            .unwrap_or(trimmed.len());
        let tag_name = trimmed[..tag_name_end].to_ascii_lowercase();
        let attrs_slice = &trimmed[tag_name_end..];
        let attrs = parse_attributes(attrs_slice);

        match tag_name.as_str() {
            "script" => {
                let src = attr_val(&attrs, "src").filter(|s| !s.is_empty());
                let integrity = attr_val(&attrs, "integrity").filter(|s| !s.is_empty());
                let crossorigin = attr_val(&attrs, "crossorigin");
                let mut inline_code = None;
                let next_pos = if trimmed.ends_with('/') {
                    gt + 1
                } else if let Some(rel_close) = lower[gt + 1..].find("</script") {
                    let body = html[gt + 1..gt + 1 + rel_close].trim();
                    if src.is_none() && !body.is_empty() {
                        inline_code = Some(body.to_owned());
                    }
                    lower[gt + 1 + rel_close..]
                        .find('>')
                        .map_or(html.len(), |i| gt + 1 + rel_close + i + 1)
                } else {
                    gt + 1
                };
                snap.scripts.push(ScriptElement {
                    src,
                    integrity,
                    crossorigin,
                    inline_code,
                });
                pos = next_pos;
                continue;
            }
            "link" => {
                if let Some(rel) = attr_val(&attrs, "rel")
                    && rel
                        .split_ascii_whitespace()
                        .any(|t| t.eq_ignore_ascii_case("stylesheet"))
                    && let Some(href) = attr_val(&attrs, "href").filter(|s| !s.is_empty())
                {
                    snap.stylesheets.push(StylesheetElement {
                        href,
                        integrity: attr_val(&attrs, "integrity").filter(|s| !s.is_empty()),
                        crossorigin: attr_val(&attrs, "crossorigin"),
                    });
                }
            }
            "a" | "area" => {
                let href = attr_val(&attrs, "href").unwrap_or_default();
                let target = attr_val(&attrs, "target");
                let rel = attr_val(&attrs, "rel");
                snap.links.push(AnchorElement { href, target, rel });
            }
            "iframe" | "embed" => {
                if let Some(src) = attr_val(&attrs, "src").filter(|s| !s.is_empty()) {
                    let sandbox = (tag_name == "iframe")
                        .then(|| attr_val(&attrs, "sandbox"))
                        .flatten();
                    snap.active_elements.push(ResourceRef {
                        tag: tag_name,
                        attr: "src".to_owned(),
                        url: src,
                        sandbox,
                    });
                }
            }
            "object" => {
                if let Some(data) = attr_val(&attrs, "data").filter(|s| !s.is_empty()) {
                    snap.active_elements.push(ResourceRef {
                        tag: tag_name,
                        attr: "data".to_owned(),
                        url: data,
                        sandbox: None,
                    });
                }
            }
            "form" => {
                if let Some(action) = attr_val(&attrs, "action").filter(|s| !s.is_empty()) {
                    snap.active_elements.push(ResourceRef {
                        tag: tag_name,
                        attr: "action".to_owned(),
                        url: action,
                        sandbox: None,
                    });
                }
            }
            "input" => {
                if attr_val(&attrs, "type")
                    .is_some_and(|t| t.trim().eq_ignore_ascii_case("password"))
                {
                    let form_action = snap
                        .active_elements
                        .iter()
                        .rev()
                        .find(|r| r.tag == "form")
                        .map(|r| r.url.clone());
                    snap.password_inputs.push(PasswordField {
                        form_action,
                        autocomplete: attr_val(&attrs, "autocomplete"),
                    });
                }
            }
            "img" | "audio" | "video" | "source" => {
                if let Some(src) = attr_val(&attrs, "src").filter(|s| !s.is_empty()) {
                    snap.passive_elements.push(ResourceRef {
                        tag: tag_name,
                        attr: "src".to_owned(),
                        url: src,
                        sandbox: None,
                    });
                }
            }
            _ => {}
        }

        if let Some(ng) = attr_val(&attrs, "ng-version").filter(|s| !s.is_empty())
            && snap.ng_version.is_none()
        {
            snap.ng_version = Some(ng);
        }

        pos = gt + 1;
    }
    snap
}

fn parse_attributes(input: &str) -> Vec<(String, String)> {
    let mut attrs = Vec::new();
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'/'
        {
            i += 1;
        }
        let name = input[name_start..i].to_ascii_lowercase();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let quote = bytes[i];
                i += 1;
                let val_start = i;
                while i < bytes.len() && bytes[i] != quote {
                    i += 1;
                }
                let val = input[val_start..i].to_owned();
                if i < bytes.len() {
                    i += 1;
                }
                attrs.push((name, val));
            } else {
                let val_start = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                    i += 1;
                }
                let val = input[val_start..i].to_owned();
                attrs.push((name, val));
            }
        } else if !name.is_empty() {
            attrs.push((name, String::new()));
        }
    }

    attrs
}

fn attr_val(attrs: &[(String, String)], key: &str) -> Option<String> {
    attrs.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone())
}
