//! Structured [`DomSnapshot`] container built from HTML or browser DOM evaluation JSON.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::parser::parse_html;
use super::types::{
    AnchorElement, JsGlobals, PasswordField, ResourceRef, ScriptElement, StylesheetElement,
};

/// Snapshot of a page's passive DOM, inline scripts, HTML comments, and browser storage.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DomSnapshot {
    /// Current page URL.
    pub url: String,
    /// Raw HTML source, if captured.
    pub html: String,
    /// Script tags on the page.
    pub scripts: Vec<ScriptElement>,
    /// Stylesheet `<link>` tags on the page.
    pub stylesheets: Vec<StylesheetElement>,
    /// `<a>` / `<area>` links on the page.
    pub links: Vec<AnchorElement>,
    /// Active resource elements (`iframe`, `object`, `embed`, `form`).
    pub active_elements: Vec<ResourceRef>,
    /// Passive resource elements (`img`, `audio`, `video`, `source`).
    pub passive_elements: Vec<ResourceRef>,
    /// Password inputs observed on the page.
    pub password_inputs: Vec<PasswordField>,
    /// Snapshot of `window.localStorage` key/value pairs.
    pub local_storage: BTreeMap<String, String>,
    /// Snapshot of `window.sessionStorage` key/value pairs.
    pub session_storage: BTreeMap<String, String>,
    /// Extracted HTML comments (`<!-- ... -->`).
    pub comments: Vec<String>,
    /// Detected client-side library globals.
    pub globals: JsGlobals,
}

impl fmt::Debug for DomSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DomSnapshot")
            .field("url", &self.url)
            .field("html_len", &self.html.len())
            .field("scripts", &self.scripts)
            .field("stylesheets", &self.stylesheets)
            .field("links", &self.links)
            .field("active_elements", &self.active_elements)
            .field("passive_elements", &self.passive_elements)
            .field(
                "password_inputs",
                &format_args!("<{} redacted>", self.password_inputs.len()),
            )
            .field("local_storage", &self.local_storage.len())
            .field("session_storage", &self.session_storage.len())
            .field("comments", &self.comments)
            .field("globals", &self.globals)
            .finish()
    }
}

impl DomSnapshot {
    /// Creates an empty snapshot for `url`.
    #[must_use]
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            ..Self::default()
        }
    }

    /// Parses raw HTML into a structured [`DomSnapshot`] without executing any script.
    #[must_use]
    pub fn from_html(url: impl Into<String>, html: impl Into<String>) -> Self {
        let url_str = url.into();
        let html_str = html.into();
        let parsed = parse_html(&html_str);
        Self {
            url: url_str,
            html: html_str,
            scripts: parsed.scripts,
            stylesheets: parsed.stylesheets,
            links: parsed.links,
            active_elements: parsed.active_elements,
            passive_elements: parsed.passive_elements,
            password_inputs: parsed.password_inputs,
            comments: parsed.comments,
            globals: JsGlobals {
                ng_version: parsed.ng_version,
                ..JsGlobals::default()
            },
            ..Self::default()
        }
    }

    /// Attaches a `localStorage` entry.
    #[must_use]
    pub fn local_storage_entry(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.local_storage.insert(key.into(), value.into());
        self
    }

    /// Attaches a `sessionStorage` entry.
    #[must_use]
    pub fn session_storage_entry(
        mut self,
        key: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        self.session_storage.insert(key.into(), value.into());
        self
    }

    /// Attaches JS globals metadata.
    #[must_use]
    pub fn globals(mut self, globals: JsGlobals) -> Self {
        self.globals = globals;
        self
    }

    /// Builds a [`DomSnapshot`] from a JSON object returned by `PageHandle::evaluate`.
    #[must_use]
    pub fn from_value(fallback_url: &str, value: &Value) -> Self {
        let url = value
            .get("url")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(fallback_url)
            .to_owned();
        let html = value
            .get("html")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();

        let mut snap = if html.is_empty() {
            Self::new(url)
        } else {
            Self::from_html(url, html)
        };

        snap.merge_scripts_and_stylesheets(value);
        snap.merge_links_and_elements(value);
        snap.merge_storage_comments_and_globals(value);
        snap
    }

    fn merge_scripts_and_stylesheets(&mut self, value: &Value) {
        if let Some(arr) = value.get("scripts").and_then(Value::as_array) {
            for item in arr {
                let src = non_empty_str(item, "src");
                let integrity = non_empty_str(item, "integrity");
                let crossorigin = non_empty_str(item, "crossorigin");
                let inline_code = item
                    .get("inline")
                    .or_else(|| item.get("inline_code"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .map(str::to_owned);
                if src.is_some() || inline_code.is_some() {
                    let exists = src.as_ref().is_some_and(|src_url| {
                        self.scripts
                            .iter()
                            .any(|existing| existing.src.as_deref() == Some(src_url))
                    });
                    if !exists {
                        self.scripts.push(ScriptElement {
                            src,
                            integrity,
                            crossorigin,
                            inline_code,
                        });
                    }
                }
            }
        }

        if let Some(arr) = value.get("stylesheets").and_then(Value::as_array) {
            for item in arr {
                if let Some(href) = item
                    .get("href")
                    .and_then(Value::as_str)
                    .filter(|raw| !raw.is_empty())
                    && !self.stylesheets.iter().any(|sheet| sheet.href == href)
                {
                    self.stylesheets.push(StylesheetElement {
                        href: href.to_owned(),
                        integrity: non_empty_str(item, "integrity"),
                        crossorigin: non_empty_str(item, "crossorigin"),
                    });
                }
            }
        }
    }

    fn merge_links_and_elements(&mut self, value: &Value) {
        if let Some(arr) = value.get("links").and_then(Value::as_array) {
            for item in arr {
                if let Some(href) = item.get("href").and_then(Value::as_str) {
                    let target = non_empty_str(item, "target");
                    let rel = non_empty_str(item, "rel");
                    if !self
                        .links
                        .iter()
                        .any(|link| link.href == href && link.target == target && link.rel == rel)
                    {
                        self.links.push(AnchorElement {
                            href: href.to_owned(),
                            target,
                            rel,
                        });
                    }
                }
            }
        }

        if let Some(arr) = value.get("active_elements").and_then(Value::as_array) {
            for item in arr {
                if let (Some(tag), Some(attr), Some(res_url)) = (
                    item.get("tag").and_then(Value::as_str),
                    item.get("attr").and_then(Value::as_str),
                    item.get("url").and_then(Value::as_str),
                ) {
                    let sandbox = item
                        .get("sandbox")
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                    let exists = self
                        .active_elements
                        .iter()
                        .any(|el| el.tag == tag && el.attr == attr && el.url == res_url);
                    if !exists {
                        self.active_elements.push(ResourceRef {
                            tag: tag.to_owned(),
                            attr: attr.to_owned(),
                            url: res_url.to_owned(),
                            sandbox,
                        });
                    }
                }
            }
        }

        if let Some(arr) = value.get("passive_elements").and_then(Value::as_array) {
            for item in arr {
                if let (Some(tag), Some(attr), Some(res_url)) = (
                    item.get("tag").and_then(Value::as_str),
                    item.get("attr").and_then(Value::as_str),
                    item.get("url").and_then(Value::as_str),
                ) {
                    self.passive_elements.push(ResourceRef {
                        tag: tag.to_owned(),
                        attr: attr.to_owned(),
                        url: res_url.to_owned(),
                        sandbox: None,
                    });
                }
            }
        }
    }

    fn merge_storage_comments_and_globals(&mut self, value: &Value) {
        if let Some(obj) = value.get("localStorage").and_then(Value::as_object) {
            for (key, val) in obj {
                if let Some(raw) = val.as_str() {
                    self.local_storage.insert(key.clone(), raw.to_owned());
                } else if !val.is_null() {
                    self.local_storage.insert(key.clone(), val.to_string());
                }
            }
        }

        if let Some(obj) = value.get("sessionStorage").and_then(Value::as_object) {
            for (key, val) in obj {
                if let Some(raw) = val.as_str() {
                    self.session_storage.insert(key.clone(), raw.to_owned());
                } else if !val.is_null() {
                    self.session_storage.insert(key.clone(), val.to_string());
                }
            }
        }

        if let Some(arr) = value.get("comments").and_then(Value::as_array) {
            for item in arr {
                if let Some(comment) = item.as_str()
                    && !self.comments.iter().any(|existing| existing == comment)
                {
                    self.comments.push(comment.to_owned());
                }
            }
        }

        if let Some(globals_obj) = value.get("globals").and_then(Value::as_object) {
            let pick = |key: &str| {
                globals_obj
                    .get(key)
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
            };
            self.globals.jquery_version = pick("jquery").or(self.globals.jquery_version.take());
            self.globals.angular_version = pick("angular").or(self.globals.angular_version.take());
            self.globals.ng_version = pick("ng_version").or(self.globals.ng_version.take());
            self.globals.react_version = pick("react").or(self.globals.react_version.take());
            self.globals.lodash_version = pick("lodash").or(self.globals.lodash_version.take());
            self.globals.bootstrap_version =
                pick("bootstrap").or(self.globals.bootstrap_version.take());
            self.globals.vue_version = pick("vue").or(self.globals.vue_version.take());
        }
    }
}

fn non_empty_str(item: &Value, key: &str) -> Option<String> {
    item.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}
