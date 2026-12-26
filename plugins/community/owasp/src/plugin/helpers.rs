//! Page snapshot JS, task input validation, error translation, and cookie/header helpers.

use std::collections::BTreeMap;

use seleniumbase_rs_plugin::{PluginError, Result as PluginResult, config::options};
use serde_json::Value;

use crate::auditors::cookies::CookieInput;
use crate::auditors::dom::DomSnapshot;
use crate::error::OwaspError;

use super::config::{AuditTaskInput, NAME};

/// Read-only async browser page snapshot script evaluated via [`PageHandle::evaluate`].
/// Collects URL, DOM element inventories, `<form>`/`<input>` posture metadata, HTML comments,
/// storage entries, cookies, runtime JS library globals, and awaits async `window.PTK_AGENT`
/// bridge methods (`scanStatus` / `getScanStatus`, `getFindings`, `exportFullReport`).
pub(crate) const PAGE_AUDIT_JS: &str = r#"(async () => {
  const MAX_ITEMS = 500;
  const MAX_CODE = 32768;
  const url = typeof location !== "undefined" ? String(location.href || "") : "";
  const safeStr = (v, limit) => {
    if (v === null || v === undefined) return null;
    const s = String(v);
    return limit && s.length > limit ? s.slice(0, limit) : s;
  };
  const scripts = [];
  for (const el of Array.from(document.querySelectorAll("script")).slice(0, MAX_ITEMS)) {
    const src = el.getAttribute("src");
    scripts.push({
      src: src || null,
      integrity: el.getAttribute("integrity") || null,
      crossorigin: el.getAttribute("crossorigin") || null,
      inline: src ? null : safeStr(el.textContent || "", MAX_CODE),
    });
  }
  const stylesheets = [];
  for (const el of Array.from(document.querySelectorAll("link[rel~='stylesheet']")).slice(0, MAX_ITEMS)) {
    const href = el.getAttribute("href");
    if (href) {
      stylesheets.push({
        href,
        integrity: el.getAttribute("integrity") || null,
        crossorigin: el.getAttribute("crossorigin") || null,
      });
    }
  }
  const links = [];
  for (const el of Array.from(document.querySelectorAll("a, area")).slice(0, MAX_ITEMS)) {
    links.push({
      href: el.getAttribute("href") || "",
      target: el.getAttribute("target") || null,
      rel: el.getAttribute("rel") || null,
    });
  }
  const active_elements = [];
  for (const [sel, attr] of [["iframe", "src"], ["embed", "src"], ["object", "data"], ["form", "action"]]) {
    for (const el of Array.from(document.querySelectorAll(sel)).slice(0, MAX_ITEMS)) {
      const val = el.getAttribute(attr);
      const sandbox = (sel === "iframe" && el.hasAttribute("sandbox"))
        ? String(el.getAttribute("sandbox") || "")
        : null;
      if (val) active_elements.push({ tag: sel, attr, url: val, sandbox });
    }
  }
  const passive_elements = [];
  for (const sel of ["img", "audio", "video", "source"]) {
    for (const el of Array.from(document.querySelectorAll(sel)).slice(0, MAX_ITEMS)) {
      const val = el.getAttribute("src");
      if (val) passive_elements.push({ tag: sel, attr: "src", url: val });
    }
  }
  const comments = [];
  try {
    const walker = document.createTreeWalker(document, NodeFilter.SHOW_COMMENT);
    let node;
    while ((node = walker.nextNode()) && comments.length < MAX_ITEMS) {
      comments.push(safeStr(node.nodeValue || "", 4096) || "");
    }
  } catch (_) {}
  const readStorage = (store) => {
    const out = {};
    try {
      const len = Math.min(store.length, MAX_ITEMS);
      for (let i = 0; i < len; i++) {
        const k = store.key(i);
        if (k !== null) out[k] = safeStr(store.getItem(k) || "", 4096) || "";
      }
    } catch (_) {}
    return out;
  };
  const globals = {
    jquery: (window.jQuery && window.jQuery.fn && window.jQuery.fn.jquery) || (window.$ && window.$.fn && window.$.fn.jquery) || null,
    angular: (window.angular && window.angular.version && window.angular.version.full) || null,
    ng_version: (document.querySelector("[ng-version]") && document.querySelector("[ng-version]").getAttribute("ng-version")) || null,
    react: (window.React && window.React.version) || null,
    lodash: (window._ && window._.VERSION) || null,
    bootstrap: (window.bootstrap && window.bootstrap.Tooltip && window.bootstrap.Tooltip.VERSION) || (window.jQuery && window.jQuery.fn && window.jQuery.fn.tooltip && window.jQuery.fn.tooltip.Constructor && window.jQuery.fn.tooltip.Constructor.VERSION) || null,
    vue: (window.Vue && window.Vue.version) || null,
  };
  const forms = [];
  for (const formEl of Array.from(document.querySelectorAll("form")).slice(0, MAX_ITEMS)) {
    const inputs = [];
    for (const inEl of Array.from(formEl.querySelectorAll("input, textarea")).slice(0, MAX_ITEMS)) {
      inputs.push({
        type: (inEl.tagName === "TEXTAREA" ? "textarea" : (inEl.getAttribute("type") || "text")).toLowerCase(),
        name: inEl.getAttribute("name") || null,
        id: inEl.getAttribute("id") || null,
        autocomplete: inEl.getAttribute("autocomplete") || null,
      });
    }
    forms.push({
      action: formEl.getAttribute("action") || null,
      method: (formEl.getAttribute("method") || "GET").toUpperCase(),
      id: formEl.getAttribute("id") || null,
      name: formEl.getAttribute("name") || null,
      inputs,
    });
  }
  let ptkAgent = null;
  try {
    const agent = window.PTK_AGENT;
    if (agent) {
      const statusFn = typeof agent.scanStatus === "function"
        ? agent.scanStatus.bind(agent)
        : (typeof agent.getScanStatus === "function" ? agent.getScanStatus.bind(agent) : null);
      if (statusFn) {
        const scanStatus = await Promise.resolve(statusFn({}));
        const findingsResponse = typeof agent.getFindings === "function"
          ? await Promise.resolve(agent.getFindings({ limit: 200 }))
          : null;
        let exportPlan = null;
        if (typeof agent.exportFullReport === "function") {
          try {
            exportPlan = await Promise.resolve(agent.exportFullReport({ engine: "ALL", transfer: "retrieval-plan" }));
          } catch (_) {}
        }
        ptkAgent = { scanStatus, findingsResponse, exportPlan };
      }
    }
  } catch (_) {}
  let documentCookie = "";
  try { documentCookie = String(document.cookie || ""); } catch (_) {}
  return {
    marker: "__sbrs_owasp_audit__",
    url,
    html: document.documentElement ? safeStr(document.documentElement.outerHTML, 262144) : "",
    documentCookie,
    scripts,
    stylesheets,
    links,
    active_elements,
    passive_elements,
    forms,
    comments,
    localStorage: readStorage(window.localStorage),
    sessionStorage: readStorage(window.sessionStorage),
    globals,
    ptkAgent,
  };
})()"#;

/// Parses JSON task input into a validated [`AuditTaskInput`].
pub(crate) fn parse_task_input(value: &Value) -> PluginResult<AuditTaskInput> {
    if value.is_null() {
        return Ok(AuditTaskInput::default());
    }
    let input: AuditTaskInput = options(NAME, value)?;
    if let Some(url) = &input.url {
        let lower = url.trim().to_ascii_lowercase();
        if !lower.starts_with("http://") && !lower.starts_with("https://") {
            return Err(PluginError::Config(format!(
                "owasp: `url` must use http:// or https://, got `{url}`"
            )));
        }
    }
    Ok(input)
}

pub(crate) fn to_plugin_error(err: OwaspError) -> PluginError {
    match err {
        OwaspError::Plugin(plugin_err) => plugin_err,
        OwaspError::Config(msg) => PluginError::Config(msg),
        other => PluginError::with_source("owasp", other),
    }
}

pub(crate) fn asks_for_old_headless(args: &[String]) -> bool {
    args.iter()
        .any(|arg| arg.trim_start_matches('-') == "headless=old")
}

pub(crate) fn parse_document_cookie_str(raw: &str) -> Vec<CookieInput> {
    raw.split(';')
        .filter_map(|pair| {
            let trimmed = pair.trim();
            let (name, value) = trimmed.split_once('=')?;
            let clean_name = name.trim();
            if clean_name.is_empty() {
                return None;
            }
            Some(CookieInput::from_document_cookie(clean_name, value.trim()))
        })
        .collect()
}

pub(crate) fn extract_cdp_header_pairs(headers_val: &Value) -> Vec<(String, String)> {
    let Some(obj) = headers_val.as_object() else {
        return Vec::new();
    };
    let mut pairs = Vec::new();
    for (name, val) in obj {
        if let Some(raw) = val.as_str() {
            if name.eq_ignore_ascii_case("set-cookie") && raw.contains('\n') {
                for line in raw.lines() {
                    if !line.trim().is_empty() {
                        pairs.push((name.clone(), line.trim().to_owned()));
                    }
                }
            } else {
                pairs.push((name.clone(), raw.to_owned()));
            }
        }
    }
    pairs
}

pub(crate) fn header_map_to_pairs(headers: &BTreeMap<String, String>) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect()
}

pub(crate) fn merge_html_fallback(snapshot: &mut DomSnapshot, url: &str, html: &str) {
    let fallback = DomSnapshot::from_html(url, html);
    if snapshot.scripts.is_empty() {
        snapshot.scripts = fallback.scripts;
    }
    if snapshot.stylesheets.is_empty() {
        snapshot.stylesheets = fallback.stylesheets;
    }
    if snapshot.links.is_empty() {
        snapshot.links = fallback.links;
    }
    if snapshot.comments.is_empty() {
        snapshot.comments = fallback.comments;
    }
    if snapshot.active_elements.is_empty() {
        snapshot.active_elements = fallback.active_elements;
    }
    if snapshot.passive_elements.is_empty() {
        snapshot.passive_elements = fallback.passive_elements;
    }
    if snapshot.password_inputs.is_empty() {
        snapshot.password_inputs = fallback.password_inputs;
    }
}
