//! Read-only live DOM element discovery script and safety-filtered JSON parser.

use std::str::FromStr;

use serde_json::Value;

use crate::event::MIN_TARGET_WIDTH_PX;

use super::types::{DiscoveredElement, ElementRole, ParsedPageDiscovery};

const DEFAULT_VIEWPORT_WIDTH_PX: f64 = 1366.0;
const DEFAULT_VIEWPORT_HEIGHT_PX: f64 = 820.0;

/// Read-only DOM element discovery script evaluated on live pages via `PageHandle::evaluate`.
///
/// Collects visible links, safe buttons, benign text/search inputs, readable content
/// blocks, interactive controls, bounding boxes, concise CSS selectors, and viewport
/// geometry without reading sensitive input values or mutating page state.
pub const DISCOVER_SITE_ELEMENTS_JS: &str = r##"(() => {
  const MAX_ELEMENTS = 240;
  const vw = Math.max(Number(window.innerWidth || document.documentElement?.clientWidth || 1280), 1);
  const vh = Math.max(Number(window.innerHeight || document.documentElement?.clientHeight || 800), 1);
  const scrollHeight = Math.max(
    Number(document.documentElement?.scrollHeight || 0),
    Number(document.body?.scrollHeight || 0),
    vh
  );
  const pageUrl = typeof location !== "undefined" ? String(location.href || "") : "";
  const pageOrigin = typeof location !== "undefined" ? String(location.origin || "") : "";
  const title = typeof document !== "undefined" ? String(document.title || "").slice(0, 160) : "";

  const unsafeHint = (text) => {
    const s = String(text || "").toLowerCase();
    return /(password|passwd|passcode|credit|card|cvv|cvc|iban|routing|ssn|secret|token|delete|remove|destroy|logout|sign[\s_-]*out|pay\b|purchase|checkout|place[\s_-]*order|transfer)/.test(s);
  };

  const cssEscape = (raw) => {
    if (typeof CSS !== "undefined" && typeof CSS.escape === "function") {
      return CSS.escape(raw);
    }
    return String(raw).replace(/[^a-zA-Z0-9_-]/g, "\\$&");
  };

  const selectorFor = (el) => {
    const tag = (el.tagName || "div").toLowerCase();
    if (el.id && typeof el.id === "string" && el.id.trim().length > 0 && el.id.length <= 64) {
      return "#" + cssEscape(el.id.trim());
    }
    const testId = el.getAttribute("data-testid") || el.getAttribute("data-test");
    if (testId && testId.length <= 64) {
      return tag + '[data-testid="' + testId.replace(/"/g, '\\"') + '"]';
    }
    const name = el.getAttribute("name");
    if (name && name.length <= 64) {
      return tag + '[name="' + name.replace(/"/g, '\\"') + '"]';
    }
    let idx = 1;
    let prev = el.previousElementSibling;
    while (prev) {
      if (prev.tagName === el.tagName) idx += 1;
      prev = prev.previousElementSibling;
    }
    const parent = el.parentElement;
    if (parent && parent.id && parent.id.length <= 48) {
      return "#" + cssEscape(parent.id) + " > " + tag + ":nth-of-type(" + idx + ")";
    }
    return tag + ":nth-of-type(" + idx + ")";
  };

  const isVisible = (el, rect) => {
    if (!rect || rect.width < 6 || rect.height < 6) return false;
    if (rect.bottom < 0 || rect.right < 0 || rect.left > vw * 1.5) return false;
    try {
      const style = window.getComputedStyle(el);
      if (!style) return true;
      if (style.display === "none" || style.visibility === "hidden" || Number(style.opacity) === 0) {
        return false;
      }
    } catch (_) {}
    return true;
  };

  const wordCountOf = (text) => {
    const trimmed = String(text || "").trim();
    if (!trimmed) return 0;
    return trimmed.split(/\s+/).filter(Boolean).length;
  };

  const selectorQuery = [
    "a[href]",
    "button",
    "input",
    "textarea",
    "[role='button']",
    "[role='tab']",
    "summary",
    "h1",
    "h2",
    "h3",
    "p",
    "article"
  ].join(",");

  const nodes = Array.from(document.querySelectorAll(selectorQuery));
  const elements = [];

  for (const el of nodes) {
    if (elements.length >= MAX_ELEMENTS) break;
    const rect = el.getBoundingClientRect();
    if (!isVisible(el, rect)) continue;

    const tag = (el.tagName || "").toLowerCase();
    const roleAttr = (el.getAttribute("role") || "").toLowerCase();
    const inputType = tag === "input" ? (el.getAttribute("type") || "text").toLowerCase() : null;
    const attrSummary = [
      el.id || "",
      el.getAttribute("name") || "",
      el.getAttribute("placeholder") || "",
      el.getAttribute("aria-label") || "",
      el.getAttribute("autocomplete") || ""
    ].join(" ");

    let role = null;
    let href = null;
    let sameOrigin = false;
    let words = 0;
    let label = "";

    if (tag === "a") {
      const rawHref = el.getAttribute("href") || "";
      if (!rawHref || rawHref.startsWith("#") || rawHref.startsWith("javascript:") || rawHref.startsWith("mailto:") || rawHref.startsWith("tel:")) {
        continue;
      }
      try {
        const resolved = new URL(rawHref, pageUrl || "https://localhost/");
        if (resolved.protocol !== "http:" && resolved.protocol !== "https:") continue;
        href = resolved.href;
        sameOrigin = pageOrigin.length > 0 && resolved.origin === pageOrigin;
      } catch (_) {
        continue;
      }
      label = String(el.innerText || el.textContent || el.getAttribute("aria-label") || "").trim().slice(0, 80);
      if (unsafeHint(label) || unsafeHint(href)) continue;
      role = "link";
      words = wordCountOf(label);
    } else if (tag === "input" || tag === "textarea") {
      if (el.disabled || el.readOnly) continue;
      if (tag === "input") {
        const allowed = ["text", "search", ""];
        if (!allowed.includes(inputType || "")) continue;
      }
      if (unsafeHint(attrSummary)) continue;
      label = String(el.getAttribute("placeholder") || el.getAttribute("aria-label") || el.getAttribute("name") || tag).trim().slice(0, 80);
      role = "text_input";
    } else if (tag === "button" || roleAttr === "button") {
      if (el.disabled) continue;
      const btnType = (el.getAttribute("type") || "").toLowerCase();
      label = String(el.innerText || el.textContent || el.getAttribute("aria-label") || "button").trim().slice(0, 80);
      if (btnType === "submit" || btnType === "reset" || unsafeHint(label) || unsafeHint(attrSummary)) {
        continue;
      }
      role = "button";
      words = wordCountOf(label);
    } else if (roleAttr === "tab" || tag === "summary") {
      label = String(el.innerText || el.textContent || el.getAttribute("aria-label") || tag).trim().slice(0, 80);
      if (unsafeHint(label)) continue;
      role = "interactive_control";
      words = wordCountOf(label);
    } else {
      const text = String(el.innerText || el.textContent || "").trim();
      words = wordCountOf(text);
      if (words < 5) continue;
      label = text.slice(0, 80);
      role = "readable_block";
    }

    elements.push({
      selector: selectorFor(el),
      role,
      tag,
      inputType,
      x: Number(rect.left || rect.x || 0),
      y: Number(rect.top || rect.y || 0),
      width: Number(rect.width || 0),
      height: Number(rect.height || 0),
      href,
      sameOrigin,
      wordCount: words,
      label
    });
  }

  return {
    marker: "__sbrs_discover_site_elements__",
    url: pageUrl,
    title,
    viewportWidth: vw,
    viewportHeight: vh,
    scrollHeight,
    elements
  };
})()"##;

pub(crate) fn parse_page_discovery(fallback_url: &str, value: &Value) -> ParsedPageDiscovery {
    let url = value
        .get("url")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(fallback_url)
        .to_owned();
    let title = value
        .get("title")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let viewport_width = value
        .get("viewportWidth")
        .or_else(|| value.get("viewport_width"))
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite() && *v > 0.0)
        .unwrap_or(DEFAULT_VIEWPORT_WIDTH_PX);
    let viewport_height = value
        .get("viewportHeight")
        .or_else(|| value.get("viewport_height"))
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite() && *v > 0.0)
        .unwrap_or(DEFAULT_VIEWPORT_HEIGHT_PX);
    let scroll_height = value
        .get("scrollHeight")
        .or_else(|| value.get("scroll_height"))
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite() && *v > 0.0)
        .unwrap_or(viewport_height);

    let mut elements = Vec::new();
    if let Some(arr) = value.get("elements").and_then(Value::as_array) {
        for item in arr {
            if let Some(parsed) = parse_single_element(item) {
                elements.push(parsed);
            }
        }
    }

    ParsedPageDiscovery {
        url,
        title,
        viewport_width,
        viewport_height,
        scroll_height,
        elements,
    }
}

fn parse_single_element(item: &Value) -> Option<DiscoveredElement> {
    let selector = item.get("selector")?.as_str()?.trim();
    if selector.is_empty() {
        return None;
    }
    let role_str = item.get("role")?.as_str()?;
    let role = ElementRole::from_str(role_str).ok()?;
    let tag = item
        .get("tag")
        .and_then(Value::as_str)
        .unwrap_or("div")
        .to_ascii_lowercase();
    let input_type = item
        .get("inputType")
        .or_else(|| item.get("input_type"))
        .and_then(Value::as_str)
        .map(str::to_ascii_lowercase);
    let label = item
        .get("label")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let href = item
        .get("href")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned);

    // Reject unsafe targets here so live exploration never interacts with sensitive or destructive fields.
    if is_unsafe_element(
        role,
        &tag,
        input_type.as_deref(),
        selector,
        &label,
        href.as_deref(),
    ) {
        return None;
    }

    let x = item.get("x").and_then(Value::as_f64).unwrap_or(0.0);
    let y = item.get("y").and_then(Value::as_f64).unwrap_or(0.0);
    let width = item.get("width").and_then(Value::as_f64).unwrap_or(0.0);
    let height = item.get("height").and_then(Value::as_f64).unwrap_or(0.0);
    if !x.is_finite()
        || !y.is_finite()
        || width < MIN_TARGET_WIDTH_PX
        || height < MIN_TARGET_WIDTH_PX
    {
        return None;
    }

    let same_origin = item
        .get("sameOrigin")
        .or_else(|| item.get("same_origin"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let word_count = item
        .get("wordCount")
        .or_else(|| item.get("word_count"))
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(0);

    Some(DiscoveredElement {
        selector: selector.to_owned(),
        role,
        tag,
        input_type,
        x,
        y,
        width,
        height,
        href,
        same_origin,
        word_count,
        label,
    })
}

fn is_unsafe_element(
    role: ElementRole,
    tag: &str,
    input_type: Option<&str>,
    selector: &str,
    label: &str,
    href: Option<&str>,
) -> bool {
    const UNSAFE_TOKENS: &[&str] = &[
        "password",
        "passwd",
        "passcode",
        "credit",
        "card",
        "cvv",
        "cvc",
        "iban",
        "routing",
        "ssn",
        "secret",
        "delete",
        "remove",
        "destroy",
        "logout",
        "signout",
        "sign-out",
        "sign out",
        "purchase",
        "checkout",
        "place-order",
        "place order",
        "payment",
    ];

    if role == ElementRole::TextInput
        && tag == "input"
        && let Some(kind) = input_type
        && !matches!(kind, "text" | "search" | "")
    {
        return true;
    }

    if role == ElementRole::Link
        && let Some(link_href) = href
    {
        let lower_href = link_href.trim().to_ascii_lowercase();
        if !lower_href.starts_with("http://") && !lower_href.starts_with("https://") {
            return true;
        }
    }

    if role != ElementRole::ReadableBlock {
        let combined = format!(
            "{} {} {}",
            selector.to_ascii_lowercase(),
            label.to_ascii_lowercase(),
            href.unwrap_or_default().to_ascii_lowercase()
        );
        if UNSAFE_TOKENS.iter().any(|tok| combined.contains(tok)) {
            return true;
        }
    }

    false
}
