//! DOM element, resource reference, JS globals models, and audit options.

use serde::{Deserialize, Serialize};

/// Script element observed in DOM or HTML.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ScriptElement {
    /// External `src` URL, if present.
    pub src: Option<String>,
    /// Subresource Integrity `integrity` attribute, if present.
    pub integrity: Option<String>,
    /// `crossorigin` attribute, if present.
    pub crossorigin: Option<String>,
    /// Inline JavaScript body when `src` is absent.
    pub inline_code: Option<String>,
}

/// Stylesheet `<link>` element observed in DOM or HTML.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct StylesheetElement {
    /// Stylesheet `href` URL.
    pub href: String,
    /// Subresource Integrity `integrity` attribute, if present.
    pub integrity: Option<String>,
    /// `crossorigin` attribute, if present.
    pub crossorigin: Option<String>,
}

/// Anchor or area link observed in DOM or HTML.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AnchorElement {
    /// Link `href` URL.
    pub href: String,
    /// Link `target` attribute (for example `_blank`).
    pub target: Option<String>,
    /// Link `rel` attribute.
    pub rel: Option<String>,
}

/// Generic resource reference (`iframe`, `object`, `embed`, `form`, `img`, `media`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ResourceRef {
    /// Lowercase tag name.
    pub tag: String,
    /// Attribute holding the URL (`src`, `href`, `data`, `action`).
    pub attr: String,
    /// Referenced URL string.
    pub url: String,
    /// Optional `sandbox` attribute value on `<iframe>` elements (`Some("")` when present with no tokens).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<String>,
}

/// Password input observed on the page.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct PasswordField {
    /// Enclosing form `action` URL, if any.
    pub form_action: Option<String>,
    /// `autocomplete` attribute value, if any.
    pub autocomplete: Option<String>,
}

/// Client-side runtime library versions detected via JS globals or DOM markers.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct JsGlobals {
    /// `jQuery.fn.jquery` / `$.fn.jquery`
    pub jquery_version: Option<String>,
    /// `angular.version.full` (`AngularJS` 1.x)
    pub angular_version: Option<String>,
    /// `[ng-version]` attribute (Angular 2+)
    pub ng_version: Option<String>,
    /// Client-side React framework version read from `window.React.version`.
    pub react_version: Option<String>,
    /// Client-side Lodash utility library version read from `window._.VERSION`.
    pub lodash_version: Option<String>,
    /// `bootstrap.Tooltip.VERSION` / `$.fn.tooltip.Constructor.VERSION`
    pub bootstrap_version: Option<String>,
    /// Client-side Vue framework version read from `window.Vue.version`.
    pub vue_version: Option<String>,
}

impl JsGlobals {
    /// Creates an empty runtime JS globals snapshot.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets detected `jQuery` version.
    #[must_use]
    pub fn jquery(mut self, version: impl Into<String>) -> Self {
        self.jquery_version = Some(version.into());
        self
    }

    /// Sets detected `AngularJS` 1.x version.
    #[must_use]
    pub fn angular(mut self, version: impl Into<String>) -> Self {
        self.angular_version = Some(version.into());
        self
    }

    /// Sets detected Angular 2+ `[ng-version]`.
    #[must_use]
    pub fn ng_version(mut self, version: impl Into<String>) -> Self {
        self.ng_version = Some(version.into());
        self
    }

    /// Sets detected `React.version`.
    #[must_use]
    pub fn react(mut self, version: impl Into<String>) -> Self {
        self.react_version = Some(version.into());
        self
    }

    /// Sets detected Lodash `_.VERSION`.
    #[must_use]
    pub fn lodash(mut self, version: impl Into<String>) -> Self {
        self.lodash_version = Some(version.into());
        self
    }

    /// Sets detected Bootstrap version.
    #[must_use]
    pub fn bootstrap(mut self, version: impl Into<String>) -> Self {
        self.bootstrap_version = Some(version.into());
        self
    }

    /// Sets detected `Vue.version`.
    #[must_use]
    pub fn vue(mut self, version: impl Into<String>) -> Self {
        self.vue_version = Some(version.into());
        self
    }
}

/// Options controlling optional DOM passive heuristics.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct DomAuditOptions {
    /// Emit informational inventory findings for DOM sink patterns (`innerHTML`, `eval`).
    pub inventory_dom_sinks: bool,
    /// Check `localStorage` and `sessionStorage` for JWTs and exposed secrets.
    pub audit_storage: bool,
}

impl Default for DomAuditOptions {
    fn default() -> Self {
        Self {
            inventory_dom_sinks: true,
            audit_storage: true,
        }
    }
}

pub(super) fn is_third_party_resource(resource_url: &str, page_host: Option<&str>) -> bool {
    let trimmed = resource_url.trim();
    let normalized = if trimmed.starts_with("//") {
        format!("https:{trimmed}")
    } else {
        trimmed.to_owned()
    };
    let lower = normalized.to_ascii_lowercase();
    if !lower.starts_with("https://") && !lower.starts_with("http://") {
        return false;
    }
    let Some(res_host) = crate::types::url_host(&normalized) else {
        return false;
    };
    match page_host {
        Some(host) => !res_host.eq_ignore_ascii_case(host),
        None => true,
    }
}
