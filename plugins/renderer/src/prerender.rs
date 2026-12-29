//! Prerender.io request, output, query parser, and CDP execution helpers layered over
//! [`RenderBackend`](crate::backend::RenderBackend) and page-level HTML rendering.

use serde::{Deserialize, Serialize};
use url::form_urlencoded;

use crate::cache::{CacheMode, CachedPage};
use crate::meta::{
    PrerenderHeader, ScriptStripping, parse_meta_directives, strip_executable_scripts,
};
use crate::options::{RenderHtmlResult, RenderOptions, parse_bool_flag};
use crate::policy::RenderError;

const DEFAULT_HTTP_STATUS: u16 = 200;

/// Request options for a Prerender.io-style cached HTML snapshot.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PrerenderRequest {
    /// Target `http` or `https` URL to prerender.
    pub url: String,
    /// Optional render timeout in milliseconds.
    #[serde(alias = "timeout")]
    pub timeout_ms: Option<u64>,
    /// Optional CSS selector to await before capturing HTML.
    #[serde(alias = "waitForSelector")]
    pub wait_for_selector: Option<String>,
    /// Optional `User-Agent` override sent to the target page.
    #[serde(alias = "userAgent")]
    pub user_agent: Option<String>,
    /// Optional URL patterns blocked during prerendering.
    #[serde(alias = "blockResources")]
    pub block_resources: Vec<String>,
    /// Whether executable `<script>` elements are stripped from output HTML.
    #[serde(alias = "scriptStripping")]
    pub script_stripping: ScriptStripping,
    /// Cache interaction policy (`enabled` or `bypass`).
    #[serde(alias = "cacheMode")]
    pub cache_mode: CacheMode,
}

impl PrerenderRequest {
    /// Creates a [`PrerenderRequest`] targeting `url` with default options.
    #[must_use]
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            ..Self::default()
        }
    }

    /// Sets the executable `<script>` stripping mode.
    #[must_use]
    pub const fn with_script_stripping(mut self, mode: ScriptStripping) -> Self {
        self.script_stripping = mode;
        self
    }

    /// Sets the cache lookup mode (`Enabled` or `Bypass`).
    #[must_use]
    pub const fn with_cache_mode(mut self, mode: CacheMode) -> Self {
        self.cache_mode = mode;
        self
    }

    /// Validates non-SSRF request parameters.
    ///
    /// # Errors
    ///
    /// Returns [`RenderError::InvalidInput`] if `url` is empty, `timeout_ms` is `0`,
    /// or `user_agent` contains control characters.
    pub fn validate(&self) -> Result<(), RenderError> {
        if self.url.trim().is_empty() {
            return Err(RenderError::InvalidInput("url is required".to_owned()));
        }
        if self.timeout_ms == Some(0) {
            return Err(RenderError::InvalidInput(
                "timeout_ms must be greater than 0".to_owned(),
            ));
        }
        if let Some(ua) = &self.user_agent
            && ua.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
        {
            return Err(RenderError::InvalidInput(
                "user_agent must not contain control characters".to_owned(),
            ));
        }
        Ok(())
    }

    /// Converts this prerender request into [`RenderOptions`] for [`RenderBackend::render_html`](crate::backend::RenderBackend::render_html).
    #[must_use]
    pub fn to_render_options(&self) -> RenderOptions {
        RenderOptions {
            url: self.url.clone(),
            timeout_ms: self.timeout_ms,
            wait_for_selector: self.wait_for_selector.clone(),
            user_agent: self.user_agent.clone(),
            block_resources: self.block_resources.clone(),
            ..RenderOptions::default()
        }
    }

    /// Parses URL query parameters for `GET /prerender?url=...`.
    ///
    /// # Errors
    ///
    /// Returns [`RenderError::InvalidInput`] on unknown keys, malformed integers/booleans,
    /// or missing/invalid request fields.
    pub fn from_query_str(raw_query: &str) -> Result<Self, RenderError> {
        let mut request = Self::default();
        for (key, value) in form_urlencoded::parse(raw_query.as_bytes()) {
            match key.as_ref() {
                "url" => request.url = value.into_owned(),
                "timeout" | "timeout_ms" => {
                    let parsed = value.trim().parse::<u64>().map_err(|_| {
                        RenderError::InvalidInput(format!(
                            "query parameter `{key}` must be an unsigned integer, got `{value}`"
                        ))
                    })?;
                    request.timeout_ms = Some(parsed);
                }
                "wait_for_selector" | "waitForSelector" => {
                    request.wait_for_selector = Some(value.into_owned());
                }
                "user_agent" | "userAgent" => {
                    request.user_agent = Some(value.into_owned());
                }
                "block_resources" | "blockResources" => {
                    for item in value.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                        request.block_resources.push(item.to_owned());
                    }
                }
                "strip_scripts" | "stripScripts" | "script_stripping" => {
                    request.script_stripping = match value.trim().to_ascii_lowercase().as_str() {
                        "strip" => ScriptStripping::Strip,
                        "preserve" => ScriptStripping::Preserve,
                        _ if parse_bool_flag(&key, &value)? => ScriptStripping::Strip,
                        _ => ScriptStripping::Preserve,
                    };
                }
                "recache" | "cache_mode" => {
                    request.cache_mode = match value.trim().to_ascii_lowercase().as_str() {
                        "bypass" => CacheMode::Bypass,
                        "enabled" => CacheMode::Enabled,
                        _ if parse_bool_flag(&key, &value)? => CacheMode::Bypass,
                        _ => CacheMode::Enabled,
                    };
                }
                _ => {
                    return Err(RenderError::InvalidInput(format!(
                        "unknown query parameter `{key}`"
                    )));
                }
            }
        }
        request.validate()?;
        Ok(request)
    }
}

/// Rendered HTML and extracted `<meta>` directives produced by prerendering.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrerenderOutput {
    /// Serialized document HTML (optionally stripped of executable `<script>` tags).
    pub html: String,
    /// Final page URL after redirects.
    pub final_url: String,
    /// Effective HTTP status code (from `<meta name="prerender-status-code">` or `200`).
    pub status_code: u16,
    /// Validated response headers extracted from `<meta name="prerender-header">`.
    pub headers: Vec<PrerenderHeader>,
    /// Render duration in milliseconds.
    pub elapsed_ms: u64,
}

impl PrerenderOutput {
    /// Converts this render output into a [`CachedPage`] entry by cloning its fields.
    #[must_use]
    pub fn to_cached(&self) -> CachedPage {
        CachedPage {
            html: self.html.clone(),
            final_url: self.final_url.clone(),
            status_code: self.status_code,
            headers: self.headers.clone(),
            elapsed_ms: self.elapsed_ms,
        }
    }

    /// Consumes this render output into a [`CachedPage`] entry without cloning the HTML body.
    #[must_use]
    pub fn into_cached(self) -> CachedPage {
        CachedPage {
            html: self.html,
            final_url: self.final_url,
            status_code: self.status_code,
            headers: self.headers,
            elapsed_ms: self.elapsed_ms,
        }
    }
}

/// Extracts `<meta name="prerender-*">` directives and optionally strips executable `<script>`
/// tags from a [`RenderHtmlResult`].
#[must_use]
pub fn finalize_prerender(
    rendered: RenderHtmlResult,
    script_stripping: ScriptStripping,
) -> PrerenderOutput {
    let directives = parse_meta_directives(&rendered.html);
    let html = match script_stripping {
        ScriptStripping::Preserve => rendered.html,
        ScriptStripping::Strip => strip_executable_scripts(&rendered.html),
    };
    PrerenderOutput {
        html,
        final_url: rendered.final_url,
        status_code: directives.status_code.unwrap_or(DEFAULT_HTTP_STATUS),
        headers: directives.headers,
        elapsed_ms: rendered.elapsed_ms,
    }
}
