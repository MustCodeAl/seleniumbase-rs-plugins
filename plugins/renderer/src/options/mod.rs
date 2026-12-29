//! Typed rendering, screenshot, and PDF request options shared by HTTP POST JSON and GET query parsers.

mod pdf;
mod query;
mod screenshot;

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::policy::{RenderError, validate_header_pair};

pub use pdf::{
    BackgroundGraphics, HeaderFooterMode, PageSizeMode, PdfMargin, PdfOptions, PdfOrientation,
    parse_css_length_inches,
};
pub(crate) use query::parse_bool_flag;
pub use screenshot::{
    BackgroundMode, CaptureScope, ClipRegion, ScreenshotEncoding, ScreenshotFormat,
    ScreenshotOptions,
};

/// Maximum delay allowed before capturing a rendered document (30 seconds).
pub const MAX_DELAY_MS: u64 = 30_000;
const MAX_VIEWPORT_DIMENSION: u32 = 16_384;
const MIN_DEVICE_SCALE_FACTOR: f64 = 0.25;
pub(super) const MAX_DEVICE_SCALE_FACTOR: f64 = 8.0;
const DEFAULT_VIEWPORT_WIDTH: u32 = 1280;
const DEFAULT_VIEWPORT_HEIGHT: u32 = 720;

#[derive(Deserialize)]
#[serde(untagged)]
pub(super) enum BoolOr<T> {
    Flag(bool),
    Named(T),
}

/// Lifecycle milestone to wait for before capturing page output.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum WaitUntil {
    /// Wait until the browser `load` event fires.
    Load,
    /// Wait until `DOMContentLoaded` fires.
    #[serde(alias = "domcontentloaded", alias = "dom_content_loaded")]
    DomContentLoaded,
    /// Wait until network activity settles.
    #[default]
    #[serde(alias = "networkidle0", alias = "networkidle2", alias = "network_idle")]
    NetworkIdle,
}

/// CSS media type emulated during rendering.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum EmulateMedia {
    /// Standard screen media rules.
    #[default]
    Screen,
    /// Print stylesheet rules (`@media print`).
    Print,
}

/// Mobile device emulation toggle for [`Viewport`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum DeviceProfile {
    /// Desktop viewport metrics.
    #[default]
    Desktop,
    /// Mobile viewport metrics (`mobile = true` in CDP).
    Mobile,
}

fn deserialize_device_profile<'de, D>(deserializer: D) -> Result<DeviceProfile, D::Error>
where
    D: serde::Deserializer<'de>,
{
    match BoolOr::<DeviceProfile>::deserialize(deserializer)? {
        BoolOr::Flag(true) => Ok(DeviceProfile::Mobile),
        BoolOr::Flag(false) => Ok(DeviceProfile::Desktop),
        BoolOr::Named(value) => Ok(value),
    }
}

/// Browser viewport dimensions and scaling override.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Viewport {
    /// Viewport width in CSS pixels (`1..=16384`).
    pub width: u32,
    /// Viewport height in CSS pixels (`1..=16384`).
    pub height: u32,
    /// Device pixel ratio (`0.25..=8.0`).
    #[serde(alias = "deviceScaleFactor")]
    pub device_scale_factor: f64,
    /// Whether to emulate a mobile viewport (`true`/`false` or `"mobile"`/`"desktop"`).
    #[serde(
        alias = "isMobile",
        alias = "mobile",
        deserialize_with = "deserialize_device_profile"
    )]
    pub device_profile: DeviceProfile,
}

impl Default for Viewport {
    fn default() -> Self {
        Self {
            width: DEFAULT_VIEWPORT_WIDTH,
            height: DEFAULT_VIEWPORT_HEIGHT,
            device_scale_factor: 1.0,
            device_profile: DeviceProfile::Desktop,
        }
    }
}

impl Viewport {
    /// Validates dimensions and device scale factor.
    ///
    /// # Errors
    ///
    /// Returns [`RenderError::InvalidInput`] when any dimension or scale factor is out of range.
    pub fn validate(&self) -> Result<(), RenderError> {
        if !(1..=MAX_VIEWPORT_DIMENSION).contains(&self.width) {
            return Err(RenderError::InvalidInput(format!(
                "viewport.width must be between 1 and {MAX_VIEWPORT_DIMENSION}"
            )));
        }
        if !(1..=MAX_VIEWPORT_DIMENSION).contains(&self.height) {
            return Err(RenderError::InvalidInput(format!(
                "viewport.height must be between 1 and {MAX_VIEWPORT_DIMENSION}"
            )));
        }
        if !self.device_scale_factor.is_finite()
            || !(MIN_DEVICE_SCALE_FACTOR..=MAX_DEVICE_SCALE_FACTOR)
                .contains(&self.device_scale_factor)
        {
            return Err(RenderError::InvalidInput(format!(
                "viewport.device_scale_factor must be finite and in {MIN_DEVICE_SCALE_FACTOR}..={MAX_DEVICE_SCALE_FACTOR}"
            )));
        }
        Ok(())
    }
}

/// HTTP Basic authentication credentials sent to the target origin.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Credentials {
    /// HTTP Basic auth username.
    pub username: String,
    /// HTTP Basic auth password (redacted in `Debug` output).
    pub password: String,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

/// Shared rendering options accepted by `/html`, `/screenshot`, and `/pdf`.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RenderOptions {
    /// Target `http` or `https` URL to render.
    pub url: String,
    /// Optional render timeout in milliseconds.
    #[serde(alias = "timeout")]
    pub timeout_ms: Option<u64>,
    /// Lifecycle milestone to await after navigation.
    #[serde(alias = "waitUntil")]
    pub wait_until: WaitUntil,
    /// Optional CSS selector to wait for before capturing output.
    #[serde(alias = "waitForSelector")]
    pub wait_for_selector: Option<String>,
    /// Optional post-load settle delay in milliseconds (capped at [`MAX_DELAY_MS`]).
    #[serde(alias = "delayMs")]
    pub delay_ms: Option<u64>,
    /// Optional viewport override.
    pub viewport: Option<Viewport>,
    /// Optional HTTP Basic authentication credentials.
    pub credentials: Option<Credentials>,
    /// Additional HTTP request headers injected before navigation.
    #[serde(alias = "extraHeaders")]
    pub extra_headers: BTreeMap<String, String>,
    /// Optional CSS media emulation (`screen` or `print`).
    #[serde(alias = "emulateMedia")]
    pub emulate_media: Option<EmulateMedia>,
    /// Optional `User-Agent` override.
    #[serde(alias = "userAgent")]
    pub user_agent: Option<String>,
    /// Optional URL patterns to block while rendering.
    #[serde(alias = "blockResources")]
    pub block_resources: Vec<String>,
}

impl fmt::Debug for RenderOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RenderOptions")
            .field("url", &self.url)
            .field("timeout_ms", &self.timeout_ms)
            .field("wait_until", &self.wait_until)
            .field("wait_for_selector", &self.wait_for_selector)
            .field("delay_ms", &self.delay_ms)
            .field("viewport", &self.viewport)
            .field(
                "credentials",
                &self.credentials.as_ref().map(|_| "[REDACTED]"),
            )
            .field("extra_headers", &self.extra_headers)
            .field("emulate_media", &self.emulate_media)
            .field("user_agent", &self.user_agent)
            .field("block_resources", &self.block_resources)
            .finish()
    }
}

impl RenderOptions {
    /// Creates [`RenderOptions`] for `url` with default rendering settings.
    #[must_use]
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            ..Self::default()
        }
    }

    /// Validates all nested options independent of SSRF policy.
    ///
    /// # Errors
    ///
    /// Returns [`RenderError::InvalidInput`] if any option is malformed or out of bounds.
    pub fn validate(&self) -> Result<(), RenderError> {
        if self.url.trim().is_empty() {
            return Err(RenderError::InvalidInput("url is required".to_owned()));
        }
        if self.timeout_ms == Some(0) {
            return Err(RenderError::InvalidInput(
                "timeout_ms must be greater than 0".to_owned(),
            ));
        }
        if let Some(delay) = self.delay_ms
            && delay > MAX_DELAY_MS
        {
            return Err(RenderError::InvalidInput(format!(
                "delay_ms must not exceed {MAX_DELAY_MS}"
            )));
        }
        if let Some(viewport) = &self.viewport {
            viewport.validate()?;
        }
        for (name, value) in &self.extra_headers {
            validate_header_pair(name, value)?;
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
}

/// Captured DOM snapshot returned by [`crate::backend::RenderBackend::render_html`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenderHtmlResult {
    /// Serialized document HTML (`document.documentElement.outerHTML`).
    pub html: String,
    /// Final page URL after redirects.
    pub final_url: String,
    /// Wall-clock render duration in milliseconds.
    pub elapsed_ms: u64,
}
