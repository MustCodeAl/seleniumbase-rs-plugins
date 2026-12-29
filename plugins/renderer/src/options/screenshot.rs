//! Screenshot format, encoding, clip region, and capture options for `/screenshot`.

use serde::{Deserialize, Serialize};

use super::{BoolOr, MAX_DEVICE_SCALE_FACTOR, RenderOptions};
use crate::policy::RenderError;

/// Output image format for `/screenshot`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum ScreenshotFormat {
    /// Lossless PNG image (`image/png`).
    #[default]
    Png,
    /// Lossy JPEG image (`image/jpeg`).
    #[serde(alias = "jpg")]
    Jpeg,
    /// WebP image (`image/webp`).
    Webp,
}

impl ScreenshotFormat {
    /// Returns the HTTP `Content-Type` media type for this format.
    #[must_use]
    pub const fn media_type(self) -> &'static str {
        match self {
            Self::Png => "image/png",
            Self::Jpeg => "image/jpeg",
            Self::Webp => "image/webp",
        }
    }

    /// Returns the CDP `Page.captureScreenshot` format identifier.
    #[must_use]
    pub const fn cdp_name(self) -> &'static str {
        match self {
            Self::Png => "png",
            Self::Jpeg => "jpeg",
            Self::Webp => "webp",
        }
    }
}

/// Response body encoding for `/screenshot`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum ScreenshotEncoding {
    /// Raw binary image response with `image/*` content type.
    #[default]
    Binary,
    /// JSON envelope containing the Base64-encoded image string.
    Base64,
}

/// Area captured by `/screenshot`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum CaptureScope {
    /// Capture only the current viewport (or explicit clip region).
    #[default]
    Viewport,
    /// Capture the full scrollable document height.
    #[serde(alias = "full_page", alias = "fullPage")]
    FullPage,
}

fn deserialize_capture_scope<'de, D>(deserializer: D) -> Result<CaptureScope, D::Error>
where
    D: serde::Deserializer<'de>,
{
    match BoolOr::<CaptureScope>::deserialize(deserializer)? {
        BoolOr::Flag(true) => Ok(CaptureScope::FullPage),
        BoolOr::Flag(false) => Ok(CaptureScope::Viewport),
        BoolOr::Named(value) => Ok(value),
    }
}

/// Background transparency handling for `/screenshot`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum BackgroundMode {
    /// Render the default opaque white page background.
    #[default]
    Preserve,
    /// Omit the default background so transparent pages stay transparent.
    Omit,
}

fn deserialize_background_mode<'de, D>(deserializer: D) -> Result<BackgroundMode, D::Error>
where
    D: serde::Deserializer<'de>,
{
    match BoolOr::<BackgroundMode>::deserialize(deserializer)? {
        BoolOr::Flag(true) => Ok(BackgroundMode::Omit),
        BoolOr::Flag(false) => Ok(BackgroundMode::Preserve),
        BoolOr::Named(value) => Ok(value),
    }
}

/// Rectangular clip region for `/screenshot`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ClipRegion {
    /// Horizontal offset in CSS pixels (`>= 0`).
    pub x: f64,
    /// Vertical offset in CSS pixels (`>= 0`).
    pub y: f64,
    /// Width in CSS pixels (`> 0`).
    pub width: f64,
    /// Height in CSS pixels (`> 0`).
    pub height: f64,
    /// Optional scale factor applied to the clip (`0.1..=8.0`).
    pub scale: f64,
}

impl Default for ClipRegion {
    fn default() -> Self {
        Self {
            x: 0.0,
            y: 0.0,
            width: 0.0,
            height: 0.0,
            scale: 1.0,
        }
    }
}

impl ClipRegion {
    /// Validates that clip coordinates and dimensions are finite and positive.
    ///
    /// # Errors
    ///
    /// Returns [`RenderError::InvalidInput`] if coordinates are negative or dimensions are non-positive.
    pub fn validate(&self) -> Result<(), RenderError> {
        if !self.x.is_finite() || self.x < 0.0 || !self.y.is_finite() || self.y < 0.0 {
            return Err(RenderError::InvalidInput(
                "clip.x and clip.y must be finite and >= 0".to_owned(),
            ));
        }
        if !self.width.is_finite()
            || self.width <= 0.0
            || !self.height.is_finite()
            || self.height <= 0.0
        {
            return Err(RenderError::InvalidInput(
                "clip.width and clip.height must be finite and > 0".to_owned(),
            ));
        }
        if !self.scale.is_finite() || !(0.1..=MAX_DEVICE_SCALE_FACTOR).contains(&self.scale) {
            return Err(RenderError::InvalidInput(format!(
                "clip.scale must be finite and in 0.1..={MAX_DEVICE_SCALE_FACTOR}"
            )));
        }
        Ok(())
    }
}

/// Options accepted by `GET/POST /screenshot`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ScreenshotOptions {
    /// Shared navigation, viewport, credential, and timeout options.
    #[serde(flatten)]
    pub render: RenderOptions,
    /// Image encoding format (`png`, `jpeg`, `webp`).
    #[serde(alias = "type")]
    pub format: ScreenshotFormat,
    /// Lossy compression quality (`0..=100`, ignored for PNG).
    pub quality: Option<u8>,
    /// Capture viewport or full page (`true`/`false` or `"full-page"`/`"viewport"`).
    #[serde(
        alias = "fullPage",
        alias = "full_page",
        deserialize_with = "deserialize_capture_scope"
    )]
    pub capture_scope: CaptureScope,
    /// Preserve or omit default white background (`true`/`false` or `"omit"`/`"preserve"`).
    #[serde(
        alias = "omitBackground",
        alias = "omit_background",
        deserialize_with = "deserialize_background_mode"
    )]
    pub background: BackgroundMode,
    /// Binary or Base64 JSON response format.
    pub encoding: ScreenshotEncoding,
    /// Optional clip rectangle.
    pub clip: Option<ClipRegion>,
}

impl ScreenshotOptions {
    /// Validates render options, quality bounds, and optional clip region.
    ///
    /// # Errors
    ///
    /// Returns [`RenderError::InvalidInput`] if any field is invalid.
    pub fn validate(&self) -> Result<(), RenderError> {
        self.render.validate()?;
        if let Some(quality) = self.quality
            && quality > 100
        {
            return Err(RenderError::InvalidInput(
                "quality must be between 0 and 100".to_owned(),
            ));
        }
        if let Some(clip) = &self.clip {
            clip.validate()?;
        }
        Ok(())
    }
}
