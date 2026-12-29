//! PDF layout, margin CSS length parsing, and print options for `/pdf`.

use serde::{Deserialize, Serialize};

use super::{BoolOr, RenderOptions};
use crate::policy::{RenderError, sanitize_filename};

const MIN_PDF_SCALE: f64 = 0.1;
const MAX_PDF_SCALE: f64 = 2.0;
const DEFAULT_PDF_WIDTH_INCHES: f64 = 8.5;
const DEFAULT_PDF_HEIGHT_INCHES: f64 = 11.0;
const MM_PER_INCH: f64 = 25.4;
const CM_PER_INCH: f64 = 2.54;
const PX_PER_INCH: f64 = 96.0;
const PT_PER_INCH: f64 = 72.0;

/// Page orientation for `/pdf`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum PdfOrientation {
    /// Vertical portrait pages.
    #[default]
    Portrait,
    /// Horizontal landscape pages.
    Landscape,
}

fn deserialize_pdf_orientation<'de, D>(deserializer: D) -> Result<PdfOrientation, D::Error>
where
    D: serde::Deserializer<'de>,
{
    match BoolOr::<PdfOrientation>::deserialize(deserializer)? {
        BoolOr::Flag(true) => Ok(PdfOrientation::Landscape),
        BoolOr::Flag(false) => Ok(PdfOrientation::Portrait),
        BoolOr::Named(value) => Ok(value),
    }
}

/// Whether CSS background colors and images are included in `/pdf`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum BackgroundGraphics {
    /// Omit background colors and images.
    #[default]
    Omit,
    /// Print background colors and images.
    Print,
}

fn deserialize_background_graphics<'de, D>(deserializer: D) -> Result<BackgroundGraphics, D::Error>
where
    D: serde::Deserializer<'de>,
{
    match BoolOr::<BackgroundGraphics>::deserialize(deserializer)? {
        BoolOr::Flag(true) => Ok(BackgroundGraphics::Print),
        BoolOr::Flag(false) => Ok(BackgroundGraphics::Omit),
        BoolOr::Named(value) => Ok(value),
    }
}

/// Whether header and footer templates are printed on `/pdf`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum HeaderFooterMode {
    /// Hide print header and footer templates.
    #[default]
    Hidden,
    /// Render print header and footer templates.
    Display,
}

fn deserialize_header_footer_mode<'de, D>(deserializer: D) -> Result<HeaderFooterMode, D::Error>
where
    D: serde::Deserializer<'de>,
{
    match BoolOr::<HeaderFooterMode>::deserialize(deserializer)? {
        BoolOr::Flag(true) => Ok(HeaderFooterMode::Display),
        BoolOr::Flag(false) => Ok(HeaderFooterMode::Hidden),
        BoolOr::Named(value) => Ok(value),
    }
}

/// Whether CSS `@page` size declarations override explicit paper dimensions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum PageSizeMode {
    /// Use `paper_width` and `paper_height`.
    #[default]
    PaperDimensions,
    /// Honor CSS `@page` dimensions.
    PreferCss,
}

fn deserialize_page_size_mode<'de, D>(deserializer: D) -> Result<PageSizeMode, D::Error>
where
    D: serde::Deserializer<'de>,
{
    match BoolOr::<PageSizeMode>::deserialize(deserializer)? {
        BoolOr::Flag(true) => Ok(PageSizeMode::PreferCss),
        BoolOr::Flag(false) => Ok(PageSizeMode::PaperDimensions),
        BoolOr::Named(value) => Ok(value),
    }
}

/// CSS margin lengths for `/pdf` (e.g. `"10mm"`, `"0.5in"`, `"20px"`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PdfMargin {
    /// Top page margin.
    pub top: Option<String>,
    /// Right page margin.
    pub right: Option<String>,
    /// Bottom page margin.
    pub bottom: Option<String>,
    /// Left page margin.
    pub left: Option<String>,
}

/// Parses a CSS print length (`10mm`, `1.5cm`, `0.5in`, `48px`, `36pt`, or bare inches) into inches.
///
/// # Errors
///
/// Returns [`RenderError::InvalidInput`] if the value is malformed, negative, or non-finite.
pub fn parse_css_length_inches(raw: &str) -> Result<f64, RenderError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(RenderError::InvalidInput(
            "CSS length must not be empty".to_owned(),
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    let (num_part, divisor) = if let Some(v) = lower.strip_suffix("mm") {
        (v, MM_PER_INCH)
    } else if let Some(v) = lower.strip_suffix("cm") {
        (v, CM_PER_INCH)
    } else if let Some(v) = lower.strip_suffix("in") {
        (v, 1.0)
    } else if let Some(v) = lower.strip_suffix("px") {
        (v, PX_PER_INCH)
    } else if let Some(v) = lower.strip_suffix("pt") {
        (v, PT_PER_INCH)
    } else {
        (lower.as_str(), 1.0)
    };
    let parsed: f64 = num_part
        .trim()
        .parse()
        .map_err(|_| RenderError::InvalidInput(format!("invalid CSS length `{raw}`")))?;
    if !parsed.is_finite() || parsed < 0.0 {
        return Err(RenderError::InvalidInput(format!(
            "CSS length `{raw}` must be finite and non-negative"
        )));
    }
    Ok(parsed / divisor)
}

/// Options accepted by `GET/POST /pdf`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PdfOptions {
    /// Shared navigation, viewport, credential, and timeout options.
    #[serde(flatten)]
    pub render: RenderOptions,
    /// Portrait or landscape page orientation (`true`/`false` or `"landscape"`/`"portrait"`).
    #[serde(alias = "landscape", deserialize_with = "deserialize_pdf_orientation")]
    pub orientation: PdfOrientation,
    /// Include CSS backgrounds (`true`/`false` or `"print"`/`"omit"`).
    #[serde(
        alias = "printBackground",
        alias = "print_background",
        deserialize_with = "deserialize_background_graphics"
    )]
    pub background_graphics: BackgroundGraphics,
    /// Show header/footer templates (`true`/`false` or `"display"`/`"hidden"`).
    #[serde(
        alias = "displayHeaderFooter",
        alias = "display_header_footer",
        deserialize_with = "deserialize_header_footer_mode"
    )]
    pub header_footer: HeaderFooterMode,
    /// Optional HTML template for the print header.
    #[serde(alias = "headerTemplate")]
    pub header_template: Option<String>,
    /// Optional HTML template for the print footer.
    #[serde(alias = "footerTemplate")]
    pub footer_template: Option<String>,
    /// Page scale factor (`0.1..=2.0`).
    pub scale: f64,
    /// Paper width in inches (defaults to US Letter `8.5`).
    #[serde(alias = "paperWidth")]
    pub paper_width: f64,
    /// Paper height in inches (defaults to US Letter `11.0`).
    #[serde(alias = "paperHeight")]
    pub paper_height: f64,
    /// Optional page ranges expression (e.g. `"1-3, 5"`).
    #[serde(alias = "pageRanges")]
    pub page_ranges: Option<String>,
    /// Honor CSS `@page` size (`true`/`false` or `"prefer-css"`/`"paper-dimensions"`).
    #[serde(
        alias = "preferCSSPageSize",
        alias = "preferCssPageSize",
        alias = "prefer_css_page_size",
        deserialize_with = "deserialize_page_size_mode"
    )]
    pub page_size_mode: PageSizeMode,
    /// Optional page margins.
    pub margin: PdfMargin,
    /// Optional filename for the `Content-Disposition` attachment header (sanitized automatically).
    pub filename: Option<String>,
}

impl Default for PdfOptions {
    fn default() -> Self {
        Self {
            render: RenderOptions::default(),
            orientation: PdfOrientation::Portrait,
            background_graphics: BackgroundGraphics::Omit,
            header_footer: HeaderFooterMode::Hidden,
            header_template: None,
            footer_template: None,
            scale: 1.0,
            paper_width: DEFAULT_PDF_WIDTH_INCHES,
            paper_height: DEFAULT_PDF_HEIGHT_INCHES,
            page_ranges: None,
            page_size_mode: PageSizeMode::PaperDimensions,
            margin: PdfMargin::default(),
            filename: None,
        }
    }
}

impl PdfOptions {
    /// Returns the sanitized `Content-Disposition` PDF filename.
    #[must_use]
    pub fn safe_filename(&self) -> String {
        sanitize_filename(self.filename.as_deref().unwrap_or_default())
    }

    /// Validates render options, paper dimensions, scale, and margin units.
    ///
    /// # Errors
    ///
    /// Returns [`RenderError::InvalidInput`] when any option is out of bounds or malformed.
    pub fn validate(&self) -> Result<(), RenderError> {
        self.render.validate()?;
        if !self.scale.is_finite() || !(MIN_PDF_SCALE..=MAX_PDF_SCALE).contains(&self.scale) {
            return Err(RenderError::InvalidInput(format!(
                "scale must be finite and in {MIN_PDF_SCALE}..={MAX_PDF_SCALE}"
            )));
        }
        if !self.paper_width.is_finite()
            || self.paper_width <= 0.0
            || !self.paper_height.is_finite()
            || self.paper_height <= 0.0
        {
            return Err(RenderError::InvalidInput(
                "paper_width and paper_height must be finite and > 0".to_owned(),
            ));
        }
        for value in [
            self.margin.top.as_deref(),
            self.margin.right.as_deref(),
            self.margin.bottom.as_deref(),
            self.margin.left.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            parse_css_length_inches(value)?;
        }
        Ok(())
    }
}
