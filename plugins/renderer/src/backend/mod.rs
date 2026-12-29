//! Async [`RenderBackend`] trait, CDP [`PageRenderBackend`] adapter, and deterministic [`MockRenderBackend`].

mod mock;
mod page;

use seleniumbase_rs_plugin::async_trait;

pub use crate::options::RenderHtmlResult;
use crate::options::{PdfOptions, RenderOptions, ScreenshotFormat, ScreenshotOptions};
use crate::policy::RenderError;
use crate::prerender::{PrerenderOutput, PrerenderRequest, finalize_prerender};

pub use mock::{MockFailure, MockRenderBackend, RecordedRenderCall};
pub use page::PageRenderBackend;

pub(crate) use page::{
    prerender_on_page, render_html_on_page, render_pdf_on_page, render_screenshot_on_page,
};

/// Captured image bytes returned by [`RenderBackend::render_screenshot`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenderScreenshotResult {
    /// Raw encoded PNG, JPEG, or WebP bytes (empty when `base64_data` holds the raw payload
    /// directly for base64 screenshot captures).
    pub bytes: Vec<u8>,
    /// Pre-encoded standard base64 payload returned directly by CDP when base64 encoding was
    /// requested, avoiding a decode-then-reencode round-trip.
    pub base64_data: Option<String>,
    /// Image encoding format.
    pub format: ScreenshotFormat,
    /// Capture duration in milliseconds.
    pub elapsed_ms: u64,
}

impl RenderScreenshotResult {
    /// Returns the decoded image payload size in bytes.
    #[must_use]
    pub fn decoded_len(&self) -> usize {
        if !self.bytes.is_empty() {
            return self.bytes.len();
        }
        let Some(encoded) = self.base64_data.as_deref() else {
            return 0;
        };
        let trimmed = encoded.trim();
        if trimmed.is_empty() {
            return 0;
        }
        let padding = trimmed
            .as_bytes()
            .iter()
            .rev()
            .take(2)
            .filter(|&&b| b == b'=')
            .count();
        let groups = (trimmed.len() / 4).saturating_mul(3);
        match trimmed.len() % 4 {
            0 => groups.saturating_sub(padding),
            2 => groups.saturating_add(1),
            3 => groups.saturating_add(2),
            _ => groups,
        }
    }
}

/// Rendered PDF bytes returned by [`RenderBackend::render_pdf`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenderPdfResult {
    /// Raw PDF document bytes.
    pub bytes: Vec<u8>,
    /// Sanitized attachment filename suitable for `Content-Disposition`.
    pub filename: String,
    /// Render duration in milliseconds.
    pub elapsed_ms: u64,
}

/// Pluggable rendering backend consumed by the Axum HTTP server and tests.
#[async_trait]
pub trait RenderBackend: Send + Sync {
    /// Renders `options.url` and returns its serialized DOM HTML.
    ///
    /// # Errors
    ///
    /// Returns [`RenderError`] on validation, policy, timeout, or browser failure.
    async fn render_html(&self, options: &RenderOptions) -> Result<RenderHtmlResult, RenderError>;

    /// Renders `options.render.url` and captures a screenshot image.
    ///
    /// # Errors
    ///
    /// Returns [`RenderError`] on validation, policy, timeout, or browser failure.
    async fn render_screenshot(
        &self,
        options: &ScreenshotOptions,
    ) -> Result<RenderScreenshotResult, RenderError>;

    /// Renders `options.render.url` and prints it to PDF bytes.
    ///
    /// # Errors
    ///
    /// Returns [`RenderError`] on validation, policy, timeout, or browser failure.
    async fn render_pdf(&self, options: &PdfOptions) -> Result<RenderPdfResult, RenderError>;

    /// Renders `request.url`, extracts `<meta name="prerender-*">` directives, and
    /// optionally strips executable `<script>` elements.
    ///
    /// # Errors
    ///
    /// Returns [`RenderError`] on validation, policy, timeout, or browser failure.
    async fn prerender(&self, request: &PrerenderRequest) -> Result<PrerenderOutput, RenderError> {
        request.validate()?;
        let rendered = self.render_html(&request.to_render_options()).await?;
        Ok(finalize_prerender(rendered, request.script_stripping))
    }
}
