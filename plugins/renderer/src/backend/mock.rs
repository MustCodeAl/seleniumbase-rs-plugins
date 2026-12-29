//! Deterministic in-memory [`MockRenderBackend`] for offline unit and router tests.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::Duration;

use seleniumbase_rs_plugin::{async_trait, lock_unpoisoned};

use super::{RenderBackend, RenderHtmlResult, RenderPdfResult, RenderScreenshotResult};
use crate::options::{PdfOptions, RenderOptions, ScreenshotOptions};
use crate::policy::{RenderError, sanitize_filename};

/// Recorded invocation captured by [`MockRenderBackend`].
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum RecordedRenderCall {
    /// HTML render request.
    Html(RenderOptions),
    /// Screenshot capture request.
    Screenshot(ScreenshotOptions),
    /// PDF print request.
    Pdf(PdfOptions),
}

/// Simulated failure injected into [`MockRenderBackend`] for deterministic error-path tests.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum MockFailure {
    /// Simulates a `502 Bad Gateway` browser/backend failure.
    Backend(String),
    /// Simulates a `504 Gateway Timeout` render timeout.
    Timeout(Duration),
}

/// Deterministic in-memory [`RenderBackend`] for offline unit and router tests.
#[derive(Debug)]
pub struct MockRenderBackend {
    html: String,
    url_html: BTreeMap<String, String>,
    screenshot_bytes: Vec<u8>,
    pdf_bytes: Vec<u8>,
    failure: Option<MockFailure>,
    calls: Mutex<Vec<RecordedRenderCall>>,
}

impl Default for MockRenderBackend {
    fn default() -> Self {
        Self {
            html: "<!doctype html><html><body><h1>Rendered</h1></body></html>".to_owned(),
            url_html: BTreeMap::new(),
            screenshot_bytes: vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a],
            pdf_bytes: b"%PDF-1.7\n%%EOF\n".to_vec(),
            failure: None,
            calls: Mutex::new(Vec::new()),
        }
    }
}

impl MockRenderBackend {
    /// Creates a [`MockRenderBackend`] with default sample HTML, PNG, and PDF payloads.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the canned HTML document returned by [`RenderBackend::render_html`].
    #[must_use]
    pub fn with_html(mut self, html: impl Into<String>) -> Self {
        self.html = html.into();
        self
    }

    /// Registers a canned HTML document for an exact URL match.
    #[must_use]
    pub fn with_url_html(mut self, url: impl Into<String>, html: impl Into<String>) -> Self {
        self.url_html.insert(url.into(), html.into());
        self
    }

    /// Sets the canned image bytes returned by [`RenderBackend::render_screenshot`].
    #[must_use]
    pub fn with_screenshot_bytes(mut self, bytes: impl Into<Vec<u8>>) -> Self {
        self.screenshot_bytes = bytes.into();
        self
    }

    /// Sets the canned PDF bytes returned by [`RenderBackend::render_pdf`].
    #[must_use]
    pub fn with_pdf_bytes(mut self, bytes: impl Into<Vec<u8>>) -> Self {
        self.pdf_bytes = bytes.into();
        self
    }

    /// Configures a deterministic failure returned on subsequent render calls.
    #[must_use]
    pub fn with_failure(mut self, failure: MockFailure) -> Self {
        self.failure = Some(failure);
        self
    }

    /// Returns all calls recorded so far in invocation order.
    #[must_use]
    pub fn calls(&self) -> Vec<RecordedRenderCall> {
        lock_unpoisoned(&self.calls).clone()
    }

    fn check_failure(&self) -> Result<(), RenderError> {
        match &self.failure {
            None => Ok(()),
            Some(MockFailure::Backend(msg)) => Err(RenderError::Backend(msg.to_owned())),
            Some(MockFailure::Timeout(limit)) => Err(RenderError::Timeout(*limit)),
        }
    }
}

#[async_trait]
impl RenderBackend for MockRenderBackend {
    async fn render_html(&self, options: &RenderOptions) -> Result<RenderHtmlResult, RenderError> {
        options.validate()?;
        lock_unpoisoned(&self.calls).push(RecordedRenderCall::Html(options.clone()));
        self.check_failure()?;
        let html = self
            .url_html
            .get(&options.url)
            .unwrap_or(&self.html)
            .to_owned();
        Ok(RenderHtmlResult {
            html,
            final_url: options.url.clone(),
            elapsed_ms: 1,
        })
    }

    async fn render_screenshot(
        &self,
        options: &ScreenshotOptions,
    ) -> Result<RenderScreenshotResult, RenderError> {
        options.validate()?;
        lock_unpoisoned(&self.calls).push(RecordedRenderCall::Screenshot(options.clone()));
        self.check_failure()?;
        Ok(RenderScreenshotResult {
            bytes: self.screenshot_bytes.clone(),
            base64_data: None,
            format: options.format,
            elapsed_ms: 1,
        })
    }

    async fn render_pdf(&self, options: &PdfOptions) -> Result<RenderPdfResult, RenderError> {
        options.validate()?;
        lock_unpoisoned(&self.calls).push(RecordedRenderCall::Pdf(options.clone()));
        self.check_failure()?;
        Ok(RenderPdfResult {
            bytes: self.pdf_bytes.clone(),
            filename: sanitize_filename(options.filename.as_deref().unwrap_or_default()),
            elapsed_ms: 1,
        })
    }
}
