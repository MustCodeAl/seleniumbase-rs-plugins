//! CDP [`PageRenderBackend`] implementation over [`PageHandle`].

use std::collections::BTreeMap;
use std::fmt;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use seleniumbase_rs_plugin::{PageHandle, PluginError, async_trait, try_join_all};
use serde_json::{Map, Value, json};

use super::{RenderBackend, RenderHtmlResult, RenderPdfResult, RenderScreenshotResult};
use crate::options::{
    BackgroundGraphics, BackgroundMode, CaptureScope, DeviceProfile, EmulateMedia,
    HeaderFooterMode, PageSizeMode, PdfOptions, PdfOrientation, RenderOptions, ScreenshotEncoding,
    ScreenshotFormat, ScreenshotOptions, parse_css_length_inches,
};
use crate::policy::{RenderError, RenderPolicy};
use crate::prerender::{PrerenderOutput, PrerenderRequest, finalize_prerender};

const WAIT_SELECTOR_TIMEOUT_MS: u64 = 10_000;

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn map_page_err(context: &str, error: PluginError) -> RenderError {
    match error {
        PluginError::Timeout(limit) => RenderError::Timeout(limit),
        other => RenderError::backend_source(context, other),
    }
}

fn decode_cdp_base64(reply: &Value, operation: &str) -> Result<Vec<u8>, RenderError> {
    let encoded = reply.get("data").and_then(Value::as_str).ok_or_else(|| {
        RenderError::Backend(format!("{operation}: missing `data` field in CDP reply"))
    })?;
    BASE64_STANDARD.decode(encoded).map_err(|error| {
        RenderError::backend_source(format!("{operation}: invalid base64 payload"), error)
    })
}

fn take_cdp_base64(reply: &mut Value, operation: &str) -> Result<String, RenderError> {
    match reply.get_mut("data").map(Value::take) {
        Some(Value::String(encoded)) => Ok(encoded),
        _ => Err(RenderError::Backend(format!(
            "{operation}: missing `data` field in CDP reply"
        ))),
    }
}

type SetupFuture<'a> = Pin<Box<dyn Future<Output = Result<(), RenderError>> + Send + 'a>>;

async fn run_pre_nav_setup(
    page: &dyn PageHandle,
    options: &RenderOptions,
) -> Result<(), RenderError> {
    let mut setup_calls: Vec<SetupFuture<'_>> = Vec::with_capacity(5);

    if let Some(viewport) = &options.viewport {
        let params = json!({
            "width": viewport.width,
            "height": viewport.height,
            "deviceScaleFactor": viewport.device_scale_factor,
            "mobile": viewport.device_profile == DeviceProfile::Mobile,
        });
        setup_calls.push(Box::pin(async move {
            page.send("Emulation.setDeviceMetricsOverride", params)
                .await
                .map(|_| ())
                .map_err(|error| map_page_err("set viewport", error))
        }));
    }

    if let Some(media) = options.emulate_media {
        let media_name = match media {
            EmulateMedia::Screen => "screen",
            EmulateMedia::Print => "print",
        };
        setup_calls.push(Box::pin(async move {
            page.send("Emulation.setEmulatedMedia", json!({ "media": media_name }))
                .await
                .map(|_| ())
                .map_err(|error| map_page_err("set emulated media", error))
        }));
    }

    let mut headers: BTreeMap<String, String> = options.extra_headers.clone();
    if let Some(creds) = &options.credentials {
        let raw_pair = format!("{}:{}", creds.username, creds.password);
        let encoded = BASE64_STANDARD.encode(raw_pair.as_bytes());
        headers.insert("Authorization".to_owned(), format!("Basic {encoded}"));
    }
    if !headers.is_empty() {
        setup_calls.push(Box::pin(async move {
            page.send("Network.setExtraHTTPHeaders", json!({ "headers": headers }))
                .await
                .map(|_| ())
                .map_err(|error| map_page_err("set extra HTTP headers", error))
        }));
    }

    if let Some(user_agent) = &options.user_agent {
        let params = json!({ "userAgent": user_agent });
        setup_calls.push(Box::pin(async move {
            page.send("Network.setUserAgentOverride", params)
                .await
                .map(|_| ())
                .map_err(|error| map_page_err("set user agent", error))
        }));
    }

    if !options.block_resources.is_empty() {
        let blocked = options.block_resources.as_slice();
        setup_calls.push(Box::pin(async move {
            page.block_urls(blocked)
                .await
                .map_err(|error| map_page_err("block resources", error))
        }));
    }

    if !setup_calls.is_empty() {
        try_join_all(setup_calls).await?;
    }

    Ok(())
}

async fn prepare_page(
    page: &dyn PageHandle,
    options: &RenderOptions,
    policy: &RenderPolicy,
) -> Result<url::Url, RenderError> {
    options.validate()?;
    let target = policy.validate_url(&options.url)?;

    run_pre_nav_setup(page, options).await?;

    page.navigate(target.as_str())
        .await
        .map_err(|error| map_page_err("navigate", error))?;

    if let Some(selector) = &options.wait_for_selector {
        let encoded_sel = serde_json::to_string(selector)
            .map_err(|error| RenderError::internal_source("encode selector", error))?;
        let script = format!(
            "(async () => {{ const sel = {encoded_sel}; const deadline = Date.now() + {WAIT_SELECTOR_TIMEOUT_MS}; while (Date.now() < deadline) {{ if (document.querySelector(sel)) return true; await new Promise(r => setTimeout(r, 50)); }} throw new Error('timed out waiting for selector: ' + sel); }})()"
        );
        page.evaluate(&script)
            .await
            .map_err(|error| map_page_err("wait for selector", error))?;
    }

    if let Some(delay_ms) = options.delay_ms
        && delay_ms > 0
    {
        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
    }

    Ok(target)
}

/// Executes an HTML render against a borrowed [`PageHandle`].
pub(crate) async fn render_html_on_page(
    page: &dyn PageHandle,
    options: &RenderOptions,
    policy: &RenderPolicy,
) -> Result<RenderHtmlResult, RenderError> {
    let started = Instant::now();
    let target = prepare_page(page, options, policy).await?;
    let html_value = page
        .evaluate("document.documentElement.outerHTML")
        .await
        .map_err(|error| map_page_err("capture HTML", error))?;
    let html = html_value
        .as_str()
        .ok_or_else(|| RenderError::Backend("captured DOM HTML is not a string".to_owned()))?
        .to_owned();
    let final_url = match page.url().await {
        Ok(url) => url,
        Err(error) => {
            tracing::debug!(%error, "could not read final page URL; falling back to target URL");
            target.to_string()
        }
    };
    Ok(RenderHtmlResult {
        html,
        final_url,
        elapsed_ms: elapsed_ms(started),
    })
}

/// Executes a prerender against a borrowed [`PageHandle`], reusing [`render_html_on_page`].
pub(crate) async fn prerender_on_page(
    page: &dyn PageHandle,
    request: &PrerenderRequest,
    policy: &RenderPolicy,
) -> Result<PrerenderOutput, RenderError> {
    request.validate()?;
    let rendered = render_html_on_page(page, &request.to_render_options(), policy).await?;
    Ok(finalize_prerender(rendered, request.script_stripping))
}

/// Executes a screenshot capture against a borrowed [`PageHandle`].
pub(crate) async fn render_screenshot_on_page(
    page: &dyn PageHandle,
    options: &ScreenshotOptions,
    policy: &RenderPolicy,
) -> Result<RenderScreenshotResult, RenderError> {
    options.validate()?;
    let started = Instant::now();
    let _target = prepare_page(page, &options.render, policy).await?;

    if options.background == BackgroundMode::Omit {
        let transparent = serde_json::Map::from_iter([
            ("r".to_owned(), serde_json::Value::from(0)),
            ("g".to_owned(), serde_json::Value::from(0)),
            ("b".to_owned(), serde_json::Value::from(0)),
            ("a".to_owned(), serde_json::Value::from(0)),
        ]);
        page.send(
            "Emulation.setDefaultBackgroundColorOverride",
            json!({ "color": transparent }),
        )
        .await
        .map_err(|error| map_page_err("omit screenshot background", error))?;
    }

    let mut params = Map::new();
    params.insert("format".to_owned(), json!(options.format.cdp_name()));
    params.insert("fromSurface".to_owned(), json!(true));
    if options.capture_scope == CaptureScope::FullPage {
        params.insert("captureBeyondViewport".to_owned(), json!(true));
    }
    if let Some(quality) = options.quality
        && options.format != ScreenshotFormat::Png
    {
        params.insert("quality".to_owned(), json!(quality));
    }
    if let Some(clip) = &options.clip {
        params.insert(
            "clip".to_owned(),
            json!({
                "x": clip.x,
                "y": clip.y,
                "width": clip.width,
                "height": clip.height,
                "scale": clip.scale,
            }),
        );
    }

    let mut reply = page
        .send("Page.captureScreenshot", Value::Object(params))
        .await
        .map_err(|error| map_page_err("capture screenshot", error))?;
    let (bytes, base64_data) = match options.encoding {
        ScreenshotEncoding::Binary => (decode_cdp_base64(&reply, "Page.captureScreenshot")?, None),
        ScreenshotEncoding::Base64 => (
            Vec::new(),
            Some(take_cdp_base64(&mut reply, "Page.captureScreenshot")?),
        ),
    };
    Ok(RenderScreenshotResult {
        bytes,
        base64_data,
        format: options.format,
        elapsed_ms: elapsed_ms(started),
    })
}

/// Executes a PDF print against a borrowed [`PageHandle`].
pub(crate) async fn render_pdf_on_page(
    page: &dyn PageHandle,
    options: &PdfOptions,
    policy: &RenderPolicy,
) -> Result<RenderPdfResult, RenderError> {
    options.validate()?;
    let started = Instant::now();
    let _target = prepare_page(page, &options.render, policy).await?;

    let mut params = Map::new();
    params.insert(
        "landscape".to_owned(),
        json!(options.orientation == PdfOrientation::Landscape),
    );
    params.insert(
        "printBackground".to_owned(),
        json!(options.background_graphics == BackgroundGraphics::Print),
    );
    params.insert(
        "displayHeaderFooter".to_owned(),
        json!(options.header_footer == HeaderFooterMode::Display),
    );
    params.insert("scale".to_owned(), json!(options.scale));
    params.insert("paperWidth".to_owned(), json!(options.paper_width));
    params.insert("paperHeight".to_owned(), json!(options.paper_height));
    params.insert(
        "preferCSSPageSize".to_owned(),
        json!(options.page_size_mode == PageSizeMode::PreferCss),
    );
    params.insert("transferMode".to_owned(), json!("ReturnAsBase64"));

    if let Some(template) = &options.header_template {
        params.insert("headerTemplate".to_owned(), json!(template));
    }
    if let Some(template) = &options.footer_template {
        params.insert("footerTemplate".to_owned(), json!(template));
    }
    if let Some(ranges) = &options.page_ranges {
        params.insert("pageRanges".to_owned(), json!(ranges));
    }
    if let Some(top) = &options.margin.top {
        params.insert("marginTop".to_owned(), json!(parse_css_length_inches(top)?));
    }
    if let Some(right) = &options.margin.right {
        params.insert(
            "marginRight".to_owned(),
            json!(parse_css_length_inches(right)?),
        );
    }
    if let Some(bottom) = &options.margin.bottom {
        params.insert(
            "marginBottom".to_owned(),
            json!(parse_css_length_inches(bottom)?),
        );
    }
    if let Some(left) = &options.margin.left {
        params.insert(
            "marginLeft".to_owned(),
            json!(parse_css_length_inches(left)?),
        );
    }

    let reply = page
        .send("Page.printToPDF", Value::Object(params))
        .await
        .map_err(|error| map_page_err("print to PDF", error))?;
    let bytes = decode_cdp_base64(&reply, "Page.printToPDF")?;
    Ok(RenderPdfResult {
        bytes,
        filename: options.safe_filename(),
        elapsed_ms: elapsed_ms(started),
    })
}

/// [`RenderBackend`] adapter backed by a shared [`PageHandle`].
pub struct PageRenderBackend {
    page: Arc<dyn PageHandle>,
    policy: RenderPolicy,
}

impl fmt::Debug for PageRenderBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PageRenderBackend")
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl PageRenderBackend {
    /// Creates a [`PageRenderBackend`] bound to `page` and governed by `policy`.
    #[must_use]
    pub fn new(page: Arc<dyn PageHandle>, policy: RenderPolicy) -> Self {
        Self { page, policy }
    }
}

#[async_trait]
impl RenderBackend for PageRenderBackend {
    async fn render_html(&self, options: &RenderOptions) -> Result<RenderHtmlResult, RenderError> {
        render_html_on_page(self.page.as_ref(), options, &self.policy).await
    }

    async fn render_screenshot(
        &self,
        options: &ScreenshotOptions,
    ) -> Result<RenderScreenshotResult, RenderError> {
        render_screenshot_on_page(self.page.as_ref(), options, &self.policy).await
    }

    async fn render_pdf(&self, options: &PdfOptions) -> Result<RenderPdfResult, RenderError> {
        render_pdf_on_page(self.page.as_ref(), options, &self.policy).await
    }
}
