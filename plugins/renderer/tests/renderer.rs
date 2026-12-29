//! Offline unit, Axum router, CDP adapter, and plugin task tests for `seleniumbase-rs-plugin-renderer`.

use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use seleniumbase_rs_plugin::{
    BrowserFamily, BrowserHandle, Clock, Configurable, Engine, NoPrompt, PageHandle, PluginSet,
    Result, TaskContext, async_trait,
};
use seleniumbase_rs_plugin_renderer::{
    BackgroundGraphics, CaptureScope, Credentials, MockFailure, MockRenderBackend,
    PageRenderBackend, PdfOptions, PdfOrientation, RecordedRenderCall, RenderBackend, RenderError,
    RenderOptions, RenderPolicy, RendererConfig, RendererPlugin, ScreenshotEncoding,
    ScreenshotFormat, ScreenshotOptions, SsrfPolicy, build_router, parse_css_length_inches,
    sanitize_filename,
};
use seleniumbase_rs_plugin_testing::{Call, ManualTimer, RecordingPage, VecSink};
use serde_json::{Value, json};
use tower::ServiceExt;

fn run_async<F: std::future::Future>(future: F) -> F::Output {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio current-thread runtime");
    rt.block_on(future)
}

struct ScriptedBrowser {
    page: RecordingPage,
}

#[async_trait]
impl BrowserHandle for ScriptedBrowser {
    fn engine(&self) -> Engine {
        Engine::Cdp
    }

    fn family(&self) -> BrowserFamily {
        BrowserFamily::Chromium
    }

    async fn new_page<'a>(&'a self, _url: Option<&str>) -> Result<Box<dyn PageHandle + 'a>> {
        Ok(Box::new(self.page.clone()))
    }

    async fn send(&self, _method: &str, _params: Value) -> Result<Value> {
        Ok(Value::Null)
    }
}

#[test]
fn dot_notation_query_parsing_covers_viewport_credentials_clip_and_margin() {
    let html_opts = RenderOptions::from_query_str(
        "url=https%3A%2F%2Fexample.com%2Fapp&viewport.width=1920&viewport.height=1080&credentials.username=user&credentials.password=s3cr3t&extra_headers.X-Trace=abc",
    )
    .expect("valid render query");
    assert_eq!(html_opts.url, "https://example.com/app");
    let vp = html_opts.viewport.as_ref().expect("viewport parsed");
    assert_eq!(vp.width, 1920);
    assert_eq!(vp.height, 1080);
    let creds = html_opts.credentials.as_ref().expect("credentials parsed");
    assert_eq!(creds.username, "user");
    assert_eq!(creds.password, "s3cr3t");
    assert!(!format!("{creds:?}").contains("s3cr3t"));
    assert_eq!(
        html_opts.extra_headers.get("X-Trace").map(String::as_str),
        Some("abc")
    );

    let shot_opts = ScreenshotOptions::from_query_str(
        "url=https%3A%2F%2Fexample.com&format=jpeg&quality=80&full_page=true&encoding=base64&clip.x=0&clip.y=12&clip.width=800&clip.height=600",
    )
    .expect("valid screenshot query");
    assert_eq!(shot_opts.format, ScreenshotFormat::Jpeg);
    assert_eq!(shot_opts.quality, Some(80));
    assert_eq!(shot_opts.capture_scope, CaptureScope::FullPage);
    assert_eq!(shot_opts.encoding, ScreenshotEncoding::Base64);
    let clip = shot_opts.clip.as_ref().expect("clip parsed");
    assert!((clip.x - 0.0).abs() < 1e-6);
    assert!((clip.width - 800.0).abs() < 1e-6);

    let pdf_opts = PdfOptions::from_query_str(
        "url=https%3A%2F%2Fexample.com&landscape=true&print_background=true&margin.top=10mm&margin.left=0.5in&filename=..%2Fevil%2Freport%22.pdf",
    )
    .expect("valid pdf query");
    assert_eq!(pdf_opts.orientation, PdfOrientation::Landscape);
    assert_eq!(pdf_opts.background_graphics, BackgroundGraphics::Print);
    assert_eq!(pdf_opts.margin.top.as_deref(), Some("10mm"));
    assert_eq!(pdf_opts.safe_filename(), "report.pdf");
    assert!((parse_css_length_inches("25.4mm").expect("mm") - 1.0).abs() < 1e-6);
}

#[test]
fn ssrf_policy_and_filename_sanitization_block_unsafe_targets() {
    let public = RenderPolicy::public_only();
    assert!(public.validate_url("https://example.com/docs").is_ok());

    for forbidden in [
        "file:///etc/passwd",
        "javascript:alert(1)",
        "http://127.0.0.1:8080/admin",
        "http://localhost/internal",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/",
        "http://[::1]/",
        "http://[::ffff:127.0.0.1]/",
        "http://service.internal/",
    ] {
        let err = public
            .validate_url(forbidden)
            .expect_err("must reject unsafe target");
        assert!(
            matches!(err, RenderError::ForbiddenUrl(_)),
            "expected ForbiddenUrl for {forbidden}, got {err:?}"
        );
    }

    let allow_all = RenderPolicy::allow_all();
    assert!(allow_all.validate_url("http://127.0.0.1:3000/test").is_ok());
    assert!(matches!(
        allow_all.validate_url("file:///tmp/x"),
        Err(RenderError::ForbiddenUrl(_))
    ));

    assert_eq!(sanitize_filename("../invoice\r\n\";.pdf"), "invoice.pdf");
    assert_eq!(
        sanitize_filename("quarterly-summary"),
        "quarterly-summary.pdf"
    );
    assert_eq!(sanitize_filename("...///"), "render.pdf");

    let creds = Credentials {
        username: "alice".to_owned(),
        password: "top-secret-password".to_owned(),
    };
    let debug = format!("{creds:?}");
    assert!(debug.contains("alice"));
    assert!(!debug.contains("top-secret-password"));
}

async fn assert_renderer_health_and_html(app: &axum::Router) {
    let health_res = app
        .clone()
        .oneshot(Request::get("/health").body(Body::empty()).expect("req"))
        .await
        .expect("health response");
    assert_eq!(health_res.status(), StatusCode::OK, "health status");
    let health_body: Value = serde_json::from_slice(
        &to_bytes(health_res.into_body(), usize::MAX)
            .await
            .expect("bytes"),
    )
    .expect("json");
    assert_eq!(health_body["status"], "ok", "health body status");

    let html_res = app
        .clone()
        .oneshot(
            Request::get("/html?url=https%3A%2F%2Fexample.com&viewport.width=1920")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("html response");
    assert_eq!(html_res.status(), StatusCode::OK, "html status");
    assert_eq!(
        html_res.headers().get(header::CONTENT_TYPE).expect("ct"),
        "text/html; charset=utf-8",
        "html content-type"
    );
    let html_bytes = to_bytes(html_res.into_body(), usize::MAX)
        .await
        .expect("bytes");
    assert_eq!(
        String::from_utf8(html_bytes.to_vec()).expect("utf8"),
        "<html><body><main>Hello SSR</main></body></html>",
        "rendered html body"
    );
}

async fn assert_renderer_media_routes(app: &axum::Router) {
    let shot_bin_res = app
        .clone()
        .oneshot(
            Request::post("/screenshot")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "url": "https://example.com",
                        "format": "png",
                        "fullPage": true
                    })
                    .to_string(),
                ))
                .expect("req"),
        )
        .await
        .expect("shot bin response");
    assert_eq!(shot_bin_res.status(), StatusCode::OK, "binary shot status");
    assert_eq!(
        shot_bin_res
            .headers()
            .get(header::CONTENT_TYPE)
            .expect("ct"),
        "image/png",
        "binary shot content-type"
    );
    assert_eq!(
        to_bytes(shot_bin_res.into_body(), usize::MAX)
            .await
            .expect("bytes")
            .as_ref(),
        b"PNGDATA",
        "binary shot bytes"
    );

    let shot_b64_res = app
        .clone()
        .oneshot(
            Request::get("/screenshot?url=https%3A%2F%2Fexample.com&encoding=base64&clip.x=0&clip.width=100&clip.height=50")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("shot b64 response");
    assert_eq!(shot_b64_res.status(), StatusCode::OK, "base64 shot status");
    let shot_json: Value = serde_json::from_slice(
        &to_bytes(shot_b64_res.into_body(), usize::MAX)
            .await
            .expect("bytes"),
    )
    .expect("json");
    assert_eq!(shot_json["encoding"], "base64", "base64 shot encoding");
    assert_eq!(
        shot_json["data"],
        BASE64_STANDARD.encode(b"PNGDATA"),
        "base64 shot payload"
    );

    let pdf_res = app
        .clone()
        .oneshot(
            Request::post("/pdf")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "url": "https://example.com/report",
                        "landscape": true,
                        "margin": { "top": "10mm" },
                        "filename": "../dir/q4\"report.pdf"
                    })
                    .to_string(),
                ))
                .expect("req"),
        )
        .await
        .expect("pdf response");
    assert_eq!(pdf_res.status(), StatusCode::OK, "pdf status");
    assert_eq!(
        pdf_res.headers().get(header::CONTENT_TYPE).expect("ct"),
        "application/pdf",
        "pdf content-type"
    );
    assert_eq!(
        pdf_res
            .headers()
            .get(header::CONTENT_DISPOSITION)
            .expect("cd"),
        "attachment; filename=\"q4report.pdf\"",
        "sanitized pdf content-disposition"
    );
    assert_eq!(
        to_bytes(pdf_res.into_body(), usize::MAX)
            .await
            .expect("bytes")
            .as_ref(),
        b"%PDF-1.7 test",
        "pdf body bytes"
    );
}

async fn assert_renderer_error_routes(app: &axum::Router) {
    let ssrf_res = app
        .clone()
        .oneshot(
            Request::get("/html?url=http%3A%2F%2F169.254.169.254%2Flatest")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("ssrf response");
    assert_eq!(ssrf_res.status(), StatusCode::FORBIDDEN, "ssrf status");
    let ssrf_json: Value = serde_json::from_slice(
        &to_bytes(ssrf_res.into_body(), usize::MAX)
            .await
            .expect("bytes"),
    )
    .expect("json");
    assert_eq!(
        ssrf_json["error"]["code"], "forbidden_url",
        "ssrf error code"
    );

    let bad_res = app
        .clone()
        .oneshot(
            Request::post("/html")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{not-json"))
                .expect("req"),
        )
        .await
        .expect("bad json response");
    assert_eq!(bad_res.status(), StatusCode::BAD_REQUEST, "bad json status");

    let err_router = build_router(
        Arc::new(MockRenderBackend::new().with_failure(MockFailure::Backend("crashed".into()))),
        RenderPolicy::public_only(),
    );
    let err_res = err_router
        .oneshot(
            Request::get("/html?url=https%3A%2F%2Fexample.com")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("err response");
    assert_eq!(
        err_res.status(),
        StatusCode::BAD_GATEWAY,
        "backend error status"
    );

    let timeout_router = build_router(
        Arc::new(
            MockRenderBackend::new().with_failure(MockFailure::Timeout(Duration::from_secs(5))),
        ),
        RenderPolicy::public_only(),
    );
    let timeout_res = timeout_router
        .oneshot(
            Request::get("/html?url=https%3A%2F%2Fexample.com")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("timeout response");
    assert_eq!(
        timeout_res.status(),
        StatusCode::GATEWAY_TIMEOUT,
        "timeout error status"
    );
}

#[test]
fn axum_router_serves_health_html_screenshot_pdf_and_typed_errors() {
    run_async(async {
        let mock = Arc::new(
            MockRenderBackend::new()
                .with_html("<html><body><main>Hello SSR</main></body></html>")
                .with_screenshot_bytes(b"PNGDATA".to_vec())
                .with_pdf_bytes(b"%PDF-1.7 test".to_vec()),
        );
        let mock_clone = Arc::clone(&mock);
        let app = build_router(mock_clone, RenderPolicy::public_only());

        assert_renderer_health_and_html(&app).await;
        assert_renderer_media_routes(&app).await;
        assert_renderer_error_routes(&app).await;

        assert_eq!(mock.calls().len(), 4);
        assert!(matches!(mock.calls()[0], RecordedRenderCall::Html(_)));
    });
}

#[test]
fn page_backend_and_renderer_plugin_task_drive_cdp_and_strict_plugin_set() {
    run_async(async {
        let sample_png = BASE64_STANDARD.encode(b"FAKEPNG");
        let sample_pdf = BASE64_STANDARD.encode(b"%PDF-1.7");
        let page = RecordingPage::new()
            .evaluating("outerHTML", json!("<html><body><h1>CDP</h1></body></html>"))
            .replying("Page.captureScreenshot", json!({ "data": sample_png }))
            .replying("Page.printToPDF", json!({ "data": sample_pdf }));

        let backend = PageRenderBackend::new(Arc::new(page.clone()), RenderPolicy::allow_all());
        let html = backend
            .render_html(&RenderOptions::new("https://example.com/page"))
            .await
            .expect("page html render");
        assert_eq!(html.html, "<html><body><h1>CDP</h1></body></html>");
        assert!(
            page.calls()
                .contains(&Call::Navigate("https://example.com/page".to_owned()))
        );

        let plugin = RendererPlugin::configure(&json!({
            "ssrf": "public-only",
            "default_timeout_ms": 15000
        }))
        .expect("configure renderer");
        let set = PluginSet::strict().with(plugin).expect("strict plugin set");
        let task = set.task("renderer").expect("renderer task");

        let browser = ScriptedBrowser { page: page.clone() };
        let sink = VecSink::new();
        let clock = Clock::new(Arc::new(ManualTimer::new()));
        let input = json!({
            "mode": "pdf",
            "url": "https://example.com/invoice",
            "landscape": true,
            "filename": "invoice"
        });
        let cx = TaskContext::new(&browser, &input, &sink, &set, &clock, &NoPrompt);
        let summary = task.run(&cx).await.expect("pdf task succeeds");
        assert_eq!(summary["mode"], "pdf");
        assert_eq!(summary["filename"], "invoice.pdf");
        assert_eq!(summary["bytes"], 8);
        assert_eq!(sink.lines().len(), 1);

        let default_cfg = RendererConfig::default();
        assert_eq!(default_cfg.ssrf, SsrfPolicy::PublicOnly);
    });
}
