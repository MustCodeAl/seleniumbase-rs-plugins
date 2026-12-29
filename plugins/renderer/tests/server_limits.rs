//! Concurrency semaphore, `/render` alias, and resource-blocking tests for `seleniumbase-rs-plugin-renderer`.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use seleniumbase_rs_plugin::async_trait;
use seleniumbase_rs_plugin_renderer::{
    MockRenderBackend, PageRenderBackend, PdfOptions, RenderBackend, RenderError, RenderHtmlResult,
    RenderOptions, RenderPdfResult, RenderPolicy, RenderScreenshotResult, ScreenshotOptions,
    build_router,
};
use seleniumbase_rs_plugin_testing::{Call, RecordingPage};
use serde_json::{Value, json};
use tokio::sync::Notify;
use tower::ServiceExt;

fn run_async<F: std::future::Future>(future: F) -> F::Output {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio current-thread runtime");
    rt.block_on(future)
}

struct GatedBackend {
    active: AtomicUsize,
    peak: AtomicUsize,
    entered: Notify,
    release: Notify,
}

impl GatedBackend {
    fn new() -> Self {
        Self {
            active: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
            entered: Notify::new(),
            release: Notify::new(),
        }
    }
}

#[async_trait]
impl RenderBackend for GatedBackend {
    async fn render_html(&self, options: &RenderOptions) -> Result<RenderHtmlResult, RenderError> {
        let now = self.active.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak.fetch_max(now, Ordering::SeqCst);
        self.entered.notify_one();
        self.release.notified().await;
        self.active.fetch_sub(1, Ordering::SeqCst);
        Ok(RenderHtmlResult {
            html: "<html><body>gated</body></html>".to_owned(),
            final_url: options.url.clone(),
            elapsed_ms: 1,
        })
    }

    async fn render_screenshot(
        &self,
        _options: &ScreenshotOptions,
    ) -> Result<RenderScreenshotResult, RenderError> {
        Err(RenderError::Backend("unused".to_owned()))
    }

    async fn render_pdf(&self, _options: &PdfOptions) -> Result<RenderPdfResult, RenderError> {
        Err(RenderError::Backend("unused".to_owned()))
    }
}

#[test]
fn render_endpoint_supports_get_and_post_and_resource_blocking() {
    run_async(async {
        let mock = Arc::new(
            MockRenderBackend::new().with_html("<html><body><p>via /render</p></body></html>"),
        );
        let mock_clone = Arc::clone(&mock);
        let app = build_router(
            mock_clone,
            RenderPolicy::public_only().with_max_concurrent(2),
        );

        let get_res = app
            .clone()
            .oneshot(
                Request::get(
                    "/render?url=https%3A%2F%2Fexample.com%2Fspa&block_resources=*.png,*.woff2",
                )
                .body(Body::empty())
                .expect("req"),
            )
            .await
            .expect("get /render");
        assert_eq!(get_res.status(), StatusCode::OK);
        let get_body = to_bytes(get_res.into_body(), usize::MAX)
            .await
            .expect("bytes");
        assert_eq!(
            String::from_utf8(get_body.to_vec()).expect("utf8"),
            "<html><body><p>via /render</p></body></html>"
        );

        let post_res = app
            .clone()
            .oneshot(
                Request::post("/render")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "url": "https://example.com/post-spa",
                            "blockResources": ["*.mp4"]
                        })
                        .to_string(),
                    ))
                    .expect("req"),
            )
            .await
            .expect("post /render");
        assert_eq!(post_res.status(), StatusCode::OK);

        let health_res = app
            .oneshot(Request::get("/health").body(Body::empty()).expect("req"))
            .await
            .expect("health");
        let health: Value = serde_json::from_slice(
            &to_bytes(health_res.into_body(), usize::MAX)
                .await
                .expect("bytes"),
        )
        .expect("json");
        assert_eq!(health["max_concurrent"], 2);

        let page = RecordingPage::new().evaluating("outerHTML", json!("<html>blocked</html>"));
        let backend = PageRenderBackend::new(Arc::new(page.clone()), RenderPolicy::public_only());
        let mut opts = RenderOptions::new("https://example.com/light");
        opts.block_resources = vec!["*.png".to_owned(), "*.css".to_owned()];
        let rendered = backend.render_html(&opts).await.expect("render");
        assert_eq!(rendered.html, "<html>blocked</html>");
        assert!(page.calls().contains(&Call::BlockUrls(vec![
            "*.png".to_owned(),
            "*.css".to_owned()
        ])));
    });
}

#[test]
fn semaphore_bounds_concurrency_and_times_out_saturated_requests() {
    run_async(async {
        let backend = Arc::new(GatedBackend::new());
        let backend_clone = Arc::clone(&backend);
        let app = build_router(
            backend_clone,
            RenderPolicy::public_only()
                .with_max_concurrent(1)
                .with_timeouts(Duration::from_secs(5), Duration::from_secs(5)),
        );

        let app_first = app.clone();
        let first_task = tokio::spawn(async move {
            app_first
                .oneshot(
                    Request::get("/render?url=https%3A%2F%2Fexample.com%2Ffirst")
                        .body(Body::empty())
                        .expect("req"),
                )
                .await
                .expect("first")
        });

        backend.entered.notified().await;

        let second_res = app
            .oneshot(
                Request::get("/render?url=https%3A%2F%2Fexample.com%2Fsecond&timeout_ms=25")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("second");
        assert_eq!(second_res.status(), StatusCode::GATEWAY_TIMEOUT);

        backend.release.notify_one();
        let first_res = first_task.await.expect("join first");
        assert_eq!(first_res.status(), StatusCode::OK);
        assert_eq!(backend.peak.load(Ordering::SeqCst), 1);
    });
}
