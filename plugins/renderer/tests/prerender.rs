//! Offline bot-detection, meta-directive, script-stripping, TTL cache, Prerender.io route,
//! and `RendererPlugin` `mode = "prerender"` tests for `seleniumbase-rs-plugin-renderer`.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, HeaderValue, Request, StatusCode, header};
use seleniumbase_rs_plugin::{
    BrowserFamily, BrowserHandle, Clock, Configurable, Engine, NoPrompt, PageHandle, PluginSet,
    Result, TaskContext, async_trait,
};
use seleniumbase_rs_plugin_renderer::{
    BotCheckRequest, BotDetector, CacheConfig, CacheLookup, CachedPage, MockFailure,
    MockRenderBackend, PageRenderBackend, PassThroughReason, PdfOptions, PrerenderCache,
    PrerenderDecision, PrerenderHeader, PrerenderRequest, RenderBackend, RenderError,
    RenderHtmlResult, RenderOptions, RenderPdfResult, RenderPolicy, RenderScreenshotResult,
    RendererConfig, RendererPlugin, ScreenshotOptions, ScriptStripping, SsrfPolicy, TriggerReason,
    build_router_with_cache, check_request_headers, parse_meta_directives,
    strip_executable_scripts,
};
use seleniumbase_rs_plugin_testing::{Call, ManualTimer, RecordingPage, VecSink};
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

struct GatedPrerenderBackend {
    active: AtomicUsize,
    peak: AtomicUsize,
    entered: Notify,
    release: Notify,
}

impl GatedPrerenderBackend {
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
impl RenderBackend for GatedPrerenderBackend {
    async fn render_html(
        &self,
        options: &RenderOptions,
    ) -> std::result::Result<RenderHtmlResult, RenderError> {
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
    ) -> std::result::Result<RenderScreenshotResult, RenderError> {
        Err(RenderError::Backend("unused".to_owned()))
    }

    async fn render_pdf(
        &self,
        _options: &PdfOptions,
    ) -> std::result::Result<RenderPdfResult, RenderError> {
        Err(RenderError::Backend("unused".to_owned()))
    }
}

#[test]
fn bot_detector_handles_crawlers_escaped_fragment_static_assets_and_loop_guard() {
    let detector = BotDetector::new()
        .with_extra_bots(["CustomSEOAgent".to_owned()])
        .with_ignored_paths(["/api/".to_owned()]);

    let google = detector.evaluate(&BotCheckRequest::get("/products/42").with_user_agent(
        "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    ));
    assert_eq!(
        google,
        PrerenderDecision::Prerender(TriggerReason::BotUserAgent("googlebot".to_owned()))
    );

    let custom =
        detector.evaluate(&BotCheckRequest::get("/pricing").with_user_agent("CustomSEOAgent/1.0"));
    assert!(custom.is_prerender());

    let fragment = detector.evaluate(
        &BotCheckRequest::get("/spa?_escaped_fragment_=").with_user_agent("Mozilla/5.0 Chrome/130"),
    );
    assert_eq!(
        fragment,
        PrerenderDecision::Prerender(TriggerReason::EscapedFragment)
    );

    let bufferbot = detector.evaluate(
        &BotCheckRequest::get("/share")
            .with_user_agent("Mozilla/5.0")
            .with_bufferbot("1"),
    );
    assert_eq!(
        bufferbot,
        PrerenderDecision::Prerender(TriggerReason::ExplicitHeader("x-bufferbot".to_owned()))
    );

    let human = detector
        .evaluate(&BotCheckRequest::get("/products/42").with_user_agent("Mozilla/5.0 Chrome/130"));
    assert_eq!(
        human,
        PrerenderDecision::PassThrough(PassThroughReason::NotABot)
    );

    let post = detector.evaluate(
        &BotCheckRequest::get("/products/42")
            .with_method("POST")
            .with_user_agent("Googlebot/2.1"),
    );
    assert_eq!(
        post,
        PrerenderDecision::PassThrough(PassThroughReason::UnsupportedMethod)
    );

    let asset = detector
        .evaluate(&BotCheckRequest::get("/assets/hero.png?v=3").with_user_agent("Googlebot/2.1"));
    assert_eq!(
        asset,
        PrerenderDecision::PassThrough(PassThroughReason::IgnoredExtension(".png".to_owned()))
    );

    let api =
        detector.evaluate(&BotCheckRequest::get("/api/v1/items").with_user_agent("Googlebot/2.1"));
    assert_eq!(
        api,
        PrerenderDecision::PassThrough(PassThroughReason::IgnoredPath("/api/".to_owned()))
    );

    let loop_guard = detector.evaluate(
        &BotCheckRequest::get("/products/42")
            .with_user_agent("Googlebot/2.1")
            .with_prerender_marker("1"),
    );
    assert_eq!(
        loop_guard,
        PrerenderDecision::PassThrough(PassThroughReason::AlreadyPrerendered)
    );

    let mut headers = HeaderMap::new();
    headers.insert(
        header::USER_AGENT,
        HeaderValue::from_static("Slackbot-LinkExpanding 1.0"),
    );
    assert!(check_request_headers(&detector, "GET", "/docs", &headers).is_prerender());
}

#[test]
fn meta_directives_and_script_stripping_parse_safely_and_reject_unsafe_headers() {
    let html = r#"
        <!doctype html>
        <html>
          <head>
            <!-- <meta name="prerender-status-code" content="500"> -->
            <script>const decoy = '<meta name="prerender-status-code" content="418">';</script>
            <script type="application/ld+json">{"@type":"WebPage"}</script>
            <meta content="301" name="prerender-status-code">
            <meta name = 'prerender-header' content = 'Location: https://example.com/moved?a=1&amp;b=2' />
            <meta name="prerender-header" content="X-Robots-Tag: noindex, follow">
            <meta name="prerender-header" content="Set-Cookie: evil=1">
            <meta name="prerender-header" content="Transfer-Encoding: chunked">
            <meta name="prerender-header" content="X-Injected: bad&#10;line">
          </head>
          <body><h1>Moved</h1><script src="/bundle.js"></script></body>
        </html>
    "#;

    let directives = parse_meta_directives(html);
    assert_eq!(directives.status_code, Some(301));
    assert_eq!(
        directives.headers,
        vec![
            PrerenderHeader {
                name: "Location".to_owned(),
                value: "https://example.com/moved?a=1&b=2".to_owned(),
            },
            PrerenderHeader {
                name: "X-Robots-Tag".to_owned(),
                value: "noindex, follow".to_owned(),
            },
            PrerenderHeader {
                name: "X-Injected".to_owned(),
                value: "bad&#10;line".to_owned(),
            },
        ]
    );

    let crlf_html = "<meta name=\"prerender-header\" content=\"X-Bad: ok\r\nEvil: 1\">";
    assert!(
        parse_meta_directives(crlf_html).headers.is_empty(),
        "CRLF-injected header directive should be rejected"
    );

    let stripped = strip_executable_scripts(html);
    assert!(stripped.contains("application/ld+json"));
    assert!(!stripped.contains("const decoy"));
    assert!(!stripped.contains("/bundle.js"));
}

#[test]
fn ttl_cache_enforces_expiry_lru_eviction_and_no_store() {
    let cache = PrerenderCache::new(
        CacheConfig::default()
            .with_ttl(Duration::from_secs(60))
            .with_max_entries(2),
    );
    let base = cache.epoch();
    let make_page = |html: &str, status_code: u16, headers: Vec<PrerenderHeader>| CachedPage {
        html: html.to_owned(),
        final_url: "https://example.com/".to_owned(),
        status_code,
        headers,
        elapsed_ms: 5,
    };

    assert!(cache.insert_at("https://example.com/a", make_page("A", 200, vec![]), base));
    assert!(cache.insert_at("https://example.com/b", make_page("B", 200, vec![]), base));

    assert!(matches!(
        cache.get_at("https://example.com/a", base + Duration::from_secs(10)),
        CacheLookup::Hit(page) if page.html == "A"
    ));

    assert!(cache.insert_at(
        "https://example.com/c",
        make_page("C", 200, vec![]),
        base + Duration::from_secs(20)
    ));
    assert_eq!(
        cache.get_at("https://example.com/b", base + Duration::from_secs(25)),
        CacheLookup::Miss
    );
    assert_eq!(
        cache.get_at("https://example.com/a", base + Duration::from_secs(61)),
        CacheLookup::Miss
    );

    assert!(!cache.insert_at(
        "https://example.com/private",
        make_page(
            "secret",
            200,
            vec![PrerenderHeader {
                name: "Cache-Control".to_owned(),
                value: "no-store, max-age=0".to_owned(),
            }]
        ),
        base + Duration::from_secs(25)
    ));
    assert!(!cache.insert_at(
        "https://example.com/error",
        make_page("oops", 503, vec![]),
        base + Duration::from_secs(25)
    ));

    let stats = cache.stats();
    assert_eq!(stats.hits, 1);
    assert_eq!(stats.misses, 2);
    assert!(stats.evictions >= 2);
}

async fn assert_prerender_error_statuses() {
    let err_app = build_router_with_cache(
        Arc::new(MockRenderBackend::new().with_failure(MockFailure::Backend("boom".into()))),
        RenderPolicy::public_only(),
        Arc::new(PrerenderCache::default()),
    );
    let err_res = err_app
        .oneshot(
            Request::get("/prerender?url=https%3A%2F%2Fexample.com")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("err");
    assert_eq!(
        err_res.status(),
        StatusCode::BAD_GATEWAY,
        "backend failure should return 502"
    );

    let timeout_app = build_router_with_cache(
        Arc::new(
            MockRenderBackend::new().with_failure(MockFailure::Timeout(Duration::from_secs(3))),
        ),
        RenderPolicy::public_only(),
        Arc::new(PrerenderCache::default()),
    );
    let timeout_res = timeout_app
        .oneshot(
            Request::get("/prerender?url=https%3A%2F%2Fexample.com")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("timeout");
    assert_eq!(
        timeout_res.status(),
        StatusCode::GATEWAY_TIMEOUT,
        "backend timeout should return 504"
    );
}

async fn assert_prerender_path_and_guard_routes(app: axum::Router) {
    let path_res = app
        .clone()
        .oneshot(
            Request::get("/https://example.com/spa?tab=2")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("path response");
    assert_eq!(
        path_res.status(),
        StatusCode::OK,
        "path-prefixed prerender route should succeed"
    );
    let path_html = String::from_utf8(
        to_bytes(path_res.into_body(), usize::MAX)
            .await
            .expect("bytes")
            .to_vec(),
    )
    .expect("utf8");
    assert!(
        path_html.contains("SPA Tab 2"),
        "expected SPA Tab 2 in path-prefixed prerender body"
    );

    let ssrf = app
        .clone()
        .oneshot(
            Request::get("/prerender?url=http%3A%2F%2F169.254.169.254%2Flatest")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("ssrf");
    assert_eq!(
        ssrf.status(),
        StatusCode::FORBIDDEN,
        "SSRF target should be rejected with 403"
    );

    let bad = app
        .clone()
        .oneshot(Request::get("/prerender").body(Body::empty()).expect("req"))
        .await
        .expect("bad");
    assert_eq!(
        bad.status(),
        StatusCode::BAD_REQUEST,
        "missing url parameter should return 400"
    );

    let health = app
        .oneshot(Request::get("/health").body(Body::empty()).expect("req"))
        .await
        .expect("health");
    let health_json: Value = serde_json::from_slice(
        &to_bytes(health.into_body(), usize::MAX)
            .await
            .expect("bytes"),
    )
    .expect("json");
    assert_eq!(health_json["status"], "ok", "health status should be ok");
    assert_eq!(
        health_json["cache"]["hits"], 1,
        "health cache stats should reflect one cache hit"
    );
}

#[test]
fn axum_router_serves_prerender_path_target_cache_meta_headers_and_typed_errors() {
    run_async(async {
        let mock = Arc::new(
            MockRenderBackend::new()
                .with_url_html(
                    "https://example.com/missing",
                    r#"<html><head><meta name="prerender-status-code" content="404"><meta name="prerender-header" content="X-Robots-Tag: noindex"></head><body>Not found</body></html>"#,
                )
                .with_url_html(
                    "https://example.com/spa?tab=2",
                    r#"<html><head><script>console.log('x')</script><script type="application/ld+json">{}</script></head><body>SPA Tab 2</body></html>"#,
                ),
        );
        let cache = Arc::new(PrerenderCache::default());
        let mock_clone = Arc::clone(&mock);
        let app =
            build_router_with_cache(mock_clone, RenderPolicy::public_only(), Arc::clone(&cache));

        let miss = app
            .clone()
            .oneshot(
                Request::get("/prerender?url=https%3A%2F%2Fexample.com%2Fmissing")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("miss response");
        assert_eq!(miss.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            miss.headers().get("x-prerender-cache").expect("cache"),
            "MISS"
        );
        assert_eq!(
            miss.headers().get("x-robots-tag").expect("robots"),
            "noindex"
        );

        let hit = app
            .clone()
            .oneshot(
                Request::get("/prerender?url=https%3A%2F%2Fexample.com%2Fmissing")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("hit response");
        assert_eq!(hit.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            hit.headers().get("x-prerender-cache").expect("cache"),
            "HIT"
        );
        assert_eq!(mock.calls().len(), 1);

        let recache = app
            .clone()
            .oneshot(
                Request::get("/prerender?url=https%3A%2F%2Fexample.com%2Fmissing")
                    .header("x-prerender-recache", "1")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("recache");
        assert_eq!(
            recache.headers().get("x-prerender-cache").expect("cache"),
            "MISS"
        );
        assert_eq!(mock.calls().len(), 2);

        assert_prerender_path_and_guard_routes(app).await;
        assert_prerender_error_statuses().await;
    });
}

#[test]
fn semaphore_bounds_prerender_concurrency_and_plugin_task_drives_cdp_and_cache() {
    run_async(async {
        let gated = Arc::new(GatedPrerenderBackend::new());
        let gated_clone = Arc::clone(&gated);
        let app = build_router_with_cache(
            gated_clone,
            RenderPolicy::public_only()
                .with_max_concurrent(1)
                .with_timeouts(Duration::from_secs(5), Duration::from_secs(5)),
            Arc::new(PrerenderCache::default()),
        );

        let app_first = app.clone();
        let first_task = tokio::spawn(async move {
            app_first
                .oneshot(
                    Request::get("/prerender?url=https%3A%2F%2Fexample.com%2Fone")
                        .body(Body::empty())
                        .expect("req"),
                )
                .await
                .expect("first")
        });

        gated.entered.notified().await;

        let second_res = app
            .oneshot(
                Request::get("/prerender?url=https%3A%2F%2Fexample.com%2Ftwo&timeout_ms=25")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("second");
        assert_eq!(second_res.status(), StatusCode::GATEWAY_TIMEOUT);

        gated.release.notify_one();
        let first_res = first_task.await.expect("join");
        assert_eq!(first_res.status(), StatusCode::OK);
        assert_eq!(gated.peak.load(Ordering::SeqCst), 1);

        let sample_html = r#"<html><head><meta name="prerender-status-code" content="404"><script>bad()</script><script type="application/ld+json">{"ok":true}</script></head><body>Gone</body></html>"#;
        let page = RecordingPage::new().evaluating("outerHTML", json!(sample_html));
        let page_backend =
            PageRenderBackend::new(Arc::new(page.clone()), RenderPolicy::public_only());
        let req = PrerenderRequest::new("https://example.com/gone")
            .with_script_stripping(ScriptStripping::Strip);
        let out = page_backend.prerender(&req).await.expect("page prerender");
        assert_eq!(out.status_code, 404);
        assert!(!out.html.contains("bad()"));
        assert!(out.html.contains("application/ld+json"));
        assert!(
            page.calls()
                .contains(&Call::Navigate("https://example.com/gone".to_owned()))
        );

        let plugin = RendererPlugin::configure(&json!({
            "ssrf": "public-only",
            "script_stripping": "strip",
            "cache_ttl_secs": 120
        }))
        .expect("configure renderer");
        assert_eq!(plugin.config().ssrf, SsrfPolicy::PublicOnly);
        let set = PluginSet::strict().with(plugin).expect("strict plugin set");
        let task = set.task("renderer").expect("renderer task");

        let browser = ScriptedBrowser { page: page.clone() };
        let sink = VecSink::new();
        let clock = Clock::new(Arc::new(ManualTimer::new()));
        let input = json!({ "mode": "prerender", "url": "https://example.com/gone" });
        let cx = TaskContext::new(&browser, &input, &sink, &set, &clock, &NoPrompt);

        let first = task.run(&cx).await.expect("first task run");
        assert_eq!(first["mode"], "prerender");
        assert_eq!(first["status_code"], 404);
        assert_eq!(first["cache"], "miss");

        let second = task.run(&cx).await.expect("second task run");
        assert_eq!(second["cache"], "hit");
        assert_eq!(sink.lines().len(), 2);

        let default_cfg = RendererConfig::default();
        assert_eq!(default_cfg.ssrf, SsrfPolicy::PublicOnly);
    });
}
