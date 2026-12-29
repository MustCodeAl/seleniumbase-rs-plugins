//! Axum 0.8 HTTP rendering and Prerender.io service (`/health`, `/render`, `/html`,
//! `/screenshot`, `/pdf`, `/prerender`, and path-prefixed `/{*target}`).

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, RawQuery, State};
use axum::http::StatusCode;
use axum::http::header::{
    CONTENT_DISPOSITION, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue, USER_AGENT,
};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde_json::{Value, json};
use tokio::sync::Semaphore;
use tokio::time::Instant;

use crate::backend::RenderBackend;
use crate::bots::{BotCheckRequest, BotDetector, PrerenderDecision};
use crate::cache::{CacheLookup, CacheMode, CachedPage, PrerenderCache};
use crate::options::{PdfOptions, RenderOptions, ScreenshotEncoding, ScreenshotOptions};
use crate::policy::{RenderError, RenderPolicy, is_forbidden_response_header, sanitize_filename};
use crate::prerender::PrerenderRequest;

#[derive(Clone)]
struct ServerState {
    backend: Arc<dyn RenderBackend>,
    policy: RenderPolicy,
    cache: Arc<PrerenderCache>,
    semaphore: Arc<Semaphore>,
}

struct RenderApiError(RenderError);

impl From<RenderError> for RenderApiError {
    fn from(error: RenderError) -> Self {
        Self(error)
    }
}

impl IntoResponse for RenderApiError {
    fn into_response(self) -> Response {
        let (status, code) = match &self.0 {
            RenderError::InvalidInput(_) | RenderError::InvalidUrl { .. } => {
                (StatusCode::BAD_REQUEST, "invalid_input")
            }
            RenderError::ForbiddenUrl(_) => (StatusCode::FORBIDDEN, "forbidden_url"),
            RenderError::Backend(_) | RenderError::BackendSource { .. } => {
                (StatusCode::BAD_GATEWAY, "backend_error")
            }
            RenderError::Timeout(_) => (StatusCode::GATEWAY_TIMEOUT, "timeout"),
            RenderError::Internal(_) | RenderError::InternalSource { .. } => {
                (StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
            }
        };
        let body = Json(json!({
            "error": {
                "code": code,
                "message": self.0.to_string(),
            }
        }));
        (status, body).into_response()
    }
}

fn unwrap_json<T>(payload: Result<Json<T>, JsonRejection>) -> Result<T, RenderApiError> {
    match payload {
        Ok(Json(value)) => Ok(value),
        Err(rejection) => Err(RenderApiError(RenderError::InvalidInput(
            rejection.to_string(),
        ))),
    }
}

/// Evaluates HTTP request headers with `detector` to decide whether an Axum middleware
/// should route the request to prerendering or pass it through to the origin app.
#[must_use]
pub fn check_request_headers(
    detector: &BotDetector,
    method: &str,
    path_and_query: &str,
    headers: &HeaderMap,
) -> PrerenderDecision {
    let mut check = BotCheckRequest::get(path_and_query).with_method(method);
    if let Some(ua) = headers.get(USER_AGENT).and_then(|val| val.to_str().ok()) {
        check = check.with_user_agent(ua);
    }
    if let Some(buf) = headers.get("x-bufferbot").and_then(|val| val.to_str().ok()) {
        check = check.with_bufferbot(buf);
    }
    if let Some(marker) = headers
        .get("x-prerender")
        .or_else(|| headers.get("x-prerender-version"))
        .and_then(|val| val.to_str().ok())
    {
        check = check.with_prerender_marker(marker);
    }
    detector.evaluate(&check)
}

/// Builds the Axum [`Router`] with a default in-memory [`PrerenderCache`].
pub fn build_router(backend: Arc<dyn RenderBackend>, policy: RenderPolicy) -> Router {
    build_router_with_cache(backend, policy, Arc::new(PrerenderCache::default()))
}

/// Builds the Axum [`Router`] exposing `/health`, `/render`, `/html`, `/screenshot`, `/pdf`,
/// `/prerender`, and Prerender.io path-prefixed `/{*target}` backed by `cache`.
pub fn build_router_with_cache(
    backend: Arc<dyn RenderBackend>,
    policy: RenderPolicy,
    cache: Arc<PrerenderCache>,
) -> Router {
    let permits = policy.max_concurrent.max(1);
    let state = ServerState {
        backend,
        policy,
        cache,
        semaphore: Arc::new(Semaphore::new(permits)),
    };
    Router::new()
        .route("/health", get(health))
        .route("/render", get(get_html).post(post_html))
        .route("/html", get(get_html).post(post_html))
        .route("/screenshot", get(get_screenshot).post(post_screenshot))
        .route("/pdf", get(get_pdf).post(post_pdf))
        .route("/prerender", get(get_prerender))
        .route("/{*target}", get(get_path_target))
        .with_state(state)
}

async fn health(State(state): State<ServerState>) -> Json<Value> {
    Json(json!({
        "status": "ok",
        "service": "seleniumbase-rs-plugin-renderer",
        "max_concurrent": state.policy.max_concurrent.max(1),
        "cache": state.cache.stats(),
    }))
}

async fn run_bounded<T, F>(
    state: &ServerState,
    timeout: Duration,
    work: F,
) -> Result<T, RenderApiError>
where
    F: Future<Output = Result<T, RenderError>>,
{
    let deadline = Instant::now() + timeout;
    let _permit = tokio::time::timeout_at(deadline, state.semaphore.acquire())
        .await
        .map_err(|_| RenderApiError(RenderError::Timeout(timeout)))?
        .map_err(|_| RenderApiError(RenderError::Internal("render semaphore closed".to_owned())))?;
    let output = tokio::time::timeout_at(deadline, work)
        .await
        .map_err(|_| RenderApiError(RenderError::Timeout(timeout)))??;
    Ok(output)
}

async fn get_html(
    State(state): State<ServerState>,
    RawQuery(raw): RawQuery,
) -> Result<Response, RenderApiError> {
    let options = RenderOptions::from_query_str(raw.as_deref().unwrap_or_default())?;
    handle_html(&state, options).await
}

async fn post_html(
    State(state): State<ServerState>,
    payload: Result<Json<RenderOptions>, JsonRejection>,
) -> Result<Response, RenderApiError> {
    let options = unwrap_json(payload)?;
    handle_html(&state, options).await
}

async fn handle_html(
    state: &ServerState,
    options: RenderOptions,
) -> Result<Response, RenderApiError> {
    options.validate()?;
    let _ = state.policy.validate_url(&options.url)?;
    let timeout = state.policy.resolve_timeout(options.timeout_ms)?;
    let rendered = run_bounded(state, timeout, state.backend.render_html(&options)).await?;

    let mut builder = Response::builder().status(StatusCode::OK).header(
        CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    if let Ok(final_url) = HeaderValue::from_str(&rendered.final_url) {
        builder = builder.header(HeaderName::from_static("x-final-url"), final_url);
    }
    builder
        .body(Body::from(rendered.html))
        .map_err(|error| RenderApiError(RenderError::internal_source("build html response", error)))
}

async fn get_screenshot(
    State(state): State<ServerState>,
    RawQuery(raw): RawQuery,
) -> Result<Response, RenderApiError> {
    let options = ScreenshotOptions::from_query_str(raw.as_deref().unwrap_or_default())?;
    handle_screenshot(&state, options).await
}

async fn post_screenshot(
    State(state): State<ServerState>,
    payload: Result<Json<ScreenshotOptions>, JsonRejection>,
) -> Result<Response, RenderApiError> {
    let options = unwrap_json(payload)?;
    handle_screenshot(&state, options).await
}

async fn handle_screenshot(
    state: &ServerState,
    options: ScreenshotOptions,
) -> Result<Response, RenderApiError> {
    options.validate()?;
    let _ = state.policy.validate_url(&options.render.url)?;
    let timeout = state.policy.resolve_timeout(options.render.timeout_ms)?;
    let captured = run_bounded(state, timeout, state.backend.render_screenshot(&options)).await?;

    match options.encoding {
        ScreenshotEncoding::Binary => Response::builder()
            .status(StatusCode::OK)
            .header(
                CONTENT_TYPE,
                HeaderValue::from_static(captured.format.media_type()),
            )
            .body(Body::from(captured.bytes))
            .map_err(|error| {
                RenderApiError(RenderError::internal_source(
                    "build screenshot response",
                    error,
                ))
            }),
        ScreenshotEncoding::Base64 => {
            let encoded = captured
                .base64_data
                .unwrap_or_else(|| BASE64_STANDARD.encode(&captured.bytes));
            Ok(Json(json!({
                "format": captured.format,
                "media_type": captured.format.media_type(),
                "encoding": "base64",
                "data": encoded,
                "elapsed_ms": captured.elapsed_ms,
            }))
            .into_response())
        }
    }
}

async fn get_pdf(
    State(state): State<ServerState>,
    RawQuery(raw): RawQuery,
) -> Result<Response, RenderApiError> {
    let options = PdfOptions::from_query_str(raw.as_deref().unwrap_or_default())?;
    handle_pdf(&state, options).await
}

async fn post_pdf(
    State(state): State<ServerState>,
    payload: Result<Json<PdfOptions>, JsonRejection>,
) -> Result<Response, RenderApiError> {
    let options = unwrap_json(payload)?;
    handle_pdf(&state, options).await
}

async fn handle_pdf(state: &ServerState, options: PdfOptions) -> Result<Response, RenderApiError> {
    options.validate()?;
    let _ = state.policy.validate_url(&options.render.url)?;
    let timeout = state.policy.resolve_timeout(options.render.timeout_ms)?;
    let printed = run_bounded(state, timeout, state.backend.render_pdf(&options)).await?;

    let safe_name = sanitize_filename(&printed.filename);
    let disposition = format!("attachment; filename=\"{safe_name}\"");
    let disposition_val = HeaderValue::from_str(&disposition).map_err(|error| {
        RenderApiError(RenderError::internal_source(
            "encode content-disposition header",
            error,
        ))
    })?;

    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, HeaderValue::from_static("application/pdf"))
        .header(CONTENT_DISPOSITION, disposition_val)
        .body(Body::from(printed.bytes))
        .map_err(|error| RenderApiError(RenderError::internal_source("build pdf response", error)))
}

async fn get_prerender(
    State(state): State<ServerState>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Result<Response, RenderApiError> {
    let mut request = PrerenderRequest::from_query_str(raw.as_deref().unwrap_or_default())?;
    if recache_requested(&headers) {
        request.cache_mode = CacheMode::Bypass;
    }
    execute_prerender(&state, request).await
}

async fn get_path_target(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(target): Path<String>,
    RawQuery(raw): RawQuery,
) -> Result<Response, RenderApiError> {
    let mut url = normalize_path_target(&target);
    if let Some(query) = raw
        && !query.is_empty()
    {
        url.push('?');
        url.push_str(&query);
    }
    let mut request = PrerenderRequest::new(url);
    if recache_requested(&headers) {
        request.cache_mode = CacheMode::Bypass;
    }
    execute_prerender(&state, request).await
}

fn normalize_path_target(raw: &str) -> String {
    let trimmed = raw.trim_start_matches('/');
    if let Some(rest) = trimmed.strip_prefix("https:/")
        && !rest.starts_with('/')
    {
        return format!("https://{rest}");
    }
    if let Some(rest) = trimmed.strip_prefix("http:/")
        && !rest.starts_with('/')
    {
        return format!("http://{rest}");
    }
    trimmed.to_owned()
}

fn recache_requested(headers: &HeaderMap) -> bool {
    headers
        .get("x-prerender-recache")
        .and_then(|val| val.to_str().ok())
        .is_some_and(|val| {
            matches!(
                val.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes"
            )
        })
}

async fn execute_prerender(
    state: &ServerState,
    request: PrerenderRequest,
) -> Result<Response, RenderApiError> {
    request.validate()?;
    let target = state.policy.validate_url(&request.url)?;
    let timeout = state.policy.resolve_timeout(request.timeout_ms)?;
    let cache_key = target.as_str().to_owned();

    if request.cache_mode == CacheMode::Enabled
        && let CacheLookup::Hit(cached) = state.cache.get(&cache_key)
    {
        return build_prerender_response(cached, "HIT");
    }

    let rendered = run_bounded(state, timeout, state.backend.prerender(&request)).await?;
    let cached = Arc::new(rendered.into_cached());
    let _ = state.cache.insert(cache_key, Arc::clone(&cached));
    build_prerender_response(cached, "MISS")
}

struct CachedHtmlBody(Arc<CachedPage>);

impl AsRef<[u8]> for CachedHtmlBody {
    fn as_ref(&self) -> &[u8] {
        self.0.html.as_bytes()
    }
}

fn build_prerender_response(
    page: Arc<CachedPage>,
    cache_status: &'static str,
) -> Result<Response, RenderApiError> {
    let status = StatusCode::from_u16(page.status_code).unwrap_or(StatusCode::OK);
    let mut builder = Response::builder()
        .status(status)
        .header(
            CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        )
        .header(
            HeaderName::from_static("x-prerender-cache"),
            HeaderValue::from_static(cache_status),
        );
    if let Ok(final_url) = HeaderValue::from_str(&page.final_url) {
        builder = builder.header(HeaderName::from_static("x-final-url"), final_url);
    }
    for header in &page.headers {
        if is_forbidden_response_header(&header.name) {
            continue;
        }
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(header.name.as_bytes()),
            HeaderValue::from_str(&header.value),
        ) {
            builder = builder.header(name, value);
        }
    }
    builder
        .body(Body::from(Bytes::from_owner(CachedHtmlBody(page))))
        .map_err(|error| {
            RenderApiError(RenderError::internal_source(
                "build prerender response",
                error,
            ))
        })
}
