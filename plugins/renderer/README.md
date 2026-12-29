# seleniumbase-rs-plugin-renderer

Unified HTTP rendering and Prerender.io service and `seleniumbase-rs` plugin for headless HTML, screenshot, PDF, bot detection, `<meta name="prerender-*">` extraction, and bounded TTL caching.

## Features

- **Dual GET & POST API**: Every render endpoint accepts either JSON POST bodies or dot-notation GET query parameters (`viewport.width=1920`, `credentials.username=user`, `clip.x=0`, `margin.top=10mm`).
- **Prerender.io SEO Middleware & Directives**: Includes `BotDetector` and `check_request_headers` (search, social, and AI crawler UAs, `_escaped_fragment_`, `X-Bufferbot`, loop guards, static-asset exclusions), `<meta name="prerender-status-code">` and `<meta name="prerender-header">` parsing with hop-by-hop/CRLF rejection, optional executable `<script>` stripping preserving JSON-LD, bounded LRU TTL `PrerenderCache` (`Cache-Control: no-store`/`private` aware), and `X-Prerender-Recache` bypass.
- **SSRF & Header Safety**: Restricts targets to `http`/`https`, defaults to `SsrfPolicy::PublicOnly` (blocking loopback, RFC-1918, link-local, cloud metadata, and `.local`/`.internal` hosts), validates custom headers against CRLF injection, and sanitizes `Content-Disposition` filenames.
- **Concurrency & Resource Controls**: Bounds in-flight renders via a `tokio::sync::Semaphore` (`max_concurrent`), enforces per-request timeouts across queueing and rendering, and supports URL pattern resource blocking (`block_resources` / `default_block_resources`).
- **Pluggable Backend**: Implement `RenderBackend`, use `PageRenderBackend` over any `seleniumbase_rs_plugin::PageHandle`, or test offline with `MockRenderBackend`.
- **Plugin & Task Integration**: Register `RendererPlugin` (`name = "renderer"`) in a `PluginSet` and invoke its `Task` with `mode` set to `"html"`, `"screenshot"`, `"pdf"`, or `"prerender"`.

## Endpoints

| Method | Path | Output |
|---|---|---|
| `GET` | `/health` | `200 OK` JSON service health and cache stats |
| `GET` / `POST` | `/render`, `/html` | `200 OK` `text/html; charset=utf-8` + `X-Final-Url` |
| `GET` / `POST` | `/screenshot` | `200 OK` raw `image/{png,jpeg,webp}` or JSON Base64 envelope |
| `GET` / `POST` | `/pdf` | `200 OK` `application/pdf` with safe `Content-Disposition` |
| `GET` | `/prerender?url=...` | `200 OK` (or `<meta>` status) cached HTML + `X-Prerender-Cache` |
| `GET` | `/{*target}` | Prerender.io path-prefixed cached HTML (e.g. `GET /https://example.com/app`) |

Errors return structured JSON payloads `{"error": {"code": "...", "message": "..."}}` with status codes `400`, `403`, `502`, or `504`.
