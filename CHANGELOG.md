# Changelog

All notable changes to the crates in this repository. The crates share one
version across all published plugins and plugin crates.

## [Unreleased]

## [0.20.0] - 2026-12-31

### Added

- **Plugin SDK ergonomics (`seleniumbase-rs-plugin`)**: Added curated `prelude::*`, `QuickPlugin` builder for lightweight launch/script/URL-blocking plugins, `Capability::cdp`/`Capability::bidi` helpers, `CapabilitySet::parse_all` and `From<[Capability; N]>`, `LaunchContext::cdp()`/`LaunchContext::webdriver(...)` constructors, and smooth `PluginSet::builder()` chaining with `impl Into<CapabilitySet>` grants.

### Changed

- **Licensing & repository hygiene**: Updated workspace manifests to `MIT OR Apache-2.0` (`LICENSE-MIT`, `LICENSE-APACHE`), migrated test assertions away from bare `.unwrap()` to explicit `.expect("...")` messages, and added `GEMINI.md`.

## [0.19.1] - 2026-12-29

### Added

- **`PageHandle::family(&self) -> BrowserFamily`** (`seleniumbase-rs-plugin`, `seleniumbase-rs-plugin-testing`): Added a default `BrowserFamily::Chromium` accessor on `PageHandle` (forwarded through `Guarded` and `CountedPage`, configurable via `RecordingPage::with_family` and `RecordingPageBuilder::family`) so multi-browser plugins can distinguish Chromium WebDriver tabs (which support CDP via chromedriver) from Firefox/Safari WebDriver tabs.
- **Typed semantic enums & ergonomic owning conversions**: Exported `#[non_exhaustive]` enums with `From<bool>` compatibility (`RuntimeKind`, `OptionRequirement`, `NavigationKind`, `BodyTruncation`, `SampleLabel`, `ManifestIdentityPolicy`, `OutputShape`, `LinkHandling`, `ImageHandling`, `PageToggle`, `MetadataExtraction`), added `impl Into<PageToggle>` setters on `extractor::Request`, `DocumentMetadata::from_owned_page_metadata` in `langchain`, and `From<Finding>` / `From<&Finding>` for `PtkFinding` in `owasp`.

### Fixed

- **`seleniumbase-rs-plugin-shield`**: Keyed CDP `Network.setBlockedURLs` and `Storage.clearDataForOrigin` hooks on `page.family() == BrowserFamily::Chromium` instead of `page.engine() == Engine::Cdp`, restoring `extra_block_hosts` and CDP storage clearing on Chromium WebDriver sessions while keeping Firefox/Safari fallback behavior intact.
- **`seleniumbase-rs-plugin-fetcher`**: Fixed UTF-8 multi-byte char-boundary truncation panic (`floor_char_boundary`) and hardened JS string literal encoding in navigate actions via `serde_json::to_string`.
- **`seleniumbase-rs-plugin-behavior-dataset`**: Fixed `ceil_to_u32(f64::INFINITY)` monotonicity (returns `u32::MAX` instead of `0`), replaced `u32::MAX`-clamping `usize_to_f64` with full 53-bit precision conversion, and deduplicated `MS_PER_MINUTE`.
- **`seleniumbase-rs-plugin-browser`**: Guarded `pick_index` against zero-length slices, eliminated redundant double deep-clone of `entry.fingerprint` in `ProfileSet::save_all`, avoided a temporary allocation in `with_referrer_policy(impl AsRef<str>)`, and broke the intra-crate `MS_PER_SECOND` module cycle.

### Changed

- **Zero-suppression & modularization refactor**: Eliminated ~51 avoidable `#[expect]` / `#![allow]` attributes across all workspace crates via real structural refactors (typed toggle fields on `OwaspConfig`, `extractor::Request`, and `ShieldConfig` preserving exact JSON/TOML boolean wire format and `deny_unknown_fields`, `impl Borrow` / `&Value` borrows, cast-free `TryFrom` / IEEE-754 conversions, cohesive parameter structs, single-binary integration test modules), split all 16 oversized source modules into acyclic submodules (`<= 435` lines), and eliminated all clone-density hotspots across `browser`, `owasp`, `langchain`, and `behavior-dataset`.

## [0.19.0] - 2026-12-29

### Added

- **Zero-dependency `seleniumbase-rs-cert-trust` (`crates/cert-trust`)**: Extracted the pure-Rust, WASM-safe PEM/DER X.509 ASN.1 SPKI SHA-256 extractor (including multi-cert PEM bundles `spki_sha256_pins_from_pem` and auto-detect `spki_sha256_pins_from_bytes`) into a standalone zero-dependency crate shared by `seleniumbase-rs-plugin` and `seleniumbase-rs` core.
- **Unified zero-alloc `antibot_detector::challenge` engine (`plugins/community/antibot-detector`)**: Added an unconditional single-pass Aho-Corasick DFA challenge/WAF/CAPTCHA detector (`ProtectionVendor`, `ChallengeKind`, `WidgetKind`, `ResponseView`, `detect`, `detect_response`, `DEFAULT_CHALLENGE_MARKERS`) shared across `antibot-detector` rules, `plugins/proxy-health`, and `seleniumbase-rs-stealth`.
- **Internal `seleniumbase-rs-security-common` (`crates/security-common`)**: Consolidated shared proxy launch/TLS/loopback helpers and SARIF v2.1.0 report builders across `burp`, `zap`, and `owasp`.
- **Pure-Rust AWS SigV4 S3 uploader in `seleniumbase-rs-plugin-cloud-logging`**: Added `S3Uploader` (`CloudProvider::S3`, `ring`-only SHA-256/HMAC-SHA256 with zero `aws-lc-sys` dependency) superseding legacy core `s3_logging_plugin`.
- **First-class WebDriver BiDi & Multi-Browser plugin support (`seleniumbase-rs-plugin`, `shield`, `browser`, `burp`, `zap`)**: Added `Capability::Bidi(&'static str)`, `HostKind::WebDriverFirefoxBidi` / `HostInfo::webdriver_firefox_bidi()`, `LaunchSettings::{family, set_family, firefox_pref, user_data_dir, set_user_data_dir}`, Firefox/Safari launch & hook support across `shield`, `browser`, `burp`, and `zap`, and completed `plugins/browser` `option_specs()`.
- **Shared WASM-safe primitives in `seleniumbase-rs-plugin` & `extractor`/`crawler`**: Exported canonical `http_origin`/`url_origin`, `glob_match`, `try_join_all`, `write_atomic_private`, `extractor::html::extract_tables`, and `crawler::page_snapshot_script`, eliminating duplicate copies across plugins and `seleniumbase-rs-web`.
- **`seleniumbase-rs-plugin-renderer` (`plugins/renderer/`, built-in feature `renderer`)**: Added a unified Axum 0.8 HTTP rendering and Prerender.io service and `RendererPlugin` (`Plugin`, `Task`, `Configurable`) supporting `GET /health`, `GET/POST /render`, `GET/POST /html`, `GET/POST /screenshot`, `GET/POST /pdf`, `GET /prerender?url=...`, and path-prefixed `GET /{*target}` with dot-notation GET query and POST JSON option parsing, `BotDetector` / `check_request_headers` (search/social/AI crawler UAs, `_escaped_fragment_`, `X-Bufferbot`, loop guards, static asset exclusions), `<meta name="prerender-status-code">` and `<meta name="prerender-header">` extraction with hop-by-hop/CRLF rejection, optional executable `<script>` stripping preserving JSON-LD, bounded LRU TTL `PrerenderCache` (`Cache-Control: no-store`/`private` aware, `X-Prerender-Recache` bypass), `SsrfPolicy::PublicOnly` SSRF protection, `tokio::sync::Semaphore` concurrency bounds, per-request timeouts, URL resource blocking (`block_resources` / `default_block_resources`), CDP `PageRenderBackend`, and offline `MockRenderBackend`.
- **Crawlee-inspired crawl primitives in `seleniumbase-rs-plugin-crawler`**: Added `CrawlRequest`, `EnqueueStrategy`, `EnqueueFilter`, `CrawlRouter` / `CrawlContext` / `RouteHandler` / `RouteOutcome`, `RequestQueue` (FIFO/priority, deduplication, reclaim, atomic persistence), `Dataset` (JSON/JSONL export), `KeyValueStore` (path-safe validated keys + disk persistence), `SessionPool` / `CrawlSession` (error scoring and auto-blocking on `401`/`403`/`429`), `ProxyConfiguration` / `ProxyTier` / `ProxyInfo` (tiered fallback, session stickiness, credential redaction), `ConcurrencySettings` / `AutoscaledPool` (token-bucket + adaptive error/429 scaling), and `CrawlStatistics` / `CrawlStatisticsSnapshot`.
- Added `renovate.json` for automated weekly Cargo, mise, and GitLab CI dependency updates (keeping internal git-pinned `seleniumbase-rs` manually verified), `rustfmt.toml` (`style_edition = "2024"`), and `template/clippy.toml`.

### Fixed

- **`seleniumbase-rs-plugin` (`PluginSet::on_request`)**: Short-circuit immediately on the first blocking network rule, `RequestDecision::Block`, unauthorized `RequestDecision::Fulfill`, hook error, or timeout so downstream intercept hooks are no longer invoked once a request is blocked.
- **`seleniumbase-rs-plugin-batcher` (`ResumeLog`)**: Offloaded `ResumeLog` open and append I/O (`open_async`, `mark_async`) off Tokio worker threads via `tokio::task::spawn_blocking` without holding mutex guards across `.await`.
- **`seleniumbase-rs-plugin-extractor` (`TableData::from_html`)**: Inspected direct table section rows and direct `<th>`/`<td>` child cells so `<th scope="row">` cells stay aligned with columns and nested `<table>` elements no longer corrupt outer headers or rows.
- **`seleniumbase-rs-plugin-imap` (`find_href`)**: Replaced naive substring search with an HTML opening-tag attribute scanner that ignores `data-href=`, comments, and non-tag text while supporting arbitrary whitespace around `=`, single/double/unquoted values, and boolean attributes.

### Changed

- **Version bump & BeautifulRust workspace lints (`0.19.0`)**: Bumped `[workspace.package].version`, internal workspace path crate pins, and `template/Cargo.toml` to `0.19.0`, enabled `[lints] workspace = true` across all 27 workspace crates, and updated `.gitlab-ci.yml` to `UNSLOPPY_VERSION` `v0.10.1`.
- **Workspace dependency consolidation & pruning**:
  - Added workspace `axum` (`0.8`) and `tower` (`0.5`) dependencies and registered the unified `renderer` plugin in `seleniumbase-rs-plugins-builtin`.
  - Removed redundant direct `async-trait` dependencies from 8 community plugins (`antibot-detector`, `behavior-dataset`, `burp`, `cloud-logging`, `ocr`, `owasp`, `visual-cloud`, `zap`), using the `seleniumbase_rs_plugin::async_trait` re-export instead.
  - Consolidated shared `base64`, `reqwest`, `rustls`, `tempfile`, `tracing`, and `url` declarations into root `[workspace.dependencies]`, switched `langchain` to `seleniumbase-rs-plugin-extractor.workspace = true`, and removed redundant `tokio` dev-dependency features already enabled by the workspace.
- **Modularization, CI, template, and docs hygiene**:
  - Split `crates/seleniumbase-rs-plugin/src/set/core.rs` into focused submodules (`traits.rs`, `core.rs`, `hooks.rs`, `network.rs`, `lifecycle.rs`), keeping every production file under 450 lines.
  - Updated `.gitlab-ci.yml` to `MISE_VERSION` `v2026.12.21`, `MBX_VERSION` `v2.6.1`, `UNSLOPPY_VERSION` `v0.10.1`, rolling `rust:bookworm` container image, and `mold` linker (`aqua:rui314/mold`) on Linux `mbx` jobs.
  - Expanded `clippy.toml` with `max-fn-params-bools = 0`, `allow-unwrap-in-tests = true`, `allow-expect-in-tests = true`, and `allow-print-in-tests = true`.
  - Refreshed `template/Cargo.toml` (`rust-version = "1.101"`, `0.19.0` pins, BeautifulRust `[lints]`), `template/src/lib.rs`, `deny.toml` (`BSL-1.0` + comments), `context7.json`, and `README.md`.

## [0.17.0] - 2026-12-26

### Changed

- **Combined `crx` into `seleniumbase-rs-plugin-browser` (`crx` feature, enabled by default)**:
  - Folded `.crx` (CRX3/CRX2), `.zip`, and unpacked Manifest V3 extension loading plus optional service-worker readiness waits into `seleniumbase-rs-plugin-browser` (`pub mod crx`, re-exporting `CrxConfig`, `CrxConfigBuilder`, `CrxError`, `WorkerWait`, `ManifestPolicy`, `archive`, and `unpack`).
  - Added `SessionConfigBuilder` methods (`crx_config`, `extension_zip`/`crx_zip`, `extension_dir`/`crx_dir`, `wait_for_extension_workers`, `extension_worker_timeout_secs`, `require_manifest_v3`) and `BrowserSession::with_extensions`.
  - Exposed flat and nested `Configurable` options on `browser` (`crx`, `crx_zip`/`extension_zip`, `crx_dir`/`extension_dir`, `wait_for_workers`, `worker_timeout_secs`, `require_manifest_v3`) and wired `before_launch`, `on_browser`, `per_launch`, and `on_close` hooks cleanly.
  - Removed the redundant standalone `plugins/crx` (`seleniumbase-rs-plugin-crx`) workspace crate and `crx` feature from `seleniumbase-rs-plugins-builtin`.
  - Modularized `plugins/browser/src/` (`config/`, `crx/`, `hooks.rs`, `io.rs`, `metadata.rs`), eliminated `catch_unwind` in `spawn_blocking_io`, and added semantic toggle enums (`SaveOnClose`, `RestoreTabs`, `InteractiveMode`, `WorkerWait`, `ManifestPolicy`).
- **Polished `tor` as a first-class option inside `seleniumbase-rs-plugin-shield`**:
  - Added flat CLI/config options (`tor_socks`, `tor_control`, `tor_control_auth`, `tor_control_cookie`, `tor_control_password_env`, `tor_isolation`, `tor_require_bootstrapped`) alongside `tor = true | false | { ... }`, documented in `Shield::describe()` and `plugins/shield/README.md`.
  - Added `ShieldConfig` builder helpers (`tor_socks`, `tor_control`, `tor_isolation`, `tor_require_bootstrapped`, `sweep_stale_profiles`, `clear_between_tests`) and semantic `Toggle`/`IntoToggle` support, fixing the stale `.tor_enabled()` snippet in `plugins/shield/README.md`.
- **Workspace hygiene & CI**:
  - Removed obsolete `deslopfy.toml` (replaced by `unsloppy.toml`).
  - Updated `mise.toml` `lint` and `nextest` tasks to check `--all-features` across the consolidated workspace.

## [0.16.1] - 2026-12-26

### Added

- **Expanded passive cybersecurity auditors in `seleniumbase-rs-plugin-owasp`**:
  - Added the `exposure` auditor for exposed dotfiles, debug/admin/schema routes (`/.env`, `/.git/config`, `/actuator`, `/phpinfo.php`, `/swagger.json`, `/openapi.json`), GraphQL `__schema` introspection payloads, `SourceMap` headers/trailers, RFC-1918/cloud-metadata leaks, SQL/framework stack-trace disclosures, and high-confidence secrets/JWTs in observed response bodies (`NetBodies`).
  - Added `Cache-Control: no-store` enforcement on authenticated/session responses and off-origin `Location` open-redirect correlation in `auditors::headers`.
  - Added `javascript:`/`data:text/html` URI checks, third-party `<iframe>` `sandbox` checks, inline `ws://` WebSocket and `sourceMappingURL` checks, Web Storage and HTML comment secret/JWT scanning, and `postMessage('*')` / DOM sink inventory in `auditors::dom`.
  - Added declarative OWASP Pentest-Kit `modules.json` passive rule evaluation (`PtkRuleMatcher`, `evaluate_response`, `evaluate_dom`) and `chromium-unpacked` / `dev.local.json` layout support in `ptk`, plus comprehensive offline integration tests in `tests/cybersecurity_auditors.rs`.

### Changed

- Modularized `plugins/community/owasp/src/` (`types/`, `report/`, `auditors/headers/`, `auditors/dom/`, `plugin/`, `ptk/finding.rs`), reduced `.clone()` density, and added backwards-compatible semantic enums and sealed conversion traits (`ResourceRole`/`IntoResourceRole`, `DeduplicationMode`/`IntoDeduplicationMode`, `CheckToggle`/`IntoCheckToggle`) eliminating all `unsloppy` warnings across the crate.
- Bumped workspace and internal crate versions from `0.16.0` to `0.16.1`.

## [0.16.0] - 2026-12-24

### Added

- **Synthetic response fulfillment in `seleniumbase-rs-plugin`**: Added `FulfilledResponse` and `RequestDecision::Fulfill(FulfilledResponse)` gated by `Capability::NetFulfill` (`net.fulfill`) in `PluginSet::on_request` with deny-overrides semantics (any `Block` still wins, ungranted `Fulfill` blocks the request, and the first granted `Fulfill` wins otherwise), plus `RequestFilter::documents()` for document-only filtering.
- **Scoped task artifact writers in `seleniumbase-rs-plugin`**: Added `ArtifactWriter`, `DirArtifactWriter`, `MemoryArtifactWriter`, and `validate_artifact_path`, wired onto `TaskContext` via `with_artifacts`, `has_artifacts`, and `artifacts(plugin)` (enforcing `Capability::ArtifactsWrite`), along with accessor methods (`browser()`, `input()`, `sink()`, `plugins()`, `clock()`, `prompt()`) on `TaskContext`.
- **Configurable WASM plugins & unified switch policy (`seleniumbase-rs-plugin`, `wasm` feature)**: Implemented `Configurable` (`"wasm"`) for `WasmPlugin` (`path`, `allowed_capabilities`, `max_module_bytes`, `max_memory_bytes`, `fuel_per_call`, `max_value_bytes`) with capability enforcement, and unified `wasm::constants::FORBIDDEN_FLAGS` directly with `switch_policy::REFUSED_SWITCHES`.
- **WebDriver test-hook support & legacy deprecation warning (`seleniumbase-rs-plugin`)**: Updated `HostInfo::supports` to allow `Capability::TestHooks` on `HostKind::WebDriverChromium` and `HostKind::WebDriverOther`, and added a once-per-plugin `tracing::warn!` deprecation log when a non-strict `PluginSet` checks or runs a plugin using `Metadata::legacy()`.
- **`seleniumbase-rs-plugin-shield`**: Added opt-in `sweep_stale_profiles` (safe temporary browser profile sweeping on `before_launch` that skips symlinks, active `SingletonLock` PIDs, recent profiles, and unrelated directories) and `clear_between_tests` (tracks visited document origins across `after_navigate`/`on_response` and clears cookies and origin storage on `on_test_end` via CDP or JS storage fallback on non-CDP engines).
- **`seleniumbase-rs-plugin-crawler`**: Added `use_sitemaps` (`<origin>/sitemap.xml` discovery and in-scope URL enqueueing) and scoped artifact persistence via `TaskContext::artifacts` (`report_output` JSON report, `warc_output` ISO 28500 WARC archive, and `graph_output` JSON `LinkGraphStore`).
- **`seleniumbase-rs-plugin-extractor`**: Added `auto_save` configuration and task-input support to persist per-page extraction JSON artifacts (`extractor/page-NNNN.json`) via `TaskContext::artifacts` (`Capability::ArtifactsWrite`).
- **`seleniumbase-rs-plugin-response-cache` & `seleniumbase-rs-plugin-json-capture`**: Wired `RequestDecision::Fulfill(FulfilledResponse)` with `Capability::NetFulfill` for in-flight cache hits (`block_on_cache_hit`) and registered replay stubs (`block_live_on_replay`), and extracted `response-cache`'s disk store into `src/store.rs`.
- **Community plugin `Configurable` & `Task` integrations**:
  - `antibot-detector`: implemented `Configurable` (`"antibot-detector"`) with strict option validation.
  - `seleniumbase-rs-plugin-checkout`: implemented `Task` (`src/task.rs`) for `store_profile`, `load_profile`, `verify_profile`, and `list_profiles` with encrypted profile storage (`key_hex`).
  - `seleniumbase-rs-plugin-langchain`: implemented `Configurable`, `Plugin`, and `Task` (`LangChainPlugin`, `LangChainConfig`) for `load`, `load_page`, `load_url`, and agent `ToolInput` execution.
  - `seleniumbase-rs-plugin-ocr`: added pinned SHA-256 model verification (`verify_models_dir`, `OcrError::ModelDigestMismatch`) and external `tesseract` CLI execution (`run_tesseract`, `resolve_tesseract_bin`, `TESSERACT_BIN_ENV`, `OcrExtraction`, `OcrLine`) with TSV line/confidence parsing.

### Changed

- Updated `seleniumbase-rs` workspace dependency from `0.17.7` to `0.18.0` (`branch = "main"`).
- Bumped workspace and internal crate versions from `0.15.0` to `0.16.0`.
- Modularized `crates/seleniumbase-rs-plugin/src/network`, `plugins/crawler/src/crawl`, `plugins/extractor/src`, and `plugins/shield/src`, reduced end-of-crawl cloning via `Crawl::into_report`, and documented `# Errors` on all fallible `Plugin` trait hooks.

## [0.15.0] - 2026-12-23

### Added

- **Scoped CA SPKI trust in `seleniumbase-rs-plugin` (`cert_trust`)**: Added `LaunchSettings::trusted_ca_spkis` with deterministic merge/deduplication, pure-Rust X.509 PEM/DER SPKI SHA-256 pin helpers in `cert_trust` (`spki_sha256_pin_from_cert_bytes`, `spki_sha256_pin_from_pem`, `spki_sha256_pin_from_der`, `validate_spki_sha256_pin`, `merge_spki_pins`, `CertTrustError`), and `Capability::LaunchCertTrust` (`launch.cert-trust`, `Risk::High`, non-WASM-grantable, with `consent_summary()`), while keeping `REFUSED_SWITCHES` blocking raw `--ignore-certificate-errors*` switches.
- **`seleniumbase-rs-plugin-zap` (`plugins/community/zap/`)**: Added community OWASP ZAP plugin configuring local proxy + scoped CA SPKI trust, async REST API client with explicit timeouts (root CA fetch, HAR import, passive scan wait, opt-in `ZapScanMode::ActiveOptIn` active scan trigger/status, alert retrieval), JSON / SARIF 2.1.0 / Markdown reporting, and offline mock HTTP tests.
- **`seleniumbase-rs-plugin-burp` (`plugins/community/burp/`)**: Added community Burp Suite plugin configuring local proxy + scoped CA SPKI trust (`http://burp/cert` DER or local cert file), Burp XML `<items>` round-trip exporter, HAR 1.2 and Netscape cookie exporters, optional loopback REST/Montoya API client, and offline mock HTTP tests.

### Changed

- Migrated workspace verification in `mise.toml` and `.gitlab-ci.yml` from `deslop` to `unsloppy` (`UNSLOPPY_VERSION: "v0.6.0"`, installed from `https://github.com/MustCodeAl/unsloppy.git` and cached in `.unsloppy-bin`), keeping backwards-compatible `deslop*` task aliases pointing to `unsloppy` and ignoring `/.deslop/`, `/.deslop-bin/`, `/.unsloppy/`, and `/.unsloppy-bin/` in `.gitignore`.
- Bumped workspace and internal crate versions to `0.15.0`.

## [0.14.2] - 2026-12-22

### Changed

- Updated `seleniumbase-rs` dependency to `0.17.7`.
- Centralized mutex poison recovery into `seleniumbase_rs_plugin::lock_unpoisoned` with `clippy.toml` `disallowed-methods` enforcement, eliminating all 66 scattered `PoisonError::into_inner` calls across workspace crates (`deslop` static error count: `66 -> 0`).
- Added a cached GitLab CI `deslop` job (`v0.5.0`) running `deslop check --severity error`.

## [0.14.1] - 2026-12-15

### Changed

- **Zero-allocation network dispatch (`seleniumbase-rs-plugin`)**: Evaluated O(1) resource kind and HTTP method filters before URL globs in `RequestFilter::matches`, replaced per-call `Vec<char>` allocations in `glob_match` with an allocation-free ASCII/UTF-8 matcher, and eliminated per-response `Vec` collection in `PluginSet::on_response`.
- **Shared HTTP/TLS pools & `TCP_NODELAY` (`cloud-logging`, `visual-cloud`, `imap`, `shield`)**: Reused shared `OnceLock<reqwest::Client>` pools in `cloud-logging` and `visual-cloud`, cached `TlsConnector` in `imap`, and enabled `TCP_NODELAY` before SOCKS5/Tor/IMAP handshakes.
- **Hot-path plugin performance (`proxy-health`, `browser`, `crawler`, `extractor`, `crx`, `response-cache`)**: Switched `ProxyHealth` ledger eviction to O(1) `VecDeque` with zero-alloc ASCII case-insensitive body scanning and single-lock updates; offloaded blocking container I/O, pipelined CDP overrides, and added adaptive selector polling (`15 ms → 150 ms`) in `browser`; parsed each discovered URL once with allocation-free globs in `crawler`; cached table selectors and cut duplicate DOM queries in `extractor`; streamed plain `.zip` archives without 64 MiB buffer duplication in `crx`; and normalized keys once in `response-cache`.

## [0.14.0] - 2026-12-15

### Added

- **Typed `OptionSpec` metadata (`seleniumbase-rs-plugin`)**: Added `OptionSpec` (`name`, `kind`, `default_value`, `required`, `description`) and `Metadata::option` / `Metadata::options` across the plugin API crate and built-in plugins (`shield`, `browser`, etc.) so `sbrs plugin info` and MCP `plugin_info` can inspect plugin option schemas.
- **Multi-browser support in `seleniumbase-rs-plugin-browser`**: Added `TargetBrowser` (`Chromium` with `chrome`/`edge`/`brave`/`opera`/`vivaldi` aliases, `Firefox`, `Safari`), `BrowserSession::{for_firefox, for_safari}`, Firefox `before_launch` locale/UA preferences, non-CDP WebDriver BiDi identity preload scripts, graceful cookie degradation on non-Chromium engines, and all 14 `OptionSpec` declarations.

### Changed

- **Workspace hygiene, CI, and tooling**: Cleared all `cargo deslopfy` and comment-hygiene findings across workspace crates, updated locked dependencies, expanded portable `mise.toml` tasks, and upgraded `.gitlab-ci.yml` to `mbx` + `cargo-nextest`.

## [0.13.0] - 2026-12-03

### Added

- **`seleniumbase-rs-plugin-visual-cloud` (`plugins/community/visual-cloud/`)**: Added community plugin for uploading visual regression snapshots to Percy (`PercyUploader`) and Applitools Eyes (`ApplitoolsUploader`) with `Plugin`, `Configurable`, and `Task` support and mock-HTTP tests.

### Changed

- **Workspace cleanliness & architecture**: eliminated all `cargo deslopfy` findings and `deslop-please` architecture diagnostics across all 21 workspace crates with zero suppressions or allowlists.
- **Community plugins layout**: grouped the nine community plugin crates under `plugins/community/` and updated workspace paths (`seleniumbase-rs-plugin-langchain` path to `extractor`, `README.md`).
- **`seleniumbase-rs-plugin`**: flattened `hooks/` into `handles.rs` and `set/{nav,task_io,testhook}.rs`, lifted `network.rs`, `launch.rs`, `capability.rs`, and `metadata.rs`, separated `set/audit.rs` from `set/core.rs`, encapsulated `Sandbox::memory`, and added `PluginError::{ConfigSource, Cause}` with `is_config`, `config_message`, `is_other`, and `other_message` helpers.
- **`seleniumbase-rs-plugin-testing`**: encapsulated `Recorder` fields behind accessor methods and entered a current-thread Tokio runtime inside `block_on` when no reactor is active.
- **Plugin encapsulation & typed errors**: decoupled and encapsulated internals across `browser` (`Store::peek_identity`, `CookieError::Invalid`), `crawler` (`src/url.rs`, `WebUrl`, `Crawl`), `fetcher` (`TaskInput::jobs`), `shield` (`Tor::fresh`, `Tor::apply_cookie_read_capability`), `behavior-dataset` (slice-based export helpers), `cloud-logging` (`CloudUploadError::InvalidTargetUrl`), and `owasp` (`DomSnapshot`, `ptk/types.rs`, `AuditSession` validation helpers).

## [0.12.0] - 2026-12-01

### Changed

- **`seleniumbase-rs-plugin-langchain`**: enabled `features = ["webdriver"]` on the workspace `seleniumbase-rs` dependency so `BaseCase` (`load_base_case`, `execute_base_case`) continues to build against `seleniumbase-rs` 0.15.0 (where `default = ["webdriver"]` must be opted into when `default-features = false`). `seleniumbase-rs-plugin-behavior-dataset` stays `default-features = false`.
- **Workspace & CI**: aligned the workspace `seleniumbase-rs` requirement to `0.15.0`, bumped workspace crate versions to `0.12.0`, added `[tools]` to `mise.toml`, and switched `.gitlab-ci.yml` jobs to run through `mise`.

## [0.11.0] - 2026-11-29

### Added

- **`seleniumbase-rs-plugin-fetcher`**: Added `ReferrerPolicy`, `ReferrerRule`, `ReferrerRuleSet`, and `referrer_policy` / `referrer_rules` options (moved from `seleniumbase-rs` core).
- **`seleniumbase-rs-plugin-browser`**: Added `ProfileSet` with `(user_agent, canvas, webgl, timezone, screen)` `BucketSignature` anti-collision provisioning, AES-256-GCM at-rest encryption (`SBRSBRW1`), `with_encryption_key`, `save_profile`, `load_profile`, `user_data_dir`, `ProfileReferrerRule` (`referrer_policy` / `referrer_rules`), and `geo::catalog()`.
- **`seleniumbase-rs-plugin-batcher`**: Added `HostQueue`, `qps_per_host` per-host rate limiting, and `429 Retry-After` cooldown retries (`parse_retry_after`).
- **`seleniumbase-rs-plugin-crawler`**: Added `crawler::graph` (`LinkGraphStore`, `LinkGraphDiff`, `PageRankMetric`).
- **`seleniumbase-rs-plugin-checkout`**: Added `CheckoutFlow::{swap_proxy, run_stage, run_stage_with_proxy_retry, run_flow_with_proxy_retry}`.
- **`seleniumbase-rs-plugin-proxy-health`, `json-capture`, `response-cache`**: Added bounded credential-redacted `EgressLedgerEntry` ledger (`ledger()`, `drain_ledger()`) to `proxy-health`, JSON capture & replay stubs in `json-capture`, and disk-backed normalized/bucketed response caching in `response-cache`.

### Changed

- **`seleniumbase-rs-plugin` (`wasm` feature)**: moved the sandboxed `wasmi` WebAssembly plugin host out of `plugins/wasm` into an opt-in feature (`features = ["wasm"]`, `seleniumbase_rs_plugin::wasm`) of the plugin framework crate itself.
- **`seleniumbase-rs-plugin-shield` (`tor` feature)**: folded Tor SOCKS5 routing and per-context circuit isolation from `plugins/tor` directly into `shield` behind `default = ["tor"]` (`shield.tor = true` or `[plugins.shield.tor]`), making `shield` the single privacy-hardening plugin.
- **`seleniumbase-rs-plugin-crx`**: unified all Chromium extension loading (`.crx`, `.zip`, and unpacked Manifest V3 folders plus optional `wait_for_workers` / `worker_timeout_secs`) into `crx` with zero conflict against `browser`.
- **`seleniumbase-rs-plugin-browser`**: reworked into containerized persistent browser sessions (Format v2 persisting cookies, `localStorage`/`sessionStorage`, open tabs, and regional identity with `ttl_secs`, 40+ built-in country geolocation presets, `sticky`/`round-robin`/`per-context` proxy IP auto-rotation, interactive login capture, and dynamic SPA flow execution via `sbrs plugin run browser`).
- **`seleniumbase-rs-plugins-builtin`**: trimmed built-ins to seven plugins (`shield`, `crx`, `browser`, `fetcher`, `extractor`, `batcher`, `crawler`), moving `imap` and `block-resources` to standalone community plugins while keeping their crates in `plugins/imap` and `plugins/block-resources`.

## [0.10.0] - 2026-11-26

### Changed

- `seleniumbase-rs-plugin-behavior-dataset`: migrated `Behavior`, `Humanizer`, `KeyAction`, and `Rng` imports from removed `seleniumbase_rs::evasion::{behavior, humanize}` to `seleniumbase_rs::sb_cdp::human::{behavior, humanize}` for compatibility with `seleniumbase-rs` 0.10.0.
- `seleniumbase-rs-plugin-langchain`: switched `seleniumbase-rs` dependency to `{ workspace = true }` so the entire workspace resolves one unified `seleniumbase-rs` 0.10.0 revision.

## [0.9.4] - 2026-11-26

### Added

- `seleniumbase-rs-plugin-behavior-dataset`: added live-site user journey exploration
  (`live::SiteExplorer`, `BehaviorDatasetPlugin::explore_page`, `DISCOVER_SITE_ELEMENTS_JS`)
  discovering visible DOM targets, dispatching curved minimum-jerk pointer trajectories,
  wheel scrolls, and keystroke-by-keystroke typing via CDP `Input.*` (with safe JS
  fallback on non-CDP handles), following same-origin links up to `max_pages`, and
  recording `page_url`, `action_path`, and `target_selectors` on `DatasetSample`, while
  retaining offline batch synthesis when `url` is `None`.
- `seleniumbase-rs-plugin-owasp`: rewrote `PAGE_AUDIT_JS` as an async IIFE awaiting
  `window.PTK_AGENT` Promise-returning methods (`scanStatus`/`getScanStatus`,
  `getFindings`, `exportFullReport` retrieval plan), added `target_url` alias support in
  `Task::run`, and added passive `auditors::forms` (`OwaspConfig::forms`) checking form
  `action` transport, `GET` password forms, missing CSRF hidden fields on `POST` forms,
  and missing `autocomplete` on sensitive inputs.
- `seleniumbase-rs-plugin-cloud-logging`: new standalone plugin crate for uploading test
  artifacts to Google Cloud Storage (`GcsUploader`) and Azure Blob Storage
  (`AzureBlobUploader`) on `on_close` or `Task::run`.
- `seleniumbase-rs-plugin-ocr`: new standalone plugin crate for OCR model cache
  resolution (`OCR_MODELS`, `resolve_models_dir`), PNG header validation, and `Task::run`.
- `seleniumbase-rs-plugin-extractor`: added offline `html` extraction module (`markdown`,
  `metadata`, `json_ld`, `table`, `form`) backed by `ExtractError`, plus optional `ai`
  feature (`AiPromptBuilder`, `parse_ai_response`, `parse_ai_records`) without an HTTP client.

### Changed

- `seleniumbase-rs-plugin-crawler`: removed dependency on `seleniumbase-rs` core `crawler`
  types by restoring self-contained `robots` and `sitemap` implementations.

## [0.9.3] - 2026-11-25

### Added

- `seleniumbase-rs-plugin-block-resources`: upgraded resource blocking to support declarative CDP
  `ResourceKind` interception (`Image`, `Media`, `Font`, `Stylesheet`, `Script`) via `Plugin::network`,
  ensuring dynamic query and CDN image URLs (e.g. `/_next/image?url=...`, avatar endpoints) are blocked
  directly at the protocol level, in addition to URL wildcard patterns.
- `seleniumbase-rs-plugin-fetcher`: added full browser navigation and DOM rendering mode (`mode: "navigate"`)
  supporting `wait_for` selector synchronization, explicit `wait_ms` delays, `scroll_y` auto-scrolling,
  and base64 `screenshot` capture alongside in-page JavaScript `fetch`.
- `seleniumbase-rs-plugin-extractor`: added dynamic SPA synchronization with `wait_for` selector polling,
  `wait_ms` delays, `scroll_y` infinite-scroll expansion, and clean readability-to-`markdown` export.
- `seleniumbase-rs-plugin`: two methods of `BrowserHandle`, both with a default
  body so no host or plugin has to change: `clock() -> Option<Clock>` (`None`),
  a clock for sleeping and time limits inside a hook such as `on_browser`, which
  gets no task context; and `async extension_workers() ->
  Result<Vec<ExtensionWorker>>` (`PluginError::NotSupported`), the service
  workers of the extensions the browser loaded that are running now. The new
  `ExtensionWorker { id, url }` is `#[non_exhaustive]`. `Guarded` passes both on,
  which it has to: without that the trait defaults would hide the host's own
  answers from every plugin. `Guarded::clock` gives the set's clock (else the
  host handle's own) only to a plugin that holds `Capability::Clock`, which
  makes that capability mean something for the first time; `extension_workers`
  needs `Capability::LaunchExtensions`. No `Capability` variant and no
  `HostInfo` flag was added: `HostInfo::supports` answers per capability, so it
  cannot say whether a host implements one method; a host that does not makes
  the plugin that needs it fail at its first use, naming the option. The core
  has to implement `extension_workers` (see the notes of the `browser` plugin).
  A version bump is the owner's call.
- `seleniumbase-rs-plugin-testing`: `RecordingBrowserBuilder::{workers,
  clock}` and `RecordingBrowser::replying` (a script of `extension_workers` snapshots, one per call
  with the last repeating; a clock; canned answers to browser-level commands),
  `failing("extension_workers")`, `Call::ExtensionWorkers`, and
  `block_on_advancing(&ManualTimer, step, future)`, which moves the timer on
  whenever the future is pending so poll loops and time limits finish in a test.
  `Call` is now `#[non_exhaustive]`: a `match` on it from outside the crate needs
  a wildcard arm.
- `seleniumbase-rs-plugin-browser`: the options of the design that were left out
  of the first release. All are off by default, and a combination that makes no
  sense is a `PluginError::Config` that starts with `browser:` and names the
  option, when the plugin is built:
  - `wait_for_workers` and `worker_timeout_secs` (1 to 30, default 10): in
    `on_browser`, wait until each extension this plugin loaded whose manifest has
    a `background.service_worker` has a running worker (polled every 250 ms with
    `BrowserHandle::extension_workers` and `clock`). It is **off by default**, not
    on as in the ADR: a host without `extension_workers` would fail every config
    that loads an extension. The instance asks for `Capability::Clock` and for a
    limit of the wait plus 5 s for `on_browser` (the set's default is 10 s).
    Extensions without a service worker and extensions another plugin loaded are
    not waited for. A host that cannot list workers, that reports no id for an
    extension (WebDriver), or a set without a timer fails the launch with a
    message that names `wait_for_workers`; a timeout names the extensions and
    the time.
  - `session`, `save_on_close` and `session_dir` (not in the ADR; default
    `saved_sessions` in the working directory, made absolute when the plugin is
    built): the cookies of the browser's default context are put back at launch
    from `<session_dir>/<session>.json` and, with `save_on_close`, written in
    `before_close`, through `Storage.getCookies` and `Storage.setCookies`. Only
    cookies: localStorage and sessionStorage need a tab list the API cannot give
    (`cdp:Target` is Critical). The file is written through a temporary file made
    with mode `0600` and renamed over the target; a folder the plugin makes gets
    `0700`; a symbolic link or a folder at the target is refused; the folder is
    tested for writing at launch. Reading refuses a file larger than 8 MiB, with
    more than 5000 cookies, corrupt or of another version, drops cookies that
    expired, and sends only `name`, `value`, `domain`, `path`, `expires`,
    `httpOnly`, `secure`, `sameSite`, `priority`, `sourceScheme`, `sourcePort`
    and `partitionKey`. No error, task result or `Debug` output carries a cookie
    value (a syntax error names a line and a column; a browser message that
    repeats a value has it removed). Saving is refused where there are no Unix
    file permissions. Capabilities: `cookies.write`, with saving `cookies.read`
    and `host.fs.write` for the folder, `host.fs.read` for the file.
    `save_on_close` needs a host that runs `before_close`, which only the pure
    CDP engine does: on the WebDriver host `on_browser` fails naming the option
    before anything is restored, and a pure CDP browser dropped without
    `Browser::close` saves nothing.
  - `interactive` and `pause_message`: `Plugin::task` returns the plugin only
    when `interactive` is on. `sbrs plugin run browser --headed --input
    login.json` opens a tab (`url` of the input, `http` or `https` only), waits on
    the host's prompt for a person to sign in, saves the session and returns
    `{"session", "cookies"}`. The plugin requires `Requirements::HEADFUL` and
    `Capability::Task` (so a headless launch and the WebDriver host are refused
    at the check); a prompt that cannot wait (`NoPrompt`, MCP) fails with
    "`interactive` needs a person at the keyboard"; an unwritable folder is found
    out before the person is asked.
  - `describe()` lists `cookies.read`, `cookies.write`, `clock`, `task` and
    `page.navigate` as optional, so `sbrs plugin info browser` stays truthful.
    The tests use fakes only; nothing has run in a real Chrome.
- A design note for the three groups of options:
  `docs/design/browser_session_options.md`.
- `seleniumbase-rs-plugin-tor`: the `tor` plugin (category Privacy, a Chromium
  browser the program starts, pure CDP engine). It sends the browser's traffic
  through a local Tor daemon's SocksPort (`127.0.0.1:9050` unless `socks` says
  otherwise). It never installs, starts or stops Tor and talks to loopback
  addresses only: a `socks` or `control` address that is not loopback is a
  configuration error. In `before_launch` it refuses a launch that already has a
  proxy, checks that something answers as a SOCKS5 proxy (and, with `control`,
  `control_auth` and `require_bootstrapped`, that Tor finished bootstrapping),
  starts a local forwarder, points `LaunchSettings::proxy` at it, adds the
  host-resolver rule `MAP * ^NOTFOUND , EXCLUDE 127.0.0.1 , EXCLUDE localhost`
  (names go to Tor as names, so `.onion` services work), turns QUIC off, sets the
  WebRTC policy `disable_non_proxied_udp` and the preference
  `net.network_prediction_options = 2`, and seals the proxy, the proxy of new
  contexts and the WebRTC policy. Chrome sends no SOCKS credentials (and goes
  direct for a proxy URL that has a user name), so the forwarders supply them:
  every forwarder gives Tor an isolation parameter of its own, and with
  `isolation = "per-context"` (the default) every browser context gets a
  forwarder of its own through `before_context`, which Tor's `IsolateSOCKSAuth`
  puts on its own circuits; `isolation = "browser"` shares one. The optional
  control port reads the bootstrap state only, with a `SAFECOOKIE` cookie file
  or a password taken from an environment variable (never an option). There is
  no new-identity call. The tests use a fake SocksPort and a fake control port;
  nothing was run against a real Tor daemon (an `#[ignore]`d test needs one),
  and what the design assumes of Chrome was checked with Chrome 156 against a
  fake SOCKS5 listener only (see the plugin's README).
- `seleniumbase-rs-plugins-builtin`: the `tor` feature and a registry entry for
  it, last in `registry()` after `imap`, and the re-export
  `seleniumbase_rs_plugins_builtin::tor`. The registry lists plugins in the order
  they were added; a set runs them by category, so `tor` still runs after
  `browser` in either insertion order. The registry tests list it with the
  feature and not without, build it from default options and from
  `isolation = "browser"`, refuse a `socks` address that is not loopback, an
  unknown option, an unknown isolation and a control password option, build it
  with a control port and a cookie file, and check the set on the CDP engine
  with no Tor daemon (the SOCKS probe runs in `before_launch`, not in `check`).
  Both strict sets of every built-in gain `tor`. They use no network.

- `seleniumbase-rs-plugin-browser`: the `browser` plugin (category Extension,
  a Chromium browser the program starts). Its two options are Python
  SeleniumBase's `--extension-zip` and `--extension-dir`: `extension_zip`
  (`.zip` and `.crx` files; the format is read from the first bytes, a `.crx`
  signature is not verified) and `extension_dir` (unpacked folders), each a list
  or a comma-separated text. Archives are unpacked, with the code of the `crx`
  plugin, into a temporary folder that belongs to one browser and is deleted
  when it closes (each launch gets a fresh instance, so closing one pooled
  browser deletes only its own); folders are loaded where they are and never
  changed. Everything is checked before the browser starts: a path that does
  not exist, a file of the wrong kind, a bad archive or an extension that is not
  Manifest V3 fails the launch with the option and the path in the message, and
  an explicit `--headless=old` is refused. The plugin adds the folders to
  `LaunchSettings::extensions` and no switch. It conflicts with `crx`: one
  extension loader per set. Capabilities: `LaunchExtensions`, `host.fs.read` for
  the configured paths and, with archives, `host.fs.write` for a temporary
  folder. The tests drive the plugin through a plugin set; nothing has run in a
  real Chrome. The worker, session and sign-in options came after (see above).
- `seleniumbase-rs-plugins-builtin`: the `browser` feature and a registry entry
  for it, last in `registry()` after `crawler`. `browser` and `crx` cannot share
  a set: `Registry::plugin_set` only refuses a duplicate name, so a set with both
  builds and then fails `PluginSet::check` and `check_with` with
  `PluginError::Conflict`. The registry tests build the other built-ins once
  with `crx` and once with `browser`, and assert the conflict.
- `seleniumbase-rs-plugin-imap`: the `imap` plugin (category Testing) with the task
  `wait_for_email`. It waits in an IMAP mailbox, read only and over IMAPS (built
  on `async-imap`, `tokio-rustls` and `mail-parser`), for an email that matches
  `from`, `subject_contains` and `since_secs`, and records its sender, subject,
  date, text, first one-time code and first link. The password comes from the
  environment variable `password_env` names and is never an option. It
  declares `task` and `host.net:any`, keeps no state (each wait opens its own
  connection) and has no option to turn TLS or the certificate check off. A
  WebDriver host offers no tasks, so `check_with` refuses a set with it there for
  `task`, as it does every task plugin; the CDP engine runs it, and
  `Imap::wait_for_email` can be called directly on any engine. An empty `host`
  says "imap: `host` is required". The connection code has only been tried by
  an `#[ignore]`d test that needs a real mailbox; no test drives it against a
  server.
- `seleniumbase-rs-plugins-builtin`: the `imap` feature and a registry entry
  for it, last in `registry()` after `browser`, and the re-export
  `seleniumbase_rs_plugins_builtin::imap`. The registry builds the plugin from
  `host`, `user` and `password_env`; the variable must be set when it is built
  and the error names it. The registry tests list it with the feature and not
  without, refuse an unknown option, a `password` option, a missing host and an
  unset password variable, check the set on the CDP engine, and add `imap` to
  both strict sets of every built-in (the one with `crx` and the one with
  `browser`). They use no network.
- `seleniumbase-rs-plugin-shield`: the `shield` plugin (category Privacy). It
  turns off Chromium's background telemetry (verified switches and features, and
  at the `strict` level a resolver rule per browser-process host), sets privacy
  preferences, applies Chrome's `disable_non_proxied_udp` WebRTC policy, adds a
  relay-only `RTCPeerConnection` shim, blocks third-party cookies, blocks
  `extra_block_hosts` (subdomains and any port) with a raw
  `Network.setBlockedURLs`, and refuses a persistent profile. Typed options with
  `deny_unknown_fields`. `clear_between_tests` and `sweep_stale_profiles` wait
  for plugin API hooks that do not exist: both default to `false` and `true` is
  a configuration error until they work.
- `seleniumbase-rs-plugin-fetcher`: the `fetcher` plugin (category Core, Chromium
  over CDP). Declarative network rules through `network()`: `strip` fails whole
  kinds of resource (never documents), `block` fails URL patterns, `headers` adds
  request headers (to every request or only to `header_urls`; framing headers and
  line breaks are refused), and `capture` records matching responses in a log
  bounded by `max_captures` and `max_body_bytes` (`Fetcher::captured`,
  `take_captured`). `Cookie`, `Authorization`, `Proxy-Authorization` and
  `Set-Cookie` stay redacted in a record: the plugin does not hold
  `net.sensitive`. It is also a `JobRunner` (`{"url"}` gives `{url, status, mime,
  text, truncated}` through an in-page `fetch` with the browser's cookies; the URL
  travels as a JSON literal) and a `Task` (`{"urls": [...]}`, one tab, one sink
  line per URL, a pause between fetches, the site's front page opened first so
  the fetch is same-origin). Capabilities: `net.intercept`, `net.observe`, `task`,
  `page.evaluate`, `page.navigate`; optional `net.bodies`.
- `seleniumbase-rs-plugin-extractor`: the `extractor` plugin (category Core,
  Chromium over CDP). `Extractor::discover` finds JSON-LD blocks, tables and
  groups of repeated elements and returns typed `Schema`s (`text`, `number`,
  `money`, `date`, `url`); `extract` and `extract_values` read records with one,
  and a value that is missing or does not fit becomes a `Problem`, not an error;
  `Schema::json_schema` describes the records. A `select` map of CSS selectors
  reads exactly what it names, and a job can also return the page text, links,
  tables and meta data. The page script is pure and stops at `max_nodes`. It is a
  `JobRunner` and a `Task` (`{"urls": [...], "extract": {...}}` or `{"jobs":
  [...]}`, one sink line per page). Capabilities: `page.evaluate`,
  `page.navigate`, `task`. The `auto_save` option of the design is not provided:
  the plugin host has no artifact API yet. Chrome tests (`extractor_chrome.rs`)
  are `#[ignore]`d.
- `seleniumbase-rs-plugin-batcher`: the `batcher` plugin (category Environment,
  Chromium over CDP). Its task takes `{"jobs": [...]}` and runs each job through
  a job runner, the built-in `open` (opens a URL, answers `{title, url}`) or the
  `runner` of another plugin in the set such as `fetcher` or `extractor`, which
  gets the tab with its own capabilities only. `concurrency` (default 2, up to
  32) tabs work at a time; jobs go to a browser context in chunks of
  `chunk_size` (25), one context after the other, and the context and its tabs
  are closed after each chunk. Each attempt has a tab of its own and the time
  limit `job_timeout_secs` (60); a time limit, a browser error or a failing hook
  is tried again up to `retries` times (1) after `backoff_ms` (500), twice that,
  and so on; a policy denial (a cancelled navigation, `ERR_BLOCKED_BY_CLIENT`)
  and a bad job are never tried again, and a missing capability ends the run.
  One line per job goes to the sink, `{chunk, index, job, outcome}`, in the order
  the jobs finish or, with `ordered`, in the order of the input; the summary is
  `{total, ok, failed, skipped, retried, chunks}`. `resume_file` lists the jobs
  that finished (a hash of the runner and the job, no job text), so a second run
  skips them. `warm_up` takes the tab to the job's site first (on for `fetcher`).
  Capabilities: `task`, `contexts`, `page.navigate`, `page.evaluate`, and the
  resume path when set. The only new dependency is `futures-util` (`std` only).
- `seleniumbase-rs-plugin-crawler`: the `crawler` plugin (category Testing,
  Chromium over CDP) for sites you own or may test. As a `Task` (`sbrs plugin
  run crawler`, input `{"start": [...], "resume": true}`) it crawls `a[href]`
  links breadth first in one tab: scope `same-origin`, `same-site` or `{hosts}`,
  `include`/`exclude` globs, links normalised and deduplicated, `max_depth` (3),
  `max_pages` (500, at most 50000), `delay_ms` (1000), robots.txt read in the tab
  and obeyed unless `respect_robots = false` (`sbrs` group before `*`, longest
  rule, `Crawl-delay`), page-level `nofollow`. It writes one sink line per page
  (`url`, `depth`, `from`, `status`, `title`, `links`, `queued`, or `error`) and
  returns a `Report` (`pages`, `edges`, `broken`, `js_errors`, `unreached`,
  `robots_blocked`, `truncated`, `passed`, `summary`). A page is broken above
  `expect.max_status` (399) or when it does not load (counted as 404); the
  summary uses the wording of Python's `assert_no_404_errors`. As a test plugin
  it cancels navigation outside the scope while a crawl runs
  (`before_navigate`), records console errors from `Runtime.exceptionThrown` and
  `Log.entryAdded`, and fails the next `on_test_end` with the summary unless the
  report passed (`expect.must_reach`, `expect.no_console_errors`). An optional
  `state_file` (temporary file and rename) resumes a stopped crawl when the
  options that choose the pages are unchanged. Capabilities: `task`,
  `page.navigate`, `page.evaluate`, `net.observe`, `test.hooks`; with a state
  file also `host.fs.read` and `host.fs.write` for that file. The
  `#[ignore]`d `crawler_chrome` test passed in headless Chrome against a local fixture site (a stand-in tab, not the host's CDP engine).


- `seleniumbase-rs-plugins-builtin`: one cargo feature per built-in plugin
  (`shield`, `block-resources`, `crx`; none on by default), re-exports, and
  `registry()`, a `Registry` with every enabled plugin. The `wasm` host is not
  included because it has no `Configurable` implementation.
- `seleniumbase-rs-plugin` 0.1.3: the hook surface of plugin phase 2, all
  additive. New `Plugin` hooks with default bodies: `before_navigate` (a
  `NavDecision` of `Continue`, `Redirect` or `Cancel`), `after_navigate`,
  `on_request` (`RequestDecision::Continue` or `Block`), `on_response`,
  `on_protocol_event`, `before_context`, `on_context_created`,
  `on_context_closed`, `before_close`, `on_test_start` and `on_test_end` (a
  `TestVerdict` of `Keep` or `Fail`). New declarations: `network()` (a
  `NetworkInterest` of rules the host runs, `observe` filters and `intercept`
  filters), `protocol_events()`, `task()` (`Task`, `TaskContext`, `Sink`,
  `Prompt`) and `job_runner()` (`JobRunner`). New handle methods, all
  defaulting to `PluginError::NotSupported`: `BrowserHandle::{id, extensions,
  new_context, new_page}`, `PageHandle::{id, context, url, navigate,
  block_urls, close}`, and the `ContextHandle` trait. `PluginSet` has one
  dispatcher per hook with these rules: the first `Cancel` wins and no
  navigation happens; redirects apply in order, at most five, only to `http`,
  `https`, `about:blank` and `data:` addresses and only with `page.navigate`;
  any `Block` wins for requests and a failing `on_request` blocks; failing
  verdicts join with `; `; hooks behind `contexts`, `net.intercept`,
  `net.observe` and `test.hooks` reach only plugins that hold the capability;
  `Cookie`, `Authorization`, `Proxy-Authorization` and `Set-Cookie` headers
  read `[redacted]` without `net.sensitive`; response bodies need `net.bodies`
  and a `max_body`; a changed context proxy needs `launch.proxy` and honours
  `Seals::CONTEXT_PROXY`. `check` also refuses a `network()` or `task()` the
  plugin has no grant for. `Timer`, `Clock` and `PluginSetBuilder::timer` give
  tasks sleeps and time limits without a runtime. `config::options` reads typed
  options (`unknown option` errors name the plugin). A plugin written for 0.1.0
  compiles and behaves as before (`tests/legacy.rs`).
- `seleniumbase-rs-plugin-testing` 0.1.3: `Call::{Navigate, Url, Close,
  BlockUrls, NewContext, NewPage, Dispose}`, `RecordingPage::{evaluating, at,
  in_context}` and `RecordingPageBuilder::id` (clonable), `RecordingBrowser::failing` and
  `RecordingBrowserBuilder::{contexts, extensions}` with live and peak counts of contexts and tabs and
  `FakeContext`, `ManualTimer`, `drive_request`, `drive_response` and `VecSink`.
- `seleniumbase-rs-plugin` 0.1.3: a plugin cannot take the host down. A panic
  in any hook is caught and becomes `PluginError::Panicked { plugin, hook }`
  (the dispatchers of `before_launch`, `on_browser`, `on_page_created` and
  `on_close` now go through the same `run_hook` as the new hooks). A set that
  has a timer (`PluginSetBuilder::timer`) cuts every hook off at its limit with
  `PluginError::Timeout`: `before_navigate` 5 s, `on_request` 2 s (the request
  is blocked), `on_test_end` and `before_launch` 30 s, every other hook 10 s.
  `Metadata::budget` can ask for another limit per hook (`Budgets` gained
  `before_navigate`, `on_request`, `on_test_end`, `before_close`, `on_close` and
  `other`), at most four times the default (`Budgets::{default_for,
  limit_for}`); without a timer nothing times out. Every browser, tab and
  context handle a hook gets is a `Guarded<H>` made for that plugin: a protocol
  command needs the capabilities `cdp_policy::required` names (a plugin with
  `raw:cdp` may send any other command), `Fetch.*`, `Target.setAutoAttach`,
  `Browser.close`, `Browser.crash` and `Browser.crashGpuProcess` are refused for
  every plugin (`cdp_policy::host_owned`), a raw `Network.setBlockedURLs` is
  turned into `PageHandle::block_urls` (and sent as it was on a tab that does
  not offer that), `navigate` inside `before_navigate` and `new_page` or
  `new_context` inside a page or context hook fail with `PluginError::Reentrant`,
  and handles opened through a guarded handle are guarded too.
  `PluginSet::{guarded_browser, guarded_page, guarded_context}` guard a handle
  for work outside the hooks, such as a task. Tests in `tests/guard.rs`.

### Changed

- Breaking, before 1.0: setters that only stored a field moved off `with_*`.
  `SessionConfigBuilder` (`SessionConfig::builder` / `into_builder`; `zip`,
  `dir`, `wait_for_workers`, `worker_timeout_secs`, `session`,
  `save_on_close`, `session_dir`, `interactive`, `pause_message`; `build`
  runs the old checks and returns `Result`). `LimitsBuilder` (the four
  limits; `build` returns `Limits`, and `0` is still allowed).
  `PluginSet::with_timer` is `PluginSetBuilder::timer`
  (`set.into_builder().timer(t).build()`); `with`, `with_shared`,
  `with_trusted`, `with_grants` and `with_grants_shared` stay.
  `RecordingPageBuilder::id` and
  `RecordingBrowserBuilder::{contexts, extensions, workers, clock}`;
  `evaluating`, `at`, `in_context`, `failing` and `replying` stay on the
  fakes. `TaskContext`'s `Debug` no longer prints the task input.

- The crates are at version 0.1.3.
- `HostInfo` for WebDriver hosts no longer offers `Task` and `TestHooks`, so
  `PluginSet::check_with` refuses a plugin that needs them there (they were
  already refused for `Contexts` and the `Net*` capabilities).
- `seleniumbase-rs-plugin-testing`: `Call` has new variants, so an exhaustive
  `match` on it needs an arm for them.
- `seleniumbase-rs-plugin`: the `config` module is public (its items were
  already re-exported at the crate root).
- `seleniumbase-rs-plugin`: a plugin's raw `Network.setBlockedURLs` reaches the
  tab as `block_urls`, so a recording tab shows `Call::BlockUrls` where it
  showed `Call::Send("Network.setBlockedURLs", ..)`; the tests of
  `block-resources` and `wasm` and `tests/legacy.rs` were updated to match.
  A plugin that sends a command without the capability the table names (for
  example `Network.getCookies` without `cookies.read`) now gets an error; the
  legacy capability set (`raw:cdp`) still covers every command the host does
  not keep for itself.
- `seleniumbase-rs-plugin`: `PluginError` has two new variants, `Panicked` and
  `Reentrant`.
- `seleniumbase-rs-plugin-imap` (security): `password_env` must now start with
  `IMAP_`, `MAIL_` or `SB_` (capitals, as written), after the existing rule that
  it is a plain variable name. The plugin sends the password to `host`, so a
  settings file that came with a cloned project could name
  `host = "attacker.example"` and `password_env = "GITHUB_TOKEN"` and have that
  token sent to the attacker's server (over TLS, checked against the attacker's
  own certificate) once the operator passed `--plugin imap`. Any other name is
  refused when the plugin is built, before the variable is read, with
  "imap: `password_env` must name a variable starting with IMAP_, MAIL_ or SB_
  (got `GITHUB_TOKEN`)": the message names the rule and never a value, and it
  repeats the name only when it looks like a variable name (capitals, digits and
  `_`); for a name with lowercase letters, which may be a password pasted into
  the option, the message ends after `SB_`, and the "is not set or is empty"
  error leaves such a name out the same way. A configuration that named another
  variable, such as `PATH` in
  the registry tests, must rename it. The README, the `ImapConfig` and crate
  documentation and the tests say the same; the registry tests of
  `seleniumbase-rs-plugins-builtin` use `SB_BUILTIN_IMAP_TEST_PASSWORD`, which a
  child process of the test binary has set (a test cannot set a variable itself
  in edition 2024), and add a test that a set variable outside the prefixes is
  refused.


