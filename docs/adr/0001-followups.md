# ADR 0001 follow-ups: what core (seleniumbase-rs) needs for phase 2

Phase 1 of the plugins repo (API 0.1.2, additive only) is in place. Core was not changed. Core must do these things before the new API is useful:

1. **Depend on 0.1.2 or later** (`version = "0.1"` already resolves to it). `BrowserFamily` gained `Embedded` and `PluginError` gained variants, both `#[non_exhaustive]`, so exhaustive matches in core need a wildcard arm.
2. **Call `PluginSet::for_launch()`** in `Browser::launch` before `check_with`, so pooled browsers get fresh `per_launch` instances (this fixes the shared `CrxExtensions::on_close` bug).
3. **Call `check_with(&LaunchContext, &HostInfo)`** with `HostInfo::cdp()`, `HostInfo::webdriver(family)` or `HostInfo::embedded()` (Tauri, from the returned `browserName`).
4. **Map the new `LaunchSettings` fields** to `LaunchOptions`: `host_resolver_rules` joined into one `--host-resolver-rules`; `webrtc_policy` to `LaunchOptions::webrtc`; `disable_features` and `enable_features` merged with core's own `Translate` into ONE switch each; `disable_quic`. Seed `LaunchSettings::set_profile` before plugins run.
5. **Merge raw `Network.setBlockedURLs`** into a per-session union in `TabLink` and refuse `Fetch.*` (ADR section 3, row 22).
6. **Keep extension ids** from `Extensions.loadUnpacked`.
7. **Core test**: the `evasions.rs` refused list is a subset of `seleniumbase_rs_plugin::switch_policy::REFUSED_SWITCHES`.
8. Registry, CLI (`--plugin`, `--plugin-opt`, `sbrs plugin list|info`), env and config surface, `plugins-builtin` features, release workflow changes (lane C).

Completed in the plugins repo (phase 2):

- `seleniumbase-rs-plugins-builtin` aggregator crate and the `shield` plugin (lane B).
- `Configurable` for `WasmPlugin` (`wasm` feature, `path`, `allowed_capabilities`, limits) and unified `switch_policy::REFUSED_SWITCHES` re-export in `wasm::constants::FORBIDDEN_FLAGS`.
- `Guarded<H>` handles (`crates/seleniumbase-rs-plugin/src/guard/handles.rs`), `cdp_policy` (`guard/cdp.rs`), timers (`Clock` / `Timer`) and per-hook `Budgets` enforcement (`PluginSet::run_hook`), `NetworkInterest` and handle trait extensions.
- Scoped `ArtifactWriter` / `DirArtifactWriter` / `MemoryArtifactWriter` on `TaskContext::artifacts` gated by `Capability::ArtifactsWrite` (wired into `extractor` `auto_save` and `crawler` `report_output`/`warc_output`/`graph_output`).
- `RequestDecision::Fulfill(FulfilledResponse)` gated by `Capability::NetFulfill` in `PluginSet::on_request` (wired into `response-cache` and `json-capture`).
- Runtime deprecation `tracing::warn!` (emitted once per legacy plugin) when a non-strict `PluginSet` checks or runs a plugin with `!meta.is_declared()` (`Metadata::legacy()`).
- `HostInfo::supports` allows `Capability::TestHooks` on `WebDriverChromium` and `WebDriverOther`.
