# GEMINI.md

Primary repository instructions for Antigravity (`seleniumbase-rs-plugins`, Rust `1.101`, `edition = "2024"`, `MIT OR Apache-2.0`).

## Architecture

Multi-crate plugin workspace for `seleniumbase-rs`: core plugin SDK and test kit (`crates/seleniumbase-rs-plugin`, `crates/seleniumbase-rs-plugin-testing`, `crates/seleniumbase-rs-plugins-builtin`, `crates/cert-trust`, `crates/security-common`), built-in plugins (`plugins/`), community plugins (`plugins/community/`), and `template/`.

## Workflow

- **Mise tasks first**: Check `mise tasks ls` / `mise.toml` and run `rtk mise run <task>` (`mise run gate`, `mise run unsloppy-changed`, `mise run unsloppy-gate`) instead of raw script invocations. Register any new reusable project script under `scripts/` or `tools/` in `mise.toml`.
- **Tests**: Always use `rtk cargo nextest run` (reserve `cargo test --doc` strictly for doctests).
- **Tool priority**: Use TokenSave MCP (`tokensave_read`, `tokensave_search_batch`, `tokensave_multi_str_replace`, `tokensave_diagnose`) over whole-file reads or shell search.
- **Rust quality**: Zero bare `.unwrap()` (even in tests; use `.expect("reason")` or `?`), no `#[allow]` or shortcut `#[expect]`, pass `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo deny --workspace check`, and `unsloppy check --changed --strict`.
- **Git**: Single-concern conventional commits without AI trailers. Never stage `.unsloppy/` or force-push.
