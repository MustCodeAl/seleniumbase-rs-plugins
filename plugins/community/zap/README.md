# seleniumbase-rs-plugin-zap

OWASP ZAP proxy, scoped CA SPKI trust, REST API client, and SARIF/JSON/Markdown alert reporting plugin for `seleniumbase-rs`.

## Security & Trust Model

- **Scoped CA SPKI trust:** Declares `Capability::LaunchProxy` and `Capability::LaunchCertTrust` (`Risk::High`) and registers ZAP's root CA via `LaunchSettings::trusted_ca_spkis` instead of disabling certificate validation globally or disabling CORS/SOP.
- **Passive by default:** `ZapScanMode::PassiveOnly` is the default. Active scanning requires explicit opt-in via `ZapScanMode::ActiveOptIn`.
- **No secret leakage:** API keys are resolved from `ZAP_API_KEY` (or explicit config), transmitted via the `X-ZAP-API-Key` header, and redacted in `Debug` output.

## Capabilities & Features

- **Launch hook (`before_launch`):** Configures `LaunchSettings::proxy` (`http://127.0.0.1:8080` by default), adds `--proxy-bypass-list=<-loopback>` when loopback proxying is enabled, and populates `LaunchSettings::trusted_ca_spkis` from live `/OTHER/core/other/rootcert/`, a local PEM/DER file, or a pre-computed 44-char SPKI pin.
- **ZAP REST API client (`ZapClient`):** Explicit per-request timeouts and `.no_proxy()`, supporting root CA PEM fetch, HAR import (`/JSON/exim/action/importHar/`), passive scan polling (`/JSON/pscan/view/recordsToScan/`), opt-in active scan trigger and status (`/JSON/ascan/action/scan/`, `/JSON/ascan/view/status/`), and alert retrieval (`/JSON/alert/view/alerts/`).
- **Reporting (`ZapReport`):** Deterministic sorting and export to compact/pretty JSON, SARIF 2.1.0, and Markdown.

## Verification

```bash
cargo test -p seleniumbase-rs-plugin-zap
cargo clippy -p seleniumbase-rs-plugin-zap --all-targets -- -D warnings
```
