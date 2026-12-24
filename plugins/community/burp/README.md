# seleniumbase-rs-plugin-burp

Burp Suite local proxy, scoped CA SPKI trust, Burp XML / HAR 1.2 / Netscape cookie exporters, and optional loopback REST / Montoya API bridge for `seleniumbase-rs`.

## Security & Trust Model

- **Scoped CA SPKI trust:** Declares `Capability::LaunchProxy` and `Capability::LaunchCertTrust` (`Risk::High`) and registers Burp's DER/PEM CA certificate via `LaunchSettings::trusted_ca_spkis`.
- **Loopback-only API enforcement:** The optional Burp REST / Montoya API client rejects non-loopback endpoints (`BurpError::NonLoopbackApi`) and enforces explicit HTTP timeouts.
- **No secret leakage:** API keys are resolved from `BURP_API_KEY` (or explicit config) and redacted in `Debug` output.

## Capabilities & Features

- **Launch hook (`before_launch`):** Configures `LaunchSettings::proxy` (`http://127.0.0.1:8080` by default), adds `--proxy-bypass-list=<-loopback>` when loopback proxying is enabled, and resolves Burp's CA SPKI pin from `http://burp/cert` (DER), a local DER/PEM file, or a pre-computed 44-character SPKI pin.
- **Exporters (`export`):**
  - Burp Suite XML (`<items burpVersion="..." exportTime="..."><item>...`) with base64 request/response payloads, XML escaping, and `from_xml` round-trip parsing.
  - HAR 1.2 JSON (`export_har_1_2` / `export_har_1_2_pretty`).
  - Netscape HTTP Cookie File (`export_netscape_cookies`).
- **Optional loopback API client (`BurpClient`):** Scope checks (`/v0.1/scope`), issue retrieval (`/v0.1/issues`), and request forwarding to Repeater (`/v0.1/repeater`) or Target Sitemap (`/v0.1/sitemap`).

## Verification

```bash
cargo test -p seleniumbase-rs-plugin-burp
cargo clippy -p seleniumbase-rs-plugin-burp --all-targets -- -D warnings
```
