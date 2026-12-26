# seleniumbase-rs-plugin-browser

Containerized persistent browser sessions and Chromium extension loading for
[seleniumbase-rs](https://github.com/MustCodeAl/seleniumbase-rs). Keeps cookies,
`localStorage`, `sessionStorage`, auth state, open tabs, and regional identity
alive across runs, with geolocation targeting, proxy IP auto-rotation,
interactive sign-in capture, dynamic SPA flow execution, and opt-in `.crx` /
`.zip` / unpacked Manifest V3 extension loading (`crx` Cargo feature, enabled by
default).

```sh
cargo add seleniumbase-rs-plugin-browser --git https://github.com/MustCodeAl/seleniumbase-rs-plugins
```

```rust
use seleniumbase_rs_plugin::PluginSet;
use seleniumbase_rs_plugin_browser::{
    BrowserSession, RotationMode, SaveOnClose, SessionConfig, WorkerWait,
};

let config = SessionConfig::builder()
    .session("shop-de")
    .country("DE")
    .proxies(["http://proxy1.example:8080", "http://proxy2.example:8080"])
    .rotation(RotationMode::PerContext)
    .save_on_close(SaveOnClose::Enabled)
    .ttl_secs(86_400)
    .extension_zip("extensions/dark-reader.crx")
    .wait_for_extension_workers(WorkerWait::Wait)
    .build()?;
let plugins = PluginSet::strict().with(BrowserSession::new(config)?)?;
# Ok::<(), seleniumbase_rs_plugin::PluginError>(())
```

Shorthand constructors for quick setup (Chromium, Firefox, Safari, and extension-only):

```rust
let session = BrowserSession::container("checkout")?;
let geo_session = BrowserSession::for_country("catalog-jp", "JP")?;
let firefox_session = BrowserSession::for_firefox("ff-checkout")?;
let safari_session = BrowserSession::for_safari("safari-checkout")?;
```

## Multi-browser support

- **Chromium family** (`browser = "chromium"`, aliases `chrome`, `edge`, `brave`, `opera`, `vivaldi`): full CDP cookie/storage/tab persistence, `Emulation.*` and `Network.*` overrides, per-context proxy rotation, `save_on_close`, interactive/flow `Task` execution, and `.crx` / `.zip` / unpacked Manifest V3 extension loading.
- **Firefox** (`browser = "firefox"`): passes strict `HostInfo::webdriver(BrowserFamily::Firefox)` capability checks, sets native Firefox launch preferences (`intl.accept_languages`, `intl.locale.requested`, `general.useragent.override`) and proxy in `before_launch`, injects Web Storage and identity preload scripts via WebDriver BiDi (`script.addPreloadScript`), and persists Web Storage, open tabs, and identity via `save_profile`/`load_profile`.
- **Safari** (`browser = "safari"`): passes strict `HostInfo::webdriver(BrowserFamily::Safari)` capability checks without mutating launch args/prefs/proxy (which `safaridriver` refuses), and applies Web Storage and identity hydration via init scripts.

## What it does

- **Persistent session containers (Format v2)**: stores cookies, per-origin `localStorage` and `sessionStorage`, open tab URLs, and container identity (`country`, `locale`, `timezone`, `geolocation`) in `<session_dir>/<session>.json` (atomic `0600` temp-file rename; `0700` dir; symlinks refused; backward-compatible with v1 cookie files; optional AES-256-GCM encryption).
- **Session TTL (`ttl_secs`)**: automatically expires stale session containers instead of restoring outdated credentials.
- **Geolocation targeting (`country`, `locale`, `timezone`, `geolocation`)**: built-in regional profiles for 40+ ISO-3166 country codes automatically align Accept-Language/locale, timezone (`Emulation.setTimezoneOverride`), and coordinates (`Emulation.setGeolocationOverride`), with explicit per-field overrides.
- **Proxy IP auto-rotation (`proxies`, `rotation`)**: supports `sticky`, `round-robin`, and `per-context` rotation across `http`, `https`, `socks5`, and `socks5h` proxies while redacting credentials from logs and `Debug` output.
- **Chromium extension loading (`crx` Cargo feature, on by default)**: loads `.crx` (CRX3/CRX2), `.zip` archives, and unpacked Manifest V3 folders into `LaunchSettings::extensions`. Packed archives unpack into per-launch temp dirs (`sbrs-crx-`, deleted on `on_close`) with zip-bomb (512 MiB) and path-traversal guards, optional `wait_for_workers` polling, and Manifest V3 validation. Build with `default-features = false` if you do not need extension unpacking (`zip`/`tempfile`).
- **Dynamic SPA flow & extraction task (`sbrs plugin run browser`)**:
  - **Flow mode** (`interactive = false`): executes multi-step browser flows (`goto`, `new_tab`, `wait_for`, `click`, `type`, `scroll`, `extract`) inside the persistent container and persists updated state when done.
  - **Interactive sign-in capture** (`interactive = true`): opens a headed browser tab so a human can complete login/MFA, then persists cookies, storage, and open tabs to the container file.

## Options

`[plugins.browser]` in `sbase_config.toml` or CLI `-o key=value`:

| Option | Default | Notes |
|---|---|---|
| `session` | optional | Container name (1 to 64 chars: ASCII alphanumeric, `.`, `_`, `-`; alias `container`) |
| `browser` | `chromium` | `chromium`, `firefox`, or `safari` (also accepts `chrome`, `edge`, `brave`, `opera`, `vivaldi`) |
| `session_dir` | `saved_sessions` | Directory for `<session>.json` files (keep out of git!) |
| `save_on_close` | `false` | Persist cookies, storage, and tabs in `before_close` (pure CDP engine; requires `session`) |
| `ttl_secs` | none | Optional container expiration in seconds (`1..=2592000`; requires `session`) |
| `restore_tabs` | `true` | Reopen persisted non-blank HTTP(S) tabs on launch |
| `country` | none | ISO-3166 alpha-2 code (e.g. `US`, `GB`, `DE`, `JP`, `BR`, `AU`) |
| `locale` | from `country` | Explicit BCP-47 locale override |
| `timezone` | from `country` | Explicit IANA timezone override |
| `geolocation` | from `country` | Explicit `[latitude, longitude]` coordinates |
| `user_agent` | none | Explicit `User-Agent` override |
| `proxies` | `[]` | Proxy pool URLs for IP rotation |
| `rotation` | `sticky` | `sticky`, `round-robin`, or `per-context` |
| `interactive` | `false` | Headed manual login capture mode for `sbrs plugin run browser` (Chromium CDP only) |
| `pause_message` | default text | Prompt shown during interactive sign-in (requires `interactive = true`) |
| `crx` | unset | Nested `[plugins.browser.crx]` table (`extension_zip`, `extension_dir`, `files`, `wait_for_workers`, `worker_timeout_secs`, `require_manifest_v3`) |
| `crx_zip` / `extension_zip` | `[]` | Packed `.crx` / `.zip` archive paths (list or comma-separated string; Chromium-only) |
| `crx_dir` / `extension_dir` | `[]` | Unpacked Manifest V3 extension folders (list or comma-separated string; Chromium-only) |
| `wait_for_workers` | `false` | Wait in `on_browser` until extension service workers are running (alias: `wait_for_extension_workers`) |
| `worker_timeout_secs` | `10` | Timeout in seconds (`1..=30`) for `wait_for_workers` (alias: `extension_worker_timeout_secs`) |
| `require_manifest_v3` | `true` | Enforce `"manifest_version": 3` on every loaded extension |

```toml
[plugins.browser]
session = "portal-eu"
browser = "chromium"
country = "DE"
ttl_secs = 86400
restore_tabs = true
proxies = ["http://eu1.proxy.example:8080"]
rotation = "sticky"
crx_zip = ["extensions/adguard.crx"]
crx_dir = ["extensions/my-mv3-ext"]
wait_for_workers = true
```

CLI shorthand:

```sh
sbrs --plugin browser -o crx_zip=extensions/adguard.crx -o crx_dir=extensions/my-mv3-ext -o wait_for_workers=true
```

## Security notes

- Session files contain live credentials (`cookies`, `localStorage`, `sessionStorage`). Keep `saved_sessions/` in `.gitignore`.
- No cookie value, storage value, or proxy password is ever printed in errors, logs, task outputs, or `Debug` output.
- The cryptographic signature in a `.crx` header is **not** verified: load only extensions you trust.
- Tests run against `seleniumbase-rs-plugin-testing` fakes (`RecordingBrowser`, `RecordingPage`); live Chrome verification is separate.
