# seleniumbase-rs-plugin-shield

Privacy hardening for Chromium, Firefox, and Safari browsers started by
[seleniumbase-rs](https://github.com/MustCodeAl/seleniumbase-rs), including opt-in
Tor SOCKS5 routing with per-context circuit isolation on Chromium. It limits what
your own browser sends about you; it does not spoof fingerprints or hide automation
(see [seleniumbase-rs-stealth](https://github.com/MustCodeAl/seleniumbase-rs-stealth)).

```sh
cargo add seleniumbase-rs-plugin-shield --git https://github.com/MustCodeAl/seleniumbase-rs-plugins
```

```rust
use seleniumbase_rs_plugin::PluginSet;
use seleniumbase_rs_plugin_shield::{Level, Shield, ShieldConfig};

let shield = Shield::new(
    ShieldConfig::new()
        .level(Level::Strict)
        .with_tor(),
)?;
let plugins = PluginSet::strict().with(shield)?;
# Ok::<(), seleniumbase_rs_plugin::PluginError>(())
```

## What it does

- **Chromium**: adds browser switches and disables features responsible for background telemetry (audited against Chromium source in [`src/telemetry.rs`](src/telemetry.rs)), sets privacy preferences (network prediction, search suggestions, Link Doctor, spelling service, Privacy Sandbox, third-party cookies), sets `disable_non_proxied_udp` WebRTC policy, and blocks `extra_block_hosts` via `Network.setBlockedURLs`.
- **Firefox**: applies native Firefox privacy preferences (`network.prefetch-next`, `network.dns.disablePrefetch`, `network.predictor.enabled`, `browser.search.suggest.enabled`, `toolkit.telemetry.enabled`, `datareporting.healthreport.uploadEnabled`, `network.cookie.cookieBehavior`, `privacy.trackingprotection.*`, Safe Browsing, and `media.peerconnection.ice.*`) without emitting Chromium-only switches.
- **Safari**: leaves `safaridriver`-rejected launch flags/prefs untouched while still injecting the `relay-only` WebRTC candidate shim when enabled.
- With `webrtc = "relay-only"` (default), injects a page init script that forces relay ICE candidates in every tab across all browser families.
- Refuses persistent profiles by default (`ephemeral_profile = true`).
- **Opt-in Tor routing (`tor` Cargo feature, enabled by default)**: when `tor = true` or `[plugins.shield.tor]` is configured, routes browser traffic through a local Tor SOCKS5 listener (`127.0.0.1:9050` by default) via per-context loopback forwarders that inject distinct SOCKS5 credentials for Tor's `IsolateSOCKSAuth`, disables QUIC, and maps DNS resolution through Tor so `.onion` addresses resolve cleanly without local DNS leaks. Never installs, starts, or stops Tor.

## Options

`[plugins.shield]` in `sbase_config.toml` or `--plugin-opt 'shield.level="strict"'`. Unknown options are rejected.

| Option | Default | Notes |
|---|---|---|
| `level` | `basic` | `strict` also blocks browser-process Google telemetry hosts via resolver rules |
| `webrtc` | `relay-only` | `off`, `policy`, or `relay-only` |
| `block_third_party_cookies` | `true` | `false` leaves Chrome's own default |
| `ephemeral_profile` | `true` | `false` allows a persistent profile |
| `extra_block_hosts` | `[]` | Plain host names (no scheme, port, path, or `*`) |
| `safe_browsing` | `true` | `false` disables Safe Browsing via prefs |
| `tor` | unset | `true` (default `127.0.0.1:9050`, `per-context` isolation), `false`, or `[plugins.shield.tor]` table (`socks`, `isolation`, `control`, `control_auth`, `require_bootstrapped`). Requires the `tor` feature. |
| `tor_socks` | `127.0.0.1:9050` | Flat CLI/config override for Tor's loopback `SocksPort` (enables Tor automatically). |
| `tor_control` | unset | Flat CLI/config loopback Tor control port address (requires `tor_control_cookie`, `tor_control_password_env`, or `tor_control_auth`). |
| `tor_control_cookie` | unset | Flat CLI/config path to Tor's `SAFECOOKIE` file. |
| `tor_control_password_env` | unset | Flat CLI/config environment variable name holding Tor's `HASHEDPASSWORD` secret. |
| `tor_isolation` | `per-context` | Flat CLI/config circuit isolation mode: `per-context` or `browser`. |
| `tor_require_bootstrapped` | `true` | Flat CLI/config toggle requiring Tor bootstrap confirmation on `tor_control`. |
| `sweep_stale_profiles` | `false` | `true` sweeps stale `sb-cdp-*` / Chromium temp profiles from dead PIDs on launch |
| `clear_between_tests` | `false` | `true` tracks visited origins and clears cookies/storage on test end |

```toml
[plugins.shield]
level = "strict"

[plugins.shield.tor]
socks = "127.0.0.1:9050"
isolation = "per-context"
```

Flat CLI options work too:

```sh
sbrs --plugin shield -o level=strict -o tor_socks=127.0.0.1:9150 -o tor_isolation=browser
```

## Notes

- To build `shield` without Tor dependencies (`ring`, `tokio`), use `default-features = false`.
- When `tor` is enabled, `shield` requires the pure CDP engine (`ContextProxy` + `before_context`), refuses non-loopback `socks`/`control` addresses, and refuses launches that already set a proxy.
- Tests run against recording fakes (`seleniumbase-rs-plugin-testing`) and fake local SOCKS5/control listeners; live Tor tests are `#[ignore]`d.
