//! Shared proxy-plugin launch, URL, HTTP timeout, and error-formatting helpers
//! used by `seleniumbase-rs-plugin-burp` and `seleniumbase-rs-plugin-zap`.

use std::sync::OnceLock;
use std::time::Duration;

use seleniumbase_rs_plugin::{BrowserFamily, LaunchSettings, PluginError, Result as PluginResult};
use serde_json::json;
use url::Url;

/// Chromium proxy bypass rule that routes loopback addresses through a local proxy.
pub const LOOPBACK_PROXY_BYPASS_SWITCH: &str = "--proxy-bypass-list=<-loopback>";

/// Maximum preview length (in Unicode scalar values) kept for HTTP error bodies.
pub const ERROR_BODY_PREVIEW_CHARS: usize = 256;

/// Firefox preference allowing localhost traffic to traverse a configured HTTP proxy.
const FIREFOX_ALLOW_HIJACKING_LOCALHOST_PREF: &str = "network.proxy.allow_hijacking_localhost";

/// Controls how local loopback traffic interacts with the configured browser proxy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum LoopbackRouting {
    /// Configure Chromium/Firefox so loopback targets traverse the proxy.
    #[default]
    RouteThroughProxy,
    /// Leave the browser's default direct loopback handling untouched.
    Direct,
}

fn push_unique_switch(args: &mut Vec<String>, switch: &str) {
    if !args.iter().any(|arg| arg == switch) {
        args.push(switch.to_owned());
    }
}

fn apply_loopback_bypass(launch: &mut LaunchSettings) {
    match launch.family() {
        BrowserFamily::Chromium => {
            push_unique_switch(&mut launch.args, LOOPBACK_PROXY_BYPASS_SWITCH);
        }
        BrowserFamily::Firefox => {
            launch.firefox_pref(FIREFOX_ALLOW_HIJACKING_LOCALHOST_PREF, json!(true));
        }
        _ => {}
    }
}

/// Applies common proxy, loopback routing, and CA SPKI pin registration to `launch`.
///
/// # Errors
///
/// Returns [`PluginError`] when `launch.trust_ca_spki` rejects `pin`.
pub fn configure_proxy_launch(
    launch: &mut LaunchSettings,
    proxy_url: &str,
    routing: LoopbackRouting,
    pin: &str,
    register_context: &'static str,
) -> PluginResult<()> {
    launch.proxy = Some(proxy_url.to_owned());
    if routing == LoopbackRouting::RouteThroughProxy {
        apply_loopback_bypass(launch);
    }
    launch
        .trust_ca_spki(pin.to_owned())
        .map_err(|err| to_plugin_error(register_context, err))?;
    Ok(())
}

/// Converts a per-request [`Duration`] to whole seconds, clamping non-zero
/// sub-second durations up to `1` second while preserving `0` as `0`.
#[must_use]
pub const fn clamp_http_timeout_secs(timeout: Duration) -> u64 {
    if timeout.is_zero() {
        0
    } else if timeout.as_secs() == 0 {
        1
    } else {
        timeout.as_secs()
    }
}

fn append_query_pairs(url: &mut Url, params: &[(&str, &str)]) {
    if params.is_empty() {
        return;
    }
    let mut pairs = url.query_pairs_mut();
    for (key, value) in params {
        pairs.append_pair(key, value);
    }
}

/// Joins an API endpoint `path` onto `base_url` and appends `params` as query pairs.
///
/// # Errors
///
/// Returns [`url::ParseError`] if `base_url.join` fails.
pub fn endpoint_url(
    base_url: &Url,
    path: &str,
    params: &[(&str, &str)],
) -> Result<Url, url::ParseError> {
    let relative = path.trim_start_matches('/');
    let mut url = base_url.join(relative)?;
    append_query_pairs(&mut url, params);
    Ok(url)
}

fn host_is_loopback(host: &url::Host<&str>) -> bool {
    match host {
        url::Host::Ipv4(addr) => addr.is_loopback(),
        url::Host::Ipv6(addr) => addr.is_loopback(),
        url::Host::Domain(domain) => domain.eq_ignore_ascii_case("localhost"),
    }
}

/// Returns `true` when `parsed` points at a loopback IPv4, IPv6, or `localhost` host.
#[must_use]
pub fn is_loopback_url(parsed: &Url) -> bool {
    parsed.host().as_ref().is_some_and(host_is_loopback)
}

/// Returns `true` for HTTP 2xx status codes.
#[must_use]
pub const fn is_success_status(status: u16) -> bool {
    const HTTP_OK_START: u16 = 200;
    const HTTP_OK_END: u16 = 300;
    status >= HTTP_OK_START && status < HTTP_OK_END
}

fn collect_char_prefix(text: &str, max_chars: usize) -> String {
    let prefix: String = text.chars().take(max_chars).collect();
    format!("{prefix}...")
}

/// Truncates `text` to [`ERROR_BODY_PREVIEW_CHARS`] characters, appending `"..."` if truncated.
#[must_use]
pub fn truncate_preview(text: &str) -> String {
    if text.chars().count() <= ERROR_BODY_PREVIEW_CHARS {
        text.to_owned()
    } else {
        collect_char_prefix(text, ERROR_BODY_PREVIEW_CHARS)
    }
}

/// Wraps a typed plugin error with a static context label into [`PluginError`].
#[must_use]
pub fn to_plugin_error(
    context: &'static str,
    error: impl std::error::Error + Send + Sync + 'static,
) -> PluginError {
    PluginError::with_source(context, error)
}

/// Installs the pure-Rust `ring` crypto provider for `rustls` once per process.
pub fn install_rustls_ring_provider() {
    static PROVIDER_INIT: OnceLock<()> = OnceLock::new();
    PROVIDER_INIT.get_or_init(|| {
        #[expect(
            deprecated,
            reason = "ring keeps TLS pure-Rust without requiring aws-lc-sys C toolchains"
        )]
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeout_clamping_and_preview_truncation_work() {
        assert_eq!(clamp_http_timeout_secs(Duration::ZERO), 0);
        assert_eq!(clamp_http_timeout_secs(Duration::from_millis(250)), 1);
        assert_eq!(clamp_http_timeout_secs(Duration::from_secs(12)), 12);

        let short = "ok";
        assert_eq!(truncate_preview(short), "ok");
        let long = "a".repeat(ERROR_BODY_PREVIEW_CHARS + 10);
        let preview = truncate_preview(&long);
        assert!(
            preview.ends_with("..."),
            "truncated preview ends with ellipsis"
        );
        assert_eq!(preview.chars().count(), ERROR_BODY_PREVIEW_CHARS + 3);
    }

    #[test]
    fn endpoint_url_and_loopback_detection_work() {
        let base = Url::parse("http://127.0.0.1:8080/prefix/").expect("valid base url");
        assert!(is_loopback_url(&base));
        let joined = endpoint_url(&base, "/v1/items", &[("k", "v")]).expect("joined url");
        assert_eq!(joined.as_str(), "http://127.0.0.1:8080/prefix/v1/items?k=v");

        let remote = Url::parse("https://example.com/").expect("remote url");
        assert!(!is_loopback_url(&remote));
    }
}
