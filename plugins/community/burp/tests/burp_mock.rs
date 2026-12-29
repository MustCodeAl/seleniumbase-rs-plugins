//! Offline mock HTTP and exporter round-trip tests for `seleniumbase-rs-plugin-burp`.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use seleniumbase_rs_plugin::{
    BrowserFamily, Capability, Clock, Configurable, Engine, LaunchContext, LaunchSettings,
    NoPrompt, Plugin, PluginSet, Risk, TaskContext,
};
use seleniumbase_rs_plugin_testing::{ManualTimer, RecordingBrowser, VecSink};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

use seleniumbase_rs_plugin_burp::{
    BurpClient, BurpConfig, BurpDestination, BurpError, BurpForwardRequest, BurpHttpItem,
    BurpPlugin, BurpXmlExport, CookieSubdomainScope, CookieTransport, LOOPBACK_PROXY_BYPASS_SWITCH,
    LoopbackBypass, NETSCAPE_COOKIE_HEADER, NetscapeCookie, export_har_1_2,
    export_netscape_cookies, fetch_burp_ca_spki_pin,
};

const EC_CA_DER_B64: &str = "\
MIIBZDCCAQqgAwIBAgIUFpfadN8NrdK6ewsMKgCQzLDmFK8wCgYIKoZIzj0EAwIw\
GDEWMBQGA1UEAwwNVGVzdCBQcm94eSBDQTAeFw0yNjEyMjMyMDE3MDJaFw0zNjEy\
MjAyMDE3MDJaMBgxFjAUBgNVBAMMDVRlc3QgUHJveHkgQ0EwWTATBgcqhkjOPQIB\
BggqhkjOPQMBBwNCAARCFLwp/arUexEaN76UvJ/iFP9f9rRP8FNGpAZ8BPUbuUhT\
geumu6TX8/2Qgn3VdMAiSsEb0Vj2uAJSytRkcu4AozIwMDAdBgNVHQ4EFgQUbD0a\
sxNPMDeDywWTTgNlMLlZSB0wDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNI\
ADBFAiEA1yzDlzHhQVgNuLpqIm176noJRkXwh+ieZUpSeJiyFdwCIDdidgpVF2/z\
QiGV46FCxZ9wk3y9rbtCMQg2bP8gSWqd";
const EC_PIN: &str = "SaOTYkSzMlby6IlJYj2mEdpQSuhfZ1X5hapfmUXxhbo=";

#[derive(Default)]
struct MockBurpState {
    expected_api_key: Option<String>,
    requests: Vec<RecordedRequest>,
}

#[derive(Clone)]
struct RecordedRequest {
    method: String,
    target: String,
    burp_api_key: Option<String>,
    authorization: Option<String>,
    body: String,
}

impl std::fmt::Debug for RecordedRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecordedRequest")
            .field("method", &self.method)
            .field("target", &self.target)
            .field(
                "burp_api_key",
                &self.burp_api_key.as_ref().map(|_| "[redacted]"),
            )
            .field(
                "authorization",
                &self.authorization.as_ref().map(|_| "[redacted]"),
            )
            .field("body", &self.body)
            .finish()
    }
}

async fn spawn_mock_burp(state: Arc<Mutex<MockBurpState>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback mock Burp server");
    let addr = listener.local_addr().expect("mock Burp addr");
    let base_url = format!("http://{addr}");

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                handle_connection(stream, state).await;
            });
        }
    });

    base_url
}

async fn handle_connection(mut stream: TcpStream, state: Arc<Mutex<MockBurpState>>) {
    let Some(req) = read_http_request(&mut stream).await else {
        return;
    };
    let cert_der = BASE64_STANDARD
        .decode(EC_CA_DER_B64)
        .expect("decode embedded test DER");

    let (status, content_type, body): (u16, &str, Vec<u8>) = {
        let mut guard = state.lock().expect("mock Burp state lock");
        guard.requests.push(req.clone());

        if req.target == "http://burp/cert" || req.target == "/cert" {
            (200, "application/x-x509-ca-cert", cert_der)
        } else if let Some(expected) = guard.expected_api_key.as_deref()
            && req.burp_api_key.as_deref() != Some(expected)
        {
            (
                401,
                "application/json",
                json!({"error": "unauthorized"}).to_string().into_bytes(),
            )
        } else if req.target.starts_with("/v0.1/scope")
            || req.target.starts_with("/burp-api/v0.1/scope")
        {
            let in_scope = req.target.contains("app.example.test");
            (
                200,
                "application/json",
                json!({"in_scope": in_scope}).to_string().into_bytes(),
            )
        } else if req.target.starts_with("/v0.1/issues") {
            let payload = json!({
                "issues": [{
                    "name": "Strict transport security not enforced",
                    "severity": "Low",
                    "confidence": "Certain",
                    "url": "https://app.example.test/login",
                    "detail": "The application failed to prevent users from connecting over unencrypted connections."
                }]
            });
            (200, "application/json", payload.to_string().into_bytes())
        } else if req.target.starts_with("/v0.1/repeater") {
            (
                201,
                "application/json",
                json!({"status": "queued", "destination": "repeater"})
                    .to_string()
                    .into_bytes(),
            )
        } else if req.target.starts_with("/v0.1/sitemap") {
            (
                201,
                "application/json",
                json!({"status": "added", "destination": "sitemap"})
                    .to_string()
                    .into_bytes(),
            )
        } else {
            (
                404,
                "application/json",
                json!({"error": "not found"}).to_string().into_bytes(),
            )
        }
    };

    let head = format!(
        "HTTP/1.1 {status} OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    if stream.write_all(head.as_bytes()).await.is_err() {
        return;
    }
    if stream.write_all(&body).await.is_err() {
        return;
    }
    let _ = stream.shutdown().await;
}

async fn read_http_request(stream: &mut TcpStream) -> Option<RecordedRequest> {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let read_bytes = stream.read(&mut chunk).await.ok()?;
        if read_bytes == 0 {
            return None;
        }
        raw.extend_from_slice(&chunk[..read_bytes]);
        if let Some(pos) = raw.windows(4).position(|window| window == b"\r\n\r\n") {
            break pos;
        }
    };
    let head = String::from_utf8_lossy(&raw[..header_end]).to_string();
    let mut lines = head.split("\r\n");
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_owned();
    let target = parts.next()?.to_owned();

    let mut content_length = 0usize;
    let mut burp_api_key = None;
    let mut authorization = None;
    for header in lines {
        if let Some((name, val)) = header.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                content_length = val.trim().parse::<usize>().unwrap_or(0);
            } else if name.eq_ignore_ascii_case("x-burp-api-key") {
                burp_api_key = Some(val.trim().to_owned());
            } else if name.eq_ignore_ascii_case("authorization") {
                authorization = Some(val.trim().to_owned());
            }
        }
    }

    let body_start = header_end + 4;
    let mut body_bytes = raw[body_start..].to_vec();
    while body_bytes.len() < content_length {
        let read_bytes = stream.read(&mut chunk).await.ok()?;
        if read_bytes == 0 {
            break;
        }
        body_bytes.extend_from_slice(&chunk[..read_bytes]);
    }
    body_bytes.truncate(content_length);

    Some(RecordedRequest {
        method,
        target,
        burp_api_key,
        authorization,
        body: String::from_utf8_lossy(&body_bytes).to_string(),
    })
}

#[tokio::test]
async fn burp_launch_fetches_der_ca_through_proxy_and_sets_spki_pin() {
    let state = Arc::new(Mutex::new(MockBurpState::default()));
    let proxy_url = spawn_mock_burp(Arc::clone(&state)).await;

    let direct_pin = fetch_burp_ca_spki_pin(&proxy_url, "http://burp/cert", Duration::from_secs(5))
        .await
        .expect("fetch DER CA through mock proxy");
    assert_eq!(direct_pin, EC_PIN);

    let config = BurpConfig::new()
        .with_proxy_url(&proxy_url)
        .with_live_ca_url("http://burp/cert");
    let plugin = BurpPlugin::new(config).expect("valid Burp plugin");
    let meta = plugin.metadata();
    assert!(meta.capabilities.covers(&Capability::LaunchProxy));
    assert!(meta.capabilities.covers(&Capability::LaunchCertTrust));
    assert_eq!(Capability::LaunchCertTrust.risk(), Risk::High);

    let set = PluginSet::strict().with(plugin).expect("strict set");
    set.check(&LaunchContext {
        engine: Engine::Cdp,
        family: BrowserFamily::Chromium,
        headless: true,
        connecting: false,
    })
    .expect("check strict Burp set");

    let mut launch = LaunchSettings::default();
    set.before_launch(&mut launch)
        .await
        .expect("before_launch should succeed");
    assert_eq!(launch.proxy.as_deref(), Some(proxy_url.as_str()));
    assert_eq!(launch.trusted_ca_spkis, vec![EC_PIN]);
    assert!(
        launch
            .args
            .contains(&LOOPBACK_PROXY_BYPASS_SWITCH.to_owned())
    );

    let recorded = state.lock().expect("state").requests.clone();
    assert!(recorded.iter().any(|req| req.target == "http://burp/cert"));
}

#[tokio::test]
async fn burp_launch_supports_local_der_file_and_direct_loopback() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cert_path = dir.path().join("cacert.der");
    let cert_der = BASE64_STANDARD
        .decode(EC_CA_DER_B64)
        .expect("decode embedded test DER");
    tokio::fs::write(&cert_path, &cert_der)
        .await
        .expect("write DER cert");

    let config = BurpConfig::new()
        .with_ca_cert_path(&cert_path)
        .with_loopback_bypass(LoopbackBypass::Direct);
    let plugin = BurpPlugin::new(config).expect("valid local DER plugin");
    let set = PluginSet::strict().with(plugin).expect("strict set");

    let mut launch = LaunchSettings::default();
    set.before_launch(&mut launch)
        .await
        .expect("before_launch with local DER");
    assert_eq!(launch.trusted_ca_spkis, vec![EC_PIN]);
    assert!(
        !launch
            .args
            .contains(&LOOPBACK_PROXY_BYPASS_SWITCH.to_owned())
    );
}

#[tokio::test]
async fn burp_launch_sets_firefox_pref_without_chromium_switch() {
    let config = BurpConfig::new()
        .with_pinned_spki(EC_PIN)
        .with_loopback_bypass(LoopbackBypass::RouteThroughProxy);
    let plugin = BurpPlugin::new(config).expect("valid pinned SPKI plugin");
    let meta = plugin.metadata();
    assert!(meta.capabilities.covers(&Capability::LaunchPrefs));

    let set = PluginSet::strict().with(plugin).expect("strict set");
    set.check(&LaunchContext {
        engine: Engine::WebDriver,
        family: BrowserFamily::Firefox,
        headless: true,
        connecting: false,
    })
    .expect("check strict Burp set on Firefox");

    let mut launch = LaunchSettings::default();
    launch.set_family(BrowserFamily::Firefox);
    set.before_launch(&mut launch)
        .await
        .expect("Firefox before_launch should succeed");
    assert!(
        !launch
            .args
            .contains(&LOOPBACK_PROXY_BYPASS_SWITCH.to_owned()),
        "Firefox launch must not receive Chromium bypass switch"
    );
    assert_eq!(
        launch.prefs.get("network.proxy.allow_hijacking_localhost"),
        Some(&json!(true))
    );
}

#[test]
fn burp_xml_round_trip_escapes_xml_and_har_and_netscape_cookies_render_cleanly() {
    let raw_request = b"POST /api/search?q=a&b=<1> HTTP/1.1\r\nHost: app.example.test\r\nContent-Type: application/json\r\n\r\n{\"q\":\"a&b\"}"
        .to_vec();
    let raw_response = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ok\":true,\"note\":\"<tag>&\\\"quote\\\"\"}"
        .to_vec();

    let item = BurpHttpItem::from_exchange(
        "2026-12-23T20:00:00Z",
        "POST",
        "https://app.example.test/api/search?q=a&b=%3C1%3E",
        raw_request.clone(),
        200,
        "application/json",
        raw_response.clone(),
    )
    .expect("construct BurpHttpItem")
    .with_host_ip("203.0.113.10")
    .with_comment("needs review <high> & \"quoted\" 'text'");

    let export = BurpXmlExport::new("2026-12-23T20:05:00Z", vec![item]).with_burp_version("2025.1");
    let xml = export.to_xml();
    assert!(xml.contains("burpVersion=\"2025.1\""));
    assert!(xml.contains("exportTime=\"2026-12-23T20:05:00Z\""));
    assert!(xml.contains("<host ip=\"203.0.113.10\">app.example.test</host>"));
    assert!(xml.contains("<request base64=\"true\">"));
    assert!(xml.contains("&amp;"));
    assert!(xml.contains("&lt;high&gt;"));

    let parsed = BurpXmlExport::from_xml(&xml).expect("parse Burp XML round-trip");
    assert_eq!(parsed, export);
    assert_eq!(parsed.items[0].request, raw_request);
    assert_eq!(parsed.items[0].response, raw_response);

    let har = export_har_1_2(&export.items);
    assert_eq!(har["log"]["version"], "1.2");
    assert_eq!(har["log"]["entries"][0]["request"]["method"], "POST");
    assert_eq!(
        har["log"]["entries"][0]["request"]["postData"]["text"],
        "{\"q\":\"a&b\"}"
    );
    assert_eq!(har["log"]["entries"][0]["response"]["status"], 200);

    let cookies = vec![
        NetscapeCookie::new(".example.test", "/", "sid", "tok-123")
            .with_subdomain_scope(CookieSubdomainScope::IncludeSubdomains)
            .with_transport(CookieTransport::SecureOnly)
            .with_expires_epoch_secs(1_893_456_000)
            .mark_http_only(),
        NetscapeCookie::new("app.example.test", "/admin", "prefs", "compact")
            .with_subdomain_scope(CookieSubdomainScope::HostOnly)
            .with_transport(CookieTransport::AnyScheme),
    ];
    let rendered = export_netscape_cookies(&cookies);
    assert!(rendered.starts_with(NETSCAPE_COOKIE_HEADER));
    assert!(rendered.contains("#HttpOnly_.example.test\tTRUE\t/\tTRUE\t1893456000\tsid\ttok-123"));
    assert!(rendered.contains("app.example.test\tFALSE\t/admin\tFALSE\t0\tprefs\tcompact"));
}

#[tokio::test]
async fn burp_loopback_api_client_and_export_task_work_offline() {
    let state = Arc::new(Mutex::new(MockBurpState {
        expected_api_key: Some("burp-api-secret".to_owned()),
        ..MockBurpState::default()
    }));
    let api_url = spawn_mock_burp(Arc::clone(&state)).await;

    let remote_rejected = BurpClient::new(
        "https://remote.example.test:1337",
        None,
        Duration::from_secs(5),
    );
    assert!(matches!(remote_rejected, Err(BurpError::NonLoopbackApi(_))));

    let config = BurpConfig::new()
        .with_api_url(&api_url)
        .with_api_key_env("CUSTOM_BURP_KEY")
        .with_pinned_spki(EC_PIN)
        .with_http_timeout(Duration::from_secs(5));
    let client = BurpClient::from_config_with_env(&config, |name| {
        (name == "CUSTOM_BURP_KEY").then(|| "burp-api-secret".to_owned())
    })
    .expect("BurpClient from env");

    assert!(
        !format!("{client:?}").contains("burp-api-secret"),
        "API key leaked into BurpClient Debug"
    );

    let in_scope = client
        .check_scope("https://app.example.test/dashboard")
        .await
        .expect("check_scope in");
    assert!(in_scope.in_scope);

    let out_scope = client
        .check_scope("https://other.example.test/")
        .await
        .expect("check_scope out");
    assert!(!out_scope.in_scope);

    let issues = client
        .fetch_issues(Some("https://app.example.test"))
        .await
        .expect("fetch_issues");
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].severity, "Low");

    let repeater_res = client
        .forward(
            &BurpForwardRequest::new(
                BurpDestination::Repeater,
                "https://app.example.test/login",
                b"GET /login HTTP/1.1\r\nHost: app.example.test\r\n\r\n".to_vec(),
            )
            .with_tab_name("Login Check"),
        )
        .await
        .expect("forward to repeater");
    assert_eq!(repeater_res["destination"], "repeater");

    let sitemap_res = client
        .forward(
            &BurpForwardRequest::new(
                BurpDestination::SiteMap,
                "https://app.example.test/login",
                b"GET /login HTTP/1.1\r\nHost: app.example.test\r\n\r\n".to_vec(),
            )
            .with_response(b"HTTP/1.1 200 OK\r\n\r\nhi".to_vec()),
        )
        .await
        .expect("forward to sitemap");
    assert_eq!(sitemap_res["destination"], "sitemap");

    assert_burp_export_task_roundtrip(&api_url).await;

    let recorded = state.lock().expect("state").requests.clone();
    assert!(recorded.iter().any(|req| {
        req.method == "POST"
            && req.target.starts_with("/v0.1/repeater")
            && req.authorization.as_deref() == Some("Bearer burp-api-secret")
            && req.body.contains("\"requestBase64\"")
            && req.body.contains("\"tabName\":\"Login Check\"")
    }));
}

async fn assert_burp_export_task_roundtrip(api_url: &str) {
    let dir = tempfile::tempdir().expect("tempdir");
    let export_path = dir.path().join("traffic.xml");
    let plugin = BurpPlugin::configure(&json!({
        "proxy_url": "http://127.0.0.1:8080",
        "ca_source": { "kind": "pinned-spki", "pin": EC_PIN },
        "api_url": api_url,
        "api_key": "burp-api-secret",
        "export_output_path": export_path,
    }))
    .expect("configure BurpPlugin");
    assert!(
        !format!("{:?}", plugin.config()).contains("burp-api-secret"),
        "API key leaked into BurpConfig Debug"
    );

    let browser = RecordingBrowser::new();
    let sink = VecSink::new();
    let plugins = PluginSet::new();
    let clock = Clock::new(Arc::new(ManualTimer::new()));
    let prompt = NoPrompt;
    let item = BurpHttpItem::from_exchange(
        "2026-12-23T20:00:00Z",
        "GET",
        "https://app.example.test/",
        b"GET / HTTP/1.1\r\nHost: app.example.test\r\n\r\n".to_vec(),
        200,
        "text/html",
        b"HTTP/1.1 200 OK\r\n\r\n<html>ok</html>".to_vec(),
    )
    .expect("item");
    let export_input = json!({
        "action": "export",
        "format": "burp-xml",
        "export_time": "2026-12-23T20:10:00Z",
        "items": [item]
    });
    let ctx = TaskContext::new(&browser, &export_input, &sink, &plugins, &clock, &prompt);
    let summary = plugin
        .task()
        .expect("task")
        .run(&ctx)
        .await
        .expect("run Burp XML export task");
    assert_eq!(
        summary["format"], "burp-xml",
        "task summary format should be burp-xml"
    );

    let disk_xml = tokio::fs::read_to_string(&export_path)
        .await
        .expect("read exported XML");
    let decoded = BurpXmlExport::from_xml(&disk_xml).expect("parse exported XML");
    assert_eq!(
        decoded.items.len(),
        1,
        "exported XML should contain one item"
    );

    let records: Vec<Value> = sink.lines();
    assert_eq!(
        records.len(),
        1,
        "sink should receive one export summary record"
    );
    assert_eq!(
        records[0]["format"], "burp-xml",
        "sink record format should be burp-xml"
    );
}

#[tokio::test]
async fn burp_handles_self_closing_xml_tags_subpath_prefix_and_subsecond_timeout() {
    let self_closing_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<items burpVersion="2024.11" exportTime="2026-12-23T20:05:00Z">
  <item>
    <time>2026-12-23T20:00:00Z</time>
    <url>https://app.example.test/</url>
    <host ip="203.0.113.10">app.example.test</host>
    <port>443</port>
    <protocol>https</protocol>
    <method>GET</method>
    <path>/</path>
    <extension/>
    <request base64="true">R0VUIC8gSFRUUC8xLjENCkhvc3Q6IGFwcC5leGFtcGxlLnRlc3QNCg0K</request>
    <status>200</status>
    <responselength>17</responselength>
    <mimetype>HTML</mimetype>
    <response base64="true">SFRUUC8xLjEgMjAwIE9LDQoNCm9r</response>
    <comment/>
  </item>
</items>"#;

    let parsed = BurpXmlExport::from_xml(self_closing_xml).expect("parse self-closing XML tags");
    assert_eq!(parsed.items.len(), 1);
    assert_eq!(parsed.items[0].extension, None);
    assert_eq!(parsed.items[0].comment, "");

    let ftp_err = BurpHttpItem::from_exchange(
        "2026-12-23T20:00:00Z",
        "GET",
        "ftp://files.example.test/archive.tar",
        Vec::new(),
        200,
        "application/octet-stream",
        Vec::new(),
    );
    assert!(matches!(ftp_err, Err(BurpError::InvalidConfig(_))));

    let cfg = BurpConfig::new()
        .with_pinned_spki(EC_PIN)
        .with_http_timeout(Duration::from_millis(500));
    assert_eq!(cfg.http_timeout_secs, 1);
    cfg.validate().expect("sub-second timeout clamps to 1s");

    let state = Arc::new(Mutex::new(MockBurpState::default()));
    let base_url = spawn_mock_burp(Arc::clone(&state)).await;
    let prefixed_client = BurpClient::new(
        &format!("{base_url}/burp-api"),
        None,
        Duration::from_secs(5),
    )
    .expect("prefixed BurpClient");
    let scope = prefixed_client
        .check_scope("https://app.example.test/page")
        .await
        .expect("prefixed scope check");
    assert!(scope.in_scope);
    let recorded = state.lock().expect("state").requests.clone();
    assert!(
        recorded
            .iter()
            .any(|req| req.target.starts_with("/burp-api/v0.1/scope")),
        "expected preserved /burp-api subpath, got {recorded:?}"
    );
}
