//! Offline mock HTTP server tests for `seleniumbase-rs-plugin-zap`.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use seleniumbase_rs_plugin::{
    BrowserFamily, Capability, Clock, Configurable, Engine, LaunchContext, LaunchSettings,
    NoPrompt, Plugin, PluginSet, Risk, TaskContext,
};
use seleniumbase_rs_plugin_testing::{ManualTimer, RecordingBrowser, VecSink};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

use seleniumbase_rs_plugin_zap::{
    ActiveScanRequest, ActiveScanScope, AlertQuery, InScopeFilter, LOOPBACK_PROXY_BYPASS_SWITCH,
    LoopbackBypass, PassiveScanWait, SARIF_SCHEMA_URL, ZapClient, ZapConfig, ZapError, ZapPlugin,
    ZapRisk, ZapScanMode,
};

const EC_CA_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBZDCCAQqgAwIBAgIUFpfadN8NrdK6ewsMKgCQzLDmFK8wCgYIKoZIzj0EAwIw
GDEWMBQGA1UEAwwNVGVzdCBQcm94eSBDQTAeFw0yNjEyMjMyMDE3MDJaFw0zNjEy
MjAyMDE3MDJaMBgxFjAUBgNVBAMMDVRlc3QgUHJveHkgQ0EwWTATBgcqhkjOPQIB
BggqhkjOPQMBBwNCAARCFLwp/arUexEaN76UvJ/iFP9f9rRP8FNGpAZ8BPUbuUhT
geumu6TX8/2Qgn3VdMAiSsEb0Vj2uAJSytRkcu4AozIwMDAdBgNVHQ4EFgQUbD0a
sxNPMDeDywWTTgNlMLlZSB0wDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNI
ADBFAiEA1yzDlzHhQVgNuLpqIm176noJRkXwh+ieZUpSeJiyFdwCIDdidgpVF2/z
QiGV46FCxZ9wk3y9rbtCMQg2bP8gSWqd
-----END CERTIFICATE-----";
const EC_PIN: &str = "SaOTYkSzMlby6IlJYj2mEdpQSuhfZ1X5hapfmUXxhbo=";

#[derive(Default)]
struct MockZapState {
    expected_api_key: Option<String>,
    pscan_counts: Vec<u64>,
    pscan_calls: usize,
    requests: Vec<RecordedHttpRequest>,
}

#[derive(Clone)]
struct RecordedHttpRequest {
    method: String,
    target: String,
    api_key: Option<String>,
    body: String,
}

impl std::fmt::Debug for RecordedHttpRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecordedHttpRequest")
            .field("method", &self.method)
            .field("target", &self.target)
            .field("api_key", &self.api_key.as_ref().map(|_| "[redacted]"))
            .field("body", &self.body)
            .finish()
    }
}

async fn spawn_mock_zap(state: Arc<Mutex<MockZapState>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback mock ZAP server");
    let addr = listener.local_addr().expect("mock server addr");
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

fn mock_alerts_payload() -> String {
    json!({
        "alerts": [
            {
                "pluginId": "10038",
                "alertRef": "10038-1",
                "name": "Content Security Policy (CSP) Header Not Set",
                "risk": "Medium",
                "confidence": "High",
                "url": "https://app.example.test/login",
                "method": "GET",
                "param": "",
                "evidence": "",
                "description": "CSP header was absent on the HTML response.",
                "solution": "Set a strict Content-Security-Policy header.",
                "reference": "https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP",
                "cweid": "693",
                "wascid": "15",
                "tags": {
                    "OWASP_2021_A05": "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/"
                }
            },
            {
                "pluginId": "40012",
                "alertRef": "40012",
                "name": "Cross Site Scripting (Reflected)",
                "risk": "High",
                "confidence": "Medium",
                "url": "https://app.example.test/search?q=test",
                "method": "GET",
                "param": "q",
                "evidence": "<script>alert(1)</script>",
                "description": "Reflected input was rendered unescaped in HTML.",
                "solution": "Encode untrusted output for the HTML context.",
                "reference": "https://owasp.org/www-community/attacks/xss/",
                "cweid": "79",
                "wascid": "8",
                "tags": {
                    "OWASP_2021_A03": "https://owasp.org/Top10/A03_2021-Injection/"
                }
            }
        ]
    })
    .to_string()
}

async fn handle_connection(mut stream: TcpStream, state: Arc<Mutex<MockZapState>>) {
    let Some(req) = read_http_request(&mut stream).await else {
        return;
    };

    let (status, content_type, body) = {
        let mut guard = state.lock().expect("mock state lock");
        guard.requests.push(req.clone());

        if let Some(expected) = guard.expected_api_key.as_deref()
            && req.api_key.as_deref() != Some(expected)
        {
            (
                403u16,
                "application/json",
                json!({"code": "bad_api_key", "message": "Invalid ZAP API key"}).to_string(),
            )
        } else if req.target.starts_with("/OTHER/core/other/rootcert/")
            || req
                .target
                .starts_with("/zap-prefix/OTHER/core/other/rootcert/")
        {
            (200u16, "application/x-pem-file", EC_CA_PEM.to_owned())
        } else if req.target.starts_with("/JSON/exim/action/importHar/") {
            (
                200u16,
                "application/json",
                json!({"Result": "OK"}).to_string(),
            )
        } else if req.target.starts_with("/JSON/pscan/view/recordsToScan/") {
            let idx = guard.pscan_calls;
            guard.pscan_calls += 1;
            let count = guard.pscan_counts.get(idx).copied().unwrap_or(0);
            (
                200u16,
                "application/json",
                json!({"recordsToScan": count.to_string()}).to_string(),
            )
        } else if req.target.starts_with("/JSON/ascan/action/scan/") {
            (
                200u16,
                "application/json",
                json!({"scan": "42"}).to_string(),
            )
        } else if req.target.starts_with("/JSON/ascan/view/status/") {
            (
                200u16,
                "application/json",
                json!({"status": "100"}).to_string(),
            )
        } else if req.target.starts_with("/JSON/alert/view/alerts/") {
            (200u16, "application/json", mock_alerts_payload())
        } else {
            (
                404u16,
                "application/json",
                json!({"code": "not_found", "message": "Unknown ZAP route"}).to_string(),
            )
        }
    };

    let response = format!(
        "HTTP/1.1 {status} OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    if stream.write_all(response.as_bytes()).await.is_err() {
        return;
    }
    let _ = stream.shutdown().await;
}

async fn read_http_request(stream: &mut TcpStream) -> Option<RecordedHttpRequest> {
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
    let mut api_key = None;
    for header in lines {
        if let Some((name, val)) = header.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                content_length = val.trim().parse::<usize>().unwrap_or(0);
            } else if name.eq_ignore_ascii_case("x-zap-api-key") {
                api_key = Some(val.trim().to_owned());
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

    Some(RecordedHttpRequest {
        method,
        target,
        api_key,
        body: String::from_utf8_lossy(&body_bytes).to_string(),
    })
}

#[tokio::test]
async fn zap_launch_fetches_live_ca_and_sets_proxy_and_spki_pin() {
    let state = Arc::new(Mutex::new(MockZapState {
        expected_api_key: Some("zap-secret-token".to_owned()),
        ..MockZapState::default()
    }));
    let base_url = spawn_mock_zap(Arc::clone(&state)).await;

    let config = ZapConfig::new()
        .with_proxy_url(&base_url)
        .with_api_key("zap-secret-token")
        .with_live_ca_fetch();

    let debug_str = format!("{config:?}");
    assert!(
        !debug_str.contains("zap-secret-token"),
        "API key leaked into ZapConfig Debug output: {debug_str}"
    );

    let plugin = ZapPlugin::new(config).expect("valid ZAP plugin");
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
    .expect("check strict ZAP set");

    let mut launch = LaunchSettings::default();
    set.before_launch(&mut launch)
        .await
        .expect("before_launch should succeed");

    assert_eq!(launch.proxy.as_deref(), Some(base_url.as_str()));
    assert_eq!(launch.trusted_ca_spkis, vec![EC_PIN]);
    assert!(
        launch
            .args
            .contains(&LOOPBACK_PROXY_BYPASS_SWITCH.to_owned())
    );

    let recorded = state.lock().expect("state").requests.clone();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].target, "/OTHER/core/other/rootcert/");
    assert_eq!(recorded[0].api_key.as_deref(), Some("zap-secret-token"));
}

#[tokio::test]
async fn zap_launch_reads_local_ca_cert_and_respects_direct_loopback() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cert_path = dir.path().join("zap-ca.pem");
    tokio::fs::write(&cert_path, EC_CA_PEM)
        .await
        .expect("write local PEM");

    let config = ZapConfig::new()
        .with_ca_cert_path(&cert_path)
        .with_loopback_bypass(LoopbackBypass::Direct);
    let plugin = ZapPlugin::new(config).expect("local CA plugin");
    let set = PluginSet::strict().with(plugin).expect("strict set");

    let mut launch = LaunchSettings::default();
    set.before_launch(&mut launch)
        .await
        .expect("before_launch with local CA");

    assert_eq!(launch.proxy.as_deref(), Some("http://127.0.0.1:8080"));
    assert_eq!(launch.trusted_ca_spkis, vec![EC_PIN]);
    assert!(
        !launch
            .args
            .contains(&LOOPBACK_PROXY_BYPASS_SWITCH.to_owned())
    );
}

#[tokio::test]
async fn zap_launch_sets_firefox_pref_without_chromium_switch() {
    let config = ZapConfig::new()
        .with_pinned_spki(EC_PIN)
        .with_loopback_bypass(LoopbackBypass::RouteThroughProxy);
    let plugin = ZapPlugin::new(config).expect("valid pinned SPKI ZAP plugin");
    let meta = plugin.metadata();
    assert!(meta.capabilities.covers(&Capability::LaunchPrefs));

    let set = PluginSet::strict().with(plugin).expect("strict set");
    set.check(&LaunchContext {
        engine: Engine::WebDriver,
        family: BrowserFamily::Firefox,
        headless: true,
        connecting: false,
    })
    .expect("check strict ZAP set on Firefox");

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

#[tokio::test]
async fn zap_client_rest_endpoints_and_report_exports_work_offline() {
    let state = Arc::new(Mutex::new(MockZapState {
        expected_api_key: Some("env-key-123".to_owned()),
        pscan_counts: vec![3, 1, 0],
        ..MockZapState::default()
    }));
    let base_url = spawn_mock_zap(Arc::clone(&state)).await;

    let config = ZapConfig::new()
        .with_proxy_url(&base_url)
        .with_api_key_env("CUSTOM_ZAP_KEY")
        .with_scan_mode(ZapScanMode::ActiveOptIn)
        .with_passive_scan_wait(PassiveScanWait::WaitUntilDrained)
        .with_http_timeout(Duration::from_secs(5));

    let client = ZapClient::from_config_with_env(&config, |var| {
        (var == "CUSTOM_ZAP_KEY").then(|| "env-key-123".to_owned())
    })
    .expect("ZAP client from env lookup");
    assert!(
        !format!("{client:?}").contains("env-key-123"),
        "API key leaked into ZapClient Debug"
    );

    let pin = client
        .fetch_root_ca_spki_pin()
        .await
        .expect("fetch root CA SPKI pin");
    assert_eq!(pin, EC_PIN);

    let har_json = json!({
        "log": {
            "version": "1.2",
            "creator": { "name": "test", "version": "1.0" },
            "entries": []
        }
    })
    .to_string();
    let import_res = client.import_har(&har_json).await.expect("import HAR");
    assert_eq!(import_res.result, "OK");

    client
        .wait_for_passive_scan(Duration::ZERO, Duration::from_secs(2))
        .await
        .expect("passive scan drains to zero without sleeps");

    let scan_id = client
        .start_active_scan(
            &ActiveScanRequest::new("https://app.example.test/")
                .with_scope(ActiveScanScope::Subtree)
                .with_in_scope_filter(InScopeFilter::AnyTarget)
                .with_scan_policy("Default Policy"),
        )
        .await
        .expect("start active scan");
    assert_eq!(scan_id, "42");

    let status = client
        .active_scan_status(&scan_id)
        .await
        .expect("active scan status");
    assert_eq!(status.percent, 100);
    assert!(status.is_complete());

    let report = client
        .fetch_report(
            &AlertQuery::new()
                .with_base_url("https://app.example.test")
                .with_risk(ZapRisk::Medium),
            ZapScanMode::ActiveOptIn,
        )
        .await
        .expect("fetch report");
    assert_eq!(report.summary.total, 2);
    assert_eq!(report.summary.high, 1);
    assert_eq!(report.summary.medium, 1);
    assert_eq!(report.alerts[0].risk, ZapRisk::High);
    assert_eq!(report.alerts[0].cwe_code().as_deref(), Some("CWE-79"));

    let json_text = report.to_json_pretty().expect("report JSON");
    let decoded: Value = serde_json::from_str(&json_text).expect("valid report JSON");
    assert_eq!(decoded["summary"]["total"], 2);

    let sarif = report.to_sarif();
    assert_eq!(sarif["$schema"], SARIF_SCHEMA_URL);
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(
        sarif["runs"][0]["results"].as_array().map(Vec::len),
        Some(2)
    );
    assert_eq!(sarif["runs"][0]["results"][0]["ruleId"], "ZAP-40012");
    assert_eq!(sarif["runs"][0]["results"][0]["level"], "error");

    let markdown = report.to_markdown();
    assert!(markdown.contains("# OWASP ZAP Security Report"));
    assert!(markdown.contains("Cross Site Scripting (Reflected)"));
    assert!(markdown.contains("CWE-79"));

    let recorded = state.lock().expect("state").requests.clone();
    assert!(recorded.iter().any(|req| {
        req.method == "POST"
            && req.target.starts_with("/JSON/exim/action/importHar/")
            && req.body.contains("har=")
    }));
    assert!(recorded.iter().any(|req| {
        req.method == "POST"
            && req.target.starts_with("/JSON/ascan/action/scan/")
            && req.body.contains("recurse=true")
            && req.body.contains("inScopeOnly=false")
    }));
}

#[tokio::test]
async fn zap_task_refuses_active_scan_in_passive_only_mode_and_exports_sarif() {
    let state = Arc::new(Mutex::new(MockZapState::default()));
    let base_url = spawn_mock_zap(Arc::clone(&state)).await;

    let plugin = ZapPlugin::configure(&json!({
        "proxy_url": base_url,
        "ca_source": { "kind": "pinned-spki", "pin": EC_PIN },
        "scan_mode": "passive-only"
    }))
    .expect("configure passive ZAP plugin");

    let browser = RecordingBrowser::new();
    let sink = VecSink::new();
    let plugins = PluginSet::new();
    let clock = Clock::new(Arc::new(ManualTimer::new()));
    let prompt = NoPrompt;

    let active_input = json!({
        "action": "active-scan",
        "url": "https://app.example.test/"
    });
    let active_ctx = TaskContext::new(&browser, &active_input, &sink, &plugins, &clock, &prompt);
    let denied = plugin
        .task()
        .expect("task impl")
        .run(&active_ctx)
        .await
        .expect_err("run should fail");
    assert!(
        denied.to_string().contains("active scan refused"),
        "expected passive-only refusal, got {denied}"
    );

    let alerts_input = json!({
        "action": "alerts",
        "base_url": "https://app.example.test/",
        "format": "sarif"
    });
    let alerts_ctx = TaskContext::new(&browser, &alerts_input, &sink, &plugins, &clock, &prompt);
    let summary = plugin
        .task()
        .expect("task impl")
        .run(&alerts_ctx)
        .await
        .expect("alerts SARIF task");
    assert_eq!(summary["version"], "2.1.0");
    let emitted = sink.lines();
    assert_eq!(emitted.len(), 1);
    assert_eq!(emitted[0]["version"], "2.1.0");

    let bad_client = ZapClient::new("http://127.0.0.1:8080", None, Duration::ZERO);
    assert!(matches!(bad_client, Err(ZapError::InvalidConfig(_))));
}

#[tokio::test]
async fn zap_preserves_api_subpath_prefix_and_clamps_subsecond_timeout() {
    let cfg = ZapConfig::new()
        .with_pinned_spki(EC_PIN)
        .with_http_timeout(Duration::from_millis(500));
    assert_eq!(cfg.http_timeout_secs, 1);
    cfg.validate().expect("sub-second timeout clamps to 1s");

    let state = Arc::new(Mutex::new(MockZapState::default()));
    let base_url = spawn_mock_zap(Arc::clone(&state)).await;
    let client = ZapClient::new(
        &format!("{base_url}/zap-prefix"),
        None,
        Duration::from_secs(5),
    )
    .expect("prefixed ZapClient");
    let pin = client
        .fetch_root_ca_spki_pin()
        .await
        .expect("fetch CA via subpath prefix");
    assert_eq!(pin, EC_PIN);

    let recorded = state.lock().expect("state").requests.clone();
    assert!(
        recorded
            .iter()
            .any(|req| req.target == "/zap-prefix/OTHER/core/other/rootcert/"),
        "expected preserved /zap-prefix subpath, got {recorded:?}"
    );
}
