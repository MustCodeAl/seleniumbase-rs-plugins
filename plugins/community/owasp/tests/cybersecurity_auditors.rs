//! Integration tests for passive cybersecurity auditors: exposure/recon checks,
//! sensitive Cache-Control & open-redirect headers, DOM dangerous URIs/sandbox/ws,
//! declarative PTK passive catalog execution, and CI `fail_on` thresholds.

use std::sync::Arc;

use seleniumbase_rs_plugin::{
    BrowserFamily, BrowserHandle, Clock, Engine, NoPrompt, PageHandle, PluginSet, RequestView,
    ResourceKind, ResponseView, TaskContext, async_trait,
};
use seleniumbase_rs_plugin_owasp::{
    AuditorKind, DomAuditOptions, DomSnapshot, ExposureAuditContext, HeaderAuditContext,
    OwaspAuditReport, OwaspConfig, OwaspPlugin, PtkModuleCatalog, Severity, audit_dom,
    audit_exposure, audit_headers,
};
use seleniumbase_rs_plugin_testing::{
    ManualTimer, RecordingPage, VecSink, block_on, drive_response,
};
use serde_json::{Value, json};

struct SingleTabBrowser {
    page: RecordingPage,
}

#[async_trait]
impl BrowserHandle for SingleTabBrowser {
    fn engine(&self) -> Engine {
        Engine::Cdp
    }

    fn family(&self) -> BrowserFamily {
        BrowserFamily::Chromium
    }

    async fn new_page<'a>(
        &'a self,
        _url: Option<&str>,
    ) -> seleniumbase_rs_plugin::Result<Box<dyn PageHandle + 'a>> {
        Ok(Box::new(self.page.clone()))
    }

    async fn send(&self, _method: &str, _params: Value) -> seleniumbase_rs_plugin::Result<Value> {
        Ok(Value::Null)
    }
}

#[test]
fn exposure_auditor_flags_endpoints_sourcemaps_graphql_errors_internal_ips_and_secrets() {
    let headers = vec![
        ("SourceMap".to_owned(), "app.bundle.js.map".to_owned()),
        ("X-Upstream".to_owned(), "http://10.24.8.15:8080".to_owned()),
    ];
    let body = br#"{
        "data": { "__schema": { "queryType": { "name": "Query" } } },
        "debug": "You have an error in your SQL syntax near 'FROM users'",
        "leaked": "ghp_1234567890abcdef1234567890abcdef1234"
    }"#;
    let ctx = ExposureAuditContext::new(
        "https://api.example.com/.env",
        200,
        "application/json",
        &headers,
    )
    .body(body);

    let findings = audit_exposure(&ctx);
    let ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&"OWASP-EXP-SENSITIVE-ENDPOINT"), "{ids:?}");
    assert!(ids.contains(&"OWASP-EXP-SOURCEMAP"), "{ids:?}");
    assert!(ids.contains(&"OWASP-EXP-INTERNAL-ADDRESS"), "{ids:?}");
    assert!(ids.contains(&"OWASP-EXP-GRAPHQL-INTROSPECTION"), "{ids:?}");
    assert!(ids.contains(&"OWASP-EXP-ERROR-DISCLOSURE"), "{ids:?}");
    assert!(ids.contains(&"OWASP-EXP-SECRET-IN-BODY"), "{ids:?}");

    // Ensure raw GitHub token is redacted in evidence.
    let secret_finding = findings
        .iter()
        .find(|f| f.rule_id == "OWASP-EXP-SECRET-IN-BODY")
        .expect("secret finding present");
    assert_eq!(secret_finding.auditor, AuditorKind::Exposure);
    let ev = secret_finding.evidence.as_deref().unwrap_or("");
    assert!(!ev.contains("1234567890abcdef1234567890abcdef1234"), "{ev}");

    // HTML SPA fallback on /.env must not false-positive as a real dotenv exposure.
    let spa_ctx = ExposureAuditContext::new("https://app.example.com/.env", 200, "text/html", &[])
        .body(b"<!doctype html><html><body>Not found SPA shell</body></html>");
    let spa_findings = audit_exposure(&spa_ctx);
    assert!(
        !spa_findings
            .iter()
            .any(|f| f.rule_id == "OWASP-EXP-SENSITIVE-ENDPOINT"),
        "{spa_findings:?}"
    );
}

#[test]
fn headers_auditor_flags_missing_no_store_on_session_and_open_redirects() {
    let headers = vec![
        (
            "Set-Cookie".to_owned(),
            "session_id=abc123xyz; Secure; HttpOnly; SameSite=Lax; Path=/".to_owned(),
        ),
        ("Cache-Control".to_owned(), "public, max-age=600".to_owned()),
        (
            "Location".to_owned(),
            "https://evil.attacker.example/phish".to_owned(),
        ),
    ];
    let ctx = HeaderAuditContext::new(
        "https://app.example.com/login?next=https%3A%2F%2Fevil.attacker.example%2Fphish",
        302,
        "text/html",
        &headers,
    );
    let findings = audit_headers(&ctx);
    let ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&"OWASP-HDR-CACHE-SENSITIVE"), "{ids:?}");
    assert!(ids.contains(&"OWASP-HDR-OPEN-REDIRECT"), "{ids:?}");
}

#[test]
fn dom_auditor_flags_dangerous_uris_iframe_sandbox_and_insecure_websockets() {
    let html = r#"
        <html><body>
            <a href="javascript:alert(1)">Run</a>
            <iframe src="https://widget.thirdparty.example/embed"></iframe>
            <iframe src="https://ads.thirdparty.example/frame" sandbox="allow-scripts allow-same-origin"></iframe>
            <script>
                const sock = new WebSocket("ws://realtime.example.com/feed");
                //# sourceMappingURL=inline.js.map
            </script>
        </body></html>
    "#;
    let snap = DomSnapshot::from_html("https://app.example.com/dashboard", html);
    let findings = audit_dom(&snap, &DomAuditOptions::default());
    let ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&"OWASP-DOM-DANGEROUS-URI"), "{ids:?}");
    assert!(ids.contains(&"OWASP-DOM-IFRAME-SANDBOX"), "{ids:?}");
    assert!(ids.contains(&"OWASP-DOM-IFRAME-SANDBOX-WEAK"), "{ids:?}");
    assert!(ids.contains(&"OWASP-DOM-INSECURE-WEBSOCKET"), "{ids:?}");
    assert!(ids.contains(&"OWASP-DOM-SOURCEMAP"), "{ids:?}");
}

#[test]
fn ptk_catalog_evaluates_passive_rules_and_fail_on_gate_enforces_severity() {
    let catalog_json = r#"{
        "version": "10.1.0",
        "modules": [
            {
                "id": "custom-passive",
                "name": "Custom Passive Checks",
                "engine": "dast-passive",
                "passive": true,
                "rules": [
                    {
                        "id": "PTK-CUSTOM-DEBUG-HDR",
                        "name": "Debug header enabled",
                        "severity": "high",
                        "owasp": "A05:2021",
                        "cwe": "CWE-200",
                        "header": "X-Debug-Token",
                        "header_contains": "enabled"
                    },
                    {
                        "id": "PTK-CUSTOM-DOM-MARKER",
                        "name": "Staging debug banner in DOM",
                        "severity": "medium",
                        "contains": "STAGING_INTERNAL_BANNER"
                    }
                ]
            }
        ]
    }"#;
    let catalog = PtkModuleCatalog::from_json_str(catalog_json).expect("valid catalog");
    let hdrs = vec![("X-Debug-Token".to_owned(), "enabled-dev".to_owned())];
    let resp_findings = catalog.evaluate_response("https://app.example.com/", &hdrs, None);
    assert_eq!(resp_findings.len(), 1);
    assert_eq!(resp_findings[0].rule_id, "PTK-CUSTOM-DEBUG-HDR");
    assert_eq!(resp_findings[0].severity, Severity::High);

    let dom_findings = catalog.evaluate_dom(
        "https://app.example.com/",
        "<div>STAGING_INTERNAL_BANNER</div>",
    );
    assert_eq!(dom_findings.len(), 1);
    assert_eq!(dom_findings[0].rule_id, "PTK-CUSTOM-DOM-MARKER");

    let report = OwaspAuditReport::from_parts(
        Some("https://app.example.com/".to_owned()),
        resp_findings,
        Vec::new(),
        1,
        1,
        None,
        true,
    );
    assert_eq!(report.highest_severity(), Some(Severity::High));
    assert!(report.exceeds_threshold(Severity::High));
    assert!(!report.exceeds_threshold(Severity::Critical));

    let plugin = OwaspPlugin::new(OwaspConfig::new().fail_on(Severity::High)).expect("valid cfg");
    let set = PluginSet::new().with(plugin).expect("build set");

    let req = RequestView::new("https://api.example.com/v1/debug", "GET", ResourceKind::Xhr);
    let resp = ResponseView::new(&req, 500, "application/json")
        .body(br#"{"err":"You have an error in your SQL syntax"}"#);
    let errs = drive_response(&set, resp);
    assert!(errs.is_empty(), "{errs:?}");

    let page = RecordingPage::new()
        .at("https://api.example.com/v1/debug")
        .evaluating(
            "__sbrs_owasp_audit__",
            json!({ "url": "https://api.example.com/v1/debug", "html": "<html></html>" }),
        );
    let browser = SingleTabBrowser { page };
    let sink = VecSink::new();
    let clock = Clock::new(Arc::new(ManualTimer::new()));
    let cx = TaskContext::new(&browser, &Value::Null, &sink, &set, &clock, &NoPrompt);
    let gate_err = block_on(set.task("owasp").expect("owasp task").run(&cx))
        .expect_err("high severity must trip gate");
    assert!(
        gate_err.to_string().contains("security gate failed"),
        "{gate_err}"
    );
}
