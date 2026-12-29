//! Passive page evaluation, HTTP response observation, and CDP event audit pipelines.

use seleniumbase_rs_plugin::{PageHandle, ProtocolEvent, ResourceKind, ResponseView};
use serde_json::Value;

use crate::auditors::cookies::{CookieAuditContext, audit_cookies, audit_set_cookie};
use crate::auditors::dom::{DomAuditOptions, DomSnapshot, audit_dom};
use crate::auditors::exposure::{ExposureAuditContext, audit_exposure};
use crate::auditors::forms::{audit_forms, parse_forms_from_value};
use crate::auditors::headers::{HeaderAuditContext, ResourceRole, audit_headers};
use crate::auditors::sca::audit_sca;
use crate::error::Result;
use crate::ptk::PtkAgentSnapshot;
use crate::report::OwaspAuditReport;
use crate::types::{AuditorKind, Finding};

use super::config::{AuditTaskInput, OwaspConfig};
use super::helpers::{
    PAGE_AUDIT_JS, extract_cdp_header_pairs, header_map_to_pairs, merge_html_fallback,
    parse_document_cookie_str,
};
use super::session::AuditSession;

const HTTP_STATUS_OK: u16 = 200;
pub(super) const DEFAULT_MAX_BODY_BYTES: usize = 262_144;

pub(super) async fn audit_page_with_input(
    config: &OwaspConfig,
    session: &AuditSession,
    page: &dyn PageHandle,
    input: &AuditTaskInput,
) -> Result<OwaspAuditReport> {
    let eval_reply = page.evaluate(PAGE_AUDIT_JS).await?;
    let resolved_url = resolve_page_url(page, &eval_reply, input).await;
    let snapshot = build_page_snapshot(&resolved_url, &eval_reply, input);

    let mut findings = session.findings();
    let mut components = session.components();
    let mut combined_headers = session.headers_for_url(&resolved_url);

    audit_extra_input_headers(
        config,
        &resolved_url,
        input,
        &mut combined_headers,
        &mut findings,
    );

    if config.cookies.is_enabled() {
        let cookie_ctx = CookieAuditContext::from_url(Some(&resolved_url));
        for sc in &input.set_cookies {
            findings.extend(audit_set_cookie(sc, &cookie_ctx));
        }
        if let Some(cookie_str) = eval_reply.get("documentCookie").and_then(Value::as_str)
            && !cookie_str.trim().is_empty()
        {
            let parsed_cookies = parse_document_cookie_str(cookie_str);
            findings.extend(audit_cookies(&parsed_cookies, &cookie_ctx));
        }
    }

    if config.dom.is_enabled() {
        let dom_opts = DomAuditOptions {
            inventory_dom_sinks: config.inventory_dom_sinks,
            audit_storage: true,
        };
        findings.extend(audit_dom(&snapshot, &dom_opts));
    }

    if config.forms.is_enabled() {
        let forms = parse_forms_from_value(&eval_reply);
        if !forms.is_empty() {
            findings.extend(audit_forms(&resolved_url, &forms));
        }
    }

    if config.sca.is_enabled() {
        let sca_res = audit_sca(&snapshot, &combined_headers);
        findings.extend(sca_res.findings);
        for comp in sca_res.components {
            if !components
                .iter()
                .any(|existing| existing.name == comp.name && existing.version == comp.version)
            {
                components.push(comp);
            }
        }
    }

    findings.extend(session.evaluate_ptk_dom(&resolved_url, &snapshot.html));

    let ptk_agent = if let Some(agent_val) = eval_reply.get("ptkAgent").filter(|val| !val.is_null())
    {
        let parsed = PtkAgentSnapshot::from_value(agent_val)?;
        findings.extend(parsed.to_findings());
        Some(parsed)
    } else {
        None
    };

    if !config.jwt.is_enabled() {
        findings.retain(|finding| finding.auditor != AuditorKind::Jwt);
    }

    Ok(OwaspAuditReport::from_parts(
        Some(resolved_url),
        findings,
        components,
        session.observed_count(),
        session.ptk_modules_loaded(),
        ptk_agent,
        config.deduplicate,
    ))
}

async fn resolve_page_url(
    page: &dyn PageHandle,
    eval_reply: &Value,
    input: &AuditTaskInput,
) -> String {
    let page_url = eval_reply
        .get("url")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or(input.url.as_deref());

    match page_url {
        Some(url) => url.to_owned(),
        None => page
            .url()
            .await
            .unwrap_or_else(|_| "about:blank".to_owned()),
    }
}

fn build_page_snapshot(
    resolved_url: &str,
    eval_reply: &Value,
    input: &AuditTaskInput,
) -> DomSnapshot {
    let mut snapshot = if eval_reply.is_object() {
        DomSnapshot::from_value(resolved_url, eval_reply)
    } else if let Some(html) = input.html.as_deref() {
        DomSnapshot::from_html(resolved_url, html)
    } else {
        DomSnapshot::new(resolved_url)
    };
    if snapshot.html.is_empty()
        && let Some(html) = input.html.as_deref()
    {
        merge_html_fallback(&mut snapshot, resolved_url, html);
    }
    snapshot
}

fn audit_extra_input_headers(
    config: &OwaspConfig,
    resolved_url: &str,
    input: &AuditTaskInput,
    combined_headers: &mut Vec<(String, String)>,
    findings: &mut Vec<Finding>,
) {
    if let Some(extra_headers) = &input.headers {
        let extra_start = combined_headers.len();
        combined_headers.extend(
            extra_headers
                .iter()
                .map(|(name, val)| (name.to_owned(), val.to_owned())),
        );
        let extra_slice = &combined_headers[extra_start..];
        run_header_pipeline(
            config,
            resolved_url,
            HTTP_STATUS_OK,
            "text/html",
            ResourceRole::Document,
            extra_slice,
            findings,
        );
        if config.exposure.is_enabled() {
            let exp_ctx =
                ExposureAuditContext::new(resolved_url, HTTP_STATUS_OK, "text/html", extra_slice);
            findings.extend(audit_exposure(&exp_ctx));
        }
    }
}

pub(super) fn audit_observed_response(
    config: &OwaspConfig,
    session: &AuditSession,
    response: &ResponseView<'_>,
) {
    let pairs = header_map_to_pairs(&response.request.headers);
    let url = response.request.url.as_str();
    let mut findings = Vec::new();
    let role = if response.request.kind == ResourceKind::Document {
        ResourceRole::Document
    } else {
        ResourceRole::Subresource
    };

    run_header_pipeline(
        config,
        url,
        response.status,
        response.mime,
        role,
        &pairs,
        &mut findings,
    );

    if config.exposure.is_enabled() {
        let mut exp_ctx = ExposureAuditContext::new(url, response.status, response.mime, &pairs);
        if let Some(body) = response.body {
            exp_ctx = exp_ctx.body(body);
        }
        findings.extend(audit_exposure(&exp_ctx));
    }

    let body_utf8 = response
        .body
        .map(|b| String::from_utf8_lossy(&b[..b.len().min(DEFAULT_MAX_BODY_BYTES)]));
    findings.extend(session.evaluate_ptk_response(url, &pairs, body_utf8.as_deref()));

    if config.sca.is_enabled() && !pairs.is_empty() {
        let empty_snap = DomSnapshot::new(url);
        let sca_res = audit_sca(&empty_snap, &pairs);
        findings.extend(sca_res.findings);
        session.record_components(sca_res.components);
    }

    if !config.jwt.is_enabled() {
        findings.retain(|f| f.auditor != AuditorKind::Jwt);
    }
    session.record_response(
        url.to_owned(),
        response.status,
        response.mime.to_owned(),
        pairs,
    );
    session.record_findings(findings);
}

pub(super) fn handle_protocol_event(
    config: &OwaspConfig,
    session: &AuditSession,
    event: &ProtocolEvent,
) {
    match event.method.as_str() {
        "Network.responseReceived" => {
            let resp = &event.params["response"];
            let Some(url) = resp["url"].as_str() else {
                return;
            };
            let status = resp["status"]
                .as_u64()
                .and_then(|s| u16::try_from(s).ok())
                .unwrap_or(0);
            let mime = resp["mimeType"].as_str().unwrap_or("");
            let role = if event.params["type"]
                .as_str()
                .is_some_and(|t| t.eq_ignore_ascii_case("Document"))
            {
                ResourceRole::Document
            } else {
                ResourceRole::Subresource
            };
            let headers = extract_cdp_header_pairs(&resp["headers"]);
            let mut findings = Vec::new();
            run_header_pipeline(config, url, status, mime, role, &headers, &mut findings);
            if config.exposure.is_enabled() {
                let exp_ctx = ExposureAuditContext::new(url, status, mime, &headers);
                findings.extend(audit_exposure(&exp_ctx));
            }
            findings.extend(session.evaluate_ptk_response(url, &headers, None));
            session.record_response(url.to_owned(), status, mime.to_owned(), headers);
            session.record_findings(findings);
        }
        "Network.responseReceivedExtraInfo" => {
            let headers = extract_cdp_header_pairs(&event.params["headers"]);
            if !headers.is_empty() && config.cookies.is_enabled() {
                session.record_extra_cookies(&headers);
            }
        }
        _ => {}
    }
}

pub(super) fn run_header_pipeline(
    config: &OwaspConfig,
    url: &str,
    status: u16,
    mime: &str,
    role: ResourceRole,
    headers: &[(String, String)],
    out: &mut Vec<Finding>,
) {
    if config.headers.is_enabled() {
        let req_origin = headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("origin"))
            .map(|(_, val)| val.as_str());
        let mut hdr_findings = audit_headers(&HeaderAuditContext {
            url,
            status,
            mime,
            is_document: role.is_document(),
            headers,
            request_origin: req_origin,
        });
        if !config.cookies.is_enabled() {
            hdr_findings.retain(|finding| finding.auditor != AuditorKind::Cookies);
        }
        if !config.jwt.is_enabled() {
            hdr_findings.retain(|finding| finding.auditor != AuditorKind::Jwt);
        }
        out.extend(hdr_findings);
    } else if config.cookies.is_enabled() {
        let cookie_ctx = CookieAuditContext::from_url(Some(url));
        for (name, val) in headers {
            if name.eq_ignore_ascii_case("set-cookie") {
                out.extend(audit_set_cookie(val, &cookie_ctx));
            }
        }
    }
}
