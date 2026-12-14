//! Passive DOM, storage, mixed-content, SRI, tabnabbing, and `postMessage` checks.

use std::collections::BTreeMap;

use crate::auditors::{cwe, jwt};
use crate::types::{AuditorKind, Finding, OwaspCategory, Severity, redact_secret, url_host};

use super::snapshot::DomSnapshot;
use super::types::DomAuditOptions;

const COMMENT_PREVIEW_MAX_CHARS: usize = 80;
const AWS_KEY_MIN_LEN: usize = 20;
const GITHUB_CLASSIC_TOKEN_MIN_LEN: usize = 20;
const GITHUB_PAT_MIN_LEN: usize = 24;
const STRIPE_KEY_MIN_LEN: usize = 20;
const GOOGLE_API_KEY_MIN_LEN: usize = 30;
const HARDCODED_CREDENTIAL_MIN_LEN: usize = 4;

const SENSITIVE_STORAGE_KEY_HINTS: &[&str] = &[
    "token",
    "jwt",
    "auth",
    "secret",
    "api_key",
    "apikey",
    "password",
    "passwd",
    "private_key",
    "access_token",
    "refresh_token",
    "id_token",
    "session",
    "bearer",
    "credential",
];

const DEBUG_COMMENT_HINTS: &[&str] = &[
    "todo",
    "fixme",
    "hack",
    "staging",
    "internal",
    "debug",
    "jdbc:",
    "mongodb://",
    "postgres://",
    "mysql://",
    "stack trace",
];

/// Audits a [`DomSnapshot`] passively for mixed content, missing SRI, tabnabbing,
/// storage/comment secret exposure, insecure password forms, and `postMessage('*')` sinks.
#[must_use]
pub fn audit_dom(snapshot: &DomSnapshot, options: &DomAuditOptions) -> Vec<Finding> {
    let mut findings = Vec::new();
    let page_is_https = snapshot
        .url
        .trim()
        .to_ascii_lowercase()
        .starts_with("https://");
    let page_host = url_host(&snapshot.url);

    if page_is_https {
        audit_mixed_content(snapshot, &mut findings);
    }
    audit_missing_sri(snapshot, page_host.as_deref(), &mut findings);
    audit_tabnabbing_links(snapshot, &mut findings);
    audit_password_inputs(snapshot, &mut findings);
    if options.audit_storage {
        audit_storage_map(
            &snapshot.url,
            "localStorage",
            &snapshot.local_storage,
            &mut findings,
        );
        audit_storage_map(
            &snapshot.url,
            "sessionStorage",
            &snapshot.session_storage,
            &mut findings,
        );
    }
    audit_html_comments(snapshot, &mut findings);
    audit_inline_scripts(snapshot, options.inventory_dom_sinks, &mut findings);

    findings
}

fn audit_mixed_content(snapshot: &DomSnapshot, findings: &mut Vec<Finding>) {
    for script in &snapshot.scripts {
        if let Some(src) = &script.src
            && is_plaintext_http_url(src)
        {
            findings.push(mixed_active_finding(&snapshot.url, "script", "src", src));
        }
    }
    for sheet in &snapshot.stylesheets {
        if is_plaintext_http_url(&sheet.href) {
            findings.push(mixed_active_finding(
                &snapshot.url,
                "link",
                "href",
                &sheet.href,
            ));
        }
    }
    for elem in &snapshot.active_elements {
        if is_plaintext_http_url(&elem.url) {
            findings.push(mixed_active_finding(
                &snapshot.url,
                &elem.tag,
                &elem.attr,
                &elem.url,
            ));
        }
    }
    for elem in &snapshot.passive_elements {
        if is_plaintext_http_url(&elem.url) {
            findings.push(
                Finding::new(
                    "OWASP-DOM-MIXED-PASSIVE",
                    format!("Mixed passive `http://` {} resource on HTTPS page", elem.tag),
                    Severity::Low,
                    OwaspCategory::A02CryptographicFailures,
                    AuditorKind::Dom,
                )
                .cwe(cwe::CLEARTEXT_TRANSMISSION)
                .wstg("WSTG-CRYP-03")
                .location(snapshot.url.clone())
                .evidence(format!("<{} {}=\"{}\">", elem.tag, elem.attr, elem.url))
                .description("Loading passive media over `http://` on an HTTPS page triggers mixed-content degradation.")
                .remediation("Serve all subresources over HTTPS."),
            );
        }
    }
}

fn audit_missing_sri(snapshot: &DomSnapshot, page_host: Option<&str>, findings: &mut Vec<Finding>) {
    for script in &snapshot.scripts {
        if let Some(src) = &script.src
            && is_third_party_resource(src, page_host)
            && script.integrity.as_deref().is_none_or(str::is_empty)
        {
            findings.push(
                Finding::new(
                    "OWASP-DOM-MISSING-SRI",
                    "Third-party `<script>` loaded without Subresource Integrity (`integrity`)",
                    Severity::Medium,
                    OwaspCategory::A08SoftwareAndDataIntegrityFailures,
                    AuditorKind::Dom,
                )
                .cwe(cwe::MISSING_INTEGRITY_CHECK)
                .wstg("WSTG-CONF-07")
                .location(snapshot.url.clone())
                .evidence(format!("<script src=\"{src}\">"))
                .description(
                    "External scripts without an `integrity` hash run arbitrary code if the third-party CDN is compromised or tampered with.",
                )
                .remediation(
                    "Add `integrity=\"sha384-...\"` and `crossorigin=\"anonymous\"` to third-party script tags, or self-host pinned assets.",
                ),
            );
        }
    }

    for sheet in &snapshot.stylesheets {
        if is_third_party_resource(&sheet.href, page_host)
            && sheet.integrity.as_deref().is_none_or(str::is_empty)
        {
            findings.push(
                Finding::new(
                    "OWASP-DOM-STYLESHEET-MISSING-SRI",
                    "Third-party `<link rel=\"stylesheet\">` missing `integrity` attribute",
                    Severity::Low,
                    OwaspCategory::A08SoftwareAndDataIntegrityFailures,
                    AuditorKind::Dom,
                )
                .cwe(cwe::MISSING_INTEGRITY_CHECK)
                .wstg("WSTG-CONF-07")
                .location(snapshot.url.clone())
                .evidence(format!("<link rel=\"stylesheet\" href=\"{}\">", sheet.href))
                .description("External stylesheets without Subresource Integrity are trusted blindly from remote hosts.")
                .remediation("Add SRI `integrity` and `crossorigin=\"anonymous\"` attributes to external stylesheets."),
            );
        }
    }
}

fn audit_tabnabbing_links(snapshot: &DomSnapshot, findings: &mut Vec<Finding>) {
    for link in &snapshot.links {
        if link
            .target
            .as_deref()
            .is_some_and(|target| target.trim().eq_ignore_ascii_case("_blank"))
        {
            let rel_tokens: Vec<String> = link
                .rel
                .as_deref()
                .unwrap_or_default()
                .split_ascii_whitespace()
                .map(str::to_ascii_lowercase)
                .collect();
            let has_noopener = rel_tokens.iter().any(|token| token == "noopener");
            let has_noreferrer = rel_tokens.iter().any(|token| token == "noreferrer");
            if !has_noopener || !has_noreferrer {
                let sev = if !has_noopener && !has_noreferrer {
                    Severity::Low
                } else {
                    Severity::Info
                };
                findings.push(
                    Finding::new(
                        "OWASP-DOM-TABNABBING",
                        "`target=\"_blank\"` link missing `rel=\"noopener noreferrer\"`",
                        sev,
                        OwaspCategory::A05SecurityMisconfiguration,
                        AuditorKind::Dom,
                    )
                    .cwe(cwe::WEB_LINK_TO_UNTRUSTED_TARGET)
                    .wstg("WSTG-CLNT-04")
                    .location(snapshot.url.clone())
                    .evidence(format!(
                        "<a href=\"{}\" target=\"_blank\" rel=\"{}\">",
                        link.href,
                        link.rel.as_deref().unwrap_or("")
                    ))
                    .description(
                        "Opening links with `target=\"_blank\"` without `noopener noreferrer` risks reverse tabnabbing on older browsers and leaks referrer headers.",
                    )
                    .remediation("Add `rel=\"noopener noreferrer\"` to every `target=\"_blank\"` link."),
                );
            }
        }
    }
}

fn audit_password_inputs(snapshot: &DomSnapshot, findings: &mut Vec<Finding>) {
    let insecure_page = snapshot
        .url
        .trim()
        .to_ascii_lowercase()
        .starts_with("http://");
    for pwd in &snapshot.password_inputs {
        let insecure_action = pwd
            .form_action
            .as_deref()
            .is_some_and(is_plaintext_http_url);
        if insecure_page || insecure_action {
            findings.push(
                Finding::new(
                    "OWASP-DOM-INSECURE-PASSWORD-FORM",
                    "Password input submitted or hosted over unencrypted `http://`",
                    Severity::High,
                    OwaspCategory::A02CryptographicFailures,
                    AuditorKind::Dom,
                )
                .cwe(cwe::CLEARTEXT_TRANSMISSION)
                .wstg("WSTG-CRYP-03")
                .location(snapshot.url.clone())
                .evidence(format!(
                    "page_url={}, form_action={}",
                    snapshot.url,
                    pwd.form_action.as_deref().unwrap_or("(same-page)")
                ))
                .description(
                    "Credentials entered into password forms over `http://` can be intercepted in transit.",
                )
                .remediation(
                    "Host authentication pages and form `action` targets strictly over HTTPS.",
                ),
            );
        }
    }
}

fn audit_html_comments(snapshot: &DomSnapshot, findings: &mut Vec<Finding>) {
    for comment in &snapshot.comments {
        if let Some((pattern_name, snippet)) = detect_secret_pattern(comment) {
            findings.push(
                Finding::new(
                    "OWASP-DOM-SECRET-IN-COMMENT",
                    format!("Potential secret or credential ({pattern_name}) exposed in HTML comment"),
                    Severity::High,
                    OwaspCategory::A02CryptographicFailures,
                    AuditorKind::Dom,
                )
                .cwe(cwe::SENSITIVE_INFO_IN_COMMENTS)
                .wstg("WSTG-INFO-05")
                .location(snapshot.url.clone())
                .evidence(format!("<!-- {snippet} -->"))
                .description("HTML comments are shipped to every client and inspected passively by browsers and proxies.")
                .remediation("Remove credentials, API keys, and internal secrets from HTML templates and comments."),
            );
        } else {
            let lower = comment.to_ascii_lowercase();
            if let Some(hint) = DEBUG_COMMENT_HINTS
                .iter()
                .find(|hint| lower.contains(*hint))
            {
                let preview: String = comment
                    .trim()
                    .chars()
                    .take(COMMENT_PREVIEW_MAX_CHARS)
                    .collect();
                findings.push(
                    Finding::new(
                        "OWASP-DOM-DEBUG-COMMENT",
                        "Internal debug or environment note found in HTML comment",
                        Severity::Info,
                        OwaspCategory::A05SecurityMisconfiguration,
                        AuditorKind::Dom,
                    )
                    .cwe(cwe::SENSITIVE_INFO_IN_COMMENTS)
                    .wstg("WSTG-INFO-05")
                    .location(snapshot.url.clone())
                    .evidence(format!("matched={hint}, comment=<!-- {preview} -->"))
                    .description("HTML comments containing internal URLs, connection strings, or developer notes aid reconnaissance.")
                    .remediation("Strip developer and build comments before deploying HTML to production."),
                );
            }
        }
    }
}

fn audit_inline_scripts(
    snapshot: &DomSnapshot,
    inventory_dom_sinks: bool,
    findings: &mut Vec<Finding>,
) {
    for (idx, script) in snapshot.scripts.iter().enumerate() {
        let Some(code) = &script.inline_code else {
            continue;
        };
        if contains_postmessage_wildcard(code) {
            findings.push(
                Finding::new(
                    "OWASP-DOM-POSTMESSAGE-WILDCARD",
                    "Inline script invokes `postMessage(..., '*')` with wildcard targetOrigin",
                    Severity::Medium,
                    OwaspCategory::A01BrokenAccessControl,
                    AuditorKind::Dom,
                )
                .cwe(cwe::ORIGIN_VALIDATION_ERROR)
                .wstg("WSTG-CLNT-11")
                .location(format!("{} [inline-script#{idx}]", snapshot.url))
                .evidence("postMessage(..., '*')")
                .description(
                    "Using wildcard `*` as `targetOrigin` in `window.postMessage` allows any malicious embedding or popup origin to receive the message.",
                )
                .remediation(
                    "Specify an explicit `https://` origin in `postMessage(payload, expectedOrigin)`.",
                ),
            );
        }

        if has_message_listener_without_origin(code) {
            findings.push(
                Finding::new(
                    "OWASP-DOM-POSTMESSAGE-NO-ORIGIN-CHECK",
                    "`message` event listener appears to omit `event.origin` validation",
                    Severity::Low,
                    OwaspCategory::A01BrokenAccessControl,
                    AuditorKind::Dom,
                )
                .cwe(cwe::ORIGIN_VALIDATION_ERROR)
                .wstg("WSTG-CLNT-11")
                .location(format!("{} [inline-script#{idx}]", snapshot.url))
                .evidence("message listener without `.origin` reference")
                .description(
                    "Web messaging listeners that fail to check `event.origin` against an allowlist may accept messages from untrusted origins.",
                )
                .remediation(
                    "Validate `event.origin` strictly against a known allowlist before processing `event.data`.",
                ),
            );
        }

        if inventory_dom_sinks {
            let sinks = find_passive_dom_sinks(code);
            if !sinks.is_empty() {
                findings.push(
                    Finding::new(
                        "OWASP-DOM-PASSIVE-SINK-INVENTORY",
                        "Inline script references DOM execution/HTML sink APIs",
                        Severity::Info,
                        OwaspCategory::A03Injection,
                        AuditorKind::Dom,
                    )
                    .cwe(cwe::CROSS_SITE_SCRIPTING)
                    .wstg("WSTG-CLNT-01")
                    .location(format!("{} [inline-script#{idx}]", snapshot.url))
                    .evidence(format!("sinks=[{}]", sinks.join(", ")))
                    .description(
                        "Passive inventory of DOM sinks (`innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`) requiring safe sanitization when fed user-controlled inputs.",
                    )
                    .remediation(
                        "Prefer `textContent` / `createElement` over raw HTML sinks, or sanitize with a strict library such as DOMPurify.",
                    ),
                );
            }
        }
    }
}

fn mixed_active_finding(page_url: &str, tag: &str, attr: &str, resource_url: &str) -> Finding {
    Finding::new(
        "OWASP-DOM-MIXED-ACTIVE",
        format!("Mixed active `http://` <{tag}> resource on HTTPS page"),
        Severity::High,
        OwaspCategory::A02CryptographicFailures,
        AuditorKind::Dom,
    )
    .cwe(cwe::CLEARTEXT_TRANSMISSION)
    .wstg("WSTG-CRYP-03")
    .location(page_url)
    .evidence(format!("<{tag} {attr}=\"{resource_url}\">"))
    .description("Active resources loaded over plaintext `http://` on an HTTPS origin can be tampered with in transit.")
    .remediation("Upgrade all script, stylesheet, iframe, form, and object URLs to `https://`.")
}

fn audit_storage_map(
    page_url: &str,
    storage_name: &str,
    entries: &BTreeMap<String, String>,
    findings: &mut Vec<Finding>,
) {
    for (key, value) in entries {
        let loc = format!("{page_url} [{storage_name}:{key}]");
        let found_jwt = audit_storage_jwts(storage_name, key, value, &loc, findings);
        if audit_storage_secret_pattern(storage_name, key, value, &loc, findings) {
            continue;
        }
        if !found_jwt {
            audit_sensitive_storage_key(storage_name, key, value, &loc, findings);
        }
    }
}

fn audit_storage_jwts(
    storage_name: &str,
    key: &str,
    value: &str,
    loc: &str,
    findings: &mut Vec<Finding>,
) -> bool {
    let jwts = jwt::find_jwts_in_text(value);
    for token in &jwts {
        findings.push(
            Finding::new(
                "OWASP-DOM-JWT-IN-STORAGE",
                format!("JWT stored in browser `{storage_name}`"),
                Severity::Medium,
                OwaspCategory::A04InsecureDesign,
                AuditorKind::Dom,
            )
            .cwe(cwe::INSECURE_STORAGE_OF_SENSITIVE_INFO)
            .wstg("WSTG-CLNT-12")
            .location(loc)
            .evidence(format!("{storage_name}[{key}]={}", redact_secret(token)))
            .description(
                "Tokens stored in Web Storage (`localStorage`/`sessionStorage`) are readable by any JavaScript running on the origin.",
            )
            .remediation(
                "Store sensitive session/bearer tokens in `HttpOnly; Secure; SameSite=Lax` cookies instead of Web Storage.",
            ),
        );
        jwt::audit_jwt_candidate(token, loc, findings);
    }
    !jwts.is_empty()
}

fn audit_storage_secret_pattern(
    storage_name: &str,
    key: &str,
    value: &str,
    loc: &str,
    findings: &mut Vec<Finding>,
) -> bool {
    let Some((pattern_name, masked)) = detect_secret_pattern(value) else {
        return false;
    };
    findings.push(
        Finding::new(
            "OWASP-DOM-SECRET-IN-STORAGE",
            format!("Exposed secret pattern ({pattern_name}) in `{storage_name}`"),
            Severity::High,
            OwaspCategory::A02CryptographicFailures,
            AuditorKind::Dom,
        )
        .cwe(cwe::INSECURE_STORAGE_OF_SENSITIVE_INFO)
        .wstg("WSTG-CLNT-12")
        .location(loc)
        .evidence(format!("{storage_name}[{key}]={masked}"))
        .description("Sensitive keys or credentials persisted in Web Storage can be exfiltrated via any XSS flaw or third-party script.")
        .remediation("Remove long-lived API keys/secrets from client storage and keep secrets server-side."),
    );
    true
}

fn audit_sensitive_storage_key(
    storage_name: &str,
    key: &str,
    value: &str,
    loc: &str,
    findings: &mut Vec<Finding>,
) {
    let lower_key = key.to_ascii_lowercase();
    if !value.trim().is_empty()
        && SENSITIVE_STORAGE_KEY_HINTS
            .iter()
            .any(|hint| lower_key.contains(hint))
    {
        findings.push(
            Finding::new(
                "OWASP-DOM-SENSITIVE-STORAGE-KEY",
                format!("Sensitive credential-named entry `{key}` in `{storage_name}`"),
                Severity::Medium,
                OwaspCategory::A04InsecureDesign,
                AuditorKind::Dom,
            )
            .cwe(cwe::INSECURE_STORAGE_OF_SENSITIVE_INFO)
            .wstg("WSTG-CLNT-12")
            .location(loc)
            .evidence(format!("{storage_name}[{key}]={}", redact_secret(value)))
            .description("Authentication or session artifacts stored in Web Storage lack `HttpOnly` protection.")
            .remediation("Move sensitive session/auth tokens into `HttpOnly` server cookies."),
        );
    }
}

fn detect_secret_pattern(text: &str) -> Option<(&'static str, String)> {
    if let Some(pos) = text.find("-----BEGIN ")
        && text[pos..].contains("PRIVATE KEY-----")
    {
        return Some(("PEM Private Key", redact_secret(&text[pos..])));
    }
    for (prefix, label, min_len) in [
        ("AKIA", "AWS Access Key ID", AWS_KEY_MIN_LEN),
        (
            "ghp_",
            "GitHub Personal Access Token",
            GITHUB_CLASSIC_TOKEN_MIN_LEN,
        ),
        (
            "github_pat_",
            "GitHub Fine-Grained Token",
            GITHUB_PAT_MIN_LEN,
        ),
        ("sk_live_", "Stripe Live Secret Key", STRIPE_KEY_MIN_LEN),
        ("AIza", "Google API Key", GOOGLE_API_KEY_MIN_LEN),
    ] {
        if let Some(pos) = text.find(prefix) {
            let token: String = text[pos..]
                .chars()
                .take_while(|ch| ch.is_ascii_alphanumeric() || *ch == '_' || *ch == '-')
                .collect();
            if token.len() >= min_len {
                return Some((label, redact_secret(&token)));
            }
        }
    }

    let lower = text.to_ascii_lowercase();
    for kw in ["password", "api_key", "apikey", "client_secret", "secret"] {
        if let Some(pos) = lower.find(kw) {
            let after = &text[pos + kw.len()..];
            let trimmed = after.trim_start();
            if let Some(rest) = trimmed
                .strip_prefix('=')
                .or_else(|| trimmed.strip_prefix(':'))
            {
                let val = rest.trim_start().trim_matches(|ch| ch == '"' || ch == '\'');
                let token: String = val
                    .chars()
                    .take_while(|ch| !ch.is_whitespace() && *ch != '"' && *ch != '\'' && *ch != ';')
                    .collect();
                if token.len() >= HARDCODED_CREDENTIAL_MIN_LEN {
                    return Some((
                        "Hardcoded Credential",
                        format!("{kw}={}", redact_secret(&token)),
                    ));
                }
            }
        }
    }
    None
}

fn is_plaintext_http_url(url: &str) -> bool {
    url.trim().to_ascii_lowercase().starts_with("http://")
}

fn is_third_party_resource(resource_url: &str, page_host: Option<&str>) -> bool {
    let trimmed = resource_url.trim();
    let normalized = if trimmed.starts_with("//") {
        format!("https:{trimmed}")
    } else {
        trimmed.to_owned()
    };
    let lower = normalized.to_ascii_lowercase();
    if !lower.starts_with("https://") && !lower.starts_with("http://") {
        return false;
    }
    let Some(res_host) = url_host(&normalized) else {
        return false;
    };
    match page_host {
        Some(host) => !res_host.eq_ignore_ascii_case(host),
        None => true,
    }
}

fn contains_postmessage_wildcard(code: &str) -> bool {
    let mut search_from = 0;
    while let Some(rel) = code[search_from..].find("postMessage(") {
        let open_paren = search_from + rel + "postMessage(".len();
        if let Some(args) = slice_until_matching_paren(&code[open_paren..]) {
            let trimmed = args.trim_end();
            if trimmed.ends_with("'*'") || trimmed.ends_with("\"*\"") {
                return true;
            }
            if let Some(comma_idx) = find_top_level_comma(args) {
                let rest = args[comma_idx + 1..].trim();
                if rest.starts_with("'*'") || rest.starts_with("\"*\"") {
                    return true;
                }
            }
        }
        search_from = open_paren;
    }
    false
}

fn slice_until_matching_paren(input: &str) -> Option<&str> {
    let mut depth = 1_usize;
    let mut in_quote: Option<char> = None;
    let mut escaped = false;
    for (idx, ch) in input.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if let Some(quote) = in_quote {
            if ch == '\\' {
                escaped = true;
            } else if ch == quote {
                in_quote = None;
            }
            continue;
        }
        match ch {
            '\'' | '"' | '`' => in_quote = Some(ch),
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&input[..idx]);
                }
            }
            _ => {}
        }
    }
    None
}

fn find_top_level_comma(input: &str) -> Option<usize> {
    let mut depth = 0_usize;
    let mut in_quote: Option<char> = None;
    let mut escaped = false;
    for (idx, ch) in input.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if let Some(quote) = in_quote {
            if ch == '\\' {
                escaped = true;
            } else if ch == quote {
                in_quote = None;
            }
            continue;
        }
        match ch {
            '\'' | '"' | '`' => in_quote = Some(ch),
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => return Some(idx),
            _ => {}
        }
    }
    None
}

fn has_message_listener_without_origin(code: &str) -> bool {
    let has_listener = code.contains("addEventListener('message'")
        || code.contains("addEventListener(\"message\"")
        || code.contains(".onmessage");
    has_listener && !code.contains(".origin")
}

fn find_passive_dom_sinks(code: &str) -> Vec<&'static str> {
    let mut found = Vec::new();
    for (pattern, label) in [
        (".innerHTML", "innerHTML"),
        (".outerHTML", "outerHTML"),
        (".insertAdjacentHTML(", "insertAdjacentHTML"),
        ("document.write(", "document.write"),
        ("eval(", "eval"),
    ] {
        if code.contains(pattern) {
            found.push(label);
        }
    }
    found
}
