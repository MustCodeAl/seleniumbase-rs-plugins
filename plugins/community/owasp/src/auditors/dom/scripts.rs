//! Passive inline `<script>` checks for `postMessage` origin posture and DOM sink inventories.

use crate::auditors::cwe;
use crate::types::{AuditorKind, Finding, OwaspCategory, Severity};

use super::hardening::audit_inline_script_transport_and_maps;
use super::snapshot::DomSnapshot;

/// Controls whether passive DOM sink inventory findings are emitted for inline scripts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SinkInventoryMode {
    Collect,
    Skip,
}

pub(super) fn audit_inline_scripts(
    snapshot: &DomSnapshot,
    sink_mode: SinkInventoryMode,
    findings: &mut Vec<Finding>,
) {
    for (idx, script) in snapshot.scripts.iter().enumerate() {
        let Some(code) = &script.inline_code else {
            continue;
        };
        audit_inline_script_transport_and_maps(&snapshot.url, idx, code, findings);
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

        if sink_mode == SinkInventoryMode::Collect {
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
