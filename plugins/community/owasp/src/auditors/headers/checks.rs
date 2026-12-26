//! Specialized HTTP header checks for HSTS and Content-Security-Policy AST posture.

use crate::auditors::cwe;
use crate::types::{AuditorKind, Finding, OwaspCategory, Severity};

use super::csp::{CspPolicy, CspSource};

const ONE_YEAR_SECS: u64 = 31_536_000;

pub(crate) fn audit_hsts(url: &str, raw: &str, findings: &mut Vec<Finding>) {
    let mut max_age: Option<u64> = None;
    let mut include_subdomains = false;

    for part in raw.split(';') {
        let trimmed = part.trim();
        if trimmed.eq_ignore_ascii_case("includesubdomains") {
            include_subdomains = true;
        } else if let Some((param_key, param_val)) = trimmed.split_once('=')
            && param_key.trim().eq_ignore_ascii_case("max-age")
        {
            let clean = param_val.trim().trim_matches('"');
            max_age = clean.parse::<u64>().ok();
        }
    }

    match max_age {
        None => {
            findings.push(
                Finding::new(
                    "OWASP-HDR-HSTS-NO-MAX-AGE",
                    "HSTS header missing valid `max-age` directive",
                    Severity::Medium,
                    OwaspCategory::A05SecurityMisconfiguration,
                    AuditorKind::Headers,
                )
                .cwe(cwe::UNPROTECTED_TRANSPORT_OF_CREDENTIALS)
                .wstg("WSTG-CONF-07")
                .location(url)
                .evidence(format!("Strict-Transport-Security: {raw}"))
                .description("An HSTS header without `max-age` is ignored by browsers.")
                .remediation(
                    "Set `Strict-Transport-Security: max-age=31536000; includeSubDomains`.",
                ),
            );
        }
        Some(0) => {
            findings.push(
                Finding::new(
                    "OWASP-HDR-HSTS-DISABLED",
                    "HSTS disabled with `max-age=0`",
                    Severity::High,
                    OwaspCategory::A05SecurityMisconfiguration,
                    AuditorKind::Headers,
                )
                .cwe(cwe::UNPROTECTED_TRANSPORT_OF_CREDENTIALS)
                .wstg("WSTG-CONF-07")
                .location(url)
                .evidence(format!("Strict-Transport-Security: {raw}"))
                .description(
                    "`max-age=0` instructs browsers to immediately delete the stored HSTS policy.",
                )
                .remediation("Set `max-age` to at least `31536000` (1 year)."),
            );
        }
        Some(age) if age < ONE_YEAR_SECS => {
            findings.push(
                Finding::new(
                    "OWASP-HDR-HSTS-SHORT-MAX-AGE",
                    "HSTS `max-age` is shorter than 1 year (31,536,000 s)",
                    Severity::Low,
                    OwaspCategory::A05SecurityMisconfiguration,
                    AuditorKind::Headers,
                )
                .cwe(cwe::UNPROTECTED_TRANSPORT_OF_CREDENTIALS)
                .wstg("WSTG-CONF-07")
                .location(url)
                .evidence(format!("Strict-Transport-Security: {raw}"))
                .description("Short HSTS lifetimes reduce protection between infrequent visits.")
                .remediation("Increase `max-age` to at least `31536000` seconds."),
            );
        }
        Some(_) => {}
    }

    if !include_subdomains && max_age.is_some_and(|a| a > 0) {
        findings.push(
            Finding::new(
                "OWASP-HDR-HSTS-NO-SUBDOMAINS",
                "HSTS omits `includeSubDomains` directive",
                Severity::Info,
                OwaspCategory::A05SecurityMisconfiguration,
                AuditorKind::Headers,
            )
            .cwe(cwe::UNPROTECTED_TRANSPORT_OF_CREDENTIALS)
            .wstg("WSTG-CONF-07")
            .location(url)
            .evidence(format!("Strict-Transport-Security: {raw}"))
            .description("Without `includeSubDomains`, sibling or sub-hosts remain exposed to plaintext downgrade.")
            .remediation("Include `includeSubDomains` once all subdomains serve valid HTTPS."),
        );
    }
}

pub(crate) fn audit_csp_policy(url: &str, policy: &CspPolicy, findings: &mut Vec<Finding>) {
    if !policy.duplicate_directives.is_empty() {
        findings.push(
            Finding::new(
                "OWASP-CSP-DUPLICATE-DIRECTIVE",
                "CSP contains duplicate directives (subsequent copies ignored)",
                Severity::Low,
                OwaspCategory::A05SecurityMisconfiguration,
                AuditorKind::Headers,
            )
            .cwe(cwe::PROTECTION_MECHANISM_FAILURE)
            .wstg("WSTG-CONF-12")
            .location(url)
            .evidence(format!(
                "duplicates={}",
                policy.duplicate_directives.join(", ")
            ))
            .description(
                "Per CSP Level 3, browsers ignore duplicate directives after the first occurrence.",
            )
            .remediation("Merge duplicate directive source lists into a single directive."),
        );
    }

    let script_dir = policy
        .directive("script-src")
        .or_else(|| policy.directive("script-src-elem"))
        .or_else(|| policy.directive("default-src"));

    match script_dir {
        None => {
            findings.push(
                Finding::new(
                    "OWASP-CSP-MISSING-SCRIPT-SRC",
                    "CSP defines neither `script-src` nor `default-src`",
                    Severity::High,
                    OwaspCategory::A05SecurityMisconfiguration,
                    AuditorKind::Headers,
                )
                .cwe(cwe::PROTECTION_MECHANISM_FAILURE)
                .wstg("WSTG-CLNT-03")
                .location(url)
                .description("Without `script-src` or `default-src`, inline and external scripts run unrestricted.")
                .remediation("Add `default-src 'self'` and a strict `script-src` policy."),
            );
        }
        Some(dir) => {
            let has_nonce_or_hash = dir
                .sources
                .iter()
                .any(|s| matches!(s, CspSource::Nonce(_) | CspSource::Hash(_)));
            let has_strict_dynamic = dir.sources.contains(&CspSource::StrictDynamic);

            if dir.sources.contains(&CspSource::UnsafeInline) {
                let (sev, desc) = if has_nonce_or_hash || has_strict_dynamic {
                    (
                        Severity::Low,
                        "CSP includes `'unsafe-inline'` alongside a nonce/hash; modern CSP2+ browsers ignore `'unsafe-inline'`, though legacy clients still permit inline execution.",
                    )
                } else {
                    (
                        Severity::High,
                        "CSP allows `'unsafe-inline'` in scripts without nonces/hashes, permitting arbitrary inline script execution.",
                    )
                };
                findings.push(
                    Finding::new(
                        "OWASP-CSP-UNSAFE-INLINE",
                        format!("CSP `{}` permits `'unsafe-inline'`", dir.name),
                        sev,
                        OwaspCategory::A03Injection,
                        AuditorKind::Headers,
                    )
                    .cwe(cwe::CROSS_SITE_SCRIPTING)
                    .wstg("WSTG-CLNT-03")
                    .location(url)
                    .evidence(format!("{} {}", dir.name, dir.raw_tokens.join(" ")))
                    .description(desc)
                    .remediation("Remove `'unsafe-inline'` and adopt per-request cryptographic nonces or SRI hashes."),
                );
            }

            if dir.sources.contains(&CspSource::UnsafeEval) {
                findings.push(
                    Finding::new(
                        "OWASP-CSP-UNSAFE-EVAL",
                        format!("CSP `{}` permits `'unsafe-eval'`", dir.name),
                        Severity::Medium,
                        OwaspCategory::A03Injection,
                        AuditorKind::Headers,
                    )
                    .cwe(cwe::EVAL_INJECTION)
                    .wstg("WSTG-CLNT-03")
                    .location(url)
                    .evidence(format!("{} {}", dir.name, dir.raw_tokens.join(" ")))
                    .description("`'unsafe-eval'` permits dynamic code evaluation via `eval()`, `Function()`, and string timers.")
                    .remediation("Eliminate `eval()`/`new Function()` calls and remove `'unsafe-eval'` from CSP."),
                );
            }

            if dir.sources.contains(&CspSource::Wildcard) {
                findings.push(
                    Finding::new(
                        "OWASP-CSP-WILDCARD-SCRIPT",
                        format!("CSP `{}` allows wildcard `*` script origin", dir.name),
                        Severity::High,
                        OwaspCategory::A05SecurityMisconfiguration,
                        AuditorKind::Headers,
                    )
                    .cwe(cwe::PROTECTION_MECHANISM_FAILURE)
                    .wstg("WSTG-CLNT-03")
                    .location(url)
                    .evidence(format!("{} {}", dir.name, dir.raw_tokens.join(" ")))
                    .description("Wildcard `*` allows scripts to be loaded from any arbitrary network host.")
                    .remediation("Replace `*` with explicit trusted origins or `'strict-dynamic'` with nonces."),
                );
            }

            if dir.sources.iter().any(|s| s.is_scheme("data:")) {
                findings.push(
                    Finding::new(
                        "OWASP-CSP-DATA-SCRIPT",
                        format!("CSP `{}` permits `data:` URIs for scripts", dir.name),
                        Severity::High,
                        OwaspCategory::A03Injection,
                        AuditorKind::Headers,
                    )
                    .cwe(cwe::CROSS_SITE_SCRIPTING)
                    .wstg("WSTG-CLNT-03")
                    .location(url)
                    .evidence(format!("{} {}", dir.name, dir.raw_tokens.join(" ")))
                    .description("Allowing `data:` in `script-src` lets attackers inject executable JavaScript via data URLs.")
                    .remediation("Remove `data:` from `script-src` / `default-src`."),
                );
            }

            if dir.sources.iter().any(|s| s.is_scheme("http:")) {
                findings.push(
                    Finding::new(
                        "OWASP-CSP-HTTP-SCRIPT",
                        format!("CSP `{}` permits plaintext `http:` script sources", dir.name),
                        Severity::High,
                        OwaspCategory::A02CryptographicFailures,
                        AuditorKind::Headers,
                    )
                    .cwe(cwe::INSUFFICIENT_VERIFICATION_OF_DATA_AUTHENTICITY)
                    .wstg("WSTG-CRYP-03")
                    .location(url)
                    .evidence(format!("{} {}", dir.name, dir.raw_tokens.join(" ")))
                    .description("Allowing `http:` script sources permits network modification of executable scripts.")
                    .remediation("Restrict script origins strictly to HTTPS (`https:` or explicit `https://` hosts)."),
                );
            }
        }
    }

    for check_dir in [
        "default-src",
        "connect-src",
        "frame-ancestors",
        "object-src",
    ] {
        if let Some(dir) = policy.directive(check_dir)
            && dir.sources.contains(&CspSource::Wildcard)
            && script_dir.is_none_or(|s| s.name != check_dir)
        {
            findings.push(
                Finding::new(
                    "OWASP-CSP-WILDCARD-DIRECTIVE",
                    format!("CSP `{check_dir}` uses overly permissive `*` wildcard"),
                    Severity::Medium,
                    OwaspCategory::A05SecurityMisconfiguration,
                    AuditorKind::Headers,
                )
                .cwe(cwe::PROTECTION_MECHANISM_FAILURE)
                .wstg("WSTG-CONF-12")
                .location(url)
                .evidence(format!("{check_dir} {}", dir.raw_tokens.join(" ")))
                .description(format!(
                    "`{check_dir} *` weakens origin isolation for that resource class."
                ))
                .remediation(format!(
                    "Restrict `{check_dir}` to `'none'`, `'self'`, or explicit allowlisted origins."
                )),
            );
        }
    }

    let default_is_none = policy
        .directive("default-src")
        .is_some_and(|d| d.sources == [CspSource::None]);
    if !policy.has_directive("object-src") && !default_is_none {
        findings.push(
            Finding::new(
                "OWASP-CSP-MISSING-OBJECT-SRC",
                "CSP omits `object-src` directive",
                Severity::Medium,
                OwaspCategory::A05SecurityMisconfiguration,
                AuditorKind::Headers,
            )
            .cwe(cwe::PROTECTION_MECHANISM_FAILURE)
            .wstg("WSTG-CONF-12")
            .location(url)
            .description("Without `object-src 'none'`, legacy `<object>` / `<embed>` plugin contexts may bypass script restrictions.")
            .remediation("Add `object-src 'none'` to the Content-Security-Policy."),
        );
    }

    if !policy.has_directive("base-uri") {
        findings.push(
            Finding::new(
                "OWASP-CSP-MISSING-BASE-URI",
                "CSP omits `base-uri` directive",
                Severity::Medium,
                OwaspCategory::A05SecurityMisconfiguration,
                AuditorKind::Headers,
            )
            .cwe(cwe::PROTECTION_MECHANISM_FAILURE)
            .wstg("WSTG-CONF-12")
            .location(url)
            .description("`base-uri` does not inherit from `default-src`; omitting it can permit `<base>` tag injection hijacking relative script URLs.")
            .remediation("Add `base-uri 'none'` or `base-uri 'self'` to the Content-Security-Policy."),
        );
    }

    if !policy.has_directive("frame-ancestors") {
        findings.push(
            Finding::new(
                "OWASP-CSP-MISSING-FRAME-ANCESTORS",
                "CSP omits `frame-ancestors` directive",
                Severity::Low,
                OwaspCategory::A05SecurityMisconfiguration,
                AuditorKind::Headers,
            )
            .cwe(cwe::IMPROPER_RESTRICTION_OF_RENDERED_UI)
            .wstg("WSTG-CLNT-09")
            .location(url)
            .description("`frame-ancestors` supersedes `X-Frame-Options` and does not fall back to `default-src`.")
            .remediation("Add `frame-ancestors 'none'` or `'self'` to the Content-Security-Policy."),
        );
    }
}
