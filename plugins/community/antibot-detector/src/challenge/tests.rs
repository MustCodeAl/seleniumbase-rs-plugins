//! Unit tests for the zero-allocation challenge detection engine.

use super::{
    AKAMAI_BLOCK_HOST, AKAMAI_BM_VERIFY, AWS_WAF_CAPTCHA, AWS_WAF_INTEGRATION, BODY_MARKERS,
    CLOUDFLARE_BLOCK_TITLE, CLOUDFLARE_CHALLENGE_FORM, CLOUDFLARE_CHALLENGE_STAGE,
    CLOUDFLARE_CHL_OPT, CLOUDFLARE_ORCHESTRATE_B, CLOUDFLARE_ORCHESTRATE_G, CLOUDFLARE_TITLE,
    ChallengeDetection, ChallengeKind, DATADOME_HOST, DEFAULT_CHALLENGE_MARKERS, GEETEST_CAPTCHA,
    GEETEST_INIT, GEETEST_V3_JS, GEETEST_V4_CDN, HEADER_MARKERS, IMPERVA_INCIDENT,
    IMPERVA_PARDON_TITLE, KASADA_SDK, MAX_SCAN_BYTES, PERIMETERX_CAPTCHA, ProtectionVendor,
    ResponseView, WidgetKind, clearance_cookie, contains_ascii_ignore_case, detect,
    detect_all_responses, detect_response,
};

fn owned_headers(headers: &[(&str, &str)]) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

fn scan(body: &str, status: u16, headers: &[(&str, &str)]) -> ChallengeDetection {
    let owned = owned_headers(headers);
    detect(&ResponseView::new(
        "https://example.test/",
        status,
        &owned,
        body,
    ))
}

#[test]
fn detects_cloudflare_challenges_blocks_and_turnstile_escalation() {
    let managed = scan(
        "<html><head><title>Just a moment...</title></head><script>window._cf_chl_opt={};</script><script src=\"/cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1\"></script></html>",
        403,
        &[
            ("Server", "cloudflare"),
            ("CF-RAY", "8a1b2c3d4e5f6071-AMS"),
            ("CF-Mitigated", "challenge"),
        ],
    );
    assert_eq!(
        managed.kind,
        ChallengeKind::JsChallenge,
        "managed Cloudflare interstitial should be JsChallenge"
    );
    assert_eq!(
        managed.evidence.vendor,
        Some(ProtectionVendor::Cloudflare),
        "managed Cloudflare vendor mismatch"
    );
    assert!(
        managed.evidence.markers.contains(&CLOUDFLARE_TITLE)
            && managed.evidence.markers.contains(&CLOUDFLARE_CHL_OPT)
            && managed.evidence.markers.contains(&CLOUDFLARE_ORCHESTRATE_B)
            && managed
                .evidence
                .markers
                .contains(&"cf-mitigated: challenge"),
        "expected Cloudflare body + header markers, got {:?}",
        managed.evidence.markers
    );

    let turnstile = scan(
        "<html><head><title>Just a moment...</title></head><body><script src=\"/cdn-cgi/challenge-platform/h/g/orchestrate\"></script><div class=\"cf-turnstile\"></div></body></html>",
        403,
        &[],
    );
    assert_eq!(
        turnstile.kind,
        ChallengeKind::Interactive,
        "Cloudflare challenge with Turnstile widget must escalate to Interactive"
    );
    assert_eq!(
        turnstile.evidence.widget,
        Some(WidgetKind::Turnstile),
        "Turnstile widget should be recorded"
    );
    assert!(
        turnstile
            .evidence
            .markers
            .contains(&CLOUDFLARE_ORCHESTRATE_G),
        "g-build orchestrate marker should match"
    );

    let legacy = scan(
        "<form id=\"challenge-form\"><div id=\"challenge-stage\"></div></form>",
        503,
        &[],
    );
    assert_eq!(
        legacy.kind,
        ChallengeKind::JsChallenge,
        "legacy Cloudflare challenge form should be JsChallenge"
    );
    assert!(
        legacy.evidence.markers.contains(&CLOUDFLARE_CHALLENGE_FORM)
            && legacy
                .evidence
                .markers
                .contains(&CLOUDFLARE_CHALLENGE_STAGE),
        "legacy form and stage markers must match"
    );

    let blocked = scan(
        "<html><head><title>Attention Required! | Cloudflare</title></head></html>",
        403,
        &[],
    );
    assert_eq!(
        blocked.kind,
        ChallengeKind::Blocked,
        "Cloudflare block title should return Blocked"
    );
    assert!(
        blocked.evidence.markers.contains(&CLOUDFLARE_BLOCK_TITLE),
        "block title marker must match"
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers DataDome, PerimeterX, Akamai, and Imperva detection matrix in one unit test"
)]
fn detects_datadome_perimeterx_akamai_and_imperva() {
    let datadome = scan(
        "<iframe src=\"https://geo.captcha-delivery.com/captcha/\"></iframe>",
        403,
        &[("x-datadome", "protected")],
    );
    assert_eq!(
        datadome.kind,
        ChallengeKind::Interactive,
        "DataDome challenge should be Interactive"
    );
    assert_eq!(
        datadome.evidence.vendor,
        Some(ProtectionVendor::DataDome),
        "DataDome vendor mismatch"
    );
    assert_eq!(
        datadome.evidence.widget,
        Some(WidgetKind::DataDome),
        "DataDome widget should be detected"
    );
    assert!(
        datadome.evidence.markers.contains(&DATADOME_HOST),
        "DataDome host marker must match"
    );

    let px = scan("<div id=\"px-captcha\"></div>", 403, &[]);
    assert_eq!(
        px.kind,
        ChallengeKind::Interactive,
        "PerimeterX block should be Interactive"
    );
    assert_eq!(
        px.evidence.vendor,
        Some(ProtectionVendor::PerimeterX),
        "PerimeterX vendor mismatch"
    );
    assert!(
        px.evidence.markers.contains(&PERIMETERX_CAPTCHA),
        "PerimeterX captcha marker must match"
    );

    let akamai_verify = scan(
        "<script>location.href='/?bm-verify=AAQAAAAF';</script>",
        200,
        &[("Server", "AkamaiGHost")],
    );
    assert_eq!(
        akamai_verify.kind,
        ChallengeKind::JsChallenge,
        "Akamai bm-verify should be JsChallenge"
    );
    assert_eq!(
        akamai_verify.evidence.vendor,
        Some(ProtectionVendor::Akamai),
        "Akamai vendor mismatch"
    );
    assert!(
        akamai_verify.evidence.markers.contains(&AKAMAI_BM_VERIFY),
        "Akamai bm-verify marker must match"
    );

    let akamai_normal_edgesuite = scan("<img src=\"https://a.edgesuite.net/logo.png\">", 200, &[]);
    assert_eq!(
        akamai_normal_edgesuite.kind,
        ChallengeKind::Clear,
        "edgesuite on HTTP 200 must not trigger a block"
    );
    let akamai_block = scan(
        "Access Denied. Reference #18.1234 at edgesuite.net",
        403,
        &[],
    );
    assert_eq!(
        akamai_block.kind,
        ChallengeKind::Blocked,
        "edgesuite on HTTP 403 should be Blocked"
    );
    assert!(
        akamai_block.evidence.markers.contains(&AKAMAI_BLOCK_HOST),
        "Akamai block host marker must match on 403"
    );

    let imperva_block = scan(
        "<p>Request unsuccessful. Incapsula incident ID: 12345</p>",
        403,
        &[("x-iinfo", "12-34-56")],
    );
    assert_eq!(
        imperva_block.kind,
        ChallengeKind::Blocked,
        "Imperva incident should be Blocked"
    );
    assert_eq!(
        imperva_block.evidence.vendor,
        Some(ProtectionVendor::Imperva),
        "Imperva vendor mismatch"
    );
    assert!(
        imperva_block.evidence.markers.contains(&IMPERVA_INCIDENT),
        "Imperva incident marker must match"
    );

    let imperva_pardon = scan(
        "<html><head><title>Pardon Our Interruption</title></head></html>",
        200,
        &[],
    );
    assert_eq!(
        imperva_pardon.kind,
        ChallengeKind::JsChallenge,
        "Imperva pardon title should be JsChallenge"
    );
    assert!(
        imperva_pardon
            .evidence
            .markers
            .contains(&IMPERVA_PARDON_TITLE),
        "Imperva pardon marker must match"
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers Kasada, AWS WAF, GeeTest, and rate-limit detection matrix in one unit test"
)]
fn detects_kasada_aws_waf_geetest_and_rate_limits() {
    let kasada_normal = scan("<script>window.KPSDK = {};</script>", 200, &[]);
    assert_eq!(
        kasada_normal.kind,
        ChallengeKind::Clear,
        "Kasada SDK on HTTP 200 must stay Clear"
    );
    let kasada_challenge = scan("<script>window.KPSDK = {};</script>", 429, &[]);
    assert_eq!(
        kasada_challenge.kind,
        ChallengeKind::JsChallenge,
        "Kasada SDK on HTTP 429 should be JsChallenge"
    );
    assert_eq!(
        kasada_challenge.evidence.vendor,
        Some(ProtectionVendor::Kasada),
        "Kasada vendor mismatch"
    );
    assert!(
        kasada_challenge.evidence.markers.contains(&KASADA_SDK),
        "Kasada SDK marker must match on 429"
    );

    let aws_js = scan(
        "<script>AwsWafIntegration.getToken();</script>",
        202,
        &[("x-amzn-waf-action", "challenge")],
    );
    assert_eq!(
        aws_js.kind,
        ChallengeKind::JsChallenge,
        "AWS WAF 202 challenge should be JsChallenge"
    );
    assert_eq!(
        aws_js.evidence.vendor,
        Some(ProtectionVendor::AwsWaf),
        "AWS WAF vendor mismatch"
    );
    assert!(
        aws_js.evidence.markers.contains(&AWS_WAF_INTEGRATION),
        "AWS WAF integration marker must match"
    );

    let aws_captcha = scan(
        "<script>AwsWafCaptcha.renderCaptcha();</script>",
        405,
        &[("X-Amzn-Waf-Action", "CAPTCHA")],
    );
    assert_eq!(
        aws_captcha.kind,
        ChallengeKind::Interactive,
        "AWS WAF 405 captcha should be Interactive"
    );
    assert!(
        aws_captcha.evidence.markers.contains(&AWS_WAF_CAPTCHA)
            && aws_captcha
                .evidence
                .markers
                .contains(&"x-amzn-waf-action: captcha"),
        "AWS WAF captcha body and header markers must match"
    );

    let gt3 = scan(
        "<script src=\"https://static.geetest.com/static/tools/gt.js\"></script><script>initGeetest({});</script>",
        200,
        &[],
    );
    assert_eq!(
        gt3.kind,
        ChallengeKind::Interactive,
        "GeeTest v3 should be Interactive"
    );
    assert_eq!(
        gt3.evidence.vendor,
        Some(ProtectionVendor::GeeTest),
        "GeeTest v3 vendor mismatch"
    );
    assert!(
        gt3.evidence.markers.contains(&GEETEST_V3_JS)
            && gt3.evidence.markers.contains(&GEETEST_INIT),
        "GeeTest v3 markers must match"
    );

    let gt4 = scan(
        "<script src=\"https://gcaptcha4.geetest.com/load\"></script><div class=\"geetest_captcha\"></div>",
        200,
        &[],
    );
    assert_eq!(
        gt4.kind,
        ChallengeKind::Interactive,
        "GeeTest v4 should be Interactive"
    );
    assert!(
        gt4.evidence.markers.contains(&GEETEST_V4_CDN)
            && gt4.evidence.markers.contains(&GEETEST_CAPTCHA),
        "GeeTest v4 markers must match"
    );

    let rate_limited = scan("Too Many Requests", 429, &[("Retry-After", "45")]);
    assert_eq!(
        rate_limited.kind,
        ChallengeKind::RateLimited {
            retry_after_secs: Some(45),
        },
        "bare 429 with numeric Retry-After must return RateLimited"
    );
    assert_eq!(
        rate_limited.evidence.vendor, None,
        "generic rate limit has no vendor"
    );
}

#[test]
fn case_insensitive_zero_alloc_scanning_and_passive_evidence_rules() {
    let mixed = scan(
        "<HTML><HEAD><TITLE>JUST A MOMENT...</TITLE></HEAD></HTML>",
        503,
        &[("SERVER", "CloudFlare"), ("CF-Ray", "1234-LAX")],
    );
    assert_eq!(
        mixed.kind,
        ChallengeKind::JsChallenge,
        "uppercase HTML marker must still match"
    );
    assert_eq!(
        mixed.evidence.markers,
        vec![CLOUDFLARE_TITLE, "cf-ray", "server: cloudflare"],
        "markers and header hints must appear in canonical table order"
    );

    let passive_headers = owned_headers(&[("CF-Ray", "1234-AMS")]);
    let passive_view = ResponseView::new(
        "https://example.test/login",
        200,
        &passive_headers,
        "<form><div class=\"cf-turnstile\"></div></form>",
    );
    let full = detect(&passive_view);
    assert_eq!(
        full.kind,
        ChallengeKind::Clear,
        "passive cf-ray and embedded Turnstile widget must not trigger a challenge"
    );
    assert_eq!(
        full.evidence.vendor,
        Some(ProtectionVendor::Cloudflare),
        "passive vendor hint should be recorded"
    );
    assert_eq!(
        full.evidence.widget,
        Some(WidgetKind::Turnstile),
        "embedded widget should be recorded on clear page"
    );
    assert!(
        detect_response(&passive_view).is_none(),
        "detect_response must return None for Clear verdicts"
    );

    let challenge_view = ResponseView::new(
        "https://example.test/blocked",
        403,
        &[],
        "<div id=\"px-captcha\"></div>",
    );
    let batch = detect_all_responses(&[passive_view, challenge_view]);
    assert_eq!(
        batch.len(),
        1,
        "detect_all_responses should filter out Clear responses"
    );
    assert_eq!(
        batch[0].evidence.vendor,
        Some(ProtectionVendor::PerimeterX),
        "batch result should preserve PerimeterX detection"
    );

    let mut oversized = "a".repeat(MAX_SCAN_BYTES + 16);
    oversized.push_str(CLOUDFLARE_TITLE);
    let beyond_cap = scan(&oversized, 403, &[]);
    assert_eq!(
        beyond_cap.kind,
        ChallengeKind::Clear,
        "markers past MAX_SCAN_BYTES must be ignored"
    );
}

#[test]
fn marker_tables_and_helpers_satisfy_invariants() {
    let mut texts: Vec<&str> = BODY_MARKERS.iter().map(|marker| marker.text).collect();
    for text in &texts {
        assert_eq!(
            *text,
            text.to_ascii_lowercase(),
            "body marker {text:?} must be lowercase ASCII"
        );
        assert!(text.len() >= 5, "body marker {text:?} is too short");
    }
    texts.sort_unstable();
    let total = texts.len();
    texts.dedup();
    assert_eq!(texts.len(), total, "duplicate entry in BODY_MARKERS");

    assert!(
        !HEADER_MARKERS.is_empty() && !DEFAULT_CHALLENGE_MARKERS.is_empty(),
        "header and default challenge marker tables must be non-empty"
    );
    for marker in DEFAULT_CHALLENGE_MARKERS {
        assert_eq!(
            *marker,
            marker.to_ascii_lowercase(),
            "default challenge marker {marker:?} must be lowercase ASCII"
        );
    }

    assert_eq!(
        clearance_cookie(ProtectionVendor::Cloudflare),
        Some("cf_clearance"),
        "Cloudflare clearance cookie mismatch"
    );
    assert_eq!(
        clearance_cookie(ProtectionVendor::Kasada),
        None,
        "Kasada has no single static clearance cookie"
    );

    assert!(
        contains_ascii_ignore_case(b"anything", b""),
        "empty needle must match"
    );
    assert!(
        !contains_ascii_ignore_case(b"", b"a"),
        "non-empty needle cannot match empty haystack"
    );
    assert!(
        contains_ascii_ignore_case(b"<html>Attention Required!</html>", b"attention required"),
        "mixed-case ASCII needle must match"
    );
    assert!(
        !contains_ascii_ignore_case(b"captch", b"captcha"),
        "truncated haystack must not match"
    );
}
