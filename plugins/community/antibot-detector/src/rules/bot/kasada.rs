use crate::challenge::markers::KASADA_SDK;
use crate::rules::context::DetectionContext;
use crate::rules::{
    CONFIDENCE_DEFINITIVE, CONFIDENCE_HIGH, HTTP_STATUS_FORBIDDEN, HTTP_STATUS_TOO_MANY_REQUESTS,
};
use crate::types::{
    BotProtectionKind, BotProtectionResult, DetectionSignal, ProtectionCategory, SignalKind,
};

pub(crate) fn detect(ctx: &DetectionContext<'_>) -> Option<BotProtectionResult> {
    let mut signals = Vec::new();
    let mut is_blocked = false;

    detect_cookies(ctx, &mut signals);
    detect_scripts_and_dom(ctx, &mut signals);
    detect_block_indicators(ctx, &signals, &mut is_blocked);
    detect_headers(ctx, &mut signals);

    if signals.is_empty() {
        return None;
    }

    let confidence = signals
        .iter()
        .map(|signal| signal.confidence)
        .max()
        .unwrap_or(0);
    let category = if is_blocked {
        ProtectionCategory::Captcha
    } else {
        ProtectionCategory::BotManagement
    };

    let description = if is_blocked {
        "Kasada Inline Protection System is actively challenging/blocking the request".to_owned()
    } else {
        "Kasada (KPSDK / ips.js) bot detection identified".to_owned()
    };

    Some(BotProtectionResult {
        provider: BotProtectionKind::Kasada,
        category,
        confidence,
        is_blocked,
        description,
        signals,
    })
}

fn detect_cookies(ctx: &DetectionContext<'_>, signals: &mut Vec<DetectionSignal>) {
    for cookie in ctx.cookies {
        let name = cookie.name.trim();
        if name.to_ascii_lowercase().starts_with(KASADA_SDK) {
            signals.push(DetectionSignal::new(
                SignalKind::Cookie,
                "kpsdk_cookie",
                &cookie.name,
                CONFIDENCE_DEFINITIVE,
            ));
        }
    }
}

fn detect_scripts_and_dom(ctx: &DetectionContext<'_>, signals: &mut Vec<DetectionSignal>) {
    if ctx.html_lower.contains("149e9513") {
        signals.push(DetectionSignal::new(
            SignalKind::Script,
            "kasada_149e9513_path",
            "149e9513 Kasada signature hash",
            CONFIDENCE_DEFINITIVE,
        ));
    }

    if ctx.html_lower.contains("/ips.js") || ctx.html_lower.contains("ips.js") {
        signals.push(DetectionSignal::new(
            SignalKind::Script,
            "kasada_ips_js",
            "ips.js Inline Protection System",
            CONFIDENCE_HIGH,
        ));
    }

    let kasada_markers = [
        ("window.kpsdk", "KPSDK client object"),
        ("data-kpsdk-cd", "KPSDK client data attribute"),
        ("data-kpsdk-ct", "KPSDK client token attribute"),
        ("kpsdk-container", "KPSDK challenge container"),
        ("kpsdk-ips", "KPSDK IPS attribute"),
    ];

    let mut matched_kpsdk_dom = false;
    for (pattern, name) in kasada_markers {
        if ctx.html_lower.contains(pattern) {
            signals.push(DetectionSignal::new(
                SignalKind::Dom,
                name,
                pattern,
                CONFIDENCE_HIGH,
            ));
            matched_kpsdk_dom = true;
        }
    }

    if !matched_kpsdk_dom
        && ctx.status_code == Some(HTTP_STATUS_TOO_MANY_REQUESTS)
        && ctx.html_lower.contains(KASADA_SDK)
    {
        signals.push(DetectionSignal::new(
            SignalKind::Dom,
            "kpsdk_challenge_marker",
            KASADA_SDK,
            CONFIDENCE_HIGH,
        ));
    }
}

fn detect_block_indicators(
    ctx: &DetectionContext<'_>,
    signals: &[DetectionSignal],
    is_blocked: &mut bool,
) {
    // Treat HTTP 429/403 as blocked because Kasada responds with those codes for active challenges.
    let has_block_status = matches!(
        ctx.status_code,
        Some(HTTP_STATUS_TOO_MANY_REQUESTS | HTTP_STATUS_FORBIDDEN)
    );
    if has_block_status && !signals.is_empty() {
        *is_blocked = true;
    }

    if ctx.html_lower.contains("kpsdk-container") || ctx.html_lower.contains("kasada challenge") {
        *is_blocked = true;
    }
}

fn detect_headers(ctx: &DetectionContext<'_>, signals: &mut Vec<DetectionSignal>) {
    for (key, val) in ctx.headers {
        if key.to_ascii_lowercase().starts_with("x-kpsdk-") {
            signals.push(DetectionSignal::new(
                SignalKind::Header,
                "x-kpsdk-header",
                format!("{key}: {val}"),
                CONFIDENCE_DEFINITIVE,
            ));
        }
    }
}
