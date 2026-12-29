use crate::challenge::contains_ascii_ignore_case;
use crate::challenge::markers::{DATADOME_HEADER, DATADOME_HOST, ProtectionVendor};
use crate::rules::context::DetectionContext;
use crate::rules::{CONFIDENCE_DEFINITIVE, CONFIDENCE_HIGH, CONFIDENCE_MEDIUM, CONFIDENCE_STRONG};
use crate::types::{
    BotProtectionKind, BotProtectionResult, DetectionSignal, ProtectionCategory, SignalKind,
};

pub(crate) fn detect(ctx: &DetectionContext<'_>) -> Option<BotProtectionResult> {
    let mut signals = Vec::new();
    let mut is_blocked = false;

    detect_cookies(ctx, &mut signals);
    detect_captcha_iframe(ctx, &mut signals, &mut is_blocked);
    detect_scripts_and_sensors(ctx, &mut signals, &mut is_blocked);
    detect_challenge_markers(ctx, &mut signals, &mut is_blocked);
    detect_headers(ctx, &mut signals, &mut is_blocked);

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
        "DataDome CAPTCHA challenge is blocking the page".to_owned()
    } else {
        "DataDome bot protection detected".to_owned()
    };

    Some(BotProtectionResult {
        provider: BotProtectionKind::DataDome,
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
        if let Some(clearance) = ProtectionVendor::DataDome.clearance_cookie()
            && name.eq_ignore_ascii_case(clearance)
        {
            signals.push(DetectionSignal::new(
                SignalKind::Cookie,
                "datadome_cookie",
                &cookie.name,
                CONFIDENCE_DEFINITIVE,
            ));
        } else if name.eq_ignore_ascii_case("cid") || name.eq_ignore_ascii_case("datadome-cid") {
            signals.push(DetectionSignal::new(
                SignalKind::Cookie,
                "datadome_cid_cookie",
                &cookie.name,
                CONFIDENCE_MEDIUM,
            ));
        }
    }
}

fn detect_captcha_iframe(
    ctx: &DetectionContext<'_>,
    signals: &mut Vec<DetectionSignal>,
    is_blocked: &mut bool,
) {
    if ctx.html_lower.contains(DATADOME_HOST) {
        signals.push(DetectionSignal::new(
            SignalKind::Iframe,
            "datadome_captcha_iframe",
            DATADOME_HOST,
            CONFIDENCE_DEFINITIVE,
        ));
        *is_blocked = true;
    }
}

fn detect_scripts_and_sensors(
    ctx: &DetectionContext<'_>,
    signals: &mut Vec<DetectionSignal>,
    is_blocked: &mut bool,
) {
    if ctx.html_lower.contains("js.datadome.co/tags.js")
        || ctx.html_lower.contains("js.datadome.co")
        || ctx.html_lower.contains("api-js.datadome.co")
        || ctx.html_lower.contains("check.datadome.co")
    {
        signals.push(DetectionSignal::new(
            SignalKind::Script,
            "datadome_js_script",
            "js.datadome.co",
            CONFIDENCE_HIGH,
        ));
    }

    if (ctx.html_lower.contains("geetest") && ctx.html_lower.contains("datadome"))
        || ctx.html_lower.contains("data-datadome-geetest")
    {
        signals.push(DetectionSignal::new(
            SignalKind::Script,
            "datadome_geetest_script",
            "DataDome Geetest integration",
            CONFIDENCE_HIGH,
        ));
        *is_blocked = true;
    }

    if ctx.html_lower.contains("window.dd =")
        || ctx.html_lower.contains("window.dd=")
        || ctx.html_lower.contains("window._dd_")
        || ctx.html_lower.contains("data-dd-")
        || ctx.html_lower.contains("datadome.init")
    {
        signals.push(DetectionSignal::new(
            SignalKind::Dom,
            "datadome_telemetry_sensor",
            "DataDome client SDK",
            CONFIDENCE_STRONG,
        ));
    }
}

fn detect_challenge_markers(
    ctx: &DetectionContext<'_>,
    signals: &mut Vec<DetectionSignal>,
    is_blocked: &mut bool,
) {
    let challenge_markers = [
        (
            "please solve this captcha so that we can be sure that you're a real human",
            "DataDome prompt",
        ),
        ("datadome captcha", "DataDome CAPTCHA marker"),
        ("data-dd-captcha", "data-dd-captcha element"),
        ("datadome-captcha", "datadome-captcha id/class"),
    ];

    for (pattern, name) in challenge_markers {
        if ctx.html_lower.contains(pattern) {
            signals.push(DetectionSignal::new(
                SignalKind::ChallengeMarker,
                name,
                pattern,
                CONFIDENCE_DEFINITIVE,
            ));
            *is_blocked = true;
        }
    }
}

fn detect_headers(
    ctx: &DetectionContext<'_>,
    signals: &mut Vec<DetectionSignal>,
    is_blocked: &mut bool,
) {
    for (key, val) in ctx.headers {
        if key.eq_ignore_ascii_case(DATADOME_HEADER)
            || key.eq_ignore_ascii_case("x-datadome-cid")
            || key.eq_ignore_ascii_case("x-datadome-response")
        {
            signals.push(DetectionSignal::new(
                SignalKind::Header,
                "x-datadome-header",
                format!("{key}: {val}"),
                CONFIDENCE_DEFINITIVE,
            ));
            if val.eq_ignore_ascii_case("block")
                || contains_ascii_ignore_case(val.as_bytes(), b"captcha")
            {
                *is_blocked = true;
            }
        }
    }
}
