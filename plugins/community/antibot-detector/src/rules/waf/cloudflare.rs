use crate::rules::context::DetectionContext;
use crate::rules::{
    CONFIDENCE_DEFINITIVE, CONFIDENCE_HIGH, CONFIDENCE_LOW, CONFIDENCE_MEDIUM, CONFIDENCE_MODERATE,
    CONFIDENCE_STRONG,
};
use crate::types::{
    BotProtectionKind, BotProtectionResult, DetectionSignal, ProtectionCategory, SignalKind,
};

pub(crate) fn detect(ctx: &DetectionContext<'_>) -> Option<BotProtectionResult> {
    let mut signals = Vec::new();
    let mut is_blocked = false;
    let mut is_waiting_room = false;

    detect_cookies(ctx, &mut signals, &mut is_blocked, &mut is_waiting_room);
    detect_turnstile(ctx, &mut signals, &mut is_blocked);
    detect_challenge_markers(ctx, &mut signals, &mut is_blocked);
    detect_waiting_room(ctx, &mut signals, &mut is_blocked, &mut is_waiting_room);
    detect_headers(ctx, &mut signals, &mut is_blocked);

    if signals.is_empty() {
        return None;
    }

    let confidence = signals
        .iter()
        .map(|signal| signal.confidence)
        .max()
        .unwrap_or(0);
    let category = if is_waiting_room {
        ProtectionCategory::WaitingRoom
    } else if signals
        .iter()
        .any(|signal| signal.name.contains("turnstile") || signal.kind == SignalKind::Iframe)
    {
        ProtectionCategory::Captcha
    } else {
        ProtectionCategory::BotManagement
    };

    let description = if is_waiting_room {
        "Cloudflare Waiting Room detected (visitor queue active)".to_owned()
    } else if is_blocked {
        "Cloudflare challenge / Turnstile verification page active".to_owned()
    } else {
        "Cloudflare bot protection signals identified".to_owned()
    };

    Some(BotProtectionResult {
        provider: BotProtectionKind::Cloudflare,
        category,
        confidence,
        is_blocked,
        description,
        signals,
    })
}

fn detect_cookies(
    ctx: &DetectionContext<'_>,
    signals: &mut Vec<DetectionSignal>,
    is_blocked: &mut bool,
    is_waiting_room: &mut bool,
) {
    for cookie in ctx.cookies {
        let name = cookie.name.trim();
        if name.eq_ignore_ascii_case("cf_clearance") {
            signals.push(DetectionSignal::new(
                SignalKind::Cookie,
                "cf_clearance",
                &cookie.name,
                CONFIDENCE_HIGH,
            ));
        } else if name.eq_ignore_ascii_case("__cf_bm") {
            signals.push(DetectionSignal::new(
                SignalKind::Cookie,
                "__cf_bm",
                &cookie.name,
                CONFIDENCE_HIGH,
            ));
        } else if name.eq_ignore_ascii_case("__cfwaitingroom") {
            signals.push(DetectionSignal::new(
                SignalKind::Cookie,
                "__cfwaitingroom",
                &cookie.name,
                CONFIDENCE_HIGH,
            ));
            *is_waiting_room = true;
            *is_blocked = true;
        } else if name.starts_with("cf_chl_") {
            signals.push(DetectionSignal::new(
                SignalKind::Cookie,
                "cf_challenge_cookie",
                &cookie.name,
                CONFIDENCE_STRONG,
            ));
            *is_blocked = true;
        }
    }
}

fn detect_turnstile(
    ctx: &DetectionContext<'_>,
    signals: &mut Vec<DetectionSignal>,
    is_blocked: &mut bool,
) {
    if ctx
        .html_lower
        .contains("challenges.cloudflare.com/turnstile")
        || (ctx.html_lower.contains("<iframe") && ctx.html_lower.contains("turnstile"))
    {
        signals.push(DetectionSignal::new(
            SignalKind::Iframe,
            "turnstile_iframe",
            "challenges.cloudflare.com/turnstile",
            CONFIDENCE_HIGH,
        ));
        *is_blocked = true;
    } else if ctx
        .html_lower
        .contains("challenges.cloudflare.com/cdn-cgi/challenge-platform")
    {
        signals.push(DetectionSignal::new(
            SignalKind::Iframe,
            "turnstile_challenge_platform",
            "challenges.cloudflare.com/cdn-cgi/challenge-platform",
            CONFIDENCE_HIGH,
        ));
        *is_blocked = true;
    }

    if ctx.html_lower.contains("cf-turnstile") {
        signals.push(DetectionSignal::new(
            SignalKind::Dom,
            "cf_turnstile_container",
            "cf-turnstile",
            CONFIDENCE_STRONG,
        ));
    }

    if ctx.html_lower.contains("turnstile/v0/api.js")
        || ctx.html_lower.contains("turnstile.render")
        || ctx.html_lower.contains("window.turnstile")
    {
        signals.push(DetectionSignal::new(
            SignalKind::Script,
            "turnstile_api_script",
            "turnstile API",
            CONFIDENCE_MEDIUM,
        ));
    }
}

fn detect_challenge_markers(
    ctx: &DetectionContext<'_>,
    signals: &mut Vec<DetectionSignal>,
    is_blocked: &mut bool,
) {
    let cf_markers = [
        ("cf-ray", "cf-ray marker"),
        ("cf-challenge-running", "cf-challenge-running"),
        ("cf-please-wait", "cf-please-wait"),
        ("cf-browser-verification", "cf-browser-verification"),
        ("cf-im-under-attack", "cf-im-under-attack"),
        ("challenge-stage", "challenge-stage"),
        ("challenge-running", "challenge-running"),
        ("challenge-form", "challenge-form"),
        ("cdn-cgi/challenge-platform", "cdn-cgi/challenge-platform"),
        ("_cf_chl_opt", "_cf_chl_opt config"),
    ];

    for (pattern, name) in cf_markers {
        if ctx.html_lower.contains(pattern) {
            signals.push(DetectionSignal::new(
                SignalKind::ChallengeMarker,
                name,
                pattern,
                CONFIDENCE_HIGH,
            ));
            *is_blocked = true;
        }
    }

    let text_markers = [
        ("just a moment...", "Just a moment..."),
        (
            "attention required! | cloudflare",
            "Attention Required! | Cloudflare",
        ),
        (
            "checking your browser before accessing",
            "Checking your browser before accessing",
        ),
        (
            "verify you are human by completing the action below",
            "Verify you are human prompt",
        ),
        (
            "enable javascript and cookies to continue",
            "Enable JavaScript and cookies prompt",
        ),
    ];

    for (pattern, name) in text_markers {
        if ctx.html_lower.contains(pattern) {
            signals.push(DetectionSignal::new(
                SignalKind::ChallengeMarker,
                name,
                pattern,
                CONFIDENCE_HIGH,
            ));
            *is_blocked = true;
        }
    }
}

fn detect_waiting_room(
    ctx: &DetectionContext<'_>,
    signals: &mut Vec<DetectionSignal>,
    is_blocked: &mut bool,
    is_waiting_room: &mut bool,
) {
    if ctx.html_lower.contains("cf-waiting-room")
        || (ctx.html_lower.contains("waiting room") && ctx.html_lower.contains("you are in line"))
        || ctx.html_lower.contains("waiting-room-container")
    {
        signals.push(DetectionSignal::new(
            SignalKind::Dom,
            "waiting_room",
            "Cloudflare Waiting Room",
            CONFIDENCE_HIGH,
        ));
        *is_waiting_room = true;
        *is_blocked = true;
    }
}

fn detect_headers(
    ctx: &DetectionContext<'_>,
    signals: &mut Vec<DetectionSignal>,
    is_blocked: &mut bool,
) {
    for (key, val) in ctx.headers {
        let lower_key = key.to_ascii_lowercase();
        if lower_key == "cf-ray" {
            signals.push(DetectionSignal::new(
                SignalKind::Header,
                "cf-ray",
                format!("cf-ray: {val}"),
                CONFIDENCE_MODERATE,
            ));
        } else if lower_key == "cf-mitigated" {
            signals.push(DetectionSignal::new(
                SignalKind::Header,
                "cf-mitigated",
                format!("cf-mitigated: {val}"),
                CONFIDENCE_DEFINITIVE,
            ));
            *is_blocked = true;
        } else if lower_key == "server" && val.to_ascii_lowercase().contains("cloudflare") {
            signals.push(DetectionSignal::new(
                SignalKind::Header,
                "server_cloudflare",
                "server: cloudflare",
                CONFIDENCE_LOW,
            ));
        }
    }
}
