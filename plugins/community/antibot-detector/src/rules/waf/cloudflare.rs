use crate::challenge::contains_ascii_ignore_case;
use crate::challenge::markers::{
    CLOUDFLARE_BLOCK_TITLE, CLOUDFLARE_BROWSER_VERIFICATION, CLOUDFLARE_CHALLENGE_FORM,
    CLOUDFLARE_CHALLENGE_STAGE, CLOUDFLARE_CHL_OPT, CLOUDFLARE_MITIGATED_HEADER,
    CLOUDFLARE_ORCHESTRATE_B, CLOUDFLARE_ORCHESTRATE_G, CLOUDFLARE_RAY_HEADER,
    CLOUDFLARE_SERVER_HEADER, CLOUDFLARE_TITLE, ProtectionVendor, TURNSTILE_DOM_CLASS,
    TURNSTILE_URL,
};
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
        if let Some(clearance) = ProtectionVendor::Cloudflare.clearance_cookie()
            && name.eq_ignore_ascii_case(clearance)
        {
            signals.push(DetectionSignal::new(
                SignalKind::Cookie,
                clearance,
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
    if ctx.html_lower.contains(TURNSTILE_URL)
        || (ctx.html_lower.contains("<iframe") && ctx.html_lower.contains("turnstile"))
    {
        signals.push(DetectionSignal::new(
            SignalKind::Iframe,
            "turnstile_iframe",
            TURNSTILE_URL,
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

    if ctx.html_lower.contains(TURNSTILE_DOM_CLASS) {
        signals.push(DetectionSignal::new(
            SignalKind::Dom,
            "cf_turnstile_container",
            TURNSTILE_DOM_CLASS,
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
        (CLOUDFLARE_RAY_HEADER, "cf-ray marker"),
        ("cf-challenge-running", "cf-challenge-running"),
        ("cf-please-wait", "cf-please-wait"),
        (
            CLOUDFLARE_BROWSER_VERIFICATION,
            CLOUDFLARE_BROWSER_VERIFICATION,
        ),
        ("cf-im-under-attack", "cf-im-under-attack"),
        (CLOUDFLARE_CHALLENGE_STAGE, "challenge-stage"),
        ("challenge-running", "challenge-running"),
        (CLOUDFLARE_CHALLENGE_FORM, "challenge-form"),
        (CLOUDFLARE_ORCHESTRATE_B, "cf_orchestrate_b"),
        (CLOUDFLARE_ORCHESTRATE_G, "cf_orchestrate_g"),
        ("cdn-cgi/challenge-platform", "cdn-cgi/challenge-platform"),
        (CLOUDFLARE_CHL_OPT, "cf_chl_opt config"),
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
        (CLOUDFLARE_TITLE, "Just a moment..."),
        (CLOUDFLARE_BLOCK_TITLE, "Attention Required! | Cloudflare"),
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
        if key.eq_ignore_ascii_case(CLOUDFLARE_RAY_HEADER) {
            signals.push(DetectionSignal::new(
                SignalKind::Header,
                CLOUDFLARE_RAY_HEADER,
                format!("{CLOUDFLARE_RAY_HEADER}: {val}"),
                CONFIDENCE_MODERATE,
            ));
        } else if key.eq_ignore_ascii_case(CLOUDFLARE_MITIGATED_HEADER) {
            signals.push(DetectionSignal::new(
                SignalKind::Header,
                CLOUDFLARE_MITIGATED_HEADER,
                format!("{CLOUDFLARE_MITIGATED_HEADER}: {val}"),
                CONFIDENCE_DEFINITIVE,
            ));
            *is_blocked = true;
        } else if key.eq_ignore_ascii_case("server")
            && contains_ascii_ignore_case(val.as_bytes(), CLOUDFLARE_SERVER_HEADER.as_bytes())
        {
            signals.push(DetectionSignal::new(
                SignalKind::Header,
                "server_cloudflare",
                "server: cloudflare",
                CONFIDENCE_LOW,
            ));
        }
    }
}
