use crate::challenge::contains_ascii_ignore_case;
use crate::challenge::markers::{
    AKAMAI_BLOCK_HOST, AKAMAI_BM_VERIFY, AKAMAI_SERVER_HEADER, ProtectionVendor,
};
use crate::rules::context::DetectionContext;
use crate::rules::{
    CONFIDENCE_DEFINITIVE, CONFIDENCE_HIGH, CONFIDENCE_MEDIUM, CONFIDENCE_MODERATE,
    CONFIDENCE_STRONG, HTTP_STATUS_FORBIDDEN,
};
use crate::types::{
    BotProtectionKind, BotProtectionResult, DetectionSignal, ProtectionCategory, SignalKind,
};

pub(crate) fn detect(ctx: &DetectionContext<'_>) -> Option<BotProtectionResult> {
    let mut signals = Vec::new();
    let mut is_blocked = false;

    detect_cookies(ctx, &mut signals);
    detect_scripts(ctx, &mut signals);
    detect_challenge_markers(ctx, &mut signals, &mut is_blocked);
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
        ProtectionCategory::Waf
    } else {
        ProtectionCategory::BotManagement
    };

    let description = if is_blocked {
        "Akamai Bot Manager blocked access to this page".to_owned()
    } else {
        "Akamai Bot Manager telemetry and session tokens detected".to_owned()
    };

    Some(BotProtectionResult {
        provider: BotProtectionKind::Akamai,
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
        if let Some(clearance) = ProtectionVendor::Akamai.clearance_cookie()
            && name.eq_ignore_ascii_case(clearance)
        {
            signals.push(DetectionSignal::new(
                SignalKind::Cookie,
                clearance,
                &cookie.name,
                CONFIDENCE_DEFINITIVE,
            ));
        } else if name.eq_ignore_ascii_case("bm_sz") {
            signals.push(DetectionSignal::new(
                SignalKind::Cookie,
                "bm_sz",
                &cookie.name,
                CONFIDENCE_HIGH,
            ));
        } else if name.eq_ignore_ascii_case("bm_sv") {
            signals.push(DetectionSignal::new(
                SignalKind::Cookie,
                "bm_sv",
                &cookie.name,
                CONFIDENCE_HIGH,
            ));
        } else if name.starts_with("bm_") || name.starts_with("ak_") {
            signals.push(DetectionSignal::new(
                SignalKind::Cookie,
                "akamai_cookie",
                &cookie.name,
                CONFIDENCE_MEDIUM,
            ));
        }
    }
}

fn detect_scripts(ctx: &DetectionContext<'_>, signals: &mut Vec<DetectionSignal>) {
    let akamai_scripts = [
        ("/akam/13/", "akamai_sensor_13"),
        ("/akam/11/", "akamai_sensor_11"),
        ("bazadebezolkohpepadr", "akamai_bazadebezolkohpepadr"),
        ("akamaiedge.net", "akamai_edge_script"),
        ("window._abck", "akamai_abck_window"),
        ("window.akamai_bot_detector", "akamai_bot_detector_object"),
        ("_akamai", "akamai_telemetry_var"),
    ];

    for (pattern, name) in akamai_scripts {
        if ctx.html_lower.contains(pattern) {
            signals.push(DetectionSignal::new(
                SignalKind::Script,
                name,
                pattern,
                CONFIDENCE_HIGH,
            ));
        }
    }
}

fn detect_challenge_markers(
    ctx: &DetectionContext<'_>,
    signals: &mut Vec<DetectionSignal>,
    is_blocked: &mut bool,
) {
    let challenge_markers = [
        ("access denied - akamai", "Akamai Access Denied title"),
        ("reference&#32;&#35;", "Akamai reference error marker"),
        ("reference #", "Akamai incident reference"),
        (AKAMAI_BM_VERIFY, "Akamai bm-verify redirect"),
        (AKAMAI_SERVER_HEADER, "AkamaiGHost server reference"),
    ];

    for (pattern, name) in challenge_markers {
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

    if ctx.status_code == Some(HTTP_STATUS_FORBIDDEN) {
        if ctx.html_lower.contains(AKAMAI_BLOCK_HOST) {
            signals.push(DetectionSignal::new(
                SignalKind::ChallengeMarker,
                "Akamai edgesuite block host",
                AKAMAI_BLOCK_HOST,
                CONFIDENCE_HIGH,
            ));
            *is_blocked = true;
        }
        if !signals.is_empty() || ctx.html_lower.contains("denied") {
            *is_blocked = true;
        }
    }
}

fn detect_headers(ctx: &DetectionContext<'_>, signals: &mut Vec<DetectionSignal>) {
    for (key, val) in ctx.headers {
        if key.eq_ignore_ascii_case("x-akamai-transformed") {
            signals.push(DetectionSignal::new(
                SignalKind::Header,
                "x-akamai-transformed",
                format!("{key}: {val}"),
                CONFIDENCE_STRONG,
            ));
        } else if key.eq_ignore_ascii_case("server")
            && contains_ascii_ignore_case(val.as_bytes(), AKAMAI_SERVER_HEADER.as_bytes())
        {
            signals.push(DetectionSignal::new(
                SignalKind::Header,
                "server_akamaighost",
                "server: AkamaiGHost",
                CONFIDENCE_MODERATE,
            ));
        }
    }
}
