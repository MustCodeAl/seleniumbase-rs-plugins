use crate::challenge::contains_ascii_ignore_case;
use crate::challenge::markers::{
    IMPERVA_IINFO_HEADER, IMPERVA_INCIDENT, IMPERVA_PARDON_TITLE, ProtectionVendor,
};
use crate::rules::context::DetectionContext;
use crate::rules::{CONFIDENCE_DEFINITIVE, CONFIDENCE_HIGH, CONFIDENCE_STRONG};
use crate::types::{
    BotProtectionKind, BotProtectionResult, DetectionSignal, ProtectionCategory, SignalKind,
};

pub(crate) fn detect(ctx: &DetectionContext<'_>) -> Option<BotProtectionResult> {
    let mut signals = Vec::new();
    let mut is_blocked = false;

    detect_cookies(ctx, &mut signals, &mut is_blocked);
    detect_incapsula_resource(ctx, &mut signals, &mut is_blocked);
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
        "Imperva / Incapsula incident block page active".to_owned()
    } else {
        "Imperva / Incapsula bot protection session active".to_owned()
    };

    Some(BotProtectionResult {
        provider: BotProtectionKind::Imperva,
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
) {
    for cookie in ctx.cookies {
        let name = cookie.name.trim();
        let name_lower = name.to_ascii_lowercase();
        if name_lower.starts_with("visid_incap") {
            signals.push(DetectionSignal::new(
                SignalKind::Cookie,
                "visid_incap",
                &cookie.name,
                CONFIDENCE_DEFINITIVE,
            ));
        } else if name_lower.starts_with("incap_ses") {
            signals.push(DetectionSignal::new(
                SignalKind::Cookie,
                "incap_ses",
                &cookie.name,
                CONFIDENCE_DEFINITIVE,
            ));
        } else if name_lower == "___utmvc" {
            signals.push(DetectionSignal::new(
                SignalKind::Cookie,
                "___utmvc",
                &cookie.name,
                CONFIDENCE_STRONG,
            ));
            *is_blocked = true;
        } else if let Some(clearance) = ProtectionVendor::Imperva.clearance_cookie()
            && name_lower == clearance
        {
            signals.push(DetectionSignal::new(
                SignalKind::Cookie,
                clearance,
                &cookie.name,
                CONFIDENCE_HIGH,
            ));
        }
    }
}

fn detect_incapsula_resource(
    ctx: &DetectionContext<'_>,
    signals: &mut Vec<DetectionSignal>,
    is_blocked: &mut bool,
) {
    if ctx.html_lower.contains("/_incapsula_resource") {
        let kind = if ctx.html_lower.contains("<iframe")
            && ctx.html_lower.contains("/_incapsula_resource")
        {
            *is_blocked = true;
            SignalKind::Iframe
        } else {
            SignalKind::Script
        };
        signals.push(DetectionSignal::new(
            kind,
            "incapsula_resource",
            "/_Incapsula_Resource",
            CONFIDENCE_DEFINITIVE,
        ));
    }
}

fn detect_challenge_markers(
    ctx: &DetectionContext<'_>,
    signals: &mut Vec<DetectionSignal>,
    is_blocked: &mut bool,
) {
    let imperva_markers = [
        (
            "request unsuccessful. incapsula incident id:",
            "Incapsula block incident notice",
        ),
        (IMPERVA_INCIDENT, "Incapsula incident ID marker"),
        (IMPERVA_PARDON_TITLE, "Imperva pardon interruption title"),
        ("incapsula-block-page", "incapsula-block-page id/class"),
        (
            "_incapsula_resource?swkmtdir=",
            "Incapsula challenge script",
        ),
    ];

    for (pattern, name) in imperva_markers {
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

fn detect_headers(ctx: &DetectionContext<'_>, signals: &mut Vec<DetectionSignal>) {
    for (key, val) in ctx.headers {
        if key.eq_ignore_ascii_case(IMPERVA_IINFO_HEADER) {
            signals.push(DetectionSignal::new(
                SignalKind::Header,
                IMPERVA_IINFO_HEADER,
                format!("{key}: {val}"),
                CONFIDENCE_HIGH,
            ));
        } else if key.eq_ignore_ascii_case("x-cdn")
            && contains_ascii_ignore_case(val.as_bytes(), b"incapsula")
        {
            signals.push(DetectionSignal::new(
                SignalKind::Header,
                "x-cdn-incapsula",
                format!("{key}: {val}"),
                CONFIDENCE_STRONG,
            ));
        }
    }
}
