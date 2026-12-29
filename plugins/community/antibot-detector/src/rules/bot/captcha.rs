use crate::challenge::markers::{
    HCAPTCHA_API_SCRIPT, HCAPTCHA_DOM_CLASS, RECAPTCHA_DOM_CLASS, RECAPTCHA_SCRIPT_HOST,
};
use crate::rules::CONFIDENCE_HIGH;
use crate::rules::context::DetectionContext;
use crate::types::{
    BotProtectionKind, BotProtectionResult, DetectionSignal, ProtectionCategory, SignalKind,
};

pub(crate) fn detect(ctx: &DetectionContext<'_>) -> Vec<BotProtectionResult> {
    let mut results = Vec::new();
    if let Some(recaptcha) = detect_recaptcha(ctx) {
        results.push(recaptcha);
    }
    if let Some(hcaptcha) = detect_hcaptcha(ctx) {
        results.push(hcaptcha);
    }
    results
}

fn detect_recaptcha(ctx: &DetectionContext<'_>) -> Option<BotProtectionResult> {
    let mut signals = Vec::new();
    let mut is_blocked = false;

    for cookie in ctx.cookies {
        if cookie.name.eq_ignore_ascii_case("_grecaptcha") {
            signals.push(DetectionSignal::new(
                SignalKind::Cookie,
                "_grecaptcha",
                &cookie.name,
                CONFIDENCE_HIGH,
            ));
        }
    }

    if ctx.html_lower.contains(RECAPTCHA_SCRIPT_HOST)
        || ctx.html_lower.contains("gstatic.com/recaptcha")
        || ctx.html_lower.contains("recaptcha/api.js")
    {
        signals.push(DetectionSignal::new(
            SignalKind::Script,
            "recaptcha_script",
            RECAPTCHA_SCRIPT_HOST,
            CONFIDENCE_HIGH,
        ));
    }

    if ctx.html_lower.contains(RECAPTCHA_DOM_CLASS)
        || ctx.html_lower.contains("g-recaptcha-response")
    {
        signals.push(DetectionSignal::new(
            SignalKind::Dom,
            "g_recaptcha_dom",
            "g-recaptcha container",
            CONFIDENCE_HIGH,
        ));
        is_blocked = true;
    }

    if signals.is_empty() {
        return None;
    }

    let confidence = signals
        .iter()
        .map(|signal| signal.confidence)
        .max()
        .unwrap_or(0);
    Some(BotProtectionResult {
        provider: BotProtectionKind::ReCaptcha,
        category: ProtectionCategory::Captcha,
        confidence,
        is_blocked,
        description: if is_blocked {
            "Google reCAPTCHA challenge is active on the page".to_owned()
        } else {
            "Google reCAPTCHA integration detected".to_owned()
        },
        signals,
    })
}

fn detect_hcaptcha(ctx: &DetectionContext<'_>) -> Option<BotProtectionResult> {
    let mut signals = Vec::new();
    let mut is_blocked = false;

    if ctx.html_lower.contains(HCAPTCHA_API_SCRIPT)
        || ctx.html_lower.contains("js.hcaptcha.com")
        || ctx.html_lower.contains("newassets.hcaptcha.com")
    {
        signals.push(DetectionSignal::new(
            SignalKind::Script,
            "hcaptcha_script",
            "hcaptcha.com API script",
            CONFIDENCE_HIGH,
        ));
    }

    if ctx.html_lower.contains(HCAPTCHA_DOM_CLASS) || ctx.html_lower.contains("h-captcha-response")
    {
        signals.push(DetectionSignal::new(
            SignalKind::Dom,
            "h_captcha_dom",
            "h-captcha container",
            CONFIDENCE_HIGH,
        ));
        is_blocked = true;
    }

    if signals.is_empty() {
        return None;
    }

    let confidence = signals
        .iter()
        .map(|signal| signal.confidence)
        .max()
        .unwrap_or(0);
    Some(BotProtectionResult {
        provider: BotProtectionKind::HCaptcha,
        category: ProtectionCategory::Captcha,
        confidence,
        is_blocked,
        description: if is_blocked {
            "hCaptcha verification challenge is active on the page".to_owned()
        } else {
            "hCaptcha integration detected".to_owned()
        },
        signals,
    })
}
