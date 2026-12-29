use crate::challenge::contains_ascii_ignore_case;
use crate::challenge::markers::{
    AWS_WAF_ACTION_HEADER, AWS_WAF_CAPTCHA, AWS_WAF_INTEGRATION, ProtectionVendor,
};
use crate::rules::context::DetectionContext;
use crate::rules::{CONFIDENCE_DEFINITIVE, CONFIDENCE_HIGH};
use crate::types::{
    BotProtectionKind, BotProtectionResult, DetectionSignal, ProtectionCategory, SignalKind,
};

pub(crate) fn detect(ctx: &DetectionContext<'_>) -> Option<BotProtectionResult> {
    let mut signals = Vec::new();
    let mut is_blocked = false;

    detect_cookies(ctx, &mut signals);
    detect_scripts(ctx, &mut signals);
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
        ProtectionCategory::Waf
    };

    let description = if is_blocked {
        "AWS WAF Captcha / Challenge is actively blocking the request".to_owned()
    } else {
        "AWS WAF token and integration scripts detected".to_owned()
    };

    Some(BotProtectionResult {
        provider: BotProtectionKind::AwsWaf,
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
        if let Some(clearance) = ProtectionVendor::AwsWaf.clearance_cookie()
            && name.eq_ignore_ascii_case(clearance)
        {
            signals.push(DetectionSignal::new(
                SignalKind::Cookie,
                clearance,
                &cookie.name,
                CONFIDENCE_DEFINITIVE,
            ));
        }
    }
}

fn detect_scripts(ctx: &DetectionContext<'_>, signals: &mut Vec<DetectionSignal>) {
    let aws_scripts = [
        ("token.awswaf.com", "AWS WAF token script"),
        ("challenge.awswaf.com", "AWS WAF challenge script"),
        ("awswaf.js", "awswaf.js SDK"),
        (AWS_WAF_INTEGRATION, "AwsWafIntegration object"),
        (AWS_WAF_CAPTCHA, "AwsWafCaptcha object"),
    ];

    for (pattern, name) in aws_scripts {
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
    if ctx.html_lower.contains("aws-waf-captcha") {
        signals.push(DetectionSignal::new(
            SignalKind::Dom,
            "aws_waf_captcha_container",
            "aws-waf-captcha element",
            CONFIDENCE_HIGH,
        ));
        *is_blocked = true;
    }

    if ctx.html_lower.contains("<iframe")
        && (ctx.html_lower.contains("token.awswaf.com")
            || ctx.html_lower.contains("challenge.awswaf.com"))
    {
        signals.push(DetectionSignal::new(
            SignalKind::Iframe,
            "aws_waf_challenge_iframe",
            "AWS WAF challenge iframe",
            CONFIDENCE_DEFINITIVE,
        ));
        *is_blocked = true;
    }

    let aws_block_markers = [
        ("403 forbidden", "AWS WAF 403 Forbidden"),
        (
            "amazon cloudfront - access denied",
            "CloudFront / WAF Access Denied",
        ),
    ];

    for (pattern, name) in aws_block_markers {
        if ctx.html_lower.contains(pattern)
            && (ctx.html_lower.contains("waf") || !signals.is_empty())
        {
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

fn detect_headers(
    ctx: &DetectionContext<'_>,
    signals: &mut Vec<DetectionSignal>,
    is_blocked: &mut bool,
) {
    for (key, val) in ctx.headers {
        if key.eq_ignore_ascii_case(AWS_WAF_ACTION_HEADER) {
            signals.push(DetectionSignal::new(
                SignalKind::Header,
                AWS_WAF_ACTION_HEADER,
                format!("{key}: {val}"),
                CONFIDENCE_DEFINITIVE,
            ));
            if val.eq_ignore_ascii_case("block")
                || val.eq_ignore_ascii_case("challenge")
                || val.eq_ignore_ascii_case("captcha")
            {
                *is_blocked = true;
            }
        } else if key.eq_ignore_ascii_case("x-amzn-errortype")
            && contains_ascii_ignore_case(val.as_bytes(), b"waf")
        {
            signals.push(DetectionSignal::new(
                SignalKind::Header,
                "x-amzn-errortype",
                format!("{key}: {val}"),
                CONFIDENCE_DEFINITIVE,
            ));
            *is_blocked = true;
        }
    }
}
