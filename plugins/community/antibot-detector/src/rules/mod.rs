mod bot;
mod context;
mod waf;

use bot::{captcha, datadome, fingerprintjs, kasada, perimeterx};
pub(crate) use context::DetectionContext;
use waf::{akamai, aws_waf, cloudflare, imperva};

use crate::types::BotProtectionResult;

pub(crate) const CONFIDENCE_DEFINITIVE: u8 = 100;
pub(crate) const CONFIDENCE_HIGH: u8 = 95;
pub(crate) const CONFIDENCE_STRONG: u8 = 90;
pub(crate) const CONFIDENCE_MEDIUM: u8 = 85;
pub(crate) const CONFIDENCE_MODERATE: u8 = 80;
pub(crate) const CONFIDENCE_LOW: u8 = 70;
pub(crate) const HTTP_STATUS_FORBIDDEN: u16 = 403;
pub(crate) const HTTP_STATUS_TOO_MANY_REQUESTS: u16 = 429;

/// Evaluates all detection rules against the provided context.
pub(crate) fn evaluate_rules(ctx: &DetectionContext<'_>) -> Vec<BotProtectionResult> {
    let mut results = Vec::new();

    if let Some(cf) = cloudflare::detect(ctx) {
        results.push(cf);
    }
    if let Some(dd) = datadome::detect(ctx) {
        results.push(dd);
    }
    if let Some(ak) = akamai::detect(ctx) {
        results.push(ak);
    }
    if let Some(ks) = kasada::detect(ctx) {
        results.push(ks);
    }
    if let Some(px) = perimeterx::detect(ctx) {
        results.push(px);
    }
    if let Some(imp) = imperva::detect(ctx) {
        results.push(imp);
    }
    if let Some(aws) = aws_waf::detect(ctx) {
        results.push(aws);
    }
    if let Some(fp) = fingerprintjs::detect(ctx) {
        results.push(fp);
    }
    results.extend(captcha::detect(ctx));

    results.sort_by(|a, b| {
        b.is_blocked
            .cmp(&a.is_blocked)
            .then_with(|| b.confidence.cmp(&a.confidence))
    });

    results
}
