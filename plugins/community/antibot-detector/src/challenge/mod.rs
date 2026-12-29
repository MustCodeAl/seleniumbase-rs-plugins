//! Zero-allocation anti-bot, WAF, and CAPTCHA challenge detection engine.
//!
//! Compiled unconditionally (even with `default-features = false`) with zero
//! dependency on `seleniumbase-rs` or `seleniumbase-rs-plugin`, so lightweight
//! HTTP observers (`proxy-health`), stealth runtimes, and standalone analyzers
//! can share one canonical marker table and single-pass Aho-Corasick DFA scanner.

pub mod detect;
pub mod markers;
mod types;

#[cfg(test)]
mod tests;

pub use detect::{
    ChallengeDetection, ChallengeEvidence, MAX_SCAN_BYTES, ResponseView, clearance_cookie,
    contains_ascii_ignore_case, detect, detect_all_responses, detect_response,
};
pub use markers::{
    AKAMAI_BLOCK_HOST, AKAMAI_BM_VERIFY, AKAMAI_SERVER_HEADER, AWS_WAF_ACTION_HEADER,
    AWS_WAF_CAPTCHA, AWS_WAF_INTEGRATION, BODY_MARKERS, BodyMarker, CLOUDFLARE_BLOCK_TITLE,
    CLOUDFLARE_BROWSER_VERIFICATION, CLOUDFLARE_CHALLENGE_FORM, CLOUDFLARE_CHALLENGE_STAGE,
    CLOUDFLARE_CHL_OPT, CLOUDFLARE_MITIGATED_HEADER, CLOUDFLARE_ORCHESTRATE_B,
    CLOUDFLARE_ORCHESTRATE_G, CLOUDFLARE_RAY_HEADER, CLOUDFLARE_SERVER_HEADER, CLOUDFLARE_TITLE,
    DATADOME_HEADER, DATADOME_HOST, DEFAULT_CHALLENGE_MARKERS, GEETEST_CAPTCHA, GEETEST_INIT,
    GEETEST_V3_JS, GEETEST_V4_CDN, Gate, HCAPTCHA_API_SCRIPT, HCAPTCHA_DOM_CLASS, HEADER_HINTS,
    HEADER_MARKERS, HeaderHint, HeaderMarker, IMPERVA_IINFO_HEADER, IMPERVA_INCIDENT,
    IMPERVA_PARDON_TITLE, KASADA_SDK, PERIMETERX_CAPTCHA, PERIMETERX_CAPTCHA_TOKEN,
    RECAPTCHA_DOM_CLASS, RECAPTCHA_SCRIPT_HOST, TURNSTILE_DOM_CLASS, TURNSTILE_URL, WIDGET_MARKERS,
    WidgetMarker,
};
pub use types::{ChallengeKind, ProtectionVendor, WidgetKind};
