//! Core domain enums for zero-allocation HTTP challenge detection.

use std::fmt;

use serde::{Deserialize, Serialize};

/// A bot-protection, WAF, or CAPTCHA challenge vendor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ProtectionVendor {
    /// Cloudflare (Turnstile, managed JS challenge, and WAF block pages).
    Cloudflare,
    /// DataDome bot protection and CAPTCHA delivery interstitials.
    DataDome,
    /// PerimeterX (HUMAN Security) block and CAPTCHA pages.
    PerimeterX,
    /// Akamai Bot Manager verification and edge blocks.
    Akamai,
    /// Imperva (Incapsula) incident blocks and interruption pages.
    Imperva,
    /// Kasada client verification challenges.
    Kasada,
    /// AWS WAF JavaScript challenges and CAPTCHA interstitials.
    AwsWaf,
    /// `GeeTest` v3 / v4 interactive CAPTCHA challenges.
    GeeTest,
}

impl ProtectionVendor {
    /// Cookie name that proves this vendor's challenge was passed, when one exists.
    #[must_use]
    pub const fn clearance_cookie(self) -> Option<&'static str> {
        match self {
            Self::Cloudflare => Some("cf_clearance"),
            Self::DataDome => Some("datadome"),
            Self::PerimeterX => Some("_px3"),
            Self::Akamai => Some("_abck"),
            Self::AwsWaf => Some("aws-waf-token"),
            Self::Imperva => Some("reese84"),
            Self::Kasada | Self::GeeTest => None,
        }
    }
}

impl fmt::Display for ProtectionVendor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cloudflare => f.write_str("Cloudflare"),
            Self::DataDome => f.write_str("DataDome"),
            Self::PerimeterX => f.write_str("PerimeterX"),
            Self::Akamai => f.write_str("Akamai"),
            Self::Imperva => f.write_str("Imperva"),
            Self::Kasada => f.write_str("Kasada"),
            Self::AwsWaf => f.write_str("AWS WAF"),
            Self::GeeTest => f.write_str("GeeTest"),
        }
    }
}

/// What an HTTP response asks of the client.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ChallengeKind {
    /// The response is not an active challenge.
    Clear,
    /// A JavaScript challenge must run and answer before the real page loads.
    JsChallenge,
    /// An interactive widget that a human or solver must complete.
    Interactive,
    /// The site refuses the client outright.
    Blocked,
    /// The site asks the client to slow down (`HTTP 429`).
    RateLimited {
        /// Seconds to wait parsed from a numeric `Retry-After` header, if present.
        retry_after_secs: Option<u64>,
    },
}

impl ChallengeKind {
    /// Returns `true` for any active challenge, block, or rate-limit verdict.
    #[must_use]
    pub const fn is_challenge(self) -> bool {
        !matches!(self, Self::Clear)
    }

    /// Relative strength used to pick a verdict when multiple markers match.
    ///
    /// Interactive challenges outrank JavaScript challenges, which outrank plain blocks.
    #[must_use]
    pub const fn strength(self) -> u8 {
        match self {
            Self::Interactive => 3,
            Self::JsChallenge => 2,
            Self::Blocked => 1,
            Self::Clear | Self::RateLimited { .. } => 0,
        }
    }
}

/// Embedded CAPTCHA widget observed in HTML source.
///
/// A widget on its own (for example on a login form) is evidence, never a challenge verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum WidgetKind {
    /// Cloudflare Turnstile widget.
    Turnstile,
    /// Google `reCAPTCHA` widget.
    Recaptcha,
    /// Intuition-Machines `hCaptcha` widget.
    Hcaptcha,
    /// Friendly Captcha proof-of-work widget.
    FriendlyCaptcha,
    /// DataDome slider/CAPTCHA delivery widget.
    DataDome,
}

impl fmt::Display for WidgetKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Turnstile => f.write_str("Cloudflare Turnstile"),
            Self::Recaptcha => f.write_str("reCAPTCHA"),
            Self::Hcaptcha => f.write_str("hCaptcha"),
            Self::FriendlyCaptcha => f.write_str("Friendly Captcha"),
            Self::DataDome => f.write_str("DataDome"),
        }
    }
}
