//! Canonical ASCII-lowercase interstitial, header, and widget markers.
//!
//! Every body marker is stored in ASCII lowercase so the single-pass Aho-Corasick
//! DFA in [`super::detect()`] scans raw response bytes without allocating a lowercased
//! copy. Passive vendor headers (`HEADER_HINTS`) and embedded CAPTCHA widgets
//! (`WIDGET_MARKERS`) supply supporting evidence without forcing a challenge verdict.

pub use super::types::{ChallengeKind, ProtectionVendor, WidgetKind};

/// Cloudflare interstitial `<title>` prefix.
pub const CLOUDFLARE_TITLE: &str = "<title>just a moment";
/// Cloudflare challenge options object present on interstitials.
pub const CLOUDFLARE_CHL_OPT: &str = "cf_chl_opt";
/// Cloudflare challenge orchestration script (`b` build).
pub const CLOUDFLARE_ORCHESTRATE_B: &str = "/cdn-cgi/challenge-platform/h/b/orchestrate";
/// Cloudflare challenge orchestration script (`g` build).
pub const CLOUDFLARE_ORCHESTRATE_G: &str = "/cdn-cgi/challenge-platform/h/g/orchestrate";
/// Legacy Cloudflare JavaScript challenge form ID attribute.
pub const CLOUDFLARE_CHALLENGE_FORM: &str = "id=\"challenge-form\"";
/// Legacy Cloudflare JavaScript challenge stage ID attribute.
pub const CLOUDFLARE_CHALLENGE_STAGE: &str = "id=\"challenge-stage\"";
/// Cloudflare block page `<title>` prefix.
pub const CLOUDFLARE_BLOCK_TITLE: &str = "<title>attention required! | cloudflare";
/// Cloudflare browser-verification container class/marker.
pub const CLOUDFLARE_BROWSER_VERIFICATION: &str = "cf-browser-verification";
/// Cloudflare `cf-ray` header name.
pub const CLOUDFLARE_RAY_HEADER: &str = "cf-ray";
/// Cloudflare `cf-mitigated` header name.
pub const CLOUDFLARE_MITIGATED_HEADER: &str = "cf-mitigated";
/// Cloudflare `Server` header substring.
pub const CLOUDFLARE_SERVER_HEADER: &str = "cloudflare";
/// Cloudflare Turnstile script/iframe host prefix.
pub const TURNSTILE_URL: &str = "challenges.cloudflare.com/turnstile";
/// Cloudflare Turnstile container CSS class.
pub const TURNSTILE_DOM_CLASS: &str = "cf-turnstile";

/// DataDome CAPTCHA delivery host in challenge frames and scripts.
pub const DATADOME_HOST: &str = "captcha-delivery.com";
/// DataDome response header name.
pub const DATADOME_HEADER: &str = "x-datadome";

/// PerimeterX CAPTCHA container ID attribute carried on block pages.
pub const PERIMETERX_CAPTCHA: &str = "id=\"px-captcha\"";
/// PerimeterX CAPTCHA element token shared with DOM heuristics.
pub const PERIMETERX_CAPTCHA_TOKEN: &str = "px-captcha";

/// Akamai Bot Manager verification redirect query token.
pub const AKAMAI_BM_VERIFY: &str = "bm-verify=";
/// Akamai edge reference host matched on `HTTP 403` block pages.
pub const AKAMAI_BLOCK_HOST: &str = "edgesuite";
/// Akamai `Server` header substring (`AkamaiGHost`).
pub const AKAMAI_SERVER_HEADER: &str = "akamaighost";

/// Imperva (Incapsula) incident block page text.
pub const IMPERVA_INCIDENT: &str = "incapsula incident id";
/// Imperva bot interruption interstitial `<title>` prefix.
pub const IMPERVA_PARDON_TITLE: &str = "<title>pardon our interruption";
/// Imperva response header name.
pub const IMPERVA_IINFO_HEADER: &str = "x-iinfo";

/// Kasada client SDK identifier, gated to `HTTP 429` challenges.
pub const KASADA_SDK: &str = "kpsdk";

/// AWS WAF JavaScript challenge integration object (`AwsWafIntegration`).
pub const AWS_WAF_INTEGRATION: &str = "awswafintegration";
/// AWS WAF CAPTCHA script object (`AwsWafCaptcha`).
pub const AWS_WAF_CAPTCHA: &str = "awswafcaptcha";
/// AWS WAF action response header name.
pub const AWS_WAF_ACTION_HEADER: &str = "x-amzn-waf-action";

/// `GeeTest` v3 challenge script host.
pub const GEETEST_V3_JS: &str = "static.geetest.com/";
/// `GeeTest` v4 challenge CDN host.
pub const GEETEST_V4_CDN: &str = "gcaptcha4.geetest.com";
/// `GeeTest` v3 (`initGeetest`) and v4 (`initGeetest4`) bootstrap call.
pub const GEETEST_INIT: &str = "initgeetest";
/// `GeeTest` v4 widget container class.
pub const GEETEST_CAPTCHA: &str = "geetest_captcha";

/// Google `reCAPTCHA` container CSS class.
pub const RECAPTCHA_DOM_CLASS: &str = "g-recaptcha";
/// Google `reCAPTCHA` primary script host path.
pub const RECAPTCHA_SCRIPT_HOST: &str = "google.com/recaptcha/";
/// `hCaptcha` primary API script path.
pub const HCAPTCHA_API_SCRIPT: &str = "hcaptcha.com/1/api.js";
/// `hCaptcha` container CSS class.
pub const HCAPTCHA_DOM_CLASS: &str = "h-captcha";

/// Canonical ASCII-lowercase challenge body markers for lightweight HTTP observers
/// such as `proxy-health`.
pub const DEFAULT_CHALLENGE_MARKERS: &[&str] = &[
    CLOUDFLARE_BROWSER_VERIFICATION,
    CLOUDFLARE_TITLE,
    CLOUDFLARE_CHL_OPT,
    "attention required",
    "access denied",
    "captcha",
    DATADOME_HOST,
    PERIMETERX_CAPTCHA,
    AKAMAI_BM_VERIFY,
    IMPERVA_INCIDENT,
    IMPERVA_PARDON_TITLE,
];

const AWS_WAF_STATUSES: &[u16] = &[202, 405];
const KASADA_STATUSES: &[u16] = &[429];
const AKAMAI_BLOCK_STATUSES: &[u16] = &[403];

/// HTTP status codes under which a [`BodyMarker`] counts as an active challenge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Gate {
    /// Any HTTP status: the marker only appears on challenge or block pages.
    Any,
    /// Only the listed HTTP statuses: the marker can also appear on normal pages.
    Statuses(&'static [u16]),
}

impl Gate {
    /// Returns `true` when a marker with this gate counts for HTTP `status`.
    #[must_use]
    pub fn allows(self, status: u16) -> bool {
        match self {
            Self::Any => true,
            Self::Statuses(statuses) => statuses.contains(&status),
        }
    }
}

/// Body substring rule that attributes a challenge verdict when its [`Gate`] allows the status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BodyMarker {
    /// Vendor credited when this marker matches.
    pub vendor: ProtectionVendor,
    /// Lowercase ASCII needle matched case-insensitively in the response body.
    pub text: &'static str,
    /// Challenge classification implied by this marker.
    pub kind: ChallengeKind,
    /// HTTP status gate controlling when this marker counts.
    pub gate: Gate,
}

impl BodyMarker {
    /// Constructs a compile-time [`BodyMarker`] entry.
    #[must_use]
    pub const fn new(
        vendor: ProtectionVendor,
        text: &'static str,
        kind: ChallengeKind,
        gate: Gate,
    ) -> Self {
        Self {
            vendor,
            text,
            kind,
            gate,
        }
    }
}

/// Canonical table of body challenge markers scanned by [`super::detect::detect`].
pub const BODY_MARKERS: [BodyMarker; 20] = [
    BodyMarker::new(
        ProtectionVendor::Cloudflare,
        CLOUDFLARE_TITLE,
        ChallengeKind::JsChallenge,
        Gate::Any,
    ),
    BodyMarker::new(
        ProtectionVendor::Cloudflare,
        CLOUDFLARE_CHL_OPT,
        ChallengeKind::JsChallenge,
        Gate::Any,
    ),
    BodyMarker::new(
        ProtectionVendor::Cloudflare,
        CLOUDFLARE_ORCHESTRATE_B,
        ChallengeKind::JsChallenge,
        Gate::Any,
    ),
    BodyMarker::new(
        ProtectionVendor::Cloudflare,
        CLOUDFLARE_ORCHESTRATE_G,
        ChallengeKind::JsChallenge,
        Gate::Any,
    ),
    BodyMarker::new(
        ProtectionVendor::Cloudflare,
        CLOUDFLARE_CHALLENGE_FORM,
        ChallengeKind::JsChallenge,
        Gate::Any,
    ),
    BodyMarker::new(
        ProtectionVendor::Cloudflare,
        CLOUDFLARE_CHALLENGE_STAGE,
        ChallengeKind::JsChallenge,
        Gate::Any,
    ),
    BodyMarker::new(
        ProtectionVendor::Cloudflare,
        CLOUDFLARE_BLOCK_TITLE,
        ChallengeKind::Blocked,
        Gate::Any,
    ),
    BodyMarker::new(
        ProtectionVendor::DataDome,
        DATADOME_HOST,
        ChallengeKind::Interactive,
        Gate::Any,
    ),
    BodyMarker::new(
        ProtectionVendor::PerimeterX,
        PERIMETERX_CAPTCHA,
        ChallengeKind::Interactive,
        Gate::Any,
    ),
    BodyMarker::new(
        ProtectionVendor::Akamai,
        AKAMAI_BM_VERIFY,
        ChallengeKind::JsChallenge,
        Gate::Any,
    ),
    BodyMarker::new(
        ProtectionVendor::Akamai,
        AKAMAI_BLOCK_HOST,
        ChallengeKind::Blocked,
        Gate::Statuses(AKAMAI_BLOCK_STATUSES),
    ),
    BodyMarker::new(
        ProtectionVendor::Imperva,
        IMPERVA_INCIDENT,
        ChallengeKind::Blocked,
        Gate::Any,
    ),
    BodyMarker::new(
        ProtectionVendor::Imperva,
        IMPERVA_PARDON_TITLE,
        ChallengeKind::JsChallenge,
        Gate::Any,
    ),
    BodyMarker::new(
        ProtectionVendor::Kasada,
        KASADA_SDK,
        ChallengeKind::JsChallenge,
        Gate::Statuses(KASADA_STATUSES),
    ),
    BodyMarker::new(
        ProtectionVendor::AwsWaf,
        AWS_WAF_INTEGRATION,
        ChallengeKind::JsChallenge,
        Gate::Statuses(AWS_WAF_STATUSES),
    ),
    BodyMarker::new(
        ProtectionVendor::AwsWaf,
        AWS_WAF_CAPTCHA,
        ChallengeKind::Interactive,
        Gate::Statuses(AWS_WAF_STATUSES),
    ),
    BodyMarker::new(
        ProtectionVendor::GeeTest,
        GEETEST_V3_JS,
        ChallengeKind::Interactive,
        Gate::Any,
    ),
    BodyMarker::new(
        ProtectionVendor::GeeTest,
        GEETEST_V4_CDN,
        ChallengeKind::Interactive,
        Gate::Any,
    ),
    BodyMarker::new(
        ProtectionVendor::GeeTest,
        GEETEST_INIT,
        ChallengeKind::Interactive,
        Gate::Any,
    ),
    BodyMarker::new(
        ProtectionVendor::GeeTest,
        GEETEST_CAPTCHA,
        ChallengeKind::Interactive,
        Gate::Any,
    ),
];

/// Response header rule that marks an active challenge when its trimmed value matches (ASCII case-insensitive).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeaderMarker {
    /// Header name compared without ASCII case.
    pub name: &'static str,
    /// Expected trimmed header value compared without ASCII case.
    pub value: &'static str,
    /// Vendor credited on match.
    pub vendor: ProtectionVendor,
    /// Challenge classification implied by this header.
    pub kind: ChallengeKind,
    /// Evidence label recorded in [`super::detect::ChallengeEvidence::markers`].
    pub label: &'static str,
}

/// Canonical table of definitive challenge response headers.
pub const HEADER_MARKERS: [HeaderMarker; 3] = [
    HeaderMarker {
        name: CLOUDFLARE_MITIGATED_HEADER,
        value: "challenge",
        vendor: ProtectionVendor::Cloudflare,
        kind: ChallengeKind::JsChallenge,
        label: "cf-mitigated: challenge",
    },
    HeaderMarker {
        name: AWS_WAF_ACTION_HEADER,
        value: "challenge",
        vendor: ProtectionVendor::AwsWaf,
        kind: ChallengeKind::JsChallenge,
        label: "x-amzn-waf-action: challenge",
    },
    HeaderMarker {
        name: AWS_WAF_ACTION_HEADER,
        value: "captcha",
        vendor: ProtectionVendor::AwsWaf,
        kind: ChallengeKind::Interactive,
        label: "x-amzn-waf-action: captcha",
    },
];

/// Passive response header identifying a fronting vendor without declaring a challenge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeaderHint {
    /// Header name compared without ASCII case.
    pub name: &'static str,
    /// Substring required inside the header value (ASCII case-insensitive); empty matches any value.
    pub contains: &'static str,
    /// Vendor attributed as passive evidence.
    pub vendor: ProtectionVendor,
    /// Evidence label recorded in [`super::detect::ChallengeEvidence::markers`].
    pub label: &'static str,
}

/// Canonical table of passive vendor header hints.
pub const HEADER_HINTS: [HeaderHint; 6] = [
    HeaderHint {
        name: CLOUDFLARE_RAY_HEADER,
        contains: "",
        vendor: ProtectionVendor::Cloudflare,
        label: CLOUDFLARE_RAY_HEADER,
    },
    HeaderHint {
        name: "server",
        contains: CLOUDFLARE_SERVER_HEADER,
        vendor: ProtectionVendor::Cloudflare,
        label: "server: cloudflare",
    },
    HeaderHint {
        name: DATADOME_HEADER,
        contains: "",
        vendor: ProtectionVendor::DataDome,
        label: DATADOME_HEADER,
    },
    HeaderHint {
        name: IMPERVA_IINFO_HEADER,
        contains: "",
        vendor: ProtectionVendor::Imperva,
        label: IMPERVA_IINFO_HEADER,
    },
    HeaderHint {
        name: "server",
        contains: AKAMAI_SERVER_HEADER,
        vendor: ProtectionVendor::Akamai,
        label: "server: akamaighost",
    },
    HeaderHint {
        name: AWS_WAF_ACTION_HEADER,
        contains: "",
        vendor: ProtectionVendor::AwsWaf,
        label: AWS_WAF_ACTION_HEADER,
    },
];

/// Embedded CAPTCHA widget patterns matched case-insensitively in HTML bodies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WidgetMarker {
    /// Widget type associated with these patterns.
    pub widget: WidgetKind,
    /// Lowercase ASCII patterns identifying this widget in HTML.
    pub patterns: &'static [&'static str],
}

/// Canonical table of embedded CAPTCHA widget markers.
pub const WIDGET_MARKERS: [WidgetMarker; 5] = [
    WidgetMarker {
        widget: WidgetKind::Turnstile,
        patterns: &[TURNSTILE_URL, TURNSTILE_DOM_CLASS],
    },
    WidgetMarker {
        widget: WidgetKind::Recaptcha,
        patterns: &[
            RECAPTCHA_DOM_CLASS,
            RECAPTCHA_SCRIPT_HOST,
            "recaptcha.net/recaptcha/",
        ],
    },
    WidgetMarker {
        widget: WidgetKind::Hcaptcha,
        patterns: &[
            HCAPTCHA_API_SCRIPT,
            HCAPTCHA_DOM_CLASS,
            "hcaptcha.com/captcha",
        ],
    },
    WidgetMarker {
        widget: WidgetKind::FriendlyCaptcha,
        patterns: &["friendlycaptcha", "frc-captcha"],
    },
    WidgetMarker {
        widget: WidgetKind::DataDome,
        patterns: &[DATADOME_HOST],
    },
];
