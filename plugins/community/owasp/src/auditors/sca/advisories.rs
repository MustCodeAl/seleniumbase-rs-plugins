//! Offline client-side library EOL and vulnerability advisory lookup tables.

use crate::types::Severity;

use super::model::SemVer;

const JQUERY_EOL_THRESHOLD: SemVer = SemVer::new(3, 0, 0);
const JQUERY_XSS_THRESHOLD: SemVer = SemVer::new(3, 5, 0);
const JQUERY_MAINTENANCE_THRESHOLD: SemVer = SemVer::new(3, 7, 1);
const ANGULAR_EOL_THRESHOLD: SemVer = SemVer::new(16, 0, 0);
const ANGULAR_LEGACY_THRESHOLD: SemVer = SemVer::new(17, 0, 0);
const REACT_LEGACY_THRESHOLD: SemVer = SemVer::new(17, 0, 0);
const REACT_MAINTENANCE_THRESHOLD: SemVer = SemVer::new(18, 0, 0);
const LODASH_SAFE_THRESHOLD: SemVer = SemVer::new(4, 17, 21);
const BOOTSTRAP_XSS_THRESHOLD: SemVer = SemVer::new(4, 0, 0);
const BOOTSTRAP_EOL_THRESHOLD: SemVer = SemVer::new(5, 0, 0);
const BOOTSTRAP_MAINTENANCE_THRESHOLD: SemVer = SemVer::new(5, 3, 0);
const VUE_EOL_THRESHOLD: SemVer = SemVer::new(3, 0, 0);
const VUE_HIGH_RISK_THRESHOLD: SemVer = SemVer::new(2, 7, 0);

pub(super) fn evaluate_advisory(
    name: &str,
    semver: Option<SemVer>,
) -> Option<(Severity, String, String)> {
    let ver = semver?;
    match name {
        "jquery" => evaluate_jquery_advisory(ver),
        "angularjs" => (ver.major == 1).then(|| {
            (
                Severity::High,
                format!(
                    "AngularJS {ver} (1.x) reached End-of-Life in December 2021 with unpatched XSS/ReDoS vulnerabilities."
                ),
                "Migrate from AngularJS 1.x to a supported Angular release or modern maintained framework.".to_owned(),
            )
        }),
        "angular" => evaluate_angular_advisory(ver),
        "react" => evaluate_react_advisory(ver),
        "lodash" => (ver < LODASH_SAFE_THRESHOLD).then(|| {
            (
                Severity::High,
                format!(
                    "Lodash {ver} (< 4.17.21) is affected by known prototype pollution and ReDoS/template injection advisories (CVE-2021-23337, CVE-2020-8203)."
                ),
                "Upgrade Lodash to >= 4.17.21.".to_owned(),
            )
        }),
        "bootstrap" => evaluate_bootstrap_advisory(ver),
        "vue" => evaluate_vue_advisory(ver),
        _ => None,
    }
}

fn evaluate_jquery_advisory(ver: SemVer) -> Option<(Severity, String, String)> {
    if ver < JQUERY_EOL_THRESHOLD {
        Some((
            Severity::High,
            format!(
                "jQuery {ver} is End-of-Life (< 3.0.0) and affected by known HTML prefilter XSS vulnerabilities (CVE-2020-11022, CVE-2020-11023, CVE-2019-11358)."
            ),
            "Upgrade jQuery to >= 3.7.1.".to_owned(),
        ))
    } else if ver < JQUERY_XSS_THRESHOLD {
        Some((
            Severity::Medium,
            format!(
                "jQuery {ver} (< 3.5.0) is affected by HTML prefilter XSS issues (CVE-2020-11022, CVE-2020-11023)."
            ),
            "Upgrade jQuery to >= 3.7.1.".to_owned(),
        ))
    } else if ver < JQUERY_MAINTENANCE_THRESHOLD {
        Some((
            Severity::Low,
            format!("jQuery {ver} is behind the current 3.7.x maintenance release."),
            "Update jQuery to >= 3.7.1.".to_owned(),
        ))
    } else {
        None
    }
}

fn evaluate_angular_advisory(ver: SemVer) -> Option<(Severity, String, String)> {
    if ver < ANGULAR_EOL_THRESHOLD {
        Some((
            Severity::Medium,
            format!("Angular {ver} (< 16.0.0) is no longer receiving LTS security fixes."),
            "Upgrade Angular to a currently supported LTS major version (>= 17.x).".to_owned(),
        ))
    } else if ver < ANGULAR_LEGACY_THRESHOLD {
        Some((
            Severity::Low,
            format!("Angular {ver} is an older major release."),
            "Plan upgrade to Angular >= 18.x.".to_owned(),
        ))
    } else {
        None
    }
}

fn evaluate_react_advisory(ver: SemVer) -> Option<(Severity, String, String)> {
    if ver < REACT_LEGACY_THRESHOLD {
        Some((
            Severity::Medium,
            format!("React {ver} (< 17.0.0) is an outdated legacy major branch."),
            "Upgrade React to >= 18.2.0.".to_owned(),
        ))
    } else if ver < REACT_MAINTENANCE_THRESHOLD {
        Some((
            Severity::Low,
            format!("React {ver} (17.x) is behind current maintained React 18.x+."),
            "Upgrade React to >= 18.2.0.".to_owned(),
        ))
    } else {
        None
    }
}

fn evaluate_bootstrap_advisory(ver: SemVer) -> Option<(Severity, String, String)> {
    if ver < BOOTSTRAP_XSS_THRESHOLD {
        Some((
            Severity::High,
            format!(
                "Bootstrap {ver} (3.x) is End-of-Life and affected by tooltip/popover XSS advisories (CVE-2019-8331)."
            ),
            "Upgrade Bootstrap to >= 5.3.3.".to_owned(),
        ))
    } else if ver < BOOTSTRAP_EOL_THRESHOLD {
        Some((
            Severity::Medium,
            format!("Bootstrap {ver} (4.x) reached End-of-Life in January 2023."),
            "Upgrade Bootstrap to >= 5.3.3.".to_owned(),
        ))
    } else if ver < BOOTSTRAP_MAINTENANCE_THRESHOLD {
        Some((
            Severity::Low,
            format!("Bootstrap {ver} is behind the 5.3.x release line."),
            "Update Bootstrap to >= 5.3.3.".to_owned(),
        ))
    } else {
        None
    }
}

fn evaluate_vue_advisory(ver: SemVer) -> Option<(Severity, String, String)> {
    const MIN_VUE_MAINTENANCE: SemVer = SemVer::new(3, 4, 0);

    if ver < VUE_EOL_THRESHOLD {
        let sev = if ver < VUE_HIGH_RISK_THRESHOLD {
            Severity::High
        } else {
            Severity::Medium
        };
        Some((
            sev,
            format!("Vue {ver} (2.x) reached End-of-Life in December 2023."),
            "Migrate from Vue 2.x to Vue 3.4+.".to_owned(),
        ))
    } else if ver < MIN_VUE_MAINTENANCE {
        Some((
            Severity::Low,
            format!("Vue {ver} is behind current Vue 3.4+ maintenance releases."),
            "Update Vue to >= 3.4.0.".to_owned(),
        ))
    } else {
        None
    }
}
