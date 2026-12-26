//! Pure identity resolution and referrer network-interest helpers for
//! [`SessionConfig`](crate::config::SessionConfig).

use seleniumbase_rs_plugin::{NetRule, NetworkInterest, RequestFilter};
use serde_json::Value;

use crate::config::SessionConfig;
use crate::session::ContainerIdentity;

/// Merges explicit config overrides, persisted container identity, and optional
/// bound fingerprint defaults into a single effective [`ContainerIdentity`].
pub(crate) fn merge_identity(
    config: &SessionConfig,
    loaded: Option<&ContainerIdentity>,
) -> ContainerIdentity {
    let base = loaded.cloned().unwrap_or_default();
    let fingerprint = config.fingerprint.clone().or(base.fingerprint);
    let fp_str = |key: &str| {
        fingerprint
            .as_ref()
            .and_then(|v| v.get(key))
            .and_then(Value::as_str)
            .map(str::to_owned)
    };
    let fp_geo = fingerprint
        .as_ref()
        .and_then(|v| v.get("geolocation"))
        .and_then(|g| Some([g.get("latitude")?.as_f64()?, g.get("longitude")?.as_f64()?]));
    ContainerIdentity {
        country: config.country.clone().or(base.country),
        locale: config
            .effective_locale()
            .map(str::to_owned)
            .or(base.locale)
            .or_else(|| fp_str("locale")),
        timezone: config
            .effective_timezone()
            .map(str::to_owned)
            .or(base.timezone)
            .or_else(|| fp_str("timezone")),
        geolocation: config
            .effective_geolocation()
            .map(|(lat, lon)| [lat, lon])
            .or(base.geolocation)
            .or(fp_geo),
        user_agent: config
            .user_agent
            .clone()
            .or(base.user_agent)
            .or_else(|| fp_str("user_agent")),
        proxy_index: base.proxy_index,
        fingerprint,
        user_data_dir: config.user_data_dir.clone().or(base.user_data_dir),
        referrer_policy: config.referrer_policy.clone().or(base.referrer_policy),
        referrer_rules: if config.referrer_rules.is_empty() {
            base.referrer_rules
        } else {
            config.referrer_rules.clone()
        },
    }
}

/// Computes the combined [`NetworkInterest`] for referrer policy and per-URL
/// referrer rules from `config` and `live_identity`.
pub(crate) fn referrer_interest(
    config: &SessionConfig,
    live_identity: &ContainerIdentity,
) -> NetworkInterest {
    let mut interest = NetworkInterest::none();
    let policy = config
        .referrer_policy
        .as_deref()
        .or(live_identity.referrer_policy.as_deref());
    if let Some(policy) = policy {
        interest = interest.rule(NetRule::set_headers(
            RequestFilter::any(),
            [("Referrer-Policy", policy)],
        ));
    }
    let rules = if config.referrer_rules.is_empty() {
        &live_identity.referrer_rules
    } else {
        &config.referrer_rules
    };
    for rule in rules {
        interest = interest.rule(rule.to_net_rule());
    }
    interest
}

/// Builds a non-CDP init script applying locale, `User-Agent`, and geolocation
/// overrides on Firefox and Safari.
pub(crate) fn non_cdp_identity_script(identity: &ContainerIdentity) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(ref locale) = identity.locale
        && let Ok(locale_js) = serde_json::to_string(locale)
    {
        let primary = locale.split('-').next().unwrap_or(locale);
        let langs = if primary == locale {
            vec![locale.as_str()]
        } else {
            vec![locale.as_str(), primary]
        };
        if let Ok(langs_js) = serde_json::to_string(&langs) {
            parts.push(format!(
                "Object.defineProperty(Object.getPrototypeOf(navigator), 'language', {{ get: () => {locale_js}, configurable: true }});\
                 Object.defineProperty(Object.getPrototypeOf(navigator), 'languages', {{ get: () => Object.freeze({langs_js}), configurable: true }});"
            ));
        }
    }
    if let Some(ref ua) = identity.user_agent
        && let Ok(ua_js) = serde_json::to_string(ua)
    {
        parts.push(format!(
            "Object.defineProperty(Object.getPrototypeOf(navigator), 'userAgent', {{ get: () => {ua_js}, configurable: true }});"
        ));
    }
    if let Some([lat, lon]) = identity.geolocation {
        parts.push(format!(
            "if (navigator.geolocation) {{ const _pos = {{ coords: {{ latitude: {lat}, longitude: {lon}, accuracy: 100, altitude: null, altitudeAccuracy: null, heading: null, speed: null }}, timestamp: Date.now() }}; \
             navigator.geolocation.getCurrentPosition = (ok) => {{ if (typeof ok === 'function') ok(_pos); }}; }}"
        ));
    }
    if parts.is_empty() {
        return None;
    }
    Some(format!(
        "(() => {{ try {{ {} }} catch (_) {{}} }})();",
        parts.join("\n")
    ))
}
