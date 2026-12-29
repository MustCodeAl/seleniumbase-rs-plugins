//! Post-hook verification of launch and browser-context mutations.

use crate::capability::{Capability, CapabilitySet, RawKind};
use crate::error::{PluginError, Result};
use crate::handles::ContextSettings;
use crate::launch::LaunchSettings;
use crate::metadata::{Metadata, Seals};
use crate::switch_policy;

fn require_cap(name: &str, grants: &CapabilitySet, capability: Capability) -> Result<()> {
    if grants.covers(&capability) {
        Ok(())
    } else {
        Err(crate::error::denied(
            name,
            capability,
            "it changed a setting without the capability",
        ))
    }
}

fn ensure_grows(name: &str, field: &str, old: &[String], new: &[String]) -> Result<()> {
    if old.iter().all(|item| new.contains(item)) {
        Ok(())
    } else {
        Err(crate::error::denied(
            name,
            field,
            "list settings only grow; it removed an entry",
        ))
    }
}

fn added_items(old: &[String], new: &[String]) -> Vec<String> {
    new.iter()
        .filter(|item| !old.contains(item))
        .cloned()
        .collect()
}

fn verify_launch_args_and_features(
    name: &str,
    grants: &CapabilitySet,
    before: &LaunchSettings,
    after: &LaunchSettings,
) -> Result<()> {
    let raw_switches = grants.covers(&Capability::Raw(RawKind::Switches));
    ensure_grows(name, "args", &before.args, &after.args)?;
    let new_args = added_items(&before.args, &after.args);
    if !new_args.is_empty() {
        require_cap(name, grants, Capability::LaunchArgs)?;
        if !raw_switches {
            for arg in &new_args {
                if let Some(reason) = switch_policy::refusal(arg) {
                    return Err(crate::error::denied(name, "launch.args", &reason));
                }
            }
        }
    }
    for (field, old, new) in [
        (
            "disable_features",
            &before.disable_features,
            &after.disable_features,
        ),
        (
            "enable_features",
            &before.enable_features,
            &after.enable_features,
        ),
    ] {
        ensure_grows(name, field, old, new)?;
        let new_features = added_items(old, new);
        if !new_features.is_empty() {
            require_cap(name, grants, Capability::LaunchArgs)?;
            if !raw_switches
                && new_features
                    .iter()
                    .any(|f| switch_policy::feature_refused(f))
            {
                return Err(crate::error::denied(
                    name,
                    field,
                    "that feature may not be changed by a plugin",
                ));
            }
        }
    }
    Ok(())
}

fn verify_launch_trust_and_seals(
    name: &str,
    meta: &Metadata,
    grants: &CapabilitySet,
    before: &LaunchSettings,
    after: &LaunchSettings,
    sealed: &mut Vec<(&'static str, String, String)>,
) -> Result<()> {
    ensure_grows(
        name,
        "trusted_ca_spkis",
        &before.trusted_ca_spkis,
        &after.trusted_ca_spkis,
    )?;
    if before.trusted_ca_spkis != after.trusted_ca_spkis {
        if !grants.covers(&Capability::LaunchCertTrust) {
            return Err(crate::error::denied(
                name,
                Capability::LaunchCertTrust,
                "adding trusted CA SPKI pins requires explicit `launch.cert-trust` (High risk) consent",
            ));
        }
        for pin in &added_items(&before.trusted_ca_spkis, &after.trusted_ca_spkis) {
            if let Err(err) = crate::cert_trust::validate_spki_sha256_pin(pin) {
                return Err(crate::error::denied(
                    name,
                    "launch.trusted_ca_spkis",
                    &err.to_string(),
                ));
            }
        }
    }
    let scalars: [(&'static str, Seals, bool, String); 3] = [
        (
            "proxy",
            Seals::PROXY,
            before.proxy != after.proxy,
            format!("{:?}", after.proxy),
        ),
        (
            "webrtc_policy",
            Seals::WEBRTC,
            before.webrtc_policy != after.webrtc_policy,
            format!("{:?}", after.webrtc_policy),
        ),
        (
            "headless",
            Seals::HEADLESS,
            before.headless != after.headless,
            format!("{:?}", after.headless),
        ),
    ];
    for (field, seal, changed, value) in scalars {
        if !changed {
            continue;
        }
        if let Some((_, owner, held)) = sealed.iter().find(|(f, _, _)| *f == field) {
            if *held != value {
                return Err(PluginError::Sealed {
                    field,
                    a: owner.clone(),
                    b: name.to_owned(),
                });
            }
        } else if meta.seals.contains(seal) {
            sealed.push((field, name.to_owned(), value));
        }
    }
    Ok(())
}

/// Checks what one plugin's `before_launch` changed.
pub(super) fn verify_launch(
    name: &str,
    meta: &Metadata,
    grants: &CapabilitySet,
    before: &LaunchSettings,
    after: &LaunchSettings,
    sealed: &mut Vec<(&'static str, String, String)>,
) -> Result<()> {
    verify_launch_args_and_features(name, grants, before, after)?;
    ensure_grows(
        name,
        "host_resolver_rules",
        &before.host_resolver_rules,
        &after.host_resolver_rules,
    )?;
    if before.host_resolver_rules != after.host_resolver_rules
        || before.webrtc_policy != after.webrtc_policy
        || before.disable_quic != after.disable_quic
    {
        require_cap(name, grants, Capability::LaunchNetwork)?;
    }
    if before.prefs != after.prefs {
        if !before.prefs.keys().all(|key| after.prefs.contains_key(key)) {
            return Err(crate::error::denied(
                name,
                "prefs",
                "it removed a preference another plugin set",
            ));
        }
        require_cap(name, grants, Capability::LaunchPrefs)?;
    }
    let old_ext: Vec<String> = before
        .extensions
        .iter()
        .map(|p| p.display().to_string())
        .collect();
    let new_ext: Vec<String> = after
        .extensions
        .iter()
        .map(|p| p.display().to_string())
        .collect();
    ensure_grows(name, "extensions", &old_ext, &new_ext)?;
    if old_ext != new_ext {
        require_cap(name, grants, Capability::LaunchExtensions)?;
    }
    if before.headless != after.headless {
        require_cap(name, grants, Capability::LaunchHeadless)?;
    }
    if before.proxy != after.proxy {
        require_cap(name, grants, Capability::LaunchProxy)?;
    }
    if before.profile() != after.profile() {
        return Err(crate::error::denied(
            name,
            "profile",
            "the profile is read-only for plugins",
        ));
    }
    if before.user_data_dir() != after.user_data_dir() {
        require_cap(name, grants, Capability::LaunchProfile)?;
    }
    if before.family() != after.family() {
        return Err(crate::error::denied(
            name,
            "family",
            "the browser family is read-only for plugins",
        ));
    }
    verify_launch_trust_and_seals(name, meta, grants, before, after, sealed)
}

/// Checks what one plugin's `before_context` changed.
pub(super) fn verify_context(
    name: &str,
    meta: &Metadata,
    grants: &CapabilitySet,
    before: &ContextSettings,
    after: &ContextSettings,
    sealed: &mut Option<(String, Option<String>)>,
) -> Result<()> {
    let denied = |what: &str, reason: &str| crate::error::denied(name, what, reason);
    if !before.bypass.iter().all(|host| after.bypass.contains(host)) {
        return Err(denied(
            "context.bypass",
            "list settings only grow; it removed an entry",
        ));
    }
    let changed = before.proxy != after.proxy || before.bypass != after.bypass;
    if changed && !grants.covers(&Capability::LaunchProxy) {
        return Err(denied(
            &Capability::LaunchProxy.to_string(),
            "it changed a context's proxy settings without the capability",
        ));
    }
    if before.proxy != after.proxy {
        if let Some((owner, held)) = sealed.as_ref() {
            if *held != after.proxy {
                return Err(PluginError::Sealed {
                    field: "context.proxy",
                    a: owner.clone(),
                    b: name.to_owned(),
                });
            }
        } else if meta.seals.contains(Seals::CONTEXT_PROXY) {
            *sealed = Some((name.to_owned(), after.proxy.clone()));
        }
    }
    Ok(())
}
