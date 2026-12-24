//! ABI version and forbidden browser switch list.

use crate::switch_policy::REFUSED_SWITCHES;

/// The ABI version this host speaks: what `sbrs_abi_version` must return.
pub const ABI_VERSION: i32 = 1;

/// Browser switches (names, without the leading dashes) that a module may not
/// ask for: unified with [`crate::switch_policy::REFUSED_SWITCHES`] so WASM
/// modules cannot bypass any host switch restriction. See the README.
pub const FORBIDDEN_FLAGS: &[&str] = REFUSED_SWITCHES;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forbidden_flags_matches_switch_policy_with_zero_drift() {
        for flag in REFUSED_SWITCHES {
            assert!(
                FORBIDDEN_FLAGS.contains(flag),
                "FORBIDDEN_FLAGS missing switch_policy flag `{flag}`"
            );
        }
        assert_eq!(FORBIDDEN_FLAGS.len(), REFUSED_SWITCHES.len());
    }
}
