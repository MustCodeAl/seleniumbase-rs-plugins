//! [`Task`] implementation for [`CheckoutPlugin`].

use std::fs;
use std::path::{Path, PathBuf};

use seleniumbase_rs_plugin::{Configurable, PluginError, Result, Task, TaskContext, async_trait};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{CheckoutPlugin, CheckoutProfile};

#[derive(Debug, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum CheckoutTaskInput {
    StoreProfile {
        profiles_dir: Option<PathBuf>,
        profile: CheckoutProfile,
        key_hex: Option<String>,
    },
    LoadProfile {
        profiles_dir: Option<PathBuf>,
        profile_id: Option<String>,
        key_hex: Option<String>,
    },
    VerifyProfile {
        profiles_dir: Option<PathBuf>,
        profile_id: Option<String>,
        profile: Option<CheckoutProfile>,
        key_hex: Option<String>,
    },
    ListProfiles {
        profiles_dir: Option<PathBuf>,
    },
}

#[async_trait]
impl Task for CheckoutPlugin {
    async fn run(&self, cx: &TaskContext<'_>) -> Result<Value> {
        if cx.input().is_null() {
            return Err(PluginError::Config(
                "checkout: task input must specify an `action` (`store_profile`, `load_profile`, `verify_profile`, or `list_profiles`)".to_owned(),
            ));
        }

        let input: CheckoutTaskInput = CheckoutTaskInput::deserialize(cx.input())
            .map_err(|error| PluginError::config_source("checkout: invalid task input", error))?;
        let plugin = self.clone();
        let summary = tokio::task::spawn_blocking(move || match input {
            CheckoutTaskInput::StoreProfile {
                profiles_dir,
                profile,
                key_hex,
            } => plugin.run_store_profile(profiles_dir.as_deref(), &profile, key_hex.as_deref()),
            CheckoutTaskInput::LoadProfile {
                profiles_dir,
                profile_id,
                key_hex,
            } => plugin.run_load_profile(
                profiles_dir.as_deref(),
                profile_id.as_deref(),
                key_hex.as_deref(),
            ),
            CheckoutTaskInput::VerifyProfile {
                profiles_dir,
                profile_id,
                profile,
                key_hex,
            } => plugin.run_verify_profile(
                profiles_dir.as_deref(),
                profile_id.as_deref(),
                profile.as_ref(),
                key_hex.as_deref(),
            ),
            CheckoutTaskInput::ListProfiles { profiles_dir } => {
                plugin.run_list_profiles(profiles_dir.as_deref())
            }
        })
        .await
        .map_err(|err| PluginError::with_source(Self::NAME, err))??;

        cx.sink().record(&summary)?;
        Ok(summary)
    }
}

impl CheckoutPlugin {
    fn resolve_dir<'a>(&'a self, override_dir: Option<&'a Path>) -> Result<&'a Path> {
        override_dir
            .or(self.profiles_dir.as_deref())
            .ok_or_else(|| PluginError::Config("checkout: `profiles_dir` is required".to_owned()))
    }

    fn resolve_profile_id<'a>(&'a self, override_id: Option<&'a str>) -> Result<&'a str> {
        let id = override_id
            .or(self.default_profile_id.as_deref())
            .ok_or_else(|| PluginError::Config("checkout: `profile_id` is required".to_owned()))?;
        validate_profile_id(id)?;
        Ok(id)
    }

    fn run_store_profile(
        &self,
        profiles_dir: Option<&Path>,
        profile: &CheckoutProfile,
        key_hex: Option<&str>,
    ) -> Result<Value> {
        let dir = self.resolve_dir(profiles_dir)?;
        validate_profile_id(&profile.id)?;
        let key = key_hex.map(parse_hex_key).transpose()?;
        let path = profile_path(dir, &profile.id);
        profile.save(&path, key.as_ref())?;
        Ok(json!({
            "action": "store_profile",
            "id": profile.id,
            "path": path.display().to_string(),
            "encrypted": key.is_some(),
        }))
    }

    fn run_load_profile(
        &self,
        profiles_dir: Option<&Path>,
        profile_id: Option<&str>,
        key_hex: Option<&str>,
    ) -> Result<Value> {
        let dir = self.resolve_dir(profiles_dir)?;
        let id = self.resolve_profile_id(profile_id)?;
        let key = key_hex.map(parse_hex_key).transpose()?;
        let path = profile_path(dir, id);
        let profile = CheckoutProfile::load(&path, key.as_ref())?;
        Ok(json!({
            "action": "load_profile",
            "id": profile.id,
            "country": profile.country,
            "browser_profile": profile.browser_profile,
            "encrypted": key.is_some(),
            "has_email": !profile.email.trim().is_empty(),
            "has_shipping_address": !profile.shipping_address.trim().is_empty(),
        }))
    }

    fn run_verify_profile(
        &self,
        profiles_dir: Option<&Path>,
        profile_id: Option<&str>,
        inline_profile: Option<&CheckoutProfile>,
        key_hex: Option<&str>,
    ) -> Result<Value> {
        let loaded;
        let profile = if let Some(inline) = inline_profile {
            inline
        } else {
            let dir = self.resolve_dir(profiles_dir)?;
            let id = self.resolve_profile_id(profile_id)?;
            let key = key_hex.map(parse_hex_key).transpose()?;
            loaded = CheckoutProfile::load(&profile_path(dir, id), key.as_ref())?;
            &loaded
        };
        let issues = validate_profile_fields(profile);
        Ok(json!({
            "action": "verify_profile",
            "id": profile.id,
            "valid": issues.is_empty(),
            "issues": issues,
        }))
    }

    fn run_list_profiles(&self, profiles_dir: Option<&Path>) -> Result<Value> {
        let dir = self.resolve_dir(profiles_dir)?;
        let mut profiles = Vec::new();
        if fs::symlink_metadata(dir).is_ok() {
            let entries = fs::read_dir(dir).map_err(|e| crate::io_err(&e))?;
            for entry in entries {
                let entry = entry.map_err(|e| crate::io_err(&e))?;
                let ft = entry.file_type().map_err(|e| crate::io_err(&e))?;
                if ft.is_symlink() || !ft.is_file() {
                    continue;
                }
                let path = entry.path();
                if path.extension().and_then(|ext| ext.to_str()) == Some("json")
                    && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
                {
                    profiles.push(stem.to_owned());
                }
            }
        }
        profiles.sort_unstable();
        Ok(json!({
            "action": "list_profiles",
            "profiles_dir": dir.display().to_string(),
            "profiles": profiles,
        }))
    }
}

fn profile_path(dir: &Path, id: &str) -> PathBuf {
    dir.join(format!("{id}.json"))
}

fn validate_profile_id(id: &str) -> Result<()> {
    let valid = !id.is_empty()
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'));
    if !valid {
        return Err(PluginError::Config(format!(
            "checkout: invalid profile id `{id}`; only ASCII letters, digits, `-`, and `_` are allowed"
        )));
    }
    Ok(())
}

const AES256_KEY_HEX_LEN: usize = 64;
const HEX_RADIX: u32 = 16;

fn parse_hex_key(hex: &str) -> Result<[u8; 32]> {
    let trimmed = hex.trim();
    if trimmed.len() != AES256_KEY_HEX_LEN || !trimmed.is_ascii() {
        return Err(PluginError::Config(
            "checkout: `key_hex` must be exactly 64 hexadecimal characters".to_owned(),
        ));
    }
    let mut key = [0_u8; 32];
    for (idx, chunk) in trimmed.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let pair = std::str::from_utf8(chunk)
            .map_err(|err| PluginError::config_source("checkout: `key_hex` must be UTF-8", err))?;
        key[idx] = u8::from_str_radix(pair, HEX_RADIX)
            .map_err(|err| PluginError::config_source("checkout: invalid `key_hex` byte", err))?;
    }
    Ok(key)
}

fn validate_profile_fields(profile: &CheckoutProfile) -> Vec<&'static str> {
    let mut issues = Vec::new();
    if profile.id.trim().is_empty() {
        issues.push("id");
    }
    if profile.email.trim().is_empty() || !profile.email.contains('@') {
        issues.push("email");
    }
    if profile.full_name.trim().is_empty() {
        issues.push("full_name");
    }
    if profile.shipping_address.trim().is_empty() {
        issues.push("shipping_address");
    }
    if profile.postal_code.trim().is_empty() {
        issues.push("postal_code");
    }
    if profile.country.trim().is_empty() {
        issues.push("country");
    }
    issues
}
