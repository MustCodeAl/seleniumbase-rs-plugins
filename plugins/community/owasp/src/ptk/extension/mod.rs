//! OWASP PTK unpacked extension & packed archive validation and manifest checks.

mod validate;

use std::fs;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::error::Result;

use super::catalog::PtkModuleCatalog;

pub use validate::{PackedArchiveFormat, PtkManifestInfo};
use validate::{
    canonicalize_existing, invalid_ext, io_err, read_dev_local_automation_enabled,
    validate_mv3_manifest, validate_packed_archive,
};

/// Known relative paths where PTK places `modules.json` inside an unpacked extension.
const PTK_MODULE_CANDIDATES: &[&str] = &[
    "ptk/background/sast/modules/modules.json",
    "src/ptk/background/sast/modules/modules.json",
    "ptk/background/dast/modules/passive.json",
    "src/ptk/background/dast/modules/passive.json",
    "modules/modules.json",
    "modules.json",
];

/// Policy controlling whether `manifest.json` must identify itself as OWASP PTK / `PentestKit`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ManifestIdentityPolicy {
    /// Accept any valid Manifest V3 extension without requiring PTK branding.
    #[default]
    AnyManifestV3,
    /// Require `manifest.json` name or description to identify OWASP PTK / `PentestKit`.
    RequirePtk,
}

impl ManifestIdentityPolicy {
    /// Returns `true` when PTK manifest identity is required.
    #[must_use]
    pub const fn requires_ptk(self) -> bool {
        matches!(self, Self::RequirePtk)
    }
}

impl From<bool> for ManifestIdentityPolicy {
    fn from(required: bool) -> Self {
        if required {
            Self::RequirePtk
        } else {
            Self::AnyManifestV3
        }
    }
}

/// Configuration for optional OWASP PTK extension loading and `modules.json` ingestion.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PtkExtensionConfig {
    /// Unpacked PTK extension directory containing a Manifest V3 `manifest.json`.
    pub extension_dir: Option<PathBuf>,
    /// Optional packed `.crx` or `.zip` archive path to validate before launch.
    pub extension_archive: Option<PathBuf>,
    /// Optional explicit path to a PTK `modules.json` passive rule catalog.
    pub modules_path: Option<PathBuf>,
    /// When `true`, `manifest.json` must identify itself as PTK / `PentestKit`.
    pub require_ptk_manifest: bool,
}

impl PtkExtensionConfig {
    /// Creates an empty PTK configuration.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the unpacked extension directory.
    #[must_use]
    pub fn extension_dir(mut self, path: impl Into<PathBuf>) -> Self {
        self.extension_dir = Some(path.into());
        self
    }

    /// Sets a packed `.crx` or `.zip` archive path for validation.
    #[must_use]
    pub fn extension_archive(mut self, path: impl Into<PathBuf>) -> Self {
        self.extension_archive = Some(path.into());
        self
    }

    /// Sets an explicit PTK `modules.json` catalog path.
    #[must_use]
    pub fn modules_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.modules_path = Some(path.into());
        self
    }

    /// Configures whether the extension manifest must identify OWASP PTK / `PentestKit`.
    ///
    /// Accepts either [`ManifestIdentityPolicy`] or a `bool`.
    #[must_use]
    pub fn require_ptk_manifest(mut self, policy: impl Into<ManifestIdentityPolicy>) -> Self {
        self.require_ptk_manifest = policy.into().requires_ptk();
        self
    }

    /// Returns all configured filesystem paths that a plugin host needs read access to.
    #[must_use]
    pub fn declared_paths(&self) -> Vec<PathBuf> {
        [
            self.extension_dir.as_ref(),
            self.extension_archive.as_ref(),
            self.modules_path.as_ref(),
        ]
        .into_iter()
        .flatten()
        .cloned()
        .collect()
    }

    /// Validates the extension directory/archive and loads any configured or discovered
    /// passive `modules.json` catalog.
    ///
    /// # Errors
    ///
    /// Returns [`OwaspError::InvalidExtension`](crate::OwaspError::InvalidExtension) if paths are
    /// missing, the manifest is not Manifest V3, or an archive header is invalid; or
    /// [`OwaspError::Json`](crate::OwaspError::Json) / [`OwaspError::Io`](crate::OwaspError::Io)
    /// if `modules.json` cannot be read or parsed.
    pub fn validate(&self) -> Result<PtkExtensionStatus> {
        let mut resolved_dir = None;
        let mut manifest = None;
        let mut discovered_modules_path = None;

        if let Some(dir) = &self.extension_dir {
            let mut real = canonicalize_existing(dir, "extension directory")?;
            let meta = fs::metadata(&real).map_err(|source| io_err(&real, source))?;
            if !meta.is_dir() {
                return Err(invalid_ext(
                    dir,
                    "expected an unpacked directory, found a file",
                ));
            }
            if !real.join("manifest.json").is_file()
                && real.join("chromium-unpacked/manifest.json").is_file()
            {
                real = canonicalize_existing(
                    &real.join("chromium-unpacked"),
                    "chromium-unpacked extension directory",
                )?;
            }
            if real.to_string_lossy().contains(',') {
                return Err(invalid_ext(
                    dir,
                    "Chromium --load-extension paths cannot contain commas",
                ));
            }
            let parsed = validate_mv3_manifest(&real)?;
            if self.require_ptk_manifest && !parsed.is_ptk() {
                return Err(invalid_ext(
                    dir,
                    format!(
                        "manifest `{}` does not appear to be OWASP PTK / PentestKit",
                        parsed.name
                    ),
                ));
            }
            discovered_modules_path = PTK_MODULE_CANDIDATES
                .iter()
                .map(|rel| real.join(rel))
                .find(|candidate| candidate.is_file());
            resolved_dir = Some(real);
            manifest = Some(parsed);
        }

        let automation_enabled = match resolved_dir.as_deref() {
            Some(dir) => read_dev_local_automation_enabled(dir)?,
            None => None,
        };

        let archive_format = self
            .extension_archive
            .as_deref()
            .map(validate_packed_archive)
            .transpose()?;

        let modules_source = self.modules_path.clone().or(discovered_modules_path);
        let catalog = modules_source
            .as_deref()
            .map(PtkModuleCatalog::from_file)
            .transpose()?;

        Ok(PtkExtensionStatus {
            extension_dir: resolved_dir,
            manifest,
            archive_format,
            modules_path: modules_source,
            catalog,
            automation_enabled,
        })
    }

    /// Validates configuration specifically for Chromium browser launch extension injection.
    ///
    /// # Errors
    ///
    /// Returns [`OwaspError::InvalidExtension`](crate::OwaspError::InvalidExtension) if validation
    /// fails or if only a packed archive was supplied without an unpacked `extension_dir`.
    pub fn validate_for_launch(&self) -> Result<PtkExtensionStatus> {
        let status = self.validate()?;
        if status.extension_dir.is_none()
            && let Some(archive) = &self.extension_archive
        {
            return Err(invalid_ext(
                archive,
                "Chromium LaunchSettings::extensions requires an unpacked extension_dir (unpack the archive or pair with seleniumbase-rs-plugin-browser)",
            ));
        }
        Ok(status)
    }
}

/// Outcome of validating [`PtkExtensionConfig`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct PtkExtensionStatus {
    /// Canonical unpacked extension directory ready for `LaunchSettings::extensions`.
    pub extension_dir: Option<PathBuf>,
    /// Parsed Manifest V3 metadata when `extension_dir` was provided.
    pub manifest: Option<PtkManifestInfo>,
    /// Validated packed archive format when `extension_archive` was provided.
    pub archive_format: Option<PackedArchiveFormat>,
    /// Path to `modules.json` that was loaded, if any.
    pub modules_path: Option<PathBuf>,
    /// Parsed passive rule catalog from `modules.json`, if present.
    pub catalog: Option<PtkModuleCatalog>,
    /// `automationEnabled` read from `dev.local.json` inside the extension folder, if present.
    pub automation_enabled: Option<bool>,
}
