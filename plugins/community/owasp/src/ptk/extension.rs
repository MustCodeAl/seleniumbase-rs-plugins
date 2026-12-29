//! OWASP PTK unpacked extension & packed archive validation and manifest checks.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{OwaspError, Result};

use super::catalog::PtkModuleCatalog;
use super::types::string_array;

const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
const MAX_ARCHIVE_BYTES: u64 = 512 * 1024 * 1024;
const REQUIRED_MANIFEST_VERSION: u64 = 3;
const CRX_MIN_HEADER_BYTES: usize = 12;
const CRX_VERSION_OFFSET: usize = 4;
const CRX_VERSION_END: usize = 8;
const CRX_LEGACY_VERSION: u32 = 2;
const CRX_PROTOBUF_VERSION: u32 = 3;

/// Known relative paths where PTK places `modules.json` inside an unpacked extension.
const PTK_MODULE_CANDIDATES: &[&str] = &[
    "ptk/background/sast/modules/modules.json",
    "src/ptk/background/sast/modules/modules.json",
    "ptk/background/dast/modules/passive.json",
    "src/ptk/background/dast/modules/passive.json",
    "modules/modules.json",
    "modules.json",
];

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

    /// Requires the extension manifest name or description to identify PTK.
    #[must_use]
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "public builder setter mirrors serde boolean field require_ptk_manifest"
    )]
    pub fn require_ptk_manifest(mut self, required: bool) -> Self {
        self.require_ptk_manifest = required;
        self
    }

    /// Returns all configured filesystem paths that a plugin host needs read access to.
    #[must_use]
    pub fn declared_paths(&self) -> Vec<PathBuf> {
        let mut paths = Vec::new();
        if let Some(dir) = &self.extension_dir {
            paths.push(dir.clone());
        }
        if let Some(archive) = &self.extension_archive {
            paths.push(archive.clone());
        }
        if let Some(modules) = &self.modules_path {
            paths.push(modules.clone());
        }
        paths
    }

    /// Validates the extension directory/archive and loads any configured or discovered
    /// passive `modules.json` catalog.
    ///
    /// # Errors
    ///
    /// Returns [`OwaspError::InvalidExtension`] if paths are missing, the manifest is not
    /// Manifest V3, or an archive header is invalid; or [`OwaspError::Json`] / [`OwaspError::Io`]
    /// if `modules.json` cannot be read or parsed.
    pub fn validate(&self) -> Result<PtkExtensionStatus> {
        let mut resolved_dir = None;
        let mut manifest = None;
        let mut discovered_modules_path = None;

        if let Some(dir) = &self.extension_dir {
            let mut real = canonicalize_existing(dir, "extension directory")?;
            let meta = fs::metadata(&real).map_err(|source| OwaspError::Io {
                path: real.clone(),
                source,
            })?;
            if !meta.is_dir() {
                return Err(OwaspError::InvalidExtension {
                    path: dir.clone(),
                    reason: "expected an unpacked directory, found a file".to_owned(),
                });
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
                return Err(OwaspError::InvalidExtension {
                    path: dir.clone(),
                    reason: "Chromium --load-extension paths cannot contain commas".to_owned(),
                });
            }
            let parsed = validate_mv3_manifest(&real)?;
            if self.require_ptk_manifest && !parsed.is_ptk() {
                return Err(OwaspError::InvalidExtension {
                    path: dir.clone(),
                    reason: format!(
                        "manifest `{}` does not appear to be OWASP PTK / PentestKit",
                        parsed.name
                    ),
                });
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

        let mut archive_format = None;
        if let Some(archive) = &self.extension_archive {
            archive_format = Some(validate_packed_archive(archive)?);
        }

        let modules_source = self.modules_path.clone().or(discovered_modules_path);
        let catalog = match &modules_source {
            Some(path) => Some(PtkModuleCatalog::from_file(path)?),
            None => None,
        };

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
    /// Returns [`OwaspError::InvalidExtension`] if validation fails or if only a packed archive
    /// was supplied without an unpacked `extension_dir`.
    pub fn validate_for_launch(&self) -> Result<PtkExtensionStatus> {
        let status = self.validate()?;
        if status.extension_dir.is_none()
            && let Some(archive) = &self.extension_archive
        {
            return Err(OwaspError::InvalidExtension {
                path: archive.clone(),
                reason: "Chromium LaunchSettings::extensions requires an unpacked extension_dir (unpack the archive or pair with seleniumbase-rs-plugin-browser)".to_owned(),
            });
        }
        Ok(status)
    }
}

/// Format of a validated packed browser extension archive.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum PackedArchiveFormat {
    /// CRX version 2 (`Cr24` header with version 2).
    Crx2,
    /// CRX version 3 (`Cr24` header with version 3).
    Crx3,
    /// Standard ZIP archive (`PK\x03\x04` or empty `PK\x05\x06`).
    Zip,
}

/// Validated metadata parsed from a Chromium Manifest V3 `manifest.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct PtkManifestInfo {
    /// Extension display name.
    pub name: String,
    /// Extension version string.
    pub version: String,
    /// Manifest format version (must be `3`).
    pub manifest_version: u64,
    /// Optional description string.
    pub description: Option<String>,
    /// Optional MV3 `background.service_worker` path.
    pub service_worker: Option<String>,
    /// Declared `permissions` entries.
    pub permissions: Vec<String>,
    /// Declared `host_permissions` entries.
    pub host_permissions: Vec<String>,
}

impl PtkManifestInfo {
    /// Returns `true` if the manifest name or description identifies OWASP PTK / `PentestKit`.
    #[must_use]
    pub fn is_ptk(&self) -> bool {
        let haystack = format!(
            "{} {}",
            self.name.to_ascii_lowercase(),
            self.description
                .as_deref()
                .unwrap_or_default()
                .to_ascii_lowercase()
        );
        haystack.contains("pentestkit")
            || haystack.contains("pentest-kit")
            || haystack.contains("owasp ptk")
            || haystack == "ptk"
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

fn canonicalize_existing(path: &Path, label: &str) -> Result<PathBuf> {
    fs::canonicalize(path).map_err(|source| match source.kind() {
        std::io::ErrorKind::NotFound => OwaspError::InvalidExtension {
            path: path.to_path_buf(),
            reason: format!("{label} does not exist"),
        },
        _ => OwaspError::Io {
            path: path.to_path_buf(),
            source,
        },
    })
}

fn validate_mv3_manifest(dir: &Path) -> Result<PtkManifestInfo> {
    let manifest_path = dir.join("manifest.json");
    let meta = fs::metadata(&manifest_path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            OwaspError::InvalidExtension {
                path: dir.to_path_buf(),
                reason: "manifest.json is missing".to_owned(),
            }
        } else {
            OwaspError::Io {
                path: manifest_path.clone(),
                source: err,
            }
        }
    })?;
    if !meta.is_file() {
        return Err(OwaspError::InvalidExtension {
            path: manifest_path,
            reason: "manifest.json is not a regular file".to_owned(),
        });
    }
    if meta.len() > MAX_MANIFEST_BYTES {
        return Err(OwaspError::InvalidExtension {
            path: manifest_path,
            reason: "manifest.json exceeds 1 MiB limit".to_owned(),
        });
    }
    let bytes = fs::read(&manifest_path).map_err(|source| OwaspError::Io {
        path: manifest_path.clone(),
        source,
    })?;
    // Strip UTF-8 BOM because some Windows JSON editors emit it and serde_json rejects leading BOMs.
    let text = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&bytes);
    let value: Value = serde_json::from_slice(text).map_err(|source| OwaspError::Json {
        context: format!("parsing {}", manifest_path.display()),
        source,
    })?;
    let object = value
        .as_object()
        .ok_or_else(|| OwaspError::InvalidExtension {
            path: manifest_path.clone(),
            reason: "manifest.json must be a JSON object".to_owned(),
        })?;
    let mv = object
        .get("manifest_version")
        .and_then(Value::as_u64)
        .ok_or_else(|| OwaspError::InvalidExtension {
            path: manifest_path.clone(),
            reason: "manifest.json is missing numeric manifest_version".to_owned(),
        })?;
    if mv != REQUIRED_MANIFEST_VERSION {
        return Err(OwaspError::InvalidExtension {
            path: manifest_path,
            reason: format!("manifest_version is {mv}; only Manifest V3 (3) is supported"),
        });
    }
    let name = object
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| OwaspError::InvalidExtension {
            path: manifest_path.clone(),
            reason: "manifest.json is missing a non-empty `name`".to_owned(),
        })?
        .to_owned();
    let version = object
        .get("version")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| OwaspError::InvalidExtension {
            path: manifest_path,
            reason: "manifest.json is missing a non-empty `version`".to_owned(),
        })?
        .to_owned();

    let description = object
        .get("description")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let service_worker = object
        .get("background")
        .and_then(|bg| bg.get("service_worker"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let permissions = string_array(object.get("permissions"));
    let host_permissions = string_array(object.get("host_permissions"));

    Ok(PtkManifestInfo {
        name,
        version,
        manifest_version: mv,
        description,
        service_worker,
        permissions,
        host_permissions,
    })
}

fn validate_packed_archive(path: &Path) -> Result<PackedArchiveFormat> {
    let real = canonicalize_existing(path, "extension archive")?;
    let meta = fs::metadata(&real).map_err(|source| OwaspError::Io {
        path: real.clone(),
        source,
    })?;
    if !meta.is_file() {
        return Err(OwaspError::InvalidExtension {
            path: path.to_path_buf(),
            reason: "expected a .crx or .zip file".to_owned(),
        });
    }
    if meta.len() > MAX_ARCHIVE_BYTES {
        return Err(OwaspError::InvalidExtension {
            path: path.to_path_buf(),
            reason: "archive exceeds 512 MiB limit".to_owned(),
        });
    }
    let header = fs::read(&real).map_err(|source| OwaspError::Io {
        path: real.clone(),
        source,
    })?;
    if header.starts_with(b"Cr24") {
        let Some(version_slice) = header.get(CRX_VERSION_OFFSET..CRX_VERSION_END) else {
            return Err(OwaspError::InvalidExtension {
                path: path.to_path_buf(),
                reason: "truncated CRX header".to_owned(),
            });
        };
        if header.len() < CRX_MIN_HEADER_BYTES {
            return Err(OwaspError::InvalidExtension {
                path: path.to_path_buf(),
                reason: "truncated CRX header".to_owned(),
            });
        }
        let version_bytes: [u8; 4] =
            version_slice
                .try_into()
                .map_err(|_| OwaspError::InvalidExtension {
                    path: path.to_path_buf(),
                    reason: "truncated CRX header".to_owned(),
                })?;
        let version = u32::from_le_bytes(version_bytes);
        return match version {
            CRX_LEGACY_VERSION => Ok(PackedArchiveFormat::Crx2),
            CRX_PROTOBUF_VERSION => Ok(PackedArchiveFormat::Crx3),
            other => Err(OwaspError::InvalidExtension {
                path: path.to_path_buf(),
                reason: format!("unsupported CRX format version {other}"),
            }),
        };
    }
    if header.starts_with(b"PK\x03\x04") || header.starts_with(b"PK\x05\x06") {
        return Ok(PackedArchiveFormat::Zip);
    }
    Err(OwaspError::InvalidExtension {
        path: path.to_path_buf(),
        reason: "file is neither a valid CRX nor a ZIP archive".to_owned(),
    })
}

fn read_dev_local_automation_enabled(dir: &Path) -> Result<Option<bool>> {
    let dev_local = dir.join("dev.local.json");
    let raw = match fs::read_to_string(&dev_local) {
        Ok(raw) => raw,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(OwaspError::Io {
                path: dev_local,
                source: err,
            });
        }
    };
    let val: Value = serde_json::from_str(&raw).map_err(|source| OwaspError::Json {
        context: dev_local.display().to_string(),
        source,
    })?;
    Ok(val.get("automationEnabled").and_then(Value::as_bool))
}
