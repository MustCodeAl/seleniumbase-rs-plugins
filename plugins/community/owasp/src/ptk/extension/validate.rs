//! Filesystem validation for unpacked MV3 manifests, packed CRX/ZIP archives, and `dev.local.json`.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{OwaspError, Result};

use super::super::types::string_array;

const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
const MAX_ARCHIVE_BYTES: u64 = 512 * 1024 * 1024;
const REQUIRED_MANIFEST_VERSION: u64 = 3;
const CRX_MIN_HEADER_BYTES: usize = 12;
const CRX_VERSION_OFFSET: usize = 4;
const CRX_VERSION_END: usize = 8;
const CRX_LEGACY_VERSION: u32 = 2;
const CRX_PROTOBUF_VERSION: u32 = 3;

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

pub(super) fn invalid_ext(path: &Path, reason: impl Into<String>) -> OwaspError {
    OwaspError::InvalidExtension {
        path: path.to_path_buf(),
        reason: reason.into(),
    }
}

pub(super) fn io_err(path: &Path, source: std::io::Error) -> OwaspError {
    OwaspError::Io {
        path: path.to_path_buf(),
        source,
    }
}

pub(super) fn canonicalize_existing(path: &Path, label: &str) -> Result<PathBuf> {
    fs::canonicalize(path).map_err(|source| match source.kind() {
        std::io::ErrorKind::NotFound => invalid_ext(path, format!("{label} does not exist")),
        _ => io_err(path, source),
    })
}

pub(super) fn validate_mv3_manifest(dir: &Path) -> Result<PtkManifestInfo> {
    let manifest_path = dir.join("manifest.json");
    let meta = fs::metadata(&manifest_path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            invalid_ext(dir, "manifest.json is missing")
        } else {
            io_err(&manifest_path, err)
        }
    })?;
    if !meta.is_file() {
        return Err(invalid_ext(
            &manifest_path,
            "manifest.json is not a regular file",
        ));
    }
    if meta.len() > MAX_MANIFEST_BYTES {
        return Err(invalid_ext(
            &manifest_path,
            "manifest.json exceeds 1 MiB limit",
        ));
    }
    let bytes = fs::read(&manifest_path).map_err(|source| io_err(&manifest_path, source))?;
    // Strip UTF-8 BOM because some Windows JSON editors emit it and serde_json rejects leading BOMs.
    let text = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&bytes);
    let value: Value = serde_json::from_slice(text).map_err(|source| OwaspError::Json {
        context: format!("parsing {}", manifest_path.display()),
        source,
    })?;
    let object = value
        .as_object()
        .ok_or_else(|| invalid_ext(&manifest_path, "manifest.json must be a JSON object"))?;
    let mv = object
        .get("manifest_version")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            invalid_ext(
                &manifest_path,
                "manifest.json is missing numeric manifest_version",
            )
        })?;
    if mv != REQUIRED_MANIFEST_VERSION {
        return Err(invalid_ext(
            &manifest_path,
            format!("manifest_version is {mv}; only Manifest V3 (3) is supported"),
        ));
    }
    let name = object
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            invalid_ext(
                &manifest_path,
                "manifest.json is missing a non-empty `name`",
            )
        })?
        .to_owned();
    let version = object
        .get("version")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            invalid_ext(
                &manifest_path,
                "manifest.json is missing a non-empty `version`",
            )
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

    Ok(PtkManifestInfo {
        name,
        version,
        manifest_version: mv,
        description,
        service_worker,
        permissions: string_array(object.get("permissions")),
        host_permissions: string_array(object.get("host_permissions")),
    })
}

pub(super) fn validate_packed_archive(path: &Path) -> Result<PackedArchiveFormat> {
    let real = canonicalize_existing(path, "extension archive")?;
    let meta = fs::metadata(&real).map_err(|source| io_err(&real, source))?;
    if !meta.is_file() {
        return Err(invalid_ext(path, "expected a .crx or .zip file"));
    }
    if meta.len() > MAX_ARCHIVE_BYTES {
        return Err(invalid_ext(path, "archive exceeds 512 MiB limit"));
    }
    let header = fs::read(&real).map_err(|source| io_err(&real, source))?;
    if header.starts_with(b"Cr24") {
        let Some(version_slice) = header.get(CRX_VERSION_OFFSET..CRX_VERSION_END) else {
            return Err(invalid_ext(path, "truncated CRX header"));
        };
        if header.len() < CRX_MIN_HEADER_BYTES {
            return Err(invalid_ext(path, "truncated CRX header"));
        }
        let version_bytes: [u8; 4] = version_slice
            .try_into()
            .map_err(|_| invalid_ext(path, "truncated CRX header"))?;
        return match u32::from_le_bytes(version_bytes) {
            CRX_LEGACY_VERSION => Ok(PackedArchiveFormat::Crx2),
            CRX_PROTOBUF_VERSION => Ok(PackedArchiveFormat::Crx3),
            other => Err(invalid_ext(
                path,
                format!("unsupported CRX format version {other}"),
            )),
        };
    }
    if header.starts_with(b"PK\x03\x04") || header.starts_with(b"PK\x05\x06") {
        return Ok(PackedArchiveFormat::Zip);
    }
    Err(invalid_ext(
        path,
        "file is neither a valid CRX nor a ZIP archive",
    ))
}

pub(super) fn read_dev_local_automation_enabled(dir: &Path) -> Result<Option<bool>> {
    let dev_local = dir.join("dev.local.json");
    let raw = match fs::read_to_string(&dev_local) {
        Ok(raw) => raw,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(io_err(&dev_local, err)),
    };
    let val: Value = serde_json::from_str(&raw).map_err(|source| OwaspError::Json {
        context: dev_local.display().to_string(),
        source,
    })?;
    Ok(val.get("automationEnabled").and_then(Value::as_bool))
}
