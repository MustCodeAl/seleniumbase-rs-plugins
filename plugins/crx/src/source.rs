//! Turns the configured paths into folders Chrome can load: archives are
//! unpacked into temporary folders, unpacked folders are used where they are,
//! and every folder must hold a Manifest V3 `manifest.json`.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use seleniumbase_rs_plugin::{PluginError, Result};
use serde_json::Value;
use tempfile::TempDir;

use crate::archive::{CrxError, unpack};
use crate::config::CrxConfig;

/// Archives larger than this are refused before they are read. It is the limit
/// the `crx` plugin puts on the size of what an archive unpacks to.
const MAX_ARCHIVE_BYTES: u64 = 512 * 1024 * 1024;

/// A `manifest.json` larger than this is not a manifest.
const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;

/// An extension this instance loads whose manifest names a service worker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Worker {
    /// The folder Chrome loads, as `prepare` returns it (a real path).
    pub(crate) folder: PathBuf,
    /// The path the user wrote for it, for messages.
    pub(crate) label: PathBuf,
}

/// What a launch needs from the configured paths.
#[derive(Debug, Default)]
pub(crate) struct Prepared {
    /// The folders to load, in order: the archives first, then the folders.
    pub(crate) folders: Vec<PathBuf>,
    /// The temporary folders the archives were unpacked into. Dropping them
    /// deletes the folders.
    pub(crate) temps: Vec<TempDir>,
    /// The extensions among `folders` that have a service worker.
    pub(crate) workers: Vec<Worker>,
}

#[derive(Debug, thiserror::Error)]
enum SourceError {
    #[error("does not exist")]
    NotFound,
    #[error("cannot be read: {0}")]
    Read(#[source] io::Error),
    #[error("is a folder; use extension_dir for an unpacked extension")]
    IsDirectory,
    #[error("is not a regular file")]
    NotRegularFile,
    #[error("is larger than 512 MiB")]
    ArchiveTooLarge,
    #[error("cannot be unpacked: {0}")]
    UnpackIo(#[source] io::Error),
    #[error("is a file; use extension_zip for a .zip or .crx file")]
    IsFile,
    #[error("is neither a CRX nor a ZIP file")]
    NotCrxOrZip,
    #[error(transparent)]
    Crx(#[from] CrxError),
    #[error("manifest.json is missing")]
    ManifestMissing,
    #[error("manifest.json is larger than 1 MiB")]
    ManifestTooLarge,
    #[error("manifest.json cannot be read: {0}")]
    ManifestRead(#[source] io::Error),
    #[error("manifest.json is not valid JSON: {0}")]
    ManifestJson(#[from] serde_json::Error),
    #[error("manifest.json is not a JSON object")]
    ManifestNotObject,
    #[error("manifest.json has no manifest_version; only Manifest V3 extensions are loaded")]
    MissingManifestVersion,
    #[error("manifest_version is {0}; only Manifest V3 extensions are loaded")]
    WrongManifestVersion(Value),
}

fn problem(option: &str, given: &Path, err: SourceError) -> PluginError {
    PluginError::with_source(format!("crx: {option} `{}`", given.display()), err)
}

/// The real path of `given`, which must exist.
fn resolve(option: &str, given: &Path) -> Result<PathBuf> {
    fs::canonicalize(given).map_err(|error| {
        let source_err = match error.kind() {
            io::ErrorKind::NotFound => SourceError::NotFound,
            _ => SourceError::Read(error),
        };
        problem(option, given, source_err)
    })
}

/// Resolves and unpacks everything `config` names, making the temporary
/// folders inside `temp_root`. Nothing is kept when one of them is refused:
/// the folders made so far are deleted.
///
/// # Errors
///
/// Returns a [`PluginError`] naming the option and path when loading fails.
pub(crate) fn prepare(config: &CrxConfig, temp_root: &Path) -> Result<Prepared> {
    let mut prepared = Prepared::default();
    let mut seen = HashSet::new();

    for given in config.archives() {
        let option = if config.files.contains(given) {
            "files"
        } else {
            "extension_zip"
        };
        let real = resolve(option, given)?;
        let metadata = fs::metadata(&real)
            .map_err(|error| problem(option, given, SourceError::Read(error)))?;
        if metadata.is_dir() {
            return Err(problem(option, given, SourceError::IsDirectory));
        }
        if !metadata.is_file() {
            return Err(problem(option, given, SourceError::NotRegularFile));
        }
        if !seen.insert(real.clone()) {
            continue;
        }
        if metadata.len() > MAX_ARCHIVE_BYTES {
            return Err(problem(option, given, SourceError::ArchiveTooLarge));
        }
        let bytes =
            fs::read(&real).map_err(|error| problem(option, given, SourceError::Read(error)))?;
        let temp = tempfile::Builder::new()
            .prefix("sbrs-crx-")
            .tempdir_in(temp_root)
            .map_err(|error| problem(option, given, SourceError::UnpackIo(error)))?;
        unpack_archive(&bytes, temp.path()).map_err(|err| problem(option, given, err))?;
        let has_worker = check_manifest(temp.path(), config.require_manifest_v3)
            .map_err(|err| problem(option, given, err))?;
        let folder = fs::canonicalize(temp.path())
            .map_err(|error| problem(option, given, SourceError::UnpackIo(error)))?;
        if has_worker {
            prepared.workers.push(Worker {
                folder: folder.clone(),
                label: given.clone(),
            });
        }
        prepared.folders.push(folder);
        prepared.temps.push(temp);
    }

    for given in &config.extension_dir {
        let option = "extension_dir";
        let real = resolve(option, given)?;
        let metadata = fs::metadata(&real)
            .map_err(|error| problem(option, given, SourceError::Read(error)))?;
        if !metadata.is_dir() {
            return Err(problem(option, given, SourceError::IsFile));
        }
        if !seen.insert(real.clone()) {
            continue;
        }
        let has_worker = check_manifest(&real, config.require_manifest_v3)
            .map_err(|err| problem(option, given, err))?;
        if has_worker {
            prepared.workers.push(Worker {
                folder: real.clone(),
                label: given.clone(),
            });
        }
        prepared.folders.push(real);
    }

    Ok(prepared)
}

/// Unpacks a CRX (version 2 or 3) or a plain ZIP file into `dest`. The format
/// is read from the first bytes, not from the file name.
fn unpack_archive(bytes: &[u8], dest: &Path) -> std::result::Result<(), SourceError> {
    if bytes.starts_with(b"Cr24") {
        unpack(bytes, dest)?;
        return Ok(());
    }
    if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06") {
        // Wrap plain ZIPs in a minimal CRX3 header so unpacking reuses the CRX path-traversal and size checks.
        const CRX3_HEADER_BYTES: usize = 12;
        const CRX3_VERSION: u32 = 3;
        let mut wrapped = Vec::with_capacity(bytes.len() + CRX3_HEADER_BYTES);
        wrapped.extend_from_slice(b"Cr24");
        wrapped.extend_from_slice(&CRX3_VERSION.to_le_bytes());
        wrapped.extend_from_slice(&0u32.to_le_bytes());
        wrapped.extend_from_slice(bytes);
        unpack(&wrapped, dest)?;
        return Ok(());
    }
    Err(SourceError::NotCrxOrZip)
}

/// Checks that `folder` holds a valid `manifest.json` (and enforces Manifest V3
/// when `require_mv3` is true).
fn check_manifest(folder: &Path, require_mv3: bool) -> std::result::Result<bool, SourceError> {
    let path = folder.join("manifest.json");
    let metadata = match fs::metadata(&path) {
        Ok(metadata) if metadata.is_file() => metadata,
        Ok(_) => return Err(SourceError::ManifestMissing),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(SourceError::ManifestMissing);
        }
        Err(error) => return Err(SourceError::ManifestRead(error)),
    };
    if metadata.len() > MAX_MANIFEST_BYTES {
        return Err(SourceError::ManifestTooLarge);
    }
    let bytes = fs::read(&path).map_err(SourceError::ManifestRead)?;
    let text = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&bytes);
    let manifest: Value = serde_json::from_slice(text)?;
    let Some(object) = manifest.as_object() else {
        return Err(SourceError::ManifestNotObject);
    };
    if !require_mv3 {
        return Ok(names_a_service_worker(object));
    }
    const MANIFEST_V3: u64 = 3;
    match object.get("manifest_version") {
        None => Err(SourceError::MissingManifestVersion),
        Some(version) if version.as_u64() == Some(MANIFEST_V3) => {
            Ok(names_a_service_worker(object))
        }
        Some(version) => Err(SourceError::WrongManifestVersion(version.clone())),
    }
}

/// Whether the manifest has a `background.service_worker`, which Chrome starts
/// as the extension's worker.
fn names_a_service_worker(manifest: &serde_json::Map<String, Value>) -> bool {
    manifest
        .get("background")
        .and_then(|background| background.get("service_worker"))
        .and_then(Value::as_str)
        .is_some_and(|script| !script.trim().is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Write};
    use zip::write::SimpleFileOptions;

    fn zip_with(entries: &[(&str, &str)]) -> Vec<u8> {
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, body) in entries {
            writer
                .start_file(*name, SimpleFileOptions::default())
                .expect("start a zip entry");
            writer.write_all(body.as_bytes()).expect("write an entry");
        }
        writer.finish().expect("finish the zip").into_inner()
    }

    const MANIFEST: &str = r#"{"manifest_version":3,"name":"x","version":"1"}"#;

    fn entries(temp_root: &Path) -> usize {
        fs::read_dir(temp_root).expect("a readable folder").count()
    }

    #[test]
    fn a_refused_extension_leaves_no_unpacked_folder_behind() {
        let fixtures = tempfile::tempdir().expect("temp dir");
        let temp_root = tempfile::tempdir().expect("temp dir");
        let good = fixtures.path().join("good.zip");
        fs::write(&good, zip_with(&[("manifest.json", MANIFEST)])).expect("write");
        let bad = fixtures.path().join("bad.zip");
        fs::write(&bad, b"PK\x03\x04 cut short").expect("write");

        let config = CrxConfig::builder()
            .zip(&good)
            .zip(&bad)
            .build()
            .expect("valid options");
        let error = prepare(&config, temp_root.path()).expect_err("the second archive is bad");
        assert!(error.to_string().contains("bad.zip"), "{error}");
        assert_eq!(
            entries(temp_root.path()),
            0,
            "the first unpacked folder is deleted"
        );
    }

    #[test]
    fn unpacked_folders_live_in_the_given_root_until_dropped() {
        let fixtures = tempfile::tempdir().expect("temp dir");
        let temp_root = tempfile::tempdir().expect("temp dir");
        let zip = fixtures.path().join("ext.zip");
        fs::write(&zip, zip_with(&[("manifest.json", MANIFEST)])).expect("write");

        let prepared = prepare(
            &CrxConfig::builder()
                .zip(&zip)
                .build()
                .expect("valid options"),
            temp_root.path(),
        )
        .expect("a good archive");
        assert_eq!(entries(temp_root.path()), 1);
        assert_eq!(prepared.folders.len(), 1);
        assert!(prepared.folders[0].starts_with(fs::canonicalize(temp_root.path()).expect("root")));
        drop(prepared);
        assert_eq!(entries(temp_root.path()), 0);
    }

    #[test]
    fn an_empty_zip_has_no_manifest() {
        let fixtures = tempfile::tempdir().expect("temp dir");
        let temp_root = tempfile::tempdir().expect("temp dir");
        let zip = fixtures.path().join("empty.zip");
        fs::write(&zip, zip_with(&[])).expect("write");
        let error = prepare(
            &CrxConfig::builder()
                .zip(&zip)
                .build()
                .expect("valid options"),
            temp_root.path(),
        )
        .expect_err("nothing to load");
        assert!(error.to_string().contains("manifest.json"), "{error}");
        assert_eq!(entries(temp_root.path()), 0);
    }
}
