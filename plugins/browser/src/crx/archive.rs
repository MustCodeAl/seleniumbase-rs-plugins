//! Low-level CRX header stripping and ZIP archive extraction.

use std::io::{BufWriter, Cursor, Read, Write};
use std::path::Path;

/// Unpacked archives above this size are refused, as a guard against zip bombs.
pub(crate) const MAX_UNPACKED: u64 = 512 * 1024 * 1024;
const CRX_MAGIC: &[u8] = b"Cr24";
const CRX_WORD_BYTES: usize = 4;
const CRX_VERSION_OFFSET: usize = 4;
const CRX_HEADER_LEN_OFFSET: usize = 8;
const CRX_LEGACY_SIG_LEN_OFFSET: usize = 12;
const CRX_PROTOBUF_VERSION: usize = 3;
const CRX_PROTOBUF_FIXED_HEADER_BYTES: usize = 12;
const CRX_LEGACY_VERSION: usize = 2;
const CRX_LEGACY_FIXED_HEADER_BYTES: usize = 16;

/// Why a file could not be unpacked.
#[derive(Debug)]
#[non_exhaustive]
pub enum CrxError {
    /// The file does not start like a CRX file, or its header is cut short.
    NotCrx(String),
    /// The archive inside could not be read or written out.
    Archive(String),
}

impl std::fmt::Display for CrxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotCrx(why) => write!(f, "not a CRX file: {why}"),
            Self::Archive(why) => write!(f, "cannot unpack the extension: {why}"),
        }
    }
}

impl std::error::Error for CrxError {}

/// The zip archive inside a CRX file (CRX3 or CRX2), without its header.
///
/// # Errors
///
/// [`CrxError::NotCrx`] when the bytes are not a CRX file.
pub fn archive(crx: &[u8]) -> std::result::Result<&[u8], CrxError> {
    let word = |at: usize| -> std::result::Result<usize, CrxError> {
        crx.get(at..at + CRX_WORD_BYTES)
            .and_then(|bytes| bytes.try_into().ok())
            .and_then(|word: [u8; 4]| usize::try_from(u32::from_le_bytes(word)).ok())
            .ok_or_else(|| CrxError::NotCrx("the header is cut short".into()))
    };
    if crx.get(..CRX_MAGIC.len()) != Some(CRX_MAGIC) {
        return Err(CrxError::NotCrx("it does not start with `Cr24`".into()));
    }
    let start = match word(CRX_VERSION_OFFSET)? {
        CRX_PROTOBUF_VERSION => {
            CRX_PROTOBUF_FIXED_HEADER_BYTES.checked_add(word(CRX_HEADER_LEN_OFFSET)?)
        }
        CRX_LEGACY_VERSION => CRX_LEGACY_FIXED_HEADER_BYTES
            .checked_add(word(CRX_HEADER_LEN_OFFSET)?)
            .and_then(|offset| offset.checked_add(word(CRX_LEGACY_SIG_LEN_OFFSET).ok()?)),
        version => return Err(CrxError::NotCrx(format!("unknown version {version}"))),
    }
    .ok_or_else(|| CrxError::NotCrx("the header lengths overflow".into()))?;
    crx.get(start..)
        .ok_or_else(|| CrxError::NotCrx("the header is longer than the file".into()))
}

/// Unpacks a CRX file into `dest`, refusing entries that would land outside it.
///
/// # Errors
///
/// [`CrxError`] when the file is not a CRX file or its archive cannot be unpacked.
pub fn unpack(crx: &[u8], dest: &Path) -> std::result::Result<(), CrxError> {
    unpack_zip(archive(crx)?, dest)
}

/// Unpacks raw ZIP bytes into `dest`, enforcing path-traversal and cumulative size limits.
pub(crate) fn unpack_zip(zip_bytes: &[u8], dest: &Path) -> std::result::Result<(), CrxError> {
    let archive_error = |error: &dyn std::fmt::Display| CrxError::Archive(error.to_string());
    let mut zip =
        zip::ZipArchive::new(Cursor::new(zip_bytes)).map_err(|error| archive_error(&error))?;
    let mut written = 0u64;
    for index in 0..zip.len() {
        let mut entry = zip.by_index(index).map_err(|error| archive_error(&error))?;
        let Some(relative) = entry.enclosed_name() else {
            return Err(CrxError::Archive(format!(
                "the entry `{}` leaves its folder",
                entry.name().unwrap_or_default()
            )));
        };
        let target = dest.join(relative);
        if entry.is_dir() {
            std::fs::create_dir_all(&target).map_err(|error| archive_error(&error))?;
            continue;
        }
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).map_err(|error| archive_error(&error))?;
        }
        let remaining = MAX_UNPACKED - written;
        let copied = {
            let file = std::fs::File::create(&target).map_err(|error| archive_error(&error))?;
            let mut writer = BufWriter::new(file);
            let mut limited = (&mut entry).take(remaining + 1);
            let copied =
                std::io::copy(&mut limited, &mut writer).map_err(|error| archive_error(&error))?;
            writer.flush().map_err(|error| archive_error(&error))?;
            copied
        };
        written += copied;
        if written > MAX_UNPACKED {
            if let Err(error) = std::fs::remove_file(&target)
                && error.kind() != std::io::ErrorKind::NotFound
            {
                return Err(CrxError::Archive(format!(
                    "it unpacks to more than 512 MB (cleanup failed: {error})"
                )));
            }
            return Err(CrxError::Archive("it unpacks to more than 512 MB".into()));
        }
    }
    if !dest.join("manifest.json").is_file() {
        return Err(CrxError::Archive("it has no manifest.json".into()));
    }
    Ok(())
}
