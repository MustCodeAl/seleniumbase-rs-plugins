//! Encrypted atomic container snapshot storage (`<session_dir>/<name>.json`).

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use seleniumbase_rs_plugin::{PluginError, Result};
use serde_json::{Value, json};

use crate::config::{DEFAULT_SESSION_DIR, SessionConfig, check_name};

use super::cookies::{Cookie, CookieError, ParseMode};
use super::types::{
    ContainerIdentity, ContainerSnapshot, MAX_COOKIES, MAX_ORIGINS, MAX_TABS, OriginStorage,
    is_http_url, unix_millis,
};

const LEGACY_FORMAT_VERSION: u64 = 1;
const FORMAT_VERSION: u64 = 2;
const ENCRYPTED_MAGIC: &[u8; 8] = b"SBRSBRW1";
const AES_GCM_NONCE_LEN: usize = 12;
const MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;
#[cfg(unix)]
const PRIVATE_DIR_MODE: u32 = 0o700;
#[cfg(unix)]
const PRIVATE_FILE_MODE: u32 = 0o600;

#[derive(Debug, thiserror::Error)]
enum StoreError {
    #[error("is not valid JSON (line {line}, column {column})")]
    InvalidJson {
        line: usize,
        column: usize,
        #[source]
        source: serde_json::Error,
    },
    #[error("is not a JSON object")]
    NotObject,
    #[error("has no numeric `version`")]
    MissingVersion,
    #[error("has version {0}, and only versions 1 or 2 are supported")]
    UnsupportedVersion(u64),
    #[error("has no `cookies` list")]
    MissingCookies,
    #[error("holds {0} cookies, exceeding the {MAX_COOKIES} limit")]
    TooManyCookies(usize),
    #[error("has an error in cookies[{index}]: {source}")]
    BadCookie {
        index: usize,
        #[source]
        source: CookieError,
    },
    #[error("has an invalid `storage` map: {0}")]
    InvalidStorage(#[source] serde_json::Error),
    #[error("exceeds {MAX_ORIGINS} stored origins")]
    TooManyOrigins,
    #[error("has a non-array `tabs` field")]
    InvalidTabs,
    #[error("has an invalid `identity` object: {0}")]
    InvalidIdentity(#[source] serde_json::Error),
    #[error("the browser holds {0} cookies, exceeding the {MAX_COOKIES} limit; nothing was saved")]
    SaveTooManyCookies(usize),
    #[error("the container snapshot cannot be serialized as JSON: {0}")]
    SerializeJson(#[source] serde_json::Error),
    #[error("the container file would exceed 8 MiB; nothing was saved")]
    FileTooLarge,
}

fn parse_file(bytes: &[u8]) -> std::result::Result<ContainerSnapshot, StoreError> {
    let file: Value = serde_json::from_slice(bytes).map_err(|error| StoreError::InvalidJson {
        line: error.line(),
        column: error.column(),
        source: error,
    })?;
    let Some(object) = file.as_object() else {
        return Err(StoreError::NotObject);
    };
    let version = object
        .get("version")
        .and_then(Value::as_u64)
        .ok_or(StoreError::MissingVersion)?;
    if version != LEGACY_FORMAT_VERSION && version != FORMAT_VERSION {
        return Err(StoreError::UnsupportedVersion(version));
    }
    let Some(list) = object.get("cookies").and_then(Value::as_array) else {
        return Err(StoreError::MissingCookies);
    };
    if list.len() > MAX_COOKIES {
        return Err(StoreError::TooManyCookies(list.len()));
    }
    let cookies = list
        .iter()
        .enumerate()
        .map(|(index, cookie)| {
            Cookie::parse(cookie, ParseMode::Strict)
                .map_err(|source| StoreError::BadCookie { index, source })
        })
        .collect::<std::result::Result<Vec<_>, _>>()?;

    let saved_at_ms = object
        .get("saved_at_ms")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let expires_at_ms = object.get("expires_at_ms").and_then(Value::as_u64);

    let storage = match object.get("storage") {
        None | Some(Value::Null) => BTreeMap::new(),
        Some(val) => {
            let map: BTreeMap<String, OriginStorage> =
                serde_json::from_value(val.clone()).map_err(StoreError::InvalidStorage)?;
            if map.len() > MAX_ORIGINS {
                return Err(StoreError::TooManyOrigins);
            }
            map
        }
    };

    let tabs = match object.get("tabs") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .filter(|url| is_http_url(url))
            .take(MAX_TABS)
            .map(str::to_owned)
            .collect(),
        Some(_) => return Err(StoreError::InvalidTabs),
    };

    let identity = match object.get("identity") {
        None | Some(Value::Null) => ContainerIdentity::default(),
        Some(val) => serde_json::from_value(val.clone()).map_err(StoreError::InvalidIdentity)?,
    };

    Ok(ContainerSnapshot {
        saved_at_ms,
        expires_at_ms,
        cookies,
        storage,
        tabs,
        identity,
    })
}

fn file_bytes(snapshot: &ContainerSnapshot) -> std::result::Result<Vec<u8>, StoreError> {
    if snapshot.cookies.len() > MAX_COOKIES {
        return Err(StoreError::SaveTooManyCookies(snapshot.cookies.len()));
    }
    let file = json!({
        "version": FORMAT_VERSION,
        "saved_at_ms": snapshot.saved_at_ms,
        "expires_at_ms": snapshot.expires_at_ms,
        "cookies": snapshot.cookies.iter().map(Cookie::to_value).collect::<Vec<_>>(),
        "storage": snapshot.storage,
        "tabs": snapshot.tabs,
        "identity": snapshot.identity,
    });
    let bytes = serde_json::to_vec_pretty(&file).map_err(StoreError::SerializeJson)?;
    if u64::try_from(bytes.len()).is_ok_and(|size| size > MAX_FILE_BYTES) {
        return Err(StoreError::FileTooLarge);
    }
    Ok(bytes)
}

#[cfg(unix)]
fn create_private_dir(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(PRIVATE_DIR_MODE)
        .create(dir)
}

#[cfg(not(unix))]
fn create_private_dir(_dir: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "saving a container needs Unix file permissions",
    ))
}

#[cfg(unix)]
fn write_private_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(PRIVATE_FILE_MODE)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

#[cfg(not(unix))]
fn write_private_file(_path: &Path, _bytes: &[u8]) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "saving a container needs Unix file permissions",
    ))
}

/// Persistent container store rooted at `<session_dir>/<name>.json`.
#[derive(Clone)]
pub(crate) struct Store {
    name: String,
    dir: PathBuf,
    file: PathBuf,
    key: Option<[u8; 32]>,
}

impl fmt::Debug for Store {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Store")
            .field("name", &self.name)
            .field("dir", &self.dir)
            .field("file", &self.file)
            .field("encrypted", &self.key.is_some())
            .finish()
    }
}

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

impl Store {
    pub(crate) fn from_config(config: &SessionConfig) -> Result<Option<Self>> {
        let Some(ref name) = config.session else {
            return Ok(None);
        };
        Ok(Some(Self::from_parts(
            name.clone(),
            config.session_dir.clone(),
            config.encryption_key,
        )?))
    }

    pub(crate) fn from_parts(
        name: impl Into<String>,
        session_dir: Option<PathBuf>,
        key: Option<[u8; 32]>,
    ) -> Result<Self> {
        let name = name.into();
        check_name(&name).map_err(|msg| PluginError::config_source("browser", msg))?;
        let raw_dir = session_dir.unwrap_or_else(|| PathBuf::from(DEFAULT_SESSION_DIR));
        let dir = if raw_dir.is_absolute() {
            raw_dir
        } else {
            std::env::current_dir()
                .map_err(|e| PluginError::config_source("browser: current_dir unavailable", e))?
                .join(raw_dir)
        };
        let file = dir.join(format!("{name}.json"));
        Ok(Self {
            name,
            dir,
            file,
            key,
        })
    }

    pub(crate) fn with_encryption_key(mut self, key: [u8; 32]) -> Self {
        self.key = Some(key);
        self
    }

    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    pub(crate) fn dir(&self) -> &Path {
        &self.dir
    }

    pub(crate) fn file(&self) -> &Path {
        &self.file
    }

    pub(crate) fn delete(&self) -> Result<bool> {
        match fs::remove_file(&self.file) {
            Ok(()) => Ok(true),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(PluginError::other(format!(
                "browser: failed to delete profile `{}`: {err}",
                self.name
            ))),
        }
    }

    pub(crate) fn list_in(dir: &Path) -> Result<Vec<String>> {
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut names = Vec::new();
        for entry in fs::read_dir(dir)
            .map_err(|e| PluginError::with_source("browser: cannot list profiles", e))?
        {
            let entry =
                entry.map_err(|e| PluginError::with_source("browser: directory entry error", e))?;
            let path = entry.path();
            if path.extension().and_then(|ext| ext.to_str()) == Some("json")
                && let Some(stem) = path.file_stem().and_then(|stem| stem.to_str())
            {
                names.push(stem.to_owned());
            }
        }
        names.sort();
        Ok(names)
    }

    pub(crate) fn check_writable(&self) -> Result<()> {
        if !self.dir.exists() {
            create_private_dir(&self.dir).map_err(|error| {
                PluginError::with_source(
                    format!(
                        "browser: cannot create session_dir `{}`",
                        self.dir.display()
                    ),
                    error,
                )
            })?;
        }
        Ok(())
    }

    fn read_bytes(&self) -> Result<Option<Vec<u8>>> {
        let mut file = match fs::File::open(&self.file) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(PluginError::other(format!(
                    "browser: cannot read container `{}`: {err}",
                    self.file.display()
                )));
            }
        };
        let mut bytes = Vec::new();
        file.by_ref()
            .take(MAX_FILE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| {
                PluginError::with_source(
                    format!("browser: cannot read container `{}`", self.file.display()),
                    e,
                )
            })?;
        if u64::try_from(bytes.len()).is_ok_and(|size| size > MAX_FILE_BYTES) {
            return Err(PluginError::other(format!(
                "browser: container `{}` exceeds 8 MiB",
                self.file.display()
            )));
        }
        Ok(Some(bytes))
    }

    fn decode_snapshot(
        &self,
        bytes: Vec<u8>,
        ttl_secs: Option<u64>,
    ) -> Result<Option<ContainerSnapshot>> {
        let plain = if bytes.starts_with(ENCRYPTED_MAGIC) {
            let key = self.key.as_ref().ok_or_else(|| {
                PluginError::other(format!(
                    "browser: container `{}` is encrypted; set an encryption key",
                    self.file.display()
                ))
            })?;
            decrypt_bytes(key, &bytes).map_err(|()| {
                PluginError::other(format!(
                    "browser: container `{}` failed decryption",
                    self.file.display()
                ))
            })?
        } else {
            bytes
        };
        let snapshot = parse_file(&plain).map_err(|why| {
            PluginError::with_source(format!("browser: container `{}`", self.file.display()), why)
        })?;
        if snapshot.is_expired(unix_millis(), ttl_secs) {
            return Ok(None);
        }
        Ok(Some(snapshot))
    }

    /// Reads the stored identity if accessible without forcing decryption when no key is attached yet.
    pub(crate) fn peek_identity(&self, ttl_secs: Option<u64>) -> Result<Option<ContainerIdentity>> {
        let Some(bytes) = self.read_bytes()? else {
            return Ok(None);
        };
        if bytes.starts_with(ENCRYPTED_MAGIC) && self.key.is_none() {
            return Ok(None);
        }
        Ok(self
            .decode_snapshot(bytes, ttl_secs)?
            .map(|snap| snap.identity))
    }

    pub(crate) fn load(&self, ttl_secs: Option<u64>) -> Result<Option<ContainerSnapshot>> {
        let Some(bytes) = self.read_bytes()? else {
            return Ok(None);
        };
        self.decode_snapshot(bytes, ttl_secs)
    }

    pub(crate) fn write(&self, snapshot: &ContainerSnapshot) -> Result<()> {
        self.check_writable()?;
        let plain = file_bytes(snapshot).map_err(|why| PluginError::with_source("browser", why))?;
        let bytes = if let Some(ref key) = self.key {
            let sealed = encrypt_bytes(key, &plain)
                .map_err(|()| PluginError::other("browser: container encryption failed"))?;
            if u64::try_from(sealed.len()).is_ok_and(|size| size > MAX_FILE_BYTES) {
                return Err(PluginError::other(
                    "browser: encrypted container file would exceed 8 MiB; nothing was saved",
                ));
            }
            sealed
        } else {
            plain
        };
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let temp = self
            .dir
            .join(format!(".{}.{}.{seq}.tmp", self.name, std::process::id()));
        if let Err(error) = write_private_file(&temp, &bytes) {
            return Err(cleanup_temp_error(&temp, "write", &self.file, error));
        }
        if let Err(error) = fs::rename(&temp, &self.file) {
            return Err(cleanup_temp_error(&temp, "persist", &self.file, error));
        }
        Ok(())
    }
}

fn encrypt_bytes(key_bytes: &[u8; 32], plain: &[u8]) -> std::result::Result<Vec<u8>, ()> {
    let unbound = UnboundKey::new(&AES_256_GCM, key_bytes).map_err(|_| ())?;
    let key = LessSafeKey::new(unbound);
    let rng = SystemRandom::new();
    let mut nonce_bytes = [0_u8; AES_GCM_NONCE_LEN];
    rng.fill(&mut nonce_bytes).map_err(|_| ())?;
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let mut in_out = plain.to_vec();
    key.seal_in_place_append_tag(nonce, Aad::empty(), &mut in_out)
        .map_err(|_| ())?;
    let mut out = Vec::with_capacity(ENCRYPTED_MAGIC.len() + nonce_bytes.len() + in_out.len());
    out.extend_from_slice(ENCRYPTED_MAGIC);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&in_out);
    Ok(out)
}

fn decrypt_bytes(key_bytes: &[u8; 32], raw: &[u8]) -> std::result::Result<Vec<u8>, ()> {
    let min_len = ENCRYPTED_MAGIC.len() + AES_GCM_NONCE_LEN;
    if raw.len() < min_len || !raw.starts_with(ENCRYPTED_MAGIC) {
        return Err(());
    }
    let unbound = UnboundKey::new(&AES_256_GCM, key_bytes).map_err(|_| ())?;
    let key = LessSafeKey::new(unbound);
    let mut nonce_bytes = [0_u8; AES_GCM_NONCE_LEN];
    nonce_bytes.copy_from_slice(&raw[ENCRYPTED_MAGIC.len()..min_len]);
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let mut in_out = raw[min_len..].to_vec();
    let plain = key
        .open_in_place(nonce, Aad::empty(), &mut in_out)
        .map_err(|_| ())?;
    Ok(plain.to_vec())
}

fn cleanup_temp_error(temp: &Path, action: &str, target: &Path, error: io::Error) -> PluginError {
    match fs::remove_file(temp) {
        Ok(()) => PluginError::with_source(
            format!("browser: cannot {action} container `{}`", target.display()),
            error,
        ),
        Err(cleanup) if cleanup.kind() == io::ErrorKind::NotFound => PluginError::with_source(
            format!("browser: cannot {action} container `{}`", target.display()),
            error,
        ),
        Err(cleanup) => PluginError::with_source(
            format!(
                "browser: cannot {action} container `{}` (temp cleanup failed: {cleanup})",
                target.display()
            ),
            error,
        ),
    }
}
