//! Chromium browser extension loading (`.crx`, `.zip`, and unpacked Manifest V3
//! folders) with optional service-worker readiness waits.
//!
//! Packed archives are unpacked into per-launch temporary directories (prefix
//! `sbrs-crx-`, deleted when the browser closes) with zip-bomb (512 MiB) and
//! path-traversal guards. Unpacked directories are loaded in place and never
//! modified.
//!
//! The cryptographic signature in a `.crx` header is **not** verified: load
//! only extensions you trust.
//!
//! ```no_run
//! use seleniumbase_rs_plugin::PluginSet;
//! use seleniumbase_rs_plugin_browser::{BrowserSession, SessionConfig, WorkerWait};
//!
//! let config = SessionConfig::builder()
//!     .session("checkout-ext")
//!     .extension_zip("extensions/dark-reader.crx")
//!     .extension_dir("my-unpacked-extension")
//!     .wait_for_extension_workers(WorkerWait::Wait)
//!     .build()?;
//! let plugins = PluginSet::strict().with(BrowserSession::new(config)?)?;
//! assert_eq!(plugins.names(), ["browser"]);
//! # Ok::<(), seleniumbase_rs_plugin::PluginError>(())
//! ```

mod archive;
pub(crate) mod config;
mod source;
mod workers;

use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use seleniumbase_rs_plugin::{BrowserHandle, Budgets, LaunchSettings, PluginError, Result};
use tempfile::TempDir;

pub use archive::{CrxError, archive, unpack};
pub use config::{
    CrxConfig, CrxConfigBuilder, IntoManifestPolicy, IntoWorkerWait, ManifestPolicy, WorkerWait,
};

pub(crate) fn wait_budgets(seconds: u64) -> Budgets {
    let mut budgets = Budgets::default();
    budgets.other = Some(Duration::from_secs(seconds) + workers::HOOK_HEADROOM);
    budgets
}

fn asks_for_old_headless(args: &[String]) -> bool {
    args.iter()
        .any(|arg| arg.trim_start_matches('-') == "headless=old")
}

/// Per-launch runtime state for unpacked extension temp directories and
/// service-worker descriptors tracked by [`BrowserSession`](crate::BrowserSession).
#[derive(Debug, Default)]
pub(crate) struct CrxState {
    unpacked: Mutex<Vec<TempDir>>,
    workers: Mutex<Vec<source::Worker>>,
}

impl CrxState {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    fn unpacked(&self) -> MutexGuard<'_, Vec<TempDir>> {
        seleniumbase_rs_plugin::lock_unpoisoned(&self.unpacked)
    }

    fn workers(&self) -> MutexGuard<'_, Vec<source::Worker>> {
        seleniumbase_rs_plugin::lock_unpoisoned(&self.workers)
    }

    /// Resolves and unpacks configured extensions into `launch.extensions`.
    pub(crate) async fn prepare_before_launch(
        &self,
        config: &CrxConfig,
        launch: &mut LaunchSettings,
    ) -> Result<()> {
        if config.is_empty() {
            return Ok(());
        }
        if asks_for_old_headless(&launch.args) {
            return Err(PluginError::other(
                "browser: crx: extensions do not load under `--headless=old`; use `--headless=new` or headed mode",
            ));
        }
        let owned = config.clone();
        let prepared =
            tokio::task::spawn_blocking(move || source::prepare(&owned, &std::env::temp_dir()))
                .await
                .map_err(|error| {
                    PluginError::with_source("browser: crx: prepare task failed", error)
                })??;
        for folder in prepared.folders {
            if !launch.extensions.contains(&folder) {
                launch.extensions.push(folder);
            }
        }
        self.unpacked().extend(prepared.temps);
        *self.workers() = prepared.workers;
        Ok(())
    }

    /// Waits for extension service workers during `on_browser` when requested.
    pub(crate) async fn wait_on_browser(
        &self,
        config: &CrxConfig,
        browser: &dyn BrowserHandle,
    ) -> Result<()> {
        if !config.wait_for_workers {
            return Ok(());
        }
        let wanted = self.workers().clone();
        workers::wait(browser, &wanted, config.worker_timeout_secs_or_default()).await
    }

    /// Drops unpacked temporary extension folders and clears tracked workers.
    pub(crate) fn clear(&self) {
        self.unpacked().clear();
        self.workers().clear();
    }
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
                .expect("start archive entry");
            writer
                .write_all(body.as_bytes())
                .expect("write bytes to stream");
        }
        writer.finish().expect("finish writer").into_inner()
    }

    fn crx3(zip: &[u8]) -> Vec<u8> {
        let header = b"\x12\x03fake-signed-header";
        let mut crx = b"Cr24".to_vec();
        crx.extend(3u32.to_le_bytes());
        let header_len = u32::try_from(header.len()).expect("test header fits in u32");
        crx.extend(header_len.to_le_bytes());
        crx.extend(header);
        crx.extend(zip);
        crx
    }

    fn crx2(zip: &[u8]) -> Vec<u8> {
        let mut crx = b"Cr24".to_vec();
        crx.extend(2u32.to_le_bytes());
        crx.extend(3u32.to_le_bytes());
        crx.extend(2u32.to_le_bytes());
        crx.extend(b"keysg");
        crx.extend(zip);
        crx
    }

    #[test]
    fn crx3_and_crx2_files_unpack_to_their_manifest() {
        let zip = zip_with(&[("manifest.json", r#"{"name":"x"}"#), ("js/a.js", "1")]);
        for crx in [crx3(&zip), crx2(&zip)] {
            let dir = tempfile::tempdir().expect("create temp directory");
            unpack(&crx, dir.path()).expect("unpack archive");
            assert!(dir.path().join("manifest.json").is_file());
            assert!(dir.path().join("js/a.js").is_file());
        }
    }

    #[test]
    fn files_that_are_not_crx_or_reach_outside_are_refused() {
        let dir = tempfile::tempdir().expect("create temp directory");
        assert!(matches!(
            unpack(b"PK\x03\x04", dir.path()),
            Err(CrxError::NotCrx(_))
        ));
        assert!(matches!(
            unpack(b"Cr24\x03\0\0\0\xff\xff\xff\x7f", dir.path()),
            Err(CrxError::NotCrx(_))
        ));
        let escape = crx3(&zip_with(&[("manifest.json", "{}"), ("../evil.txt", "x")]));
        assert!(matches!(
            unpack(&escape, dir.path()),
            Err(CrxError::Archive(_))
        ));
        let no_manifest = crx3(&zip_with(&[("a.js", "1")]));
        assert!(matches!(
            unpack(
                &no_manifest,
                tempfile::tempdir().expect("create temp directory").path()
            ),
            Err(CrxError::Archive(_))
        ));
    }
}
