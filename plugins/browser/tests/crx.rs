//! Integration tests for Chromium extension loading (`crx` option) inside
//! `BrowserSession`.
#![cfg(feature = "crx")]

use std::io::{Cursor, Write};
use std::sync::Arc;
use std::time::Duration;

use seleniumbase_rs_plugin::{
    BrowserFamily, Capability, Configurable, Engine, ExtensionWorker, HostInfo, LaunchContext,
    LaunchSettings, LoadedExtension, Plugin, PluginSet,
};
use seleniumbase_rs_plugin_browser::{
    BrowserSession, CrxConfig, ManifestPolicy, SessionConfig, TargetBrowser, WorkerWait,
};
use seleniumbase_rs_plugin_testing::{ManualTimer, RecordingBrowser, block_on, block_on_advancing};
use serde_json::json;
use zip::write::SimpleFileOptions;

fn zip_with(entries: &[(&str, &str)]) -> Vec<u8> {
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for (name, body) in entries {
        writer
            .start_file(*name, SimpleFileOptions::default())
            .expect("start zip entry");
        writer
            .write_all(body.as_bytes())
            .expect("write zip entry body");
    }
    writer.finish().expect("finish zip").into_inner()
}

fn crx3(zip: &[u8]) -> Vec<u8> {
    let header = b"\x12\x03fake-signed-header";
    let mut crx = b"Cr24".to_vec();
    crx.extend(3u32.to_le_bytes());
    crx.extend(
        u32::try_from(header.len())
            .expect("test CRX header fits in u32")
            .to_le_bytes(),
    );
    crx.extend(header);
    crx.extend(zip);
    crx
}

fn cdp_ctx() -> LaunchContext {
    LaunchContext {
        engine: Engine::Cdp,
        family: BrowserFamily::Chromium,
        headless: true,
        connecting: false,
    }
}

#[test]
fn loads_crx_zip_and_unpacked_mv3_and_cleans_up_on_close() {
    let source = tempfile::tempdir().expect("temp dir");
    let mv3 = r#"{"manifest_version":3,"name":"demo","version":"1.0"}"#;
    let crx_file = source.path().join("ext.crx");
    std::fs::write(&crx_file, crx3(&zip_with(&[("manifest.json", mv3)]))).expect("write crx");
    let zip_file = source.path().join("ext.zip");
    std::fs::write(&zip_file, zip_with(&[("manifest.json", mv3)])).expect("write zip");
    let unpacked_dir = source.path().join("unpacked");
    std::fs::create_dir(&unpacked_dir).expect("mkdir unpacked");
    std::fs::write(unpacked_dir.join("manifest.json"), mv3).expect("write manifest");

    let cfg = SessionConfig::builder()
        .crx_zip(&crx_file)
        .extension_zip(&zip_file)
        .crx_dir(&unpacked_dir)
        .build()
        .expect("valid browser config with crx");
    let plugin = BrowserSession::new(cfg).expect("build plugin");
    assert!(
        plugin
            .metadata()
            .capabilities
            .covers(&Capability::LaunchExtensions)
    );

    let set = PluginSet::strict().with(plugin).expect("strict set");
    set.check(&cdp_ctx()).expect("check launch context");
    set.check_with(&cdp_ctx(), &HostInfo::cdp())
        .expect("check host info");

    let mut launch = LaunchSettings::default();
    block_on(set.before_launch(&mut launch)).expect("before_launch");
    assert_eq!(launch.extensions.len(), 3);
    let temp_a = launch.extensions[0].clone();
    let temp_b = launch.extensions[1].clone();
    assert!(temp_a.join("manifest.json").is_file());
    assert!(temp_b.join("manifest.json").is_file());

    let close_failures = block_on(set.on_close());
    assert!(close_failures.is_empty(), "{close_failures:?}");
    assert!(!temp_a.exists());
    assert!(!temp_b.exists());
    assert!(unpacked_dir.exists());
}

#[test]
fn configures_via_flat_cli_and_nested_crx_options() {
    let source = tempfile::tempdir().expect("temp dir");
    let mv3 = r#"{"manifest_version":3,"name":"cli-demo","version":"1.0"}"#;
    let zip_file = source.path().join("ext.zip");
    std::fs::write(&zip_file, zip_with(&[("manifest.json", mv3)])).expect("write zip");
    let unpacked_dir = source.path().join("unpacked");
    std::fs::create_dir(&unpacked_dir).expect("mkdir unpacked");
    std::fs::write(unpacked_dir.join("manifest.json"), mv3).expect("write manifest");

    let flat = BrowserSession::configure(&json!({
        "crx_zip": zip_file.to_string_lossy(),
        "crx_dir": unpacked_dir.to_string_lossy(),
        "wait_for_workers": true,
        "worker_timeout_secs": 12,
    }))
    .expect("flat cli options");
    let crx = flat.config().crx.as_ref().expect("crx config present");
    assert_eq!(crx.extension_zip, vec![zip_file.clone()]);
    assert_eq!(crx.extension_dir, vec![unpacked_dir.clone()]);
    assert!(crx.wait_for_workers);
    assert_eq!(crx.worker_timeout_secs, Some(12));

    let nested = BrowserSession::configure(&json!({
        "crx": {
            "extension_zip": [zip_file.to_string_lossy()],
            "extension_dir": [unpacked_dir.to_string_lossy()],
            "require_manifest_v3": false
        }
    }))
    .expect("nested crx table");
    let nested_crx = nested.config().crx.as_ref().expect("crx config present");
    assert!(!nested_crx.require_manifest_v3);
    assert_eq!(nested_crx.extension_zip, vec![zip_file]);
    assert_eq!(nested_crx.extension_dir, vec![unpacked_dir]);

    let described = BrowserSession::describe();
    for option in [
        "crx",
        "crx_zip",
        "extension_zip",
        "crx_dir",
        "extension_dir",
        "wait_for_workers",
        "worker_timeout_secs",
        "require_manifest_v3",
    ] {
        assert!(
            described.options.iter().any(|spec| spec.name == option),
            "missing option `{option}`"
        );
    }
}

#[test]
fn refuses_manifest_v2_by_default_and_allows_any_version_policy() {
    let source = tempfile::tempdir().expect("temp dir");
    let dir = source.path().join("mv2");
    std::fs::create_dir(&dir).expect("mkdir mv2");
    std::fs::write(
        dir.join("manifest.json"),
        r#"{"manifest_version":2,"name":"old","version":"1.0"}"#,
    )
    .expect("write mv2 manifest");

    let strict_cfg = SessionConfig::builder()
        .extension_dir(&dir)
        .build()
        .expect("valid config");
    let strict_plugin = BrowserSession::new(strict_cfg).expect("build plugin");
    let mut launch = LaunchSettings::default();
    let err = block_on(strict_plugin.before_launch(&mut launch)).expect_err("mv2 refused");
    assert!(err.to_string().contains("Manifest V3"), "{err}");

    let relaxed_cfg = SessionConfig::builder()
        .extension_dir(&dir)
        .require_manifest_v3(ManifestPolicy::AnyVersion)
        .build()
        .expect("valid relaxed config");
    let relaxed_plugin = BrowserSession::new(relaxed_cfg).expect("build relaxed plugin");
    let mut relaxed_launch = LaunchSettings::default();
    block_on(relaxed_plugin.before_launch(&mut relaxed_launch)).expect("mv2 allowed");
    assert_eq!(relaxed_launch.extensions.len(), 1);
}

#[test]
fn refuses_old_headless_and_non_chromium_browser_with_extensions() {
    let source = tempfile::tempdir().expect("temp dir");
    let dir = source.path().join("ext");
    std::fs::create_dir(&dir).expect("mkdir ext");
    std::fs::write(
        dir.join("manifest.json"),
        r#"{"manifest_version":3,"name":"demo","version":"1.0"}"#,
    )
    .expect("write manifest");

    let non_chromium = SessionConfig::builder()
        .browser(TargetBrowser::Firefox)
        .extension_dir(&dir)
        .build()
        .expect_err("firefox cannot load crx");
    assert!(non_chromium.is_config(), "{non_chromium:?}");

    let plugin = BrowserSession::with_extensions(
        CrxConfig::builder()
            .dir(&dir)
            .build()
            .expect("valid crx config"),
    )
    .expect("build plugin");
    let mut launch = LaunchSettings::default();
    launch.args.push("--headless=old".to_owned());
    let err = block_on(plugin.before_launch(&mut launch)).expect_err("headless=old refused");
    assert!(err.to_string().contains("headless=old"), "{err}");
}

#[test]
fn per_launch_keeps_unpacked_temp_dirs_isolated_between_pooled_browsers() {
    let source = tempfile::tempdir().expect("temp dir");
    let mv3 = r#"{"manifest_version":3,"name":"pool","version":"1.0"}"#;
    let zip_file = source.path().join("ext.zip");
    std::fs::write(&zip_file, zip_with(&[("manifest.json", mv3)])).expect("write zip");

    let template = BrowserSession::new(
        SessionConfig::builder()
            .extension_zip(&zip_file)
            .build()
            .expect("valid config"),
    )
    .expect("build template");

    let first = template.per_launch().expect("first per-launch instance");
    let second = template.per_launch().expect("second per-launch instance");

    let mut launch_a = LaunchSettings::default();
    let mut launch_b = LaunchSettings::default();
    block_on(first.before_launch(&mut launch_a)).expect("first launch");
    block_on(second.before_launch(&mut launch_b)).expect("second launch");

    let dir_a = launch_a.extensions[0].clone();
    let dir_b = launch_b.extensions[0].clone();
    assert_ne!(dir_a, dir_b);

    block_on(first.on_close()).expect("close first");
    assert!(!dir_a.exists());
    assert!(dir_b.exists());

    block_on(second.on_close()).expect("close second");
    assert!(!dir_b.exists());
}

#[test]
fn wait_for_extension_workers_polls_until_worker_starts() {
    let source = tempfile::tempdir().expect("temp dir");
    let dir = source.path().join("sw-ext");
    std::fs::create_dir(&dir).expect("mkdir sw-ext");
    std::fs::write(
        dir.join("manifest.json"),
        r#"{"manifest_version":3,"name":"sw","version":"1.0","background":{"service_worker":"sw.js"}}"#,
    )
    .expect("write manifest");

    let plugin = BrowserSession::new(
        SessionConfig::builder()
            .extension_dir(&dir)
            .wait_for_extension_workers(WorkerWait::Wait)
            .extension_worker_timeout_secs(5)
            .build()
            .expect("valid config"),
    )
    .expect("build plugin");

    let mut launch = LaunchSettings::default();
    block_on(plugin.before_launch(&mut launch)).expect("before_launch");
    let loaded_path = launch.extensions[0].clone();

    let timer = Arc::new(ManualTimer::new());
    let browser = RecordingBrowser::builder()
        .extensions(vec![LoadedExtension::new("ext-abc", loaded_path)])
        .workers(vec![
            Vec::new(),
            vec![ExtensionWorker::new(
                "ext-abc",
                "chrome-extension://ext-abc/sw.js",
            )],
        ])
        .build();

    let timer_cloned = std::sync::Arc::clone(&timer);
    let timer_handle: std::sync::Arc<dyn seleniumbase_rs_plugin::Timer> = timer_cloned;
    let set = PluginSet::strict()
        .with(plugin)
        .expect("strict set")
        .into_builder()
        .timer(timer_handle)
        .build()
        .expect("plugin set with timer");
    block_on_advancing(&timer, Duration::from_millis(250), set.on_browser(&browser))
        .expect("worker started on second poll");
}
