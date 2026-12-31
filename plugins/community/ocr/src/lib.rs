//! OCR text extraction plugin for `seleniumbase-rs`.
//!
//! Migrated from core `src/ocr.rs` for v0.10 so OCR configuration, model cache
//! verification, and `Task` orchestration live in `seleniumbase-rs-plugins`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![warn(missing_debug_implementations)]

mod runner;

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use seleniumbase_rs_plugin::{
    Capability, Category, Configurable, Metadata, PathScope, Plugin, PluginError, Requirements,
    Result as PluginResult, Task, TaskContext, async_trait, config::options,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;

pub use runner::{
    OcrExtraction, OcrLine, TESSERACT_BIN_ENV, resolve_tesseract_bin, run_tesseract,
    verify_models_dir,
};

/// Canonical plugin identifier.
pub const NAME: &str = "ocr";

/// Pinned model filenames and SHA-256 digests used by the OCR pipeline.
pub const OCR_MODELS: [(&str, &str); 2] = [
    (
        "text-detection.rten",
        "f15cfb56bd02c4bf478a20343986504a1f01e1665c2b3a0ad66340f054b1b5ca",
    ),
    (
        "text-recognition.rten",
        "e484866d4cce403175bd8d00b128feb08ab42e208de30e42cd9889d8f1735a6e",
    ),
];

/// Errors produced by [`OcrPlugin`] and model/image validation.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum OcrError {
    /// Model directory or configuration is invalid.
    #[error("invalid OCR configuration: {0}")]
    InvalidConfig(String),
    /// Reading an image or model file failed.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Image bytes are not a valid PNG.
    #[error("invalid PNG image: {0}")]
    InvalidImage(String),
    /// Pinned OCR model file digest did not match `OCR_MODELS`.
    #[error("OCR model `{model}` SHA-256 mismatch: expected {expected}, got {actual}")]
    ModelDigestMismatch {
        /// Model filename that failed verification.
        model: String,
        /// Expected lowercase hexadecimal SHA-256 digest.
        expected: String,
        /// Actual lowercase hexadecimal SHA-256 digest computed from disk.
        actual: String,
    },
    /// External `tesseract` binary could not be found on `PATH` or at the configured path.
    #[error(
        "tesseract executable `{}` was not found or could not be launched: {source}",
        executable.display()
    )]
    TesseractNotFound {
        /// Executable path attempted.
        executable: PathBuf,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },
    /// External `tesseract` invocation returned a non-zero exit status.
    #[error(
        "tesseract `{}` exited with status {code:?}: {stderr}",
        executable.display()
    )]
    TesseractFailed {
        /// Executable path invoked.
        executable: PathBuf,
        /// Exit code reported by the child process, if any.
        code: Option<i32>,
        /// Captured stderr output.
        stderr: String,
    },
}

/// Result alias for `seleniumbase-rs-plugin-ocr`.
pub type Result<T> = std::result::Result<T, OcrError>;

/// Configuration for [`OcrPlugin`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct OcrConfig {
    /// Optional explicit directory containing `text-detection.rten` and `text-recognition.rten`.
    pub models_dir: Option<PathBuf>,
    /// Optional PNG file path to inspect when running as a [`Task`].
    pub image_path: Option<PathBuf>,
    /// Optional path to the `tesseract` CLI binary (defaults to `SB_TESSERACT_BIN` or `"tesseract"`).
    pub tesseract_bin: Option<PathBuf>,
    /// Optional Tesseract language code (for example `"eng"`).
    pub language: Option<String>,
}

/// Validates that `bytes` begins with a PNG signature.
///
/// # Errors
///
/// Returns [`OcrError::InvalidImage`] if `bytes` is not a PNG header.
pub fn validate_png_header(bytes: &[u8]) -> Result<()> {
    const PNG_MAGIC: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    if !bytes.starts_with(PNG_MAGIC) {
        return Err(OcrError::InvalidImage(
            "expected 8-byte PNG signature".to_owned(),
        ));
    }
    Ok(())
}

/// Computes lowercase hexadecimal SHA-256 digest of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, bytes);
    let mut hex = String::with_capacity(digest.as_ref().len() * 2);
    for byte in digest.as_ref() {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

/// Resolves the OCR model cache directory from `SB_OCR_MODELS` or the user cache dir.
///
/// # Errors
///
/// Returns [`OcrError::InvalidConfig`] if no cache directory is available.
pub fn resolve_models_dir(explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(dir) = explicit {
        return Ok(dir.to_path_buf());
    }
    if let Some(env_dir) = std::env::var_os("SB_OCR_MODELS") {
        return Ok(PathBuf::from(env_dir));
    }
    dirs::cache_dir()
        .map(|d| d.join("seleniumbase-rs").join("ocr"))
        .ok_or_else(|| {
            OcrError::InvalidConfig(
                "no cache folder for OCR models; set `models_dir` or `SB_OCR_MODELS`".to_owned(),
            )
        })
}

/// OCR plugin and [`Task`] for screenshot/image text extraction workflows.
#[derive(Debug, Clone, Default)]
pub struct OcrPlugin {
    config: OcrConfig,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct OcrTaskInput {
    models_dir: Option<PathBuf>,
    image_path: Option<PathBuf>,
    tesseract_bin: Option<PathBuf>,
    language: Option<String>,
}

impl OcrPlugin {
    /// Creates an [`OcrPlugin`] from `config`.
    #[must_use]
    pub fn new(config: OcrConfig) -> Self {
        Self { config }
    }

    /// Configured defaults.
    #[must_use]
    pub const fn config(&self) -> &OcrConfig {
        &self.config
    }
}

impl Configurable for OcrPlugin {
    const NAME: &'static str = NAME;

    fn describe() -> Metadata {
        Metadata::new(Category::Core)
            .version(env!("CARGO_PKG_VERSION"))
            .summary("OCR text extraction and model cache verification for screenshots and images")
            .capabilities([
                Capability::Task,
                Capability::HostFsRead(PathScope::RunOutput),
            ])
            .optional(Capability::HostProcess)
    }

    fn configure(value: &Value) -> PluginResult<Self> {
        let config: OcrConfig = options(NAME, value)?;
        Ok(Self::new(config))
    }
}

#[async_trait]
impl Plugin for OcrPlugin {
    fn name(&self) -> &str {
        NAME
    }

    fn requirements(&self) -> Requirements {
        Requirements::empty()
    }

    fn metadata(&self) -> Metadata {
        Self::describe()
    }

    fn task(&self) -> Option<&dyn Task> {
        Some(self)
    }
}

#[async_trait]
impl Task for OcrPlugin {
    async fn run(&self, cx: &TaskContext<'_>) -> PluginResult<Value> {
        let input: OcrTaskInput = if cx.input().is_null() {
            OcrTaskInput::default()
        } else {
            options(NAME, cx.input())?
        };
        let models_dir = resolve_models_dir(
            input
                .models_dir
                .as_deref()
                .or(self.config.models_dir.as_deref()),
        )
        .map_err(|err| PluginError::config_source(NAME, err))?;

        let image_path = input.image_path.or_else(|| self.config.image_path.clone());
        let tesseract_bin = resolve_tesseract_bin(
            input
                .tesseract_bin
                .as_deref()
                .or(self.config.tesseract_bin.as_deref()),
        );
        let language = input.language.or_else(|| self.config.language.clone());
        let models_dir_probe = models_dir.clone();

        let (models_present, extraction) = tokio::task::spawn_blocking(move || {
            let models_present = verify_models_dir(&models_dir_probe).map_err(|err| match err {
                OcrError::InvalidConfig(_) => PluginError::config_source(NAME, err),
                other => PluginError::with_source(NAME, other),
            })?;
            let extraction =
                if let Some(path) = image_path {
                    let result = run_tesseract(&path, &tesseract_bin, language.as_deref())
                        .map_err(|err| match err {
                            OcrError::InvalidImage(_) | OcrError::InvalidConfig(_) => {
                                PluginError::config_source(NAME, err)
                            }
                            other => PluginError::with_source(NAME, other),
                        })?;
                    Some(result)
                } else {
                    None
                };
            Ok::<_, PluginError>((models_present, extraction))
        })
        .await
        .map_err(|err| PluginError::with_source(NAME, err))??;

        let summary = json!({
            "models_dir": models_dir.display().to_string(),
            "models_present": models_present,
            "models_verified": models_present,
            "png_validated": extraction.is_some(),
            "text": extraction.as_ref().map(|e| e.text.as_str()),
            "confidence": extraction.as_ref().and_then(|e| e.confidence),
            "lines": extraction.as_ref().map_or(&[][..], |e| e.lines.as_slice()),
        });
        cx.sink().record(&summary)?;
        Ok(summary)
    }
}

#[cfg(test)]
mod unit_tests {
    use std::error::Error as _;
    use std::io::Write as _;
    use std::sync::Arc;

    use seleniumbase_rs_plugin::{Clock, NoPrompt, PluginSet, TaskContext};
    use seleniumbase_rs_plugin_testing::{ManualTimer, RecordingBrowser, VecSink, block_on};

    use super::*;

    #[test]
    fn validates_png_sha256_models_dir_and_plugin_metadata() {
        assert!(validate_png_header(b"\x89PNG\r\n\x1a\nrest").is_ok());
        assert!(validate_png_header(b"short").is_err());
        assert!(validate_png_header(b"NOT_A_PNG_FILE").is_err());
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );

        let explicit = PathBuf::from("/tmp/custom-ocr-models");
        assert_eq!(
            resolve_models_dir(Some(&explicit)).expect("resolve models dir should succeed"),
            explicit
        );
        let default_dir = resolve_models_dir(None).expect("resolve models dir should succeed");
        assert!(!default_dir.as_os_str().is_empty());

        let plugin =
            OcrPlugin::configure(&json!({ "models_dir": "/tmp/ocr" })).expect("configure plugin");
        assert_eq!(plugin.name(), NAME);
        assert_eq!(plugin.config().models_dir, Some(PathBuf::from("/tmp/ocr")));
        assert_eq!(plugin.requirements(), Requirements::empty());
        assert_eq!(plugin.metadata().category, Some(Category::Core));
        assert!(plugin.task().is_some());
    }

    #[test]
    fn rejects_model_digest_mismatch() {
        let dir = tempfile::tempdir().expect("create temp directory");
        std::fs::write(dir.path().join(OCR_MODELS[0].0), b"corrupt-model-bytes")
            .expect("write test file");

        let err = verify_models_dir(dir.path()).expect_err("verify models dir should fail");
        assert!(
            matches!(err, OcrError::ModelDigestMismatch { .. }),
            "{err:?}"
        );

        let plugin =
            OcrPlugin::configure(&json!({ "models_dir": dir.path() })).expect("configure plugin");
        let set = PluginSet::strict()
            .with(plugin)
            .expect("register plugin in PluginSet");
        let task = set.task(NAME).expect("run plugin task");

        let sink = VecSink::new();
        let browser = RecordingBrowser::new();
        let prompt = NoPrompt;
        let clock = Clock::new(Arc::new(ManualTimer::new()));
        let input = Value::Null;
        let cx = TaskContext::new(&browser, &input, &sink, &set, &clock, &prompt);
        let err = block_on(task.run(&cx)).expect_err("run should fail");
        let source = err.source().expect("preserved OcrError source");
        assert!(source.to_string().contains("SHA-256 mismatch"), "{source}");
    }

    #[test]
    fn rejects_non_png_image_and_missing_tesseract() {
        let dir = tempfile::tempdir().expect("create temp directory");
        let bad_img = dir.path().join("bad.png");
        std::fs::write(&bad_img, b"NOT_A_PNG").expect("write test file");

        let err = run_tesseract(&bad_img, Path::new("/nonexistent/tesseract"), None)
            .expect_err("run tesseract should fail");
        assert!(matches!(err, OcrError::InvalidImage(_)), "{err:?}");

        let good_img = dir.path().join("good.png");
        std::fs::write(&good_img, b"\x89PNG\r\n\x1a\nfake-png-body").expect("write test file");
        let err = run_tesseract(
            &good_img,
            Path::new("/nonexistent/tesseract-bin-missing"),
            None,
        )
        .expect_err("run tesseract should fail");
        assert!(matches!(err, OcrError::TesseractNotFound { .. }), "{err:?}");
    }

    #[cfg(unix)]
    #[test]
    fn extracts_text_lines_and_confidence_from_fake_tesseract_cli() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().expect("create temp directory");
        let img = dir.path().join("capture.png");
        std::fs::write(&img, b"\x89PNG\r\n\x1a\npayload").expect("write test file");

        let script = dir.path().join("fake-tesseract.sh");
        {
            let mut file = std::fs::File::create(&script).expect("create file or resource");
            writeln!(
                file,
                "#!/bin/sh\nprintf 'level\\tpage_num\\tblock_num\\tpar_num\\tline_num\\tword_num\\tleft\\ttop\\twidth\\theight\\tconf\\ttext\\n'\nprintf '5\\t1\\t1\\t1\\t1\\t1\\t0\\t0\\t10\\t10\\t95.5\\tHello\\n'\nprintf '5\\t1\\t1\\t1\\t1\\t2\\t12\\t0\\t10\\t10\\t90.5\\tWorld\\n'\nprintf '5\\t1\\t1\\t1\\t2\\t1\\t0\\t12\\t10\\t10\\t88.0\\tRust\\n'"
            )
            .expect("write formatted output");
            file.sync_all().expect("sync file to disk");
        }
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
            .expect("set file permissions");
        // Warm newly created executable on macOS to avoid first-run Gatekeeper/spawn stalls.
        let _ = std::process::Command::new(&script).output();

        let plugin = OcrPlugin::configure(&json!({
            "models_dir": dir.path(),
            "tesseract_bin": script,
        }))
        .expect("configure plugin");
        let set = PluginSet::strict()
            .with(plugin)
            .expect("register plugin in PluginSet");
        let task = set.task(NAME).expect("run plugin task");

        let sink = VecSink::new();
        let browser = RecordingBrowser::new();
        let prompt = NoPrompt;
        let clock = Clock::new(Arc::new(ManualTimer::new()));
        let input = json!({
            "image_path": img,
            "language": "eng",
        });
        let cx = TaskContext::new(&browser, &input, &sink, &set, &clock, &prompt);

        let out = block_on(task.run(&cx)).expect("run operation");
        assert_eq!(out["png_validated"], true);
        assert_eq!(out["models_present"], false);
        assert_eq!(out["text"], "Hello World\nRust");
        assert_eq!(
            out["lines"]
                .as_array()
                .expect("JSON value should be an array")
                .len(),
            2
        );
        assert_eq!(out["lines"][0]["text"], "Hello World");
        assert_eq!(out["lines"][1]["text"], "Rust");
        let conf = out["confidence"]
            .as_f64()
            .expect("JSON value should be f64");
        assert!((conf - 91.333_333_333_333_33).abs() < 1e-6, "{conf}");
        assert_eq!(sink.lines().len(), 1);
    }
}
