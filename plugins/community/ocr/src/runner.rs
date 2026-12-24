//! Model digest verification and external `tesseract` CLI execution.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::{OCR_MODELS, OcrError, Result, sha256_hex, validate_png_header};

/// Environment variable overriding the `tesseract` executable path.
pub const TESSERACT_BIN_ENV: &str = "SB_TESSERACT_BIN";

/// One recognized line of text returned by OCR extraction.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct OcrLine {
    /// Recognized text for this line.
    pub text: String,
    /// Mean word confidence (`0.0..=100.0`) when reported by Tesseract TSV.
    pub confidence: Option<f64>,
}

/// Extracted text, confidence, and line breakdown produced by [`run_tesseract`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct OcrExtraction {
    /// Full extracted text joined by newlines.
    pub text: String,
    /// Mean confidence (`0.0..=100.0`) across recognized words, if available.
    pub confidence: Option<f64>,
    /// Line-by-line recognized text and confidence.
    pub lines: Vec<OcrLine>,
}

/// Resolves the `tesseract` executable path from explicit config, `SB_TESSERACT_BIN`, or `"tesseract"`.
#[must_use]
pub fn resolve_tesseract_bin(explicit: Option<&Path>) -> PathBuf {
    if let Some(path) = explicit {
        return path.to_path_buf();
    }
    if let Some(env_bin) = std::env::var_os(TESSERACT_BIN_ENV).filter(|v| !v.is_empty()) {
        return PathBuf::from(env_bin);
    }
    PathBuf::from("tesseract")
}

/// Verifies the SHA-256 digests of any [`OCR_MODELS`] files present in `dir`.
///
/// Returns `Ok(true)` if all pinned models exist and match their SHA-256 digests,
/// or `Ok(false)` if not all models are present on disk (with any present files
/// verified).
///
/// # Errors
///
/// Returns [`OcrError::ModelDigestMismatch`] if a present model file does not
/// match its pinned SHA-256 digest, or [`OcrError::Io`] if reading fails.
pub fn verify_models_dir(dir: &Path) -> Result<bool> {
    let mut verified_count = 0_usize;
    for &(name, expected_sha256) in &OCR_MODELS {
        let path = dir.join(name);
        match fs::metadata(&path) {
            Ok(meta) if meta.is_file() => {
                let bytes = fs::read(&path)?;
                let actual = sha256_hex(&bytes);
                if !actual.eq_ignore_ascii_case(expected_sha256) {
                    return Err(OcrError::ModelDigestMismatch {
                        model: name.to_owned(),
                        expected: expected_sha256.to_owned(),
                        actual,
                    });
                }
                verified_count = verified_count.saturating_add(1);
            }
            Ok(_) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(OcrError::Io(err)),
        }
    }
    Ok(verified_count == OCR_MODELS.len())
}

/// Validates `image_path` as a PNG and runs `tesseract` to extract text, lines, and confidence.
///
/// # Errors
///
/// Returns [`OcrError::InvalidImage`] if the file does not start with a PNG header,
/// [`OcrError::TesseractNotFound`] if the executable cannot be found,
/// [`OcrError::TesseractFailed`] on non-zero exit, or [`OcrError::Io`] on I/O failure.
pub fn run_tesseract(
    image_path: &Path,
    executable: &Path,
    language: Option<&str>,
) -> Result<OcrExtraction> {
    let bytes = fs::read(image_path)?;
    validate_png_header(&bytes)?;

    let mut cmd = Command::new(executable);
    cmd.arg(image_path).arg("stdout");
    if let Some(lang) = language.filter(|l| !l.trim().is_empty()) {
        cmd.args(["-l", lang.trim()]);
    }
    cmd.arg("tsv");

    let output = cmd.output().map_err(|source| {
        if source.kind() == ErrorKind::NotFound {
            OcrError::TesseractNotFound {
                executable: executable.to_path_buf(),
                source,
            }
        } else {
            OcrError::Io(source)
        }
    })?;

    if !output.status.success() {
        return Err(OcrError::TesseractFailed {
            executable: executable.to_path_buf(),
            code: output.status.code(),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        });
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    Ok(parse_tesseract_output(stdout.as_ref()))
}

pub(crate) fn parse_tesseract_output(stdout: &str) -> OcrExtraction {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return OcrExtraction {
            text: String::new(),
            confidence: None,
            lines: Vec::new(),
        };
    }

    let mut raw_lines = stdout.lines();
    let Some(header) = raw_lines.next() else {
        return OcrExtraction {
            text: String::new(),
            confidence: None,
            lines: Vec::new(),
        };
    };

    if header.trim_start().starts_with("level\t") {
        return parse_tsv_rows(raw_lines);
    }

    let lines: Vec<OcrLine> = trimmed
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|line| OcrLine {
            text: line.to_owned(),
            confidence: None,
        })
        .collect();
    let text = lines
        .iter()
        .map(|line| line.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    OcrExtraction {
        text,
        confidence: None,
        lines,
    }
}

const TESSERACT_TSV_COLUMNS: usize = 12;

fn parse_tsv_rows<'a>(rows: impl Iterator<Item = &'a str>) -> OcrExtraction {
    let mut lines: Vec<OcrLine> = Vec::new();
    let mut current_key: Option<(String, String, String, String)> = None;
    let mut current_words: Vec<String> = Vec::new();
    let mut current_confs: Vec<f64> = Vec::new();
    let mut all_conf_sum = 0.0_f64;
    let mut all_conf_count = 0_u64;

    let flush_line = |lines: &mut Vec<OcrLine>, words: &mut Vec<String>, confs: &mut Vec<f64>| {
        if words.is_empty() {
            confs.clear();
            return;
        }
        let line_conf = mean_confidence(confs);
        lines.push(OcrLine {
            text: words.join(" "),
            confidence: line_conf,
        });
        words.clear();
        confs.clear();
    };

    for row in rows {
        let mut cols = row.splitn(TESSERACT_TSV_COLUMNS, '\t');
        let Some(_level) = cols.next() else { continue };
        let Some(page) = cols.next() else { continue };
        let Some(block) = cols.next() else { continue };
        let Some(par) = cols.next() else { continue };
        let Some(line) = cols.next() else { continue };
        let Some(_word) = cols.next() else { continue };
        let Some(_left) = cols.next() else { continue };
        let Some(_top) = cols.next() else { continue };
        let Some(_width) = cols.next() else { continue };
        let Some(_height) = cols.next() else { continue };
        let Some(conf_str) = cols.next() else {
            continue;
        };
        let Some(word_text) = cols.next() else {
            continue;
        };

        let word = word_text.trim();
        if word.is_empty() {
            continue;
        }

        let key = (
            page.to_owned(),
            block.to_owned(),
            par.to_owned(),
            line.to_owned(),
        );
        if current_key.as_ref() != Some(&key) {
            flush_line(&mut lines, &mut current_words, &mut current_confs);
            current_key = Some(key);
        }

        current_words.push(word.to_owned());
        if let Ok(conf) = conf_str.trim().parse::<f64>()
            && conf.is_finite()
            && conf >= 0.0
        {
            current_confs.push(conf);
            all_conf_sum += conf;
            all_conf_count = all_conf_count.saturating_add(1);
        }
    }
    flush_line(&mut lines, &mut current_words, &mut current_confs);

    let text = lines
        .iter()
        .map(|line| line.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    let confidence = u32::try_from(all_conf_count)
        .ok()
        .filter(|&count| count > 0)
        .map(|count| all_conf_sum / f64::from(count));

    OcrExtraction {
        text,
        confidence,
        lines,
    }
}

fn mean_confidence(confs: &[f64]) -> Option<f64> {
    let count = u32::try_from(confs.len()).ok().filter(|&c| c > 0)?;
    let sum: f64 = confs.iter().sum();
    Some(sum / f64::from(count))
}
