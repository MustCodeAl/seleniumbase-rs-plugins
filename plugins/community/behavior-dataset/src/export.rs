//! Dataset exporters for JSON, streaming JSONL, flat event CSV, and feature matrix CSV.

use serde::{Deserialize, Serialize};
use std::fmt::{self, Write as _};

pub use crate::dataset::model::ExportFormat;
use crate::dataset::model::{DatasetBatch, DatasetSample};
use crate::error::Result;
use crate::event::EventKind;
use crate::persona::PersonaKind;
use crate::scenario::ScenarioKind;

const CSV_METRIC_DECIMALS: usize = 4;
const CSV_CURVATURE_DECIMALS: usize = 6;

impl DatasetBatch {
    /// Exports the batch in the requested [`ExportFormat`].
    ///
    /// # Errors
    ///
    /// Returns [`DatasetError::Serialization`](crate::DatasetError::Serialization) or [`DatasetError::Format`](crate::DatasetError::Format) on failure.
    pub fn export(&self, format: ExportFormat) -> Result<String> {
        match format {
            ExportFormat::Json => self.to_json(),
            ExportFormat::JsonlSamples => export_jsonl_samples(&self.samples),
            ExportFormat::JsonlEvents => export_jsonl_events(&self.samples),
            ExportFormat::CsvEvents => export_csv_events(&self.samples),
            ExportFormat::CsvFeatures => export_csv_features(&self.samples),
        }
    }

    /// Exports the full batch as pretty-printed JSON.
    ///
    /// # Errors
    ///
    /// Returns [`DatasetError::Serialization`](crate::DatasetError::Serialization) if JSON serialization fails.
    pub fn to_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    /// Exports one JSON [`DatasetSample`](crate::dataset::DatasetSample) per line.
    ///
    /// # Errors
    ///
    /// Returns [`DatasetError::Serialization`](crate::DatasetError::Serialization) if JSON serialization fails.
    pub fn to_jsonl_samples(&self) -> Result<String> {
        self.export(ExportFormat::JsonlSamples)
    }

    /// Exports one flattened event object per line for streaming ML pipelines.
    ///
    /// # Errors
    ///
    /// Returns [`DatasetError::Serialization`](crate::DatasetError::Serialization) if JSON serialization fails.
    pub fn to_jsonl_events(&self) -> Result<String> {
        self.export(ExportFormat::JsonlEvents)
    }

    /// Exports a flat 20-column CSV table with one row per event.
    ///
    /// # Errors
    ///
    /// Returns [`DatasetError::Format`](crate::DatasetError::Format) if formatting fails.
    pub fn to_csv_events(&self) -> Result<String> {
        self.export(ExportFormat::CsvEvents)
    }

    /// Exports a 33-column feature matrix CSV with one row per sample.
    ///
    /// # Errors
    ///
    /// Returns [`DatasetError::Format`](crate::DatasetError::Format) if formatting fails.
    pub fn to_csv_features(&self) -> Result<String> {
        self.export(ExportFormat::CsvFeatures)
    }
}

/// Flattened event record emitted by [`ExportFormat::JsonlEvents`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonlEventRow {
    /// Parent sample identifier.
    pub sample_id: String,
    /// True for human-simulated sessions, false for synthetic linear bot baselines.
    pub is_human: bool,
    /// Ground-truth classification label.
    pub label: String,
    /// Sampled persona archetype when `is_human` is true.
    pub persona: Option<PersonaKind>,
    /// Simulated scenario workflow.
    pub scenario: ScenarioKind,
    /// Sample seed.
    pub seed: u64,
    /// Cumulative elapsed session time in milliseconds.
    pub timestamp_ms: f64,
    /// Elapsed milliseconds since the preceding event.
    pub dt_ms: f64,
    /// Interaction category.
    pub kind: EventKind,
    /// Pointer X coordinate in CSS pixels.
    pub x: Option<f64>,
    /// Pointer Y coordinate in CSS pixels.
    pub y: Option<f64>,
    /// Horizontal pointer displacement in CSS pixels.
    pub dx: Option<f64>,
    /// Vertical pointer displacement in CSS pixels.
    pub dy: Option<f64>,
    /// Instantaneous pointer speed in pixels per second.
    pub velocity_px_s: Option<f64>,
    /// Tangential pointer acceleration in pixels per second squared.
    pub acceleration_px_s2: Option<f64>,
    /// Tangential pointer jerk in pixels per second cubed.
    pub jerk_px_s3: Option<f64>,
    /// Signed turning angle in radians.
    pub curvature_rad: Option<f64>,
    /// Key label for keystroke events.
    pub key: Option<String>,
    /// Hold or pause dwell duration in milliseconds.
    pub dwell_ms: Option<f64>,
    /// Vertical scroll delta in pixels.
    pub scroll_dy: Option<f64>,
}

const CSV_EVENTS_HEADER: &str = "sample_id,is_human,label,persona,scenario,seed,timestamp_ms,dt_ms,kind,x,y,dx,dy,velocity_px_s,acceleration_px_s2,jerk_px_s3,curvature_rad,key,dwell_ms,scroll_dy";
const CSV_FEATURES_HEADER: &str = "sample_id,is_human,label,persona,scenario,seed,total_duration_ms,event_count,pointer_event_count,stroke_count,key_event_count,scroll_event_count,euclidean_distance_px,arc_length_px,straightness_index,fitts_index_of_difficulty,overshoot_count,peak_velocity_px_s,mean_velocity_px_s,std_velocity_px_s,mean_acceleration_px_s2,std_acceleration_px_s2,peak_jerk_px_s3,mean_abs_curvature_rad,std_curvature_rad,tremor_high_freq_energy,inter_key_mean_ms,inter_key_std_ms,mean_key_dwell_ms,backspace_count,typo_correction_rate,mean_click_dwell_ms,total_scroll_dy";

fn export_jsonl_samples(samples: &[DatasetSample]) -> Result<String> {
    let mut out = String::new();
    for (idx, sample) in samples.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(&serde_json::to_string(sample)?);
    }
    Ok(out)
}

fn export_jsonl_events(samples: &[DatasetSample]) -> Result<String> {
    let mut out = String::new();
    let mut first = true;
    for sample in samples {
        for event in &sample.events {
            if !first {
                out.push('\n');
            }
            first = false;
            let row = JsonlEventRow {
                sample_id: sample.id.clone(),
                is_human: sample.summary.is_human,
                label: sample.summary.label.clone(),
                persona: sample.summary.persona,
                scenario: sample.summary.scenario,
                seed: sample.summary.seed,
                timestamp_ms: event.timestamp_ms,
                dt_ms: event.dt_ms,
                kind: event.kind,
                x: event.x,
                y: event.y,
                dx: event.dx,
                dy: event.dy,
                velocity_px_s: event.velocity_px_s,
                acceleration_px_s2: event.acceleration_px_s2,
                jerk_px_s3: event.jerk_px_s3,
                curvature_rad: event.curvature_rad,
                key: event.key.clone(),
                dwell_ms: event.dwell_ms,
                scroll_dy: event.scroll_dy,
            };
            out.push_str(&serde_json::to_string(&row)?);
        }
    }
    Ok(out)
}

fn export_csv_events(samples: &[DatasetSample]) -> Result<String> {
    let mut out = String::from(CSV_EVENTS_HEADER);
    for sample in samples {
        let sum = &sample.summary;
        let persona = sum.persona.map_or("", PersonaKind::as_str);
        for ev in &sample.events {
            out.push('\n');
            push_csv_field(&mut out, &sample.id);
            write!(
                out,
                ",{},{},{},{},{},{:.4},{:.4},{}",
                sum.is_human,
                sum.label,
                persona,
                sum.scenario.as_str(),
                sum.seed,
                ev.timestamp_ms,
                ev.dt_ms,
                ev.kind.as_str()
            )?;
            push_opt_f64(&mut out, ev.x, CSV_METRIC_DECIMALS)?;
            push_opt_f64(&mut out, ev.y, CSV_METRIC_DECIMALS)?;
            push_opt_f64(&mut out, ev.dx, CSV_METRIC_DECIMALS)?;
            push_opt_f64(&mut out, ev.dy, CSV_METRIC_DECIMALS)?;
            push_opt_f64(&mut out, ev.velocity_px_s, CSV_METRIC_DECIMALS)?;
            push_opt_f64(&mut out, ev.acceleration_px_s2, CSV_METRIC_DECIMALS)?;
            push_opt_f64(&mut out, ev.jerk_px_s3, CSV_METRIC_DECIMALS)?;
            push_opt_f64(&mut out, ev.curvature_rad, CSV_CURVATURE_DECIMALS)?;
            out.push(',');
            if let Some(key) = ev.key.as_deref() {
                push_csv_field(&mut out, key);
            }
            push_opt_f64(&mut out, ev.dwell_ms, CSV_METRIC_DECIMALS)?;
            push_opt_f64(&mut out, ev.scroll_dy, CSV_METRIC_DECIMALS)?;
        }
    }
    Ok(out)
}

fn export_csv_features(samples: &[DatasetSample]) -> Result<String> {
    let mut out = String::from(CSV_FEATURES_HEADER);
    for sample in samples {
        let feat = &sample.features;
        let persona = feat.persona.map_or("", PersonaKind::as_str);
        out.push('\n');
        push_csv_field(&mut out, &sample.id);
        write!(
            out,
            ",{},{},{},{},{},{:.4},{},{},{},{},{},{:.4},{:.4},{:.6},{:.6},{},{:.4},{:.4},{:.4},{:.4},{:.4},{:.4},{:.6},{:.6},{:.6},{:.4},{:.4},{:.4},{},{:.6},{:.4},{:.4}",
            feat.is_human,
            feat.label,
            persona,
            feat.scenario.as_str(),
            feat.seed,
            feat.total_duration_ms,
            feat.event_count,
            feat.pointer_event_count,
            feat.stroke_count,
            feat.key_event_count,
            feat.scroll_event_count,
            feat.euclidean_distance_px,
            feat.arc_length_px,
            feat.straightness_index,
            feat.fitts_index_of_difficulty,
            feat.overshoot_count,
            feat.peak_velocity_px_s,
            feat.mean_velocity_px_s,
            feat.std_velocity_px_s,
            feat.mean_acceleration_px_s2,
            feat.std_acceleration_px_s2,
            feat.peak_jerk_px_s3,
            feat.mean_abs_curvature_rad,
            feat.std_curvature_rad,
            feat.tremor_high_freq_energy,
            feat.inter_key_mean_ms,
            feat.inter_key_std_ms,
            feat.mean_key_dwell_ms,
            feat.backspace_count,
            feat.typo_correction_rate,
            feat.mean_click_dwell_ms,
            feat.total_scroll_dy,
        )?;
    }
    Ok(out)
}

fn push_opt_f64(out: &mut String, value: Option<f64>, decimals: usize) -> fmt::Result {
    out.push(',');
    if let Some(val) = value
        && val.is_finite()
    {
        write!(out, "{val:.decimals$}")?;
    }
    Ok(())
}

fn push_csv_field(out: &mut String, value: &str) {
    if value.contains([',', '"', '\n', '\r']) {
        out.push('"');
        for ch in value.chars() {
            if ch == '"' {
                out.push_str("\"\"");
            } else {
                out.push(ch);
            }
        }
        out.push('"');
    } else {
        out.push_str(value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_escaping_handles_plain_quotes_commas_and_newlines() {
        let mut buf = String::new();
        push_csv_field(&mut buf, "plain");
        assert_eq!(buf, "plain");

        buf.clear();
        push_csv_field(&mut buf, "hello, \"world\"\nnext");
        assert_eq!(buf, "\"hello, \"\"world\"\"\nnext\"");
    }

    #[test]
    fn empty_batch_exports_headers_only_for_csv_and_empty_for_jsonl() {
        let empty = DatasetBatch {
            config: crate::dataset::DatasetConfig::default(),
            samples: Vec::new(),
        };
        assert_eq!(
            empty
                .to_jsonl_samples()
                .expect("to jsonl samples should succeed"),
            ""
        );
        assert_eq!(
            empty
                .to_jsonl_events()
                .expect("to jsonl events should succeed"),
            ""
        );
        assert_eq!(
            empty.to_csv_events().expect("to csv events should succeed"),
            CSV_EVENTS_HEADER
        );
        assert_eq!(
            empty
                .to_csv_features()
                .expect("to csv features should succeed"),
            CSV_FEATURES_HEADER
        );
    }
}
