//! Kinematic, Fitts's law, and timing feature extraction for ML training.

mod metrics;

use serde::{Deserialize, Serialize};

use crate::event::BehaviorEvent;
use crate::persona::{PersonaKind, PersonaProfile};
use crate::scenario::ScenarioKind;

use metrics::FeatureAccumulator;
pub(crate) use metrics::usize_to_f64;

/// Ground-truth classification label for a behavioral session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum SampleLabel {
    /// Human-simulated behavioral trajectory.
    Human,
    /// Synthetic linear bot baseline trajectory.
    Bot,
}

impl SampleLabel {
    /// Returns `true` when this label denotes a human-simulated session.
    #[must_use]
    pub const fn is_human(self) -> bool {
        matches!(self, Self::Human)
    }

    /// Canonical string representation stored in feature vectors and summaries.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::Bot => "synthetic_linear_baseline",
        }
    }
}

impl From<bool> for SampleLabel {
    fn from(is_human: bool) -> Self {
        if is_human { Self::Human } else { Self::Bot }
    }
}

/// Extracted ML feature vector and ground-truth labels for one behavioral session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TrajectoryFeatures {
    /// True for human-simulated sessions, false for synthetic linear bot baselines.
    pub is_human: bool,
    /// Classification label (`"human"` or `"synthetic_linear_baseline"`).
    pub label: String,
    /// Sampled persona archetype when `is_human` is true.
    pub persona: Option<PersonaKind>,
    /// Simulated scenario workflow.
    pub scenario: ScenarioKind,
    /// Deterministic seed used to generate this episode.
    pub seed: u64,
    /// Total elapsed session duration in milliseconds.
    pub total_duration_ms: f64,
    /// Total number of events in the timeline.
    pub event_count: usize,
    /// Number of pointer movement samples.
    pub pointer_event_count: usize,
    /// Number of distinct pointer movement strokes.
    pub stroke_count: usize,
    /// Number of keystroke events.
    pub key_event_count: usize,
    /// Number of scroll notch events.
    pub scroll_event_count: usize,
    /// Sum of per-stroke straight-line Euclidean distances in pixels.
    pub euclidean_distance_px: f64,
    /// Sum of per-stroke actual pointer path arc lengths in pixels.
    pub arc_length_px: f64,
    /// Path efficiency / straightness index (`euclidean_distance_px / arc_length_px`).
    pub straightness_index: f64,
    /// Mean Fitts index of difficulty `log2(D / W + 1)` across pointer strokes.
    pub fitts_index_of_difficulty: f64,
    /// Count of strokes whose path overshot the target along the approach axis.
    pub overshoot_count: usize,
    /// Maximum instantaneous pointer speed in pixels per second.
    pub peak_velocity_px_s: f64,
    /// Mean pointer speed across moving samples in pixels per second.
    pub mean_velocity_px_s: f64,
    /// Standard deviation of pointer speed in pixels per second.
    pub std_velocity_px_s: f64,
    /// Mean tangential acceleration in pixels per second squared.
    pub mean_acceleration_px_s2: f64,
    /// Standard deviation of tangential acceleration in pixels per second squared.
    pub std_acceleration_px_s2: f64,
    /// Peak absolute tangential jerk in pixels per second cubed.
    pub peak_jerk_px_s3: f64,
    /// Mean absolute turning angle between consecutive pointer segments in radians.
    pub mean_abs_curvature_rad: f64,
    /// Standard deviation of absolute turning angle in radians.
    pub std_curvature_rad: f64,
    /// High-frequency hand tremor energy (mean squared midpoint residual in px^2).
    pub tremor_high_freq_energy: f64,
    /// Mean inter-key interval in milliseconds.
    pub inter_key_mean_ms: f64,
    /// Standard deviation of inter-key intervals in milliseconds.
    pub inter_key_std_ms: f64,
    /// Mean key hold dwell duration in milliseconds.
    pub mean_key_dwell_ms: f64,
    /// Total backspace correction events.
    pub backspace_count: usize,
    /// Ratio of backspace corrections to total keystroke events.
    pub typo_correction_rate: f64,
    /// Mean mouse button press dwell duration in milliseconds.
    pub mean_click_dwell_ms: f64,
    /// Sum of absolute vertical scroll deltas in pixels.
    pub total_scroll_dy: f64,
}

impl TrajectoryFeatures {
    /// Extracts all kinematic and timing features from an event timeline.
    #[must_use]
    pub fn extract(
        events: &[BehaviorEvent],
        target_widths: &[f64],
        sample_label: impl Into<SampleLabel>,
        persona: Option<PersonaKind>,
        scenario: ScenarioKind,
        seed: u64,
    ) -> Self {
        let sample_label = sample_label.into();
        let is_human = sample_label.is_human();
        let label = sample_label.as_str().to_owned();

        let mut acc = FeatureAccumulator::default();
        for event in events {
            acc.visit(event);
        }
        acc.flush_stroke();

        let metrics = acc.finalize(target_widths);
        let total_duration_ms = events.last().map_or(0.0, |e| e.timestamp_ms);

        Self {
            is_human,
            label,
            persona,
            scenario,
            seed,
            total_duration_ms,
            event_count: events.len(),
            pointer_event_count: acc.pointer_event_count,
            stroke_count: metrics.stroke_count,
            key_event_count: acc.key_dts.len(),
            scroll_event_count: acc.scroll_event_count,
            euclidean_distance_px: metrics.euclidean_distance_px,
            arc_length_px: metrics.arc_length_px,
            straightness_index: metrics.straightness_index,
            fitts_index_of_difficulty: metrics.fitts_index_of_difficulty,
            overshoot_count: metrics.overshoot_count,
            peak_velocity_px_s: metrics.peak_velocity_px_s,
            mean_velocity_px_s: metrics.mean_velocity_px_s,
            std_velocity_px_s: metrics.std_velocity_px_s,
            mean_acceleration_px_s2: metrics.mean_acceleration_px_s2,
            std_acceleration_px_s2: metrics.std_acceleration_px_s2,
            peak_jerk_px_s3: metrics.peak_jerk_px_s3,
            mean_abs_curvature_rad: metrics.mean_abs_curvature_rad,
            std_curvature_rad: metrics.std_curvature_rad,
            tremor_high_freq_energy: metrics.tremor_high_freq_energy,
            inter_key_mean_ms: metrics.inter_key_mean_ms,
            inter_key_std_ms: metrics.inter_key_std_ms,
            mean_key_dwell_ms: metrics.mean_key_dwell_ms,
            backspace_count: acc.backspace_count,
            typo_correction_rate: metrics.typo_correction_rate,
            mean_click_dwell_ms: metrics.mean_click_dwell_ms,
            total_scroll_dy: acc.total_scroll_dy,
        }
    }

    /// Alias for [`Self::straightness_index`] (`euclidean_distance_px / arc_length_px`).
    #[must_use]
    pub const fn path_efficiency(&self) -> f64 {
        self.straightness_index
    }
}

/// High-level session metadata and aggregate statistics for a generated sample.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionSummary {
    /// Unique sample identifier within the batch.
    pub sample_id: String,
    /// True for human-simulated sessions, false for synthetic linear bot baselines.
    pub is_human: bool,
    /// Ground-truth classification label (`"human"` or `"synthetic_linear_baseline"`).
    pub label: String,
    /// Sampled persona archetype when `is_human` is true.
    pub persona: Option<PersonaKind>,
    /// Simulated scenario workflow.
    pub scenario: ScenarioKind,
    /// Deterministic seed for this episode.
    pub seed: u64,
    /// Full sampled persona profile when `is_human` is true.
    pub profile: Option<PersonaProfile>,
    /// Total elapsed session duration in milliseconds.
    pub total_duration_ms: f64,
    /// Total events in the timeline.
    pub event_count: usize,
    /// Count of pointer move events.
    pub pointer_event_count: usize,
    /// Count of keystroke events.
    pub key_event_count: usize,
    /// Count of scroll notch events.
    pub scroll_event_count: usize,
    /// Texts reconstructed by applying keystrokes and backspaces from the event stream.
    pub reconstructed_texts: Vec<String>,
    /// Ground-truth target texts supplied to the scenario.
    pub expected_texts: Vec<String>,
}
