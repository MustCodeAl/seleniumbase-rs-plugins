//! Dataset configuration, sample models, batch container, and export format types.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::{DatasetError, Result};
use crate::event::BehaviorEvent;
use crate::features::{SessionSummary, TrajectoryFeatures};
use crate::persona::PersonaKind;
use crate::scenario::ScenarioKind;

/// Maximum number of human sessions per generated batch.
pub const MAX_SAMPLE_COUNT: usize = 10_000;

/// Maximum number of live browser interaction steps per exploration run.
pub const MAX_LIVE_STEPS: usize = 500;

/// Maximum number of distinct live pages visited per exploration run.
pub const MAX_LIVE_PAGES: usize = 100;

/// Default benign search and filter phrases typed into live text inputs.
pub const DEFAULT_TYPING_SAMPLES: [&str; 3] = ["documentation", "pricing", "getting started"];

/// Configuration for synthetic offline batches and live-site behavioral journeys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DatasetConfig {
    /// Number of human session samples to generate (`1..=10_000`).
    pub sample_count: usize,
    /// Base seed for deterministic persona sampling and simulation.
    pub base_seed: u64,
    /// Personas to cycle through (empty means all six [`PersonaKind::ALL`]).
    pub personas: Vec<PersonaKind>,
    /// Scenarios to cycle through (empty means all five [`ScenarioKind::ALL`]).
    pub scenarios: Vec<ScenarioKind>,
    /// When true, also emit a paired synthetic linear baseline negative
    /// (`is_human = false`, `label = "synthetic_linear_baseline"`) per human sample.
    pub include_baseline_negatives: bool,
    /// Preferred export format for batch serialization.
    pub export_format: ExportFormat,
    /// Optional starting `http://` or `https://` URL for live browser exploration.
    /// When `None`, the generator synthesizes offline batches without browser I/O.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Maximum interaction steps to execute across a live-site journey (`1..=500`).
    pub max_steps: usize,
    /// Maximum pages to visit via link traversal during a live-site journey (`1..=100`).
    pub max_pages: usize,
    /// Restrict followed links to the starting URL's origin during live exploration.
    pub same_origin_only: bool,
    /// Dispatch live CDP `Input.*` mouse, scroll, and keyboard events on the page.
    pub dispatch_live_inputs: bool,
    /// Benign search or filter phrases typed into discovered non-sensitive text inputs.
    pub typing_samples: Vec<String>,
}

const DEFAULT_SAMPLE_COUNT: usize = 20;
const DEFAULT_BASE_SEED: u64 = 42;
const DEFAULT_MAX_STEPS: usize = 12;
const DEFAULT_MAX_PAGES: usize = 3;

impl Default for DatasetConfig {
    fn default() -> Self {
        Self {
            sample_count: DEFAULT_SAMPLE_COUNT,
            base_seed: DEFAULT_BASE_SEED,
            personas: Vec::new(),
            scenarios: Vec::new(),
            include_baseline_negatives: false,
            export_format: ExportFormat::JsonlSamples,
            url: None,
            max_steps: DEFAULT_MAX_STEPS,
            max_pages: DEFAULT_MAX_PAGES,
            same_origin_only: true,
            dispatch_live_inputs: true,
            typing_samples: DEFAULT_TYPING_SAMPLES
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
        }
    }
}

impl DatasetConfig {
    /// Validates configuration bounds.
    ///
    /// # Errors
    ///
    /// Returns [`DatasetError::InvalidConfig`] when numeric bounds or `url` scheme are invalid.
    pub fn validate(&self) -> Result<()> {
        if !(1..=MAX_SAMPLE_COUNT).contains(&self.sample_count) {
            return Err(DatasetError::InvalidConfig(format!(
                "sample_count must be between 1 and {MAX_SAMPLE_COUNT}, got {}",
                self.sample_count
            )));
        }
        if !(1..=MAX_LIVE_STEPS).contains(&self.max_steps) {
            return Err(DatasetError::InvalidConfig(format!(
                "max_steps must be between 1 and {MAX_LIVE_STEPS}, got {}",
                self.max_steps
            )));
        }
        if !(1..=MAX_LIVE_PAGES).contains(&self.max_pages) {
            return Err(DatasetError::InvalidConfig(format!(
                "max_pages must be between 1 and {MAX_LIVE_PAGES}, got {}",
                self.max_pages
            )));
        }
        if let Some(url) = &self.url {
            let lower = url.trim().to_ascii_lowercase();
            if !lower.starts_with("http://") && !lower.starts_with("https://") {
                return Err(DatasetError::InvalidConfig(format!(
                    "url must start with http:// or https://, got `{url}`"
                )));
            }
        }
        Ok(())
    }

    pub(crate) fn effective_personas(&self) -> Vec<PersonaKind> {
        if self.personas.is_empty() {
            PersonaKind::ALL.to_vec()
        } else {
            self.personas.clone()
        }
    }

    pub(crate) fn effective_scenarios(&self) -> Vec<ScenarioKind> {
        if self.scenarios.is_empty() {
            ScenarioKind::ALL.to_vec()
        } else {
            self.scenarios.clone()
        }
    }
}

/// One simulated session sample with summary, ML feature vector, and event timeline.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DatasetSample {
    /// Unique sample identifier within its batch.
    pub id: String,
    /// High-level session metadata and text reconstruction diagnostics.
    pub summary: SessionSummary,
    /// Extracted kinematic, Fitts's law, and timing feature vector.
    pub features: TrajectoryFeatures,
    /// Full chronological event timeline.
    pub events: Vec<BehaviorEvent>,
    /// Starting page URL when recorded during a live browser journey.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_url: Option<String>,
    /// Ordered high-level action descriptors recorded during a live journey.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub action_path: Vec<String>,
    /// Ordered CSS selectors of DOM targets interacted with during a live journey.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub target_selectors: Vec<String>,
}

/// Collection of generated human (and optional synthetic baseline) samples.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DatasetBatch {
    /// Configuration used to generate this batch.
    pub config: DatasetConfig,
    /// Generated samples in deterministic order.
    pub samples: Vec<DatasetSample>,
}

impl DatasetBatch {
    /// Total number of samples in this batch.
    #[must_use]
    pub fn len(&self) -> usize {
        self.samples.len()
    }

    /// Returns true if the batch contains no samples.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }

    /// Number of human-simulated samples (`is_human == true`).
    #[must_use]
    pub fn human_count(&self) -> usize {
        self.samples.iter().filter(|s| s.summary.is_human).count()
    }

    /// Number of synthetic linear baseline negative samples (`is_human == false`).
    #[must_use]
    pub fn baseline_count(&self) -> usize {
        self.samples.iter().filter(|s| !s.summary.is_human).count()
    }

    /// Total events across every sample in the batch.
    #[must_use]
    pub fn total_events(&self) -> usize {
        self.samples.iter().map(|s| s.events.len()).sum()
    }
}

/// Output serialization format for a generated [`DatasetBatch`].
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ExportFormat {
    /// Pretty-printed JSON containing the full [`DatasetBatch`].
    Json,
    /// JSON Lines with one complete [`DatasetSample`] per line.
    #[default]
    JsonlSamples,
    /// JSON Lines with one flattened [`JsonlEventRow`](crate::JsonlEventRow) per line for event-stream training.
    JsonlEvents,
    /// Flat CSV table with one row per [`BehaviorEvent`](crate::event::BehaviorEvent) (20 columns).
    CsvEvents,
    /// Feature matrix CSV with one row per sample (33 columns).
    CsvFeatures,
}

impl ExportFormat {
    /// All five supported export formats.
    pub const ALL: [Self; 5] = [
        Self::Json,
        Self::JsonlSamples,
        Self::JsonlEvents,
        Self::CsvEvents,
        Self::CsvFeatures,
    ];

    /// Canonical `snake_case` format name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::JsonlSamples => "jsonl_samples",
            Self::JsonlEvents => "jsonl_events",
            Self::CsvEvents => "csv_events",
            Self::CsvFeatures => "csv_features",
        }
    }
}

impl fmt::Display for ExportFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ExportFormat {
    type Err = DatasetError;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "json" => Ok(Self::Json),
            "jsonl_samples" | "jsonl" => Ok(Self::JsonlSamples),
            "jsonl_events" => Ok(Self::JsonlEvents),
            "csv_events" => Ok(Self::CsvEvents),
            "csv_features" | "csv" => Ok(Self::CsvFeatures),
            _ => Err(DatasetError::Parse {
                kind: "ExportFormat",
                value: s.to_owned(),
            }),
        }
    }
}

/// Identifies whether a generated or measured sample represents human or baseline behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SampleOrigin {
    Human,
    Baseline,
}

impl SampleOrigin {
    #[must_use]
    pub(crate) const fn is_human(self) -> bool {
        matches!(self, Self::Human)
    }
}
