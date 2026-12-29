//! Deterministic batch dataset generator and sample builders.

use crate::error::Result;
use crate::event::reconstruct_field_texts;
use crate::features::{SampleLabel, SessionSummary, TrajectoryFeatures};
use crate::persona::{PersonaKind, PersonaProfile};
use crate::scenario::{ScenarioKind, ScenarioOutput, simulate_linear_baseline, simulate_scenario};

use super::model::{DatasetBatch, DatasetConfig, DatasetSample, SampleOrigin};

const DEFAULT_BASELINE_VIEWPORT: (f64, f64) = (1440.0, 900.0);
const SPLITMIX64_GAMMA: u64 = 0x9E37_79B9_7F4A_7C15;
const SPLITMIX64_MIX1: u64 = 0xBF58_476D_1CE4_E5B9;
const SPLITMIX64_MIX2: u64 = 0x94D0_49BB_1331_11EB;
const SPLITMIX64_SHIFT1: u32 = 30;
const SPLITMIX64_SHIFT2: u32 = 27;
const SPLITMIX64_SHIFT3: u32 = 31;

/// Deterministic generator of synthetic human and baseline behavioral batches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatasetBatchGenerator {
    config: DatasetConfig,
}

impl DatasetBatchGenerator {
    /// Creates a validated batch generator from `config`.
    ///
    /// # Errors
    ///
    /// Returns [`DatasetError::InvalidConfig`](crate::DatasetError::InvalidConfig) if `config` fails validation.
    pub fn new(config: DatasetConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self { config })
    }

    /// Configuration used by this generator.
    #[must_use]
    pub const fn config(&self) -> &DatasetConfig {
        &self.config
    }

    /// Generates the complete [`DatasetBatch`] deterministically from `self.config`.
    ///
    /// # Errors
    ///
    /// Returns [`DatasetError`](crate::DatasetError) if persona profile parameters fail validation.
    pub fn generate(&self) -> Result<DatasetBatch> {
        let personas = self.config.effective_personas();
        let scenarios = self.config.effective_scenarios();
        let p_len = personas.len();
        let s_len = scenarios.len();

        let cap = if self.config.include_baseline_negatives {
            self.config.sample_count * 2
        } else {
            self.config.sample_count
        };
        let mut samples = Vec::with_capacity(cap);

        for idx in 0..self.config.sample_count {
            let persona = personas[idx % p_len];
            let scenario = scenarios[(idx / p_len) % s_len];
            let sample_seed = derive_sample_seed(
                self.config.base_seed,
                u64::try_from(idx).unwrap_or(u64::MAX),
            );

            let human_id = format!("sample_{idx:04}_human");
            let human = self.generate_human_sample(human_id, persona, scenario, sample_seed)?;
            let viewport = human
                .summary
                .profile
                .as_ref()
                .map_or(DEFAULT_BASELINE_VIEWPORT, PersonaProfile::viewport);
            samples.push(human);

            if self.config.include_baseline_negatives {
                let baseline_id = format!("sample_{idx:04}_baseline");
                samples.push(self.generate_baseline_sample(
                    baseline_id,
                    scenario,
                    viewport,
                    sample_seed,
                ));
            }
        }

        Ok(DatasetBatch {
            config: self.config.clone(),
            samples,
        })
    }

    /// Generates a single labeled human sample for `(persona, scenario, seed)`.
    ///
    /// # Errors
    ///
    /// Returns [`DatasetError::InvalidBehavior`](crate::DatasetError::InvalidBehavior) if sampled behavior validation fails.
    pub fn generate_human_sample(
        &self,
        sample_id: impl Into<String>,
        persona: PersonaKind,
        scenario: ScenarioKind,
        seed: u64,
    ) -> Result<DatasetSample> {
        let profile = PersonaProfile::sample(persona, seed);
        let output = simulate_scenario(&profile, scenario, seed)?;
        Ok(build_sample(
            sample_id.into(),
            SampleOrigin::Human,
            Some(profile),
            scenario,
            seed,
            output,
        ))
    }

    /// Generates a single labeled synthetic linear baseline negative sample.
    #[must_use]
    pub fn generate_baseline_sample(
        &self,
        sample_id: impl Into<String>,
        scenario: ScenarioKind,
        viewport: (f64, f64),
        seed: u64,
    ) -> DatasetSample {
        let output = simulate_linear_baseline(scenario, viewport, seed);
        build_sample(
            sample_id.into(),
            SampleOrigin::Baseline,
            None,
            scenario,
            seed,
            output,
        )
    }
}

fn build_sample(
    sample_id: String,
    origin: SampleOrigin,
    profile: Option<PersonaProfile>,
    scenario: ScenarioKind,
    seed: u64,
    output: ScenarioOutput,
) -> DatasetSample {
    let is_human = origin.is_human();
    let persona = profile.as_ref().map(|p| p.kind);
    let features = TrajectoryFeatures::extract(
        &output.events,
        &output.stroke_target_widths,
        SampleLabel::from(is_human),
        persona,
        scenario,
        seed,
    );
    let reconstructed_texts = reconstruct_field_texts(&output.events);
    let summary = SessionSummary {
        sample_id: sample_id.clone(),
        is_human,
        label: features.label.clone(),
        persona,
        scenario,
        seed,
        profile,
        total_duration_ms: output.total_duration_ms,
        event_count: output.events.len(),
        pointer_event_count: features.pointer_event_count,
        key_event_count: features.key_event_count,
        scroll_event_count: features.scroll_event_count,
        reconstructed_texts,
        expected_texts: output.expected_texts,
    };

    DatasetSample {
        id: sample_id,
        summary,
        features,
        events: output.events,
        page_url: None,
        action_path: Vec::new(),
        target_selectors: Vec::new(),
    }
}

#[cfg(feature = "plugin")]
pub(crate) struct LiveSampleInput {
    pub(crate) sample_id: String,
    pub(crate) profile: PersonaProfile,
    pub(crate) scenario: ScenarioKind,
    pub(crate) seed: u64,
    pub(crate) output: ScenarioOutput,
    pub(crate) page_url: Option<String>,
    pub(crate) action_path: Vec<String>,
    pub(crate) target_selectors: Vec<String>,
}

#[cfg(feature = "plugin")]
pub(crate) fn build_live_sample(input: LiveSampleInput) -> DatasetSample {
    let mut sample = build_sample(
        input.sample_id,
        SampleOrigin::Human,
        Some(input.profile),
        input.scenario,
        input.seed,
        input.output,
    );
    sample.page_url = input.page_url;
    sample.action_path = input.action_path;
    sample.target_selectors = input.target_selectors;
    sample
}

/// `SplitMix64` mixing so `(base_seed, index)` streams remain uncorrelated across adjacent seeds.
fn derive_sample_seed(base_seed: u64, index: u64) -> u64 {
    let mut mixed = base_seed
        .wrapping_add(index.wrapping_mul(SPLITMIX64_GAMMA))
        .wrapping_add(SPLITMIX64_MIX1);
    mixed = (mixed ^ (mixed >> SPLITMIX64_SHIFT1)).wrapping_mul(SPLITMIX64_MIX1);
    mixed = (mixed ^ (mixed >> SPLITMIX64_SHIFT2)).wrapping_mul(SPLITMIX64_MIX2);
    mixed ^ (mixed >> SPLITMIX64_SHIFT3)
}
