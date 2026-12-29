//! Batch dataset configuration, deterministic generator, and batch containers.

mod generator;
pub(crate) mod model;

pub use generator::DatasetBatchGenerator;
#[cfg(feature = "plugin")]
pub(crate) use generator::{LiveSampleInput, build_live_sample};
pub(crate) use model::SampleOrigin;
pub use model::{
    DEFAULT_TYPING_SAMPLES, DatasetBatch, DatasetConfig, DatasetSample, MAX_LIVE_PAGES,
    MAX_LIVE_STEPS, MAX_SAMPLE_COUNT,
};
