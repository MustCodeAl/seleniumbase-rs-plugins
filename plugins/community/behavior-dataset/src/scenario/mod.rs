//! Web interaction scenario simulation using core `Humanizer` and linear baselines.

mod plan;
mod runner;
mod specs;
mod types;

pub use runner::{
    simulate_linear_baseline, simulate_linear_target_approach, simulate_scenario,
    simulate_target_approach,
};
pub(crate) use specs::MS_PER_MINUTE;
pub(crate) use types::PointerAction;
pub use types::{ScenarioKind, ScenarioOutput};
