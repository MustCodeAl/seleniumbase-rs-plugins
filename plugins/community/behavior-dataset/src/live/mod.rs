//! Live-site DOM target discovery, multi-step human journey planning, CDP input
//! dispatch, and interaction telemetry capture.

mod discovery;
#[cfg(feature = "plugin")]
mod dispatch;
mod explorer;
mod types;

pub use discovery::DISCOVER_SITE_ELEMENTS_JS;
pub use explorer::SiteExplorer;
pub use types::{
    DiscoveredElement, ElementRole, SiteActionStep, SiteExplorationReport, SiteVisitSummary,
};
