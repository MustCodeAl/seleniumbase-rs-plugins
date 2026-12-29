//! Types describing discovered DOM elements and live-site journey reports.

use std::fmt;
use std::str::FromStr;

use seleniumbase_rs::sb_cdp::Rect;
use serde::{Deserialize, Serialize};

use crate::dataset::DatasetSample;
use crate::error::{DatasetError, Result};
use crate::persona::PersonaKind;

/// Semantic interaction role of a DOM element discovered on a live page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ElementRole {
    /// Hyperlink (`a[href]`) eligible for hover inspection or navigation.
    Link,
    /// Non-destructive button (`button`, `[role="button"]`).
    Button,
    /// Benign text or search input (`input[type="text"|"search"]`, `textarea`).
    TextInput,
    /// Paragraph, heading, or article text block with measurable word count.
    ReadableBlock,
    /// Tab, disclosure summary, or auxiliary interactive widget.
    InteractiveControl,
}

impl ElementRole {
    /// Canonical `snake_case` role identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Link => "link",
            Self::Button => "button",
            Self::TextInput => "text_input",
            Self::ReadableBlock => "readable_block",
            Self::InteractiveControl => "interactive_control",
        }
    }
}

impl fmt::Display for ElementRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ElementRole {
    type Err = DatasetError;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "link" => Ok(Self::Link),
            "button" => Ok(Self::Button),
            "text_input" | "textinput" | "input" => Ok(Self::TextInput),
            "readable_block" | "readableblock" | "readable" => Ok(Self::ReadableBlock),
            "interactive_control" | "interactivecontrol" | "control" => {
                Ok(Self::InteractiveControl)
            }
            _ => Err(DatasetError::Parse {
                kind: "ElementRole",
                value: s.to_owned(),
            }),
        }
    }
}

/// One visible DOM target discovered during live page inspection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DiscoveredElement {
    /// Concise CSS selector addressing this element on the page.
    pub selector: String,
    /// Classified semantic role.
    pub role: ElementRole,
    /// Lowercase HTML tag name.
    pub tag: String,
    /// Lowercase `<input type="...">` attribute when `tag` is `"input"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_type: Option<String>,
    /// Viewport-relative bounding box left coordinate in CSS pixels.
    pub x: f64,
    /// Viewport-relative bounding box top coordinate in CSS pixels.
    pub y: f64,
    /// Bounding box width in CSS pixels.
    pub width: f64,
    /// Bounding box height in CSS pixels.
    pub height: f64,
    /// Resolved destination URL when `role` is [`ElementRole::Link`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub href: Option<String>,
    /// True when `href` shares the current document's origin.
    pub same_origin: bool,
    /// Approximate visible word count for reading dwell estimation.
    pub word_count: usize,
    /// Truncated visible label, placeholder, or accessible name (never an input value).
    pub label: String,
}

impl DiscoveredElement {
    /// Bounding rectangle in CSS viewport coordinates.
    #[must_use]
    pub const fn rect(&self) -> Rect {
        Rect {
            x: self.x,
            y: self.y,
            width: self.width,
            height: self.height,
        }
    }
}

/// Telemetry for one executed user action step during a live-site journey.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SiteActionStep {
    /// Zero-based step index across the journey.
    pub step_index: usize,
    /// URL of the page where the step started.
    pub page_url: String,
    /// Action category (`"read"`, `"hover"`, `"type"`, `"scroll"`, `"click"`, `"navigate"`).
    pub action_kind: String,
    /// CSS selector of the interacted DOM element, if applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_selector: Option<String>,
    /// Semantic role of the interacted DOM element, if applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_role: Option<ElementRole>,
    /// Benign sample phrase typed during `"type"` actions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typed_text: Option<String>,
    /// Net vertical scroll delta in CSS pixels during `"scroll"` actions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scroll_dy: Option<f64>,
    /// Destination URL when the step navigated to a linked page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub navigated_to: Option<String>,
    /// True when CDP `Input.*` commands were dispatched to the browser tab.
    pub used_cdp_input: bool,
    /// Number of low-level [`BehaviorEvent`](crate::event::BehaviorEvent)s emitted by this step.
    pub event_count: usize,
    /// Simulated human duration of this step in milliseconds.
    pub duration_ms: f64,
}

/// Per-page discovery and interaction summary within a live-site journey.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SiteVisitSummary {
    /// Page URL inspected.
    pub url: String,
    /// Document title observed during discovery.
    pub title: String,
    /// Viewport width in CSS pixels.
    pub viewport_width: f64,
    /// Viewport height in CSS pixels.
    pub viewport_height: f64,
    /// Total scrollable document height in CSS pixels.
    pub scroll_height: f64,
    /// Count of safe visible elements discovered on this page.
    pub discovered_elements: usize,
    /// Count of journey steps executed on this page.
    pub actions_taken: usize,
}

/// Complete telemetry report produced by [`SiteExplorer`](crate::SiteExplorer) (`explore_page`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SiteExplorationReport {
    /// Seed used for persona sampling and trajectory synthesis.
    pub seed: u64,
    /// Sampled persona archetype driving the journey.
    pub persona: PersonaKind,
    /// Initial page URL where exploration began.
    pub start_url: String,
    /// Ordered list of distinct page URLs visited during the journey.
    pub visited_urls: Vec<String>,
    /// Per-page discovery and action summaries.
    pub visits: Vec<SiteVisitSummary>,
    /// Ordered step-by-step action log.
    pub steps: Vec<SiteActionStep>,
    /// Compact action path descriptors (for example `"type:#search"` or `"navigate:https://..."`).
    pub action_path: Vec<String>,
    /// Ordered list of CSS selectors targeted across the journey.
    pub target_selectors: Vec<String>,
    /// True if at least one live CDP `Input.*` event was dispatched without fallback.
    pub cdp_input_dispatched: bool,
    /// Full labeled [`DatasetSample`] with kinematic features and event timeline.
    pub sample: DatasetSample,
}

#[derive(Debug, Clone)]
pub(crate) struct ParsedPageDiscovery {
    pub(crate) url: String,
    pub(crate) title: String,
    pub(crate) viewport_width: f64,
    pub(crate) viewport_height: f64,
    pub(crate) scroll_height: f64,
    pub(crate) elements: Vec<DiscoveredElement>,
}
