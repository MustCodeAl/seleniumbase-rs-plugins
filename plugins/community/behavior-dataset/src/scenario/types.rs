//! Public scenario identifiers, output structures, and internal plan types.

use std::fmt;
use std::str::FromStr;

use seleniumbase_rs::sb_cdp::{Point, Rect};
use serde::{Deserialize, Serialize};

use crate::error::{DatasetError, Result};
use crate::event::BehaviorEvent;

/// Simulated browser workflow classes.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ScenarioKind {
    /// Single Fitts's-law pointer approach from a resting position to a target button click.
    #[default]
    TargetApproachClick,
    /// Multi-field form fill with reaction pauses, typing cadence, typos, and submit click.
    FormEntry,
    /// Long-form reading pauses interleaved with eased scroll wheel notches.
    ArticleReadingScroll,
    /// Search bar focus, query typing, submit, scroll results, and result click.
    SearchAndBrowse,
    /// E-commerce add-to-cart, scroll, address/promo entry, and checkout click.
    CheckoutFlow,
}

impl ScenarioKind {
    /// All five supported interaction scenarios.
    pub const ALL: [Self; 5] = [
        Self::TargetApproachClick,
        Self::FormEntry,
        Self::ArticleReadingScroll,
        Self::SearchAndBrowse,
        Self::CheckoutFlow,
    ];

    /// Canonical `snake_case` identifier for this scenario.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TargetApproachClick => "target_approach_click",
            Self::FormEntry => "form_entry",
            Self::ArticleReadingScroll => "article_reading_scroll",
            Self::SearchAndBrowse => "search_and_browse",
            Self::CheckoutFlow => "checkout_flow",
        }
    }
}

impl fmt::Display for ScenarioKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ScenarioKind {
    type Err = DatasetError;

    fn from_str(text: &str) -> Result<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "target_approach_click" | "targetapproachclick" => Ok(Self::TargetApproachClick),
            "form_entry" | "formentry" => Ok(Self::FormEntry),
            "article_reading_scroll" | "articlereadingscroll" => Ok(Self::ArticleReadingScroll),
            "search_and_browse" | "searchandbrowse" => Ok(Self::SearchAndBrowse),
            "checkout_flow" | "checkoutflow" => Ok(Self::CheckoutFlow),
            _ => Err(DatasetError::Parse {
                kind: "ScenarioKind",
                value: text.to_owned(),
            }),
        }
    }
}

/// Result of simulating one behavioral scenario episode.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScenarioOutput {
    /// Ordered event timeline.
    pub events: Vec<BehaviorEvent>,
    /// Target element widths in CSS pixels for each pointer movement stroke.
    pub stroke_target_widths: Vec<f64>,
    /// Ground-truth texts intended for typed fields in this episode.
    pub expected_texts: Vec<String>,
    /// Total elapsed duration of the timeline in milliseconds.
    pub total_duration_ms: f64,
}

/// Whether a pointer approach concludes with a click or hovers in place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PointerAction {
    HoverOnly,
    Click,
}

pub(super) enum PlanStep {
    MoveAndClick { target: Rect },
    MoveHover { target: Rect },
    Type { text: String, submit_enter: bool },
    Scroll { dy: f64 },
    Read { words: f64 },
}

pub(super) struct ScenarioPlan {
    pub(super) start: Point,
    pub(super) steps: Vec<PlanStep>,
}
