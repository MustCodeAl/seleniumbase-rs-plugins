//! Web interaction scenario simulation using core `Humanizer` and linear baselines.

use std::fmt;
use std::str::FromStr;

use seleniumbase_rs::sb_cdp::human::behavior::{Humanizer, KeyAction};
use seleniumbase_rs::sb_cdp::human::humanize::Rng;
use seleniumbase_rs::sb_cdp::{Point, Rect};
use serde::{Deserialize, Serialize};

use crate::error::{DatasetError, Result};
use crate::event::{BehaviorEvent, TimelineBuilder};
use crate::persona::PersonaProfile;

const SEARCH_QUERIES: [&str; 6] = [
    "ergonomic mechanical keyboard wireless",
    "rust async stream processing guide",
    "noise cancelling headphones review 2026",
    "best espresso grinder for pour over",
    "synthetic behavioral dataset generation",
    "modular standing desk cable tray",
];

const FULL_NAMES: [&str; 6] = [
    "Ada Lovelace",
    "Grace Hopper",
    "Alan Turing",
    "Margaret Hamilton",
    "Tim Berners-Lee",
    "Barbara Liskov",
];

const EMAILS: [&str; 6] = [
    "ada.lovelace@example.org",
    "grace.hopper@example.com",
    "alan.turing@example.net",
    "m.hamilton@example.io",
    "tim.bl@example.org",
    "b.liskov@example.com",
];

const DELIVERY_NOTES: [&str; 6] = [
    "Please leave the parcel by the side porch, and ring the bell once.",
    "Deliver after 2pm if possible. The gate code is 4829, thank you!",
    "Kindly handle with care; contact me by phone upon arrival.",
    "Leave at the reception desk, suite 304. No signature required.",
    "If nobody answers, please place it behind the planter by the steps.",
    "Morning delivery preferred! Please knock loudly on the front door.",
];

const PROMO_CODES: [&str; 5] = ["SAVE20", "WELCOME10", "SPRING26", "VIPDEAL", "FREESHIP"];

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

    /// Canonical snake_case identifier for this scenario.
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

enum PlanStep {
    MoveAndClick { target: Rect },
    MoveHover { target: Rect },
    Type { text: String, submit_enter: bool },
    Scroll { dy: f64 },
    Read { words: f64 },
}

struct ScenarioPlan {
    start: Point,
    steps: Vec<PlanStep>,
}

struct RelativeRect {
    rx: f64,
    ry: f64,
    rw: f64,
    rh: f64,
}

struct TargetApproachSpec {
    direction_chance: f64,
    left_start_x: (f64, f64),
    right_start_x: (f64, f64),
    start_y: (f64, f64),
    right_target_x: (f64, f64),
    left_target_x: (f64, f64),
    target_y: (f64, f64),
    target_w: (f64, f64),
    target_h: (f64, f64),
}

struct ArticleScrollSpec {
    start_x: (f64, f64),
    start_y: (f64, f64),
    four_chunk_chance: f64,
    short_chunks: usize,
    long_chunks: usize,
    hover_rect: RelativeRect,
    chunk_words: (f64, f64),
    scroll_down_px: (f64, f64),
    backtrack_chance: f64,
    backtrack_px: (f64, f64),
    closing_words: (f64, f64),
}

struct SearchBrowseSpec {
    start_x: (f64, f64),
    start_y: (f64, f64),
    search_box: RelativeRect,
    result_rx: f64,
    result_ry: (f64, f64),
    result_rw: f64,
    result_rh: (f64, f64),
    preview_words: (f64, f64),
    scroll_px: (f64, f64),
    result_words: (f64, f64),
}

struct CheckoutSpec {
    start_x: (f64, f64),
    start_y: (f64, f64),
    add_cart: RelativeRect,
    promo_field: RelativeRect,
    note_field: RelativeRect,
    place_order: RelativeRect,
    cart_read_words: (f64, f64),
    scroll_px: (f64, f64),
}

struct HumanTimingSpec {
    distraction_scale: f64,
    distraction_mean_ms: f64,
    distraction_sigma_ms: f64,
    distraction_bounds_ms: (f64, f64),
    key_dwell_mean_ms: f64,
    key_dwell_sigma_ms: f64,
    key_dwell_bounds_ms: (f64, f64),
    enter_wait_mean_ms: f64,
    enter_wait_sigma_ms: f64,
    enter_wait_bounds_ms: (f64, f64),
    enter_dwell_mean_ms: f64,
    enter_dwell_sigma_ms: f64,
    enter_dwell_bounds_ms: (f64, f64),
    min_scroll_pace: f64,
    min_reading_wpm: f64,
    reading_jitter: (f64, f64),
    reading_bounds_ms: (f64, f64),
    click_settle_ms: (f64, f64),
}

struct LinearBaselineSpec {
    pointer_speed_px_s: f64,
    min_pointer_speed_px_s: f64,
    type_initial_pause_ms: f64,
    key_wait_ms: f64,
    key_dwell_ms: f64,
    scroll_notch_px: f64,
    scroll_wait_ms: f64,
    read_ms_per_word: f64,
    read_bounds_ms: (f64, f64),
    frame_step_ms: f64,
    click_settle_ms: f64,
    click_dwell_ms: f64,
}

const PLAN_RNG_XOR_SALT: u64 = 0xA24B_AED4_963E_E407;
const APPROACH_RNG_XOR_SALT: u64 = 0xD1B5_4A32_D192_ED03;
const SIMULATE_RNG_XOR_SALT: u64 = 0x94D0_49BB_1331_11EB;
const MIN_VIEWPORT_WIDTH_PX: f64 = 320.0;
const MIN_VIEWPORT_HEIGHT_PX: f64 = 480.0;
const MIN_TARGET_WIDTH_PX: f64 = 24.0;
const MIN_TARGET_HEIGHT_PX: f64 = 20.0;
const VIEWPORT_MARGIN_PX: f64 = 16.0;
const VIEWPORT_INSET_PX: f64 = 32.0;
const MIN_RECORDED_TARGET_WIDTH_PX: f64 = 4.0;
const CENTER_FACTOR: f64 = 0.5;
const MS_PER_SEC: f64 = 1000.0;
const MS_PER_MINUTE: f64 = 60_000.0;

const TARGET_APPROACH_SPEC: TargetApproachSpec = TargetApproachSpec {
    direction_chance: 0.5,
    left_start_x: (0.10, 0.28),
    right_start_x: (0.72, 0.90),
    start_y: (0.20, 0.80),
    right_target_x: (0.58, 0.82),
    left_target_x: (0.08, 0.30),
    target_y: (0.18, 0.76),
    target_w: (0.08, 0.16),
    target_h: (0.05, 0.08),
};

const FORM_START_X: (f64, f64) = (0.20, 0.80);
const FORM_START_Y: (f64, f64) = (0.10, 0.25);
const FORM_NAME_FIELD: RelativeRect = RelativeRect {
    rx: 0.22,
    ry: 0.24,
    rw: 0.50,
    rh: 0.055,
};
const FORM_EMAIL_FIELD: RelativeRect = RelativeRect {
    rx: 0.22,
    ry: 0.36,
    rw: 0.50,
    rh: 0.055,
};
const FORM_NOTE_FIELD: RelativeRect = RelativeRect {
    rx: 0.22,
    ry: 0.49,
    rw: 0.52,
    rh: 0.13,
};
const FORM_SUBMIT_BUTTON: RelativeRect = RelativeRect {
    rx: 0.36,
    ry: 0.70,
    rw: 0.22,
    rh: 0.06,
};

const ARTICLE_SCROLL_SPEC: ArticleScrollSpec = ArticleScrollSpec {
    start_x: (0.35, 0.65),
    start_y: (0.25, 0.45),
    four_chunk_chance: 0.5,
    short_chunks: 4,
    long_chunks: 5,
    hover_rect: RelativeRect {
        rx: 0.30,
        ry: 0.35,
        rw: 0.40,
        rh: 0.20,
    },
    chunk_words: (24.0, 62.0),
    scroll_down_px: (360.0, 760.0),
    backtrack_chance: 0.4,
    backtrack_px: (120.0, 220.0),
    closing_words: (16.0, 35.0),
};

const SEARCH_BROWSE_SPEC: SearchBrowseSpec = SearchBrowseSpec {
    start_x: (0.15, 0.85),
    start_y: (0.40, 0.80),
    search_box: RelativeRect {
        rx: 0.20,
        ry: 0.14,
        rw: 0.56,
        rh: 0.06,
    },
    result_rx: 0.18,
    result_ry: (0.36, 0.66),
    result_rw: 0.55,
    result_rh: (0.08, 0.12),
    preview_words: (12.0, 24.0),
    scroll_px: (320.0, 680.0),
    result_words: (18.0, 42.0),
};

const CHECKOUT_SPEC: CheckoutSpec = CheckoutSpec {
    start_x: (0.12, 0.45),
    start_y: (0.20, 0.45),
    add_cart: RelativeRect {
        rx: 0.60,
        ry: 0.34,
        rw: 0.24,
        rh: 0.065,
    },
    promo_field: RelativeRect {
        rx: 0.22,
        ry: 0.44,
        rw: 0.35,
        rh: 0.055,
    },
    note_field: RelativeRect {
        rx: 0.22,
        ry: 0.56,
        rw: 0.48,
        rh: 0.08,
    },
    place_order: RelativeRect {
        rx: 0.56,
        ry: 0.74,
        rw: 0.26,
        rh: 0.07,
    },
    cart_read_words: (8.0, 18.0),
    scroll_px: (280.0, 520.0),
};

const HUMAN_TIMING: HumanTimingSpec = HumanTimingSpec {
    distraction_scale: 0.45,
    distraction_mean_ms: 900.0,
    distraction_sigma_ms: 260.0,
    distraction_bounds_ms: (350.0, 2400.0),
    key_dwell_mean_ms: 82.0,
    key_dwell_sigma_ms: 22.0,
    key_dwell_bounds_ms: (28.0, 180.0),
    enter_wait_mean_ms: 190.0,
    enter_wait_sigma_ms: 55.0,
    enter_wait_bounds_ms: (80.0, 420.0),
    enter_dwell_mean_ms: 75.0,
    enter_dwell_sigma_ms: 18.0,
    enter_dwell_bounds_ms: (30.0, 150.0),
    min_scroll_pace: 0.2,
    min_reading_wpm: 40.0,
    reading_jitter: (0.75, 1.30),
    reading_bounds_ms: (300.0, 5000.0),
    click_settle_ms: (8.0, 35.0),
};

const LINEAR_BASELINE: LinearBaselineSpec = LinearBaselineSpec {
    pointer_speed_px_s: 750.0,
    min_pointer_speed_px_s: 50.0,
    type_initial_pause_ms: 100.0,
    key_wait_ms: 110.0,
    key_dwell_ms: 40.0,
    scroll_notch_px: 100.0,
    scroll_wait_ms: 50.0,
    read_ms_per_word: 12.0,
    read_bounds_ms: (250.0, 1200.0),
    frame_step_ms: 12.0,
    click_settle_ms: 10.0,
    click_dwell_ms: 50.0,
};

fn rect_in_viewport(vw: f64, vh: f64, rel: RelativeRect) -> Rect {
    let width = (vw * rel.rw).clamp(
        MIN_TARGET_WIDTH_PX,
        (vw - VIEWPORT_INSET_PX).max(MIN_TARGET_WIDTH_PX),
    );
    let height = (vh * rel.rh).clamp(
        MIN_TARGET_HEIGHT_PX,
        (vh - VIEWPORT_INSET_PX).max(MIN_TARGET_HEIGHT_PX),
    );
    let x = (vw * rel.rx).clamp(
        VIEWPORT_MARGIN_PX,
        (vw - width - VIEWPORT_MARGIN_PX).max(VIEWPORT_MARGIN_PX),
    );
    let y = (vh * rel.ry).clamp(
        VIEWPORT_MARGIN_PX,
        (vh - height - VIEWPORT_MARGIN_PX).max(VIEWPORT_MARGIN_PX),
    );
    Rect {
        x,
        y,
        width,
        height,
    }
}

fn build_plan(scenario: ScenarioKind, viewport: (f64, f64), seed: u64) -> ScenarioPlan {
    let mut rng = Rng::new(seed ^ PLAN_RNG_XOR_SALT);
    let (vw, vh) = (
        viewport.0.max(MIN_VIEWPORT_WIDTH_PX),
        viewport.1.max(MIN_VIEWPORT_HEIGHT_PX),
    );

    match scenario {
        ScenarioKind::TargetApproachClick => {
            let left_to_right = rng.chance(TARGET_APPROACH_SPEC.direction_chance);
            let start_x = if left_to_right {
                vw * rng.range(
                    TARGET_APPROACH_SPEC.left_start_x.0,
                    TARGET_APPROACH_SPEC.left_start_x.1,
                )
            } else {
                vw * rng.range(
                    TARGET_APPROACH_SPEC.right_start_x.0,
                    TARGET_APPROACH_SPEC.right_start_x.1,
                )
            };
            let start = Point::new(
                start_x,
                vh * rng.range(
                    TARGET_APPROACH_SPEC.start_y.0,
                    TARGET_APPROACH_SPEC.start_y.1,
                ),
            );
            let target_rx = if left_to_right {
                rng.range(
                    TARGET_APPROACH_SPEC.right_target_x.0,
                    TARGET_APPROACH_SPEC.right_target_x.1,
                )
            } else {
                rng.range(
                    TARGET_APPROACH_SPEC.left_target_x.0,
                    TARGET_APPROACH_SPEC.left_target_x.1,
                )
            };
            let target = rect_in_viewport(
                vw,
                vh,
                RelativeRect {
                    rx: target_rx,
                    ry: rng.range(
                        TARGET_APPROACH_SPEC.target_y.0,
                        TARGET_APPROACH_SPEC.target_y.1,
                    ),
                    rw: rng.range(
                        TARGET_APPROACH_SPEC.target_w.0,
                        TARGET_APPROACH_SPEC.target_w.1,
                    ),
                    rh: rng.range(
                        TARGET_APPROACH_SPEC.target_h.0,
                        TARGET_APPROACH_SPEC.target_h.1,
                    ),
                },
            );
            ScenarioPlan {
                start,
                steps: vec![PlanStep::MoveAndClick { target }],
            }
        }
        ScenarioKind::FormEntry => {
            let start = Point::new(
                vw * rng.range(FORM_START_X.0, FORM_START_X.1),
                vh * rng.range(FORM_START_Y.0, FORM_START_Y.1),
            );
            let name = (*rng.pick(&FULL_NAMES)).to_owned();
            let email = (*rng.pick(&EMAILS)).to_owned();
            let note = (*rng.pick(&DELIVERY_NOTES)).to_owned();

            let f1 = rect_in_viewport(vw, vh, FORM_NAME_FIELD);
            let f2 = rect_in_viewport(vw, vh, FORM_EMAIL_FIELD);
            let f3 = rect_in_viewport(vw, vh, FORM_NOTE_FIELD);
            let submit = rect_in_viewport(vw, vh, FORM_SUBMIT_BUTTON);

            ScenarioPlan {
                start,
                steps: vec![
                    PlanStep::MoveAndClick { target: f1 },
                    PlanStep::Type {
                        text: name,
                        submit_enter: false,
                    },
                    PlanStep::MoveAndClick { target: f2 },
                    PlanStep::Type {
                        text: email,
                        submit_enter: false,
                    },
                    PlanStep::MoveAndClick { target: f3 },
                    PlanStep::Type {
                        text: note,
                        submit_enter: false,
                    },
                    PlanStep::MoveAndClick { target: submit },
                ],
            }
        }
        ScenarioKind::ArticleReadingScroll => {
            let start = Point::new(
                vw * rng.range(ARTICLE_SCROLL_SPEC.start_x.0, ARTICLE_SCROLL_SPEC.start_x.1),
                vh * rng.range(ARTICLE_SCROLL_SPEC.start_y.0, ARTICLE_SCROLL_SPEC.start_y.1),
            );
            let chunks = if rng.chance(ARTICLE_SCROLL_SPEC.four_chunk_chance) {
                ARTICLE_SCROLL_SPEC.short_chunks
            } else {
                ARTICLE_SCROLL_SPEC.long_chunks
            };
            let mut steps = vec![PlanStep::MoveHover {
                target: rect_in_viewport(vw, vh, ARTICLE_SCROLL_SPEC.hover_rect),
            }];
            for idx in 0..chunks {
                steps.push(PlanStep::Read {
                    words: rng.range(
                        ARTICLE_SCROLL_SPEC.chunk_words.0,
                        ARTICLE_SCROLL_SPEC.chunk_words.1,
                    ),
                });
                let down = rng.range(
                    ARTICLE_SCROLL_SPEC.scroll_down_px.0,
                    ARTICLE_SCROLL_SPEC.scroll_down_px.1,
                );
                steps.push(PlanStep::Scroll { dy: down });
                if idx == 1 && rng.chance(ARTICLE_SCROLL_SPEC.backtrack_chance) {
                    steps.push(PlanStep::Scroll {
                        dy: -rng.range(
                            ARTICLE_SCROLL_SPEC.backtrack_px.0,
                            ARTICLE_SCROLL_SPEC.backtrack_px.1,
                        ),
                    });
                }
            }
            steps.push(PlanStep::Read {
                words: rng.range(
                    ARTICLE_SCROLL_SPEC.closing_words.0,
                    ARTICLE_SCROLL_SPEC.closing_words.1,
                ),
            });
            ScenarioPlan { start, steps }
        }
        ScenarioKind::SearchAndBrowse => {
            let start = Point::new(
                vw * rng.range(SEARCH_BROWSE_SPEC.start_x.0, SEARCH_BROWSE_SPEC.start_x.1),
                vh * rng.range(SEARCH_BROWSE_SPEC.start_y.0, SEARCH_BROWSE_SPEC.start_y.1),
            );
            let query = (*rng.pick(&SEARCH_QUERIES)).to_owned();
            let search_box = rect_in_viewport(vw, vh, SEARCH_BROWSE_SPEC.search_box);
            let result_card = rect_in_viewport(
                vw,
                vh,
                RelativeRect {
                    rx: SEARCH_BROWSE_SPEC.result_rx,
                    ry: rng.range(
                        SEARCH_BROWSE_SPEC.result_ry.0,
                        SEARCH_BROWSE_SPEC.result_ry.1,
                    ),
                    rw: SEARCH_BROWSE_SPEC.result_rw,
                    rh: rng.range(
                        SEARCH_BROWSE_SPEC.result_rh.0,
                        SEARCH_BROWSE_SPEC.result_rh.1,
                    ),
                },
            );
            ScenarioPlan {
                start,
                steps: vec![
                    PlanStep::MoveAndClick { target: search_box },
                    PlanStep::Type {
                        text: query,
                        submit_enter: true,
                    },
                    PlanStep::Read {
                        words: rng.range(
                            SEARCH_BROWSE_SPEC.preview_words.0,
                            SEARCH_BROWSE_SPEC.preview_words.1,
                        ),
                    },
                    PlanStep::Scroll {
                        dy: rng.range(
                            SEARCH_BROWSE_SPEC.scroll_px.0,
                            SEARCH_BROWSE_SPEC.scroll_px.1,
                        ),
                    },
                    PlanStep::MoveAndClick {
                        target: result_card,
                    },
                    PlanStep::Read {
                        words: rng.range(
                            SEARCH_BROWSE_SPEC.result_words.0,
                            SEARCH_BROWSE_SPEC.result_words.1,
                        ),
                    },
                ],
            }
        }
        ScenarioKind::CheckoutFlow => {
            let start = Point::new(
                vw * rng.range(CHECKOUT_SPEC.start_x.0, CHECKOUT_SPEC.start_x.1),
                vh * rng.range(CHECKOUT_SPEC.start_y.0, CHECKOUT_SPEC.start_y.1),
            );
            let add_cart = rect_in_viewport(vw, vh, CHECKOUT_SPEC.add_cart);
            let promo_field = rect_in_viewport(vw, vh, CHECKOUT_SPEC.promo_field);
            let note_field = rect_in_viewport(vw, vh, CHECKOUT_SPEC.note_field);
            let place_order = rect_in_viewport(vw, vh, CHECKOUT_SPEC.place_order);
            let promo = (*rng.pick(&PROMO_CODES)).to_owned();
            let note = (*rng.pick(&DELIVERY_NOTES)).to_owned();

            ScenarioPlan {
                start,
                steps: vec![
                    PlanStep::MoveAndClick { target: add_cart },
                    PlanStep::Read {
                        words: rng.range(
                            CHECKOUT_SPEC.cart_read_words.0,
                            CHECKOUT_SPEC.cart_read_words.1,
                        ),
                    },
                    PlanStep::Scroll {
                        dy: rng.range(CHECKOUT_SPEC.scroll_px.0, CHECKOUT_SPEC.scroll_px.1),
                    },
                    PlanStep::MoveAndClick {
                        target: promo_field,
                    },
                    PlanStep::Type {
                        text: promo,
                        submit_enter: false,
                    },
                    PlanStep::MoveAndClick { target: note_field },
                    PlanStep::Type {
                        text: note,
                        submit_enter: false,
                    },
                    PlanStep::MoveAndClick {
                        target: place_order,
                    },
                ],
            }
        }
    }
}

/// Simulates a single human pointer approach and click using `profile` and core `Humanizer`.
///
/// # Errors
///
/// Returns [`DatasetError::InvalidBehavior`] if `profile` parameters fail validation.
pub fn simulate_target_approach(
    profile: &PersonaProfile,
    from: Point,
    target: Rect,
) -> Result<ScenarioOutput> {
    let mut humanizer = profile.humanizer()?;
    let mut rng = Rng::new(profile.seed ^ APPROACH_RNG_XOR_SALT);
    let mut timeline = TimelineBuilder::new();
    let mut target_widths = Vec::new();

    timeline.anchor_at(from);
    emit_human_move(
        &mut humanizer,
        profile,
        &mut rng,
        &mut timeline,
        &mut target_widths,
        target,
        PointerAction::Click,
    );

    let total_duration_ms = timeline.timestamp_ms();
    Ok(ScenarioOutput {
        events: timeline.finish(),
        stroke_target_widths: target_widths,
        expected_texts: Vec::new(),
        total_duration_ms,
    })
}

/// Simulates a linear constant-speed pointer approach and click (bot baseline).
#[must_use]
pub fn simulate_linear_target_approach(
    from: Point,
    target: Rect,
    speed_px_s: f64,
) -> ScenarioOutput {
    let mut timeline = TimelineBuilder::new();
    let mut target_widths = Vec::new();
    timeline.anchor_at(from);
    emit_linear_move(
        &mut timeline,
        &mut target_widths,
        target,
        speed_px_s,
        PointerAction::Click,
    );
    let total_duration_ms = timeline.timestamp_ms();
    ScenarioOutput {
        events: timeline.finish(),
        stroke_target_widths: target_widths,
        expected_texts: Vec::new(),
        total_duration_ms,
    }
}

/// Simulates a complete human interaction scenario using `profile` and core `Humanizer`.
///
/// # Errors
///
/// Returns [`DatasetError::InvalidBehavior`] if `profile` parameters fail validation.
pub fn simulate_scenario(
    profile: &PersonaProfile,
    scenario: ScenarioKind,
    seed: u64,
) -> Result<ScenarioOutput> {
    let plan = build_plan(scenario, profile.viewport(), seed);
    let mut humanizer = profile.humanizer()?;
    let mut rng = Rng::new(seed ^ SIMULATE_RNG_XOR_SALT);
    let mut timeline = TimelineBuilder::new();
    let mut target_widths = Vec::new();
    let mut expected_texts = Vec::new();

    timeline.anchor_at(plan.start);

    for step in plan.steps {
        if rng.chance(profile.distraction_prob * HUMAN_TIMING.distraction_scale) {
            let pause = rng
                .gaussian(
                    HUMAN_TIMING.distraction_mean_ms,
                    HUMAN_TIMING.distraction_sigma_ms,
                )
                .clamp(
                    HUMAN_TIMING.distraction_bounds_ms.0,
                    HUMAN_TIMING.distraction_bounds_ms.1,
                );
            timeline.push_pause(pause);
        }

        match step {
            PlanStep::MoveAndClick { target } => {
                emit_human_move(
                    &mut humanizer,
                    profile,
                    &mut rng,
                    &mut timeline,
                    &mut target_widths,
                    target,
                    PointerAction::Click,
                );
            }
            PlanStep::MoveHover { target } => {
                emit_human_move(
                    &mut humanizer,
                    profile,
                    &mut rng,
                    &mut timeline,
                    &mut target_widths,
                    target,
                    PointerAction::HoverOnly,
                );
            }
            PlanStep::Type { text, submit_enter } => {
                expected_texts.push(text.clone());
                let reaction_ms =
                    humanizer.reaction().as_secs_f64() * MS_PER_SEC * profile.reaction_scale;
                timeline.push_pause(reaction_ms);

                for keystroke in humanizer.typing_plan(&text) {
                    let wait_ms = keystroke.wait.as_secs_f64() * MS_PER_SEC;
                    let dwell_ms =
                        rng.gaussian(
                            HUMAN_TIMING.key_dwell_mean_ms,
                            HUMAN_TIMING.key_dwell_sigma_ms,
                        )
                        .clamp(
                            HUMAN_TIMING.key_dwell_bounds_ms.0,
                            HUMAN_TIMING.key_dwell_bounds_ms.1,
                        ) * profile.dwell_scale;
                    let label = match keystroke.action {
                        KeyAction::Type(ch) => ch.to_string(),
                        KeyAction::Backspace => "Backspace".to_owned(),
                        _ => String::new(),
                    };
                    if !label.is_empty() {
                        timeline.push_key(label, wait_ms, dwell_ms);
                    }
                }
                if submit_enter {
                    let enter_wait = rng
                        .gaussian(
                            HUMAN_TIMING.enter_wait_mean_ms,
                            HUMAN_TIMING.enter_wait_sigma_ms,
                        )
                        .clamp(
                            HUMAN_TIMING.enter_wait_bounds_ms.0,
                            HUMAN_TIMING.enter_wait_bounds_ms.1,
                        );
                    let enter_dwell = rng
                        .gaussian(
                            HUMAN_TIMING.enter_dwell_mean_ms,
                            HUMAN_TIMING.enter_dwell_sigma_ms,
                        )
                        .clamp(
                            HUMAN_TIMING.enter_dwell_bounds_ms.0,
                            HUMAN_TIMING.enter_dwell_bounds_ms.1,
                        );
                    timeline.push_key("Enter".to_owned(), enter_wait, enter_dwell);
                }
            }
            PlanStep::Scroll { dy } => {
                let pace = profile.scroll_pace.max(HUMAN_TIMING.min_scroll_pace);
                for notch in humanizer.scroll_plan(dy) {
                    let wait_ms = notch.wait.as_secs_f64() * MS_PER_SEC / pace;
                    timeline.push_scroll(notch.dy, wait_ms);
                }
            }
            PlanStep::Read { words } => {
                let wpm = profile.reading_wpm.max(HUMAN_TIMING.min_reading_wpm);
                let base_ms = (words / wpm) * MS_PER_MINUTE;
                let jitter =
                    rng.range(HUMAN_TIMING.reading_jitter.0, HUMAN_TIMING.reading_jitter.1);
                timeline.push_pause((base_ms * jitter).clamp(
                    HUMAN_TIMING.reading_bounds_ms.0,
                    HUMAN_TIMING.reading_bounds_ms.1,
                ));
            }
        }
    }

    let total_duration_ms = timeline.timestamp_ms();
    Ok(ScenarioOutput {
        events: timeline.finish(),
        stroke_target_widths: target_widths,
        expected_texts,
        total_duration_ms,
    })
}

/// Simulates the synthetic linear constant-speed baseline for `scenario` (negative class).
#[must_use]
pub fn simulate_linear_baseline(
    scenario: ScenarioKind,
    viewport: (f64, f64),
    seed: u64,
) -> ScenarioOutput {
    let plan = build_plan(scenario, viewport, seed);
    let mut timeline = TimelineBuilder::new();
    let mut target_widths = Vec::new();
    let mut expected_texts = Vec::new();

    timeline.anchor_at(plan.start);

    for step in plan.steps {
        match step {
            PlanStep::MoveAndClick { target } => {
                emit_linear_move(
                    &mut timeline,
                    &mut target_widths,
                    target,
                    LINEAR_BASELINE.pointer_speed_px_s,
                    PointerAction::Click,
                );
            }
            PlanStep::MoveHover { target } => {
                emit_linear_move(
                    &mut timeline,
                    &mut target_widths,
                    target,
                    LINEAR_BASELINE.pointer_speed_px_s,
                    PointerAction::HoverOnly,
                );
            }
            PlanStep::Type { text, submit_enter } => {
                expected_texts.push(text.clone());
                timeline.push_pause(LINEAR_BASELINE.type_initial_pause_ms);
                for ch in text.chars() {
                    timeline.push_key(
                        ch.to_string(),
                        LINEAR_BASELINE.key_wait_ms,
                        LINEAR_BASELINE.key_dwell_ms,
                    );
                }
                if submit_enter {
                    timeline.push_key(
                        "Enter".to_owned(),
                        LINEAR_BASELINE.key_wait_ms,
                        LINEAR_BASELINE.key_dwell_ms,
                    );
                }
            }
            PlanStep::Scroll { dy } => {
                let total = dy.abs();
                let sign = dy.signum();
                let mut done = 0.0;
                while done < total {
                    let step_dy = (total - done).min(LINEAR_BASELINE.scroll_notch_px);
                    done += step_dy;
                    timeline.push_scroll(sign * step_dy, LINEAR_BASELINE.scroll_wait_ms);
                }
            }
            PlanStep::Read { words } => {
                let fixed_ms = (words * LINEAR_BASELINE.read_ms_per_word).clamp(
                    LINEAR_BASELINE.read_bounds_ms.0,
                    LINEAR_BASELINE.read_bounds_ms.1,
                );
                timeline.push_pause(fixed_ms);
            }
        }
    }

    let total_duration_ms = timeline.timestamp_ms();
    ScenarioOutput {
        events: timeline.finish(),
        stroke_target_widths: target_widths,
        expected_texts,
        total_duration_ms,
    }
}

/// Whether a pointer approach concludes with a click or hovers in place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PointerAction {
    HoverOnly,
    Click,
}

fn emit_human_move(
    humanizer: &mut Humanizer,
    profile: &PersonaProfile,
    rng: &mut Rng,
    timeline: &mut TimelineBuilder,
    target_widths: &mut Vec<f64>,
    target: Rect,
    action: PointerAction,
) {
    let from = timeline
        .cursor()
        .unwrap_or_else(|| Point::new(target.x, target.y));
    let to = humanizer.target_point(target);
    let path = humanizer.mouse_path(from, to, target.width);
    for step in path {
        timeline.push_move(step.at, step.wait.as_secs_f64() * MS_PER_SEC);
    }
    target_widths.push(target.width.max(MIN_RECORDED_TARGET_WIDTH_PX));
    if action == PointerAction::Click {
        let settle_ms = rng.range(
            HUMAN_TIMING.click_settle_ms.0,
            HUMAN_TIMING.click_settle_ms.1,
        ) * profile.dwell_scale;
        let dwell_ms = humanizer.click_dwell().as_secs_f64() * MS_PER_SEC * profile.dwell_scale;
        timeline.push_click(to, settle_ms, dwell_ms);
    } else {
        timeline.reset_stroke();
    }
}

fn emit_linear_move(
    timeline: &mut TimelineBuilder,
    target_widths: &mut Vec<f64>,
    target: Rect,
    speed_px_s: f64,
    action: PointerAction,
) {
    let center = Point::new(
        target.x + target.width * CENTER_FACTOR,
        target.y + target.height * CENTER_FACTOR,
    );
    let from = timeline.cursor().unwrap_or(center);
    let distance = (center.x - from.x).hypot(center.y - from.y);
    target_widths.push(target.width.max(MIN_RECORDED_TARGET_WIDTH_PX));

    if distance < 1.0 {
        timeline.push_move(center, 0.0);
    } else {
        let speed = speed_px_s.max(LINEAR_BASELINE.min_pointer_speed_px_s);
        let total_ms = (distance / speed) * MS_PER_SEC;
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let count = ((total_ms / LINEAR_BASELINE.frame_step_ms).ceil() as usize).max(2);
        #[allow(clippy::cast_precision_loss)]
        let dt_ms = total_ms / count as f64;

        for idx in 1..=count {
            #[allow(clippy::cast_precision_loss)]
            let progress = idx as f64 / count as f64;
            let pt = Point::new(
                from.x + (center.x - from.x) * progress,
                from.y + (center.y - from.y) * progress,
            );
            timeline.push_move(pt, dt_ms);
        }
    }

    if action == PointerAction::Click {
        timeline.push_click(
            center,
            LINEAR_BASELINE.click_settle_ms,
            LINEAR_BASELINE.click_dwell_ms,
        );
    } else {
        timeline.reset_stroke();
    }
}
