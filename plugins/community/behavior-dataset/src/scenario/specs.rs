//! Static layout geometry, corpus samples, and timing specifications for scenario simulation.

use seleniumbase_rs::sb_cdp::Rect;

pub(super) const SEARCH_QUERIES: [&str; 6] = [
    "ergonomic mechanical keyboard wireless",
    "rust async stream processing guide",
    "noise cancelling headphones review 2026",
    "best espresso grinder for pour over",
    "synthetic behavioral dataset generation",
    "modular standing desk cable tray",
];

pub(super) const FULL_NAMES: [&str; 6] = [
    "Ada Lovelace",
    "Grace Hopper",
    "Alan Turing",
    "Margaret Hamilton",
    "Tim Berners-Lee",
    "Barbara Liskov",
];

pub(super) const EMAILS: [&str; 6] = [
    "ada.lovelace@example.org",
    "grace.hopper@example.com",
    "alan.turing@example.net",
    "m.hamilton@example.io",
    "tim.bl@example.org",
    "b.liskov@example.com",
];

pub(super) const DELIVERY_NOTES: [&str; 6] = [
    "Please leave the parcel by the side porch, and ring the bell once.",
    "Deliver after 2pm if possible. The gate code is 4829, thank you!",
    "Kindly handle with care; contact me by phone upon arrival.",
    "Leave at the reception desk, suite 304. No signature required.",
    "If nobody answers, please place it behind the planter by the steps.",
    "Morning delivery preferred! Please knock loudly on the front door.",
];

pub(super) const PROMO_CODES: [&str; 5] =
    ["SAVE20", "WELCOME10", "SPRING26", "VIPDEAL", "FREESHIP"];

pub(super) struct RelativeRect {
    pub(super) rx: f64,
    pub(super) ry: f64,
    pub(super) rw: f64,
    pub(super) rh: f64,
}

pub(super) struct TargetApproachSpec {
    pub(super) direction_chance: f64,
    pub(super) left_start_x: (f64, f64),
    pub(super) right_start_x: (f64, f64),
    pub(super) start_y: (f64, f64),
    pub(super) right_target_x: (f64, f64),
    pub(super) left_target_x: (f64, f64),
    pub(super) target_y: (f64, f64),
    pub(super) target_w: (f64, f64),
    pub(super) target_h: (f64, f64),
}

pub(super) struct ArticleScrollSpec {
    pub(super) start_x: (f64, f64),
    pub(super) start_y: (f64, f64),
    pub(super) four_chunk_chance: f64,
    pub(super) short_chunks: usize,
    pub(super) long_chunks: usize,
    pub(super) hover_rect: RelativeRect,
    pub(super) chunk_words: (f64, f64),
    pub(super) scroll_down_px: (f64, f64),
    pub(super) backtrack_chance: f64,
    pub(super) backtrack_px: (f64, f64),
    pub(super) closing_words: (f64, f64),
}

pub(super) struct SearchBrowseSpec {
    pub(super) start_x: (f64, f64),
    pub(super) start_y: (f64, f64),
    pub(super) search_box: RelativeRect,
    pub(super) result_rx: f64,
    pub(super) result_ry: (f64, f64),
    pub(super) result_rw: f64,
    pub(super) result_rh: (f64, f64),
    pub(super) preview_words: (f64, f64),
    pub(super) scroll_px: (f64, f64),
    pub(super) result_words: (f64, f64),
}

pub(super) struct CheckoutSpec {
    pub(super) start_x: (f64, f64),
    pub(super) start_y: (f64, f64),
    pub(super) add_cart: RelativeRect,
    pub(super) promo_field: RelativeRect,
    pub(super) note_field: RelativeRect,
    pub(super) place_order: RelativeRect,
    pub(super) cart_read_words: (f64, f64),
    pub(super) scroll_px: (f64, f64),
}

pub(super) struct HumanTimingSpec {
    pub(super) distraction_scale: f64,
    pub(super) distraction_mean_ms: f64,
    pub(super) distraction_sigma_ms: f64,
    pub(super) distraction_bounds_ms: (f64, f64),
    pub(super) key_dwell_mean_ms: f64,
    pub(super) key_dwell_sigma_ms: f64,
    pub(super) key_dwell_bounds_ms: (f64, f64),
    pub(super) enter_wait_mean_ms: f64,
    pub(super) enter_wait_sigma_ms: f64,
    pub(super) enter_wait_bounds_ms: (f64, f64),
    pub(super) enter_dwell_mean_ms: f64,
    pub(super) enter_dwell_sigma_ms: f64,
    pub(super) enter_dwell_bounds_ms: (f64, f64),
    pub(super) min_scroll_pace: f64,
    pub(super) min_reading_wpm: f64,
    pub(super) reading_jitter: (f64, f64),
    pub(super) reading_bounds_ms: (f64, f64),
    pub(super) click_settle_ms: (f64, f64),
}

pub(super) struct LinearBaselineSpec {
    pub(super) pointer_speed_px_s: f64,
    pub(super) min_pointer_speed_px_s: f64,
    pub(super) type_initial_pause_ms: f64,
    pub(super) key_wait_ms: f64,
    pub(super) key_dwell_ms: f64,
    pub(super) scroll_notch_px: f64,
    pub(super) scroll_wait_ms: f64,
    pub(super) read_ms_per_word: f64,
    pub(super) read_bounds_ms: (f64, f64),
    pub(super) frame_step_ms: f64,
    pub(super) click_settle_ms: f64,
    pub(super) click_dwell_ms: f64,
}

pub(super) const PLAN_RNG_XOR_SALT: u64 = 0xA24B_AED4_963E_E407;
pub(super) const APPROACH_RNG_XOR_SALT: u64 = 0xD1B5_4A32_D192_ED03;
pub(super) const SIMULATE_RNG_XOR_SALT: u64 = 0x94D0_49BB_1331_11EB;
pub(super) const MIN_VIEWPORT_WIDTH_PX: f64 = 320.0;
pub(super) const MIN_VIEWPORT_HEIGHT_PX: f64 = 480.0;
const MIN_TARGET_WIDTH_PX: f64 = 24.0;
const MIN_TARGET_HEIGHT_PX: f64 = 20.0;
const VIEWPORT_MARGIN_PX: f64 = 16.0;
const VIEWPORT_INSET_PX: f64 = 32.0;
pub(super) const MIN_RECORDED_TARGET_WIDTH_PX: f64 = 4.0;
pub(super) const CENTER_FACTOR: f64 = 0.5;
pub(super) const MS_PER_SEC: f64 = 1000.0;
pub(crate) const MS_PER_MINUTE: f64 = 60_000.0;

pub(super) const TARGET_APPROACH_SPEC: TargetApproachSpec = TargetApproachSpec {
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

pub(super) const FORM_START_X: (f64, f64) = (0.20, 0.80);
pub(super) const FORM_START_Y: (f64, f64) = (0.10, 0.25);
pub(super) const FORM_NAME_FIELD: RelativeRect = RelativeRect {
    rx: 0.22,
    ry: 0.24,
    rw: 0.50,
    rh: 0.055,
};
pub(super) const FORM_EMAIL_FIELD: RelativeRect = RelativeRect {
    rx: 0.22,
    ry: 0.36,
    rw: 0.50,
    rh: 0.055,
};
pub(super) const FORM_NOTE_FIELD: RelativeRect = RelativeRect {
    rx: 0.22,
    ry: 0.49,
    rw: 0.52,
    rh: 0.13,
};
pub(super) const FORM_SUBMIT_BUTTON: RelativeRect = RelativeRect {
    rx: 0.36,
    ry: 0.70,
    rw: 0.22,
    rh: 0.06,
};

pub(super) const ARTICLE_SCROLL_SPEC: ArticleScrollSpec = ArticleScrollSpec {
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

pub(super) const SEARCH_BROWSE_SPEC: SearchBrowseSpec = SearchBrowseSpec {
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

pub(super) const CHECKOUT_SPEC: CheckoutSpec = CheckoutSpec {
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

pub(super) const HUMAN_TIMING: HumanTimingSpec = HumanTimingSpec {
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

pub(super) const LINEAR_BASELINE: LinearBaselineSpec = LinearBaselineSpec {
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

pub(super) fn rect_in_viewport(vw: f64, vh: f64, rel: &RelativeRect) -> Rect {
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
