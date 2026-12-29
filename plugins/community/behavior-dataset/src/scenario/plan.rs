//! Deterministic workflow plan generators for each scenario kind.

use seleniumbase_rs::sb_cdp::Point;
use seleniumbase_rs::sb_cdp::human::humanize::Rng;

use super::specs::{
    ARTICLE_SCROLL_SPEC, CHECKOUT_SPEC, DELIVERY_NOTES, EMAILS, FORM_EMAIL_FIELD, FORM_NAME_FIELD,
    FORM_NOTE_FIELD, FORM_START_X, FORM_START_Y, FORM_SUBMIT_BUTTON, FULL_NAMES,
    MIN_VIEWPORT_HEIGHT_PX, MIN_VIEWPORT_WIDTH_PX, PLAN_RNG_XOR_SALT, PROMO_CODES, RelativeRect,
    SEARCH_BROWSE_SPEC, SEARCH_QUERIES, TARGET_APPROACH_SPEC, rect_in_viewport,
};
use super::types::{PlanStep, ScenarioKind, ScenarioPlan};

pub(super) fn build_plan(scenario: ScenarioKind, viewport: (f64, f64), seed: u64) -> ScenarioPlan {
    let mut rng = Rng::new(seed ^ PLAN_RNG_XOR_SALT);
    let (vw, vh) = (
        viewport.0.max(MIN_VIEWPORT_WIDTH_PX),
        viewport.1.max(MIN_VIEWPORT_HEIGHT_PX),
    );

    match scenario {
        ScenarioKind::TargetApproachClick => build_target_approach_plan(vw, vh, &mut rng),
        ScenarioKind::FormEntry => build_form_entry_plan(vw, vh, &mut rng),
        ScenarioKind::ArticleReadingScroll => build_article_reading_plan(vw, vh, &mut rng),
        ScenarioKind::SearchAndBrowse => build_search_and_browse_plan(vw, vh, &mut rng),
        ScenarioKind::CheckoutFlow => build_checkout_flow_plan(vw, vh, &mut rng),
    }
}

fn build_target_approach_plan(vw: f64, vh: f64, rng: &mut Rng) -> ScenarioPlan {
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
        &RelativeRect {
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

fn build_form_entry_plan(vw: f64, vh: f64, rng: &mut Rng) -> ScenarioPlan {
    let start = Point::new(
        vw * rng.range(FORM_START_X.0, FORM_START_X.1),
        vh * rng.range(FORM_START_Y.0, FORM_START_Y.1),
    );
    let name = (*rng.pick(&FULL_NAMES)).to_owned();
    let email = (*rng.pick(&EMAILS)).to_owned();
    let note = (*rng.pick(&DELIVERY_NOTES)).to_owned();

    let f1 = rect_in_viewport(vw, vh, &FORM_NAME_FIELD);
    let f2 = rect_in_viewport(vw, vh, &FORM_EMAIL_FIELD);
    let f3 = rect_in_viewport(vw, vh, &FORM_NOTE_FIELD);
    let submit = rect_in_viewport(vw, vh, &FORM_SUBMIT_BUTTON);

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

fn build_article_reading_plan(vw: f64, vh: f64, rng: &mut Rng) -> ScenarioPlan {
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
        target: rect_in_viewport(vw, vh, &ARTICLE_SCROLL_SPEC.hover_rect),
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

fn build_search_and_browse_plan(vw: f64, vh: f64, rng: &mut Rng) -> ScenarioPlan {
    let start = Point::new(
        vw * rng.range(SEARCH_BROWSE_SPEC.start_x.0, SEARCH_BROWSE_SPEC.start_x.1),
        vh * rng.range(SEARCH_BROWSE_SPEC.start_y.0, SEARCH_BROWSE_SPEC.start_y.1),
    );
    let query = (*rng.pick(&SEARCH_QUERIES)).to_owned();
    let search_box = rect_in_viewport(vw, vh, &SEARCH_BROWSE_SPEC.search_box);
    let result_card = rect_in_viewport(
        vw,
        vh,
        &RelativeRect {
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

fn build_checkout_flow_plan(vw: f64, vh: f64, rng: &mut Rng) -> ScenarioPlan {
    let start = Point::new(
        vw * rng.range(CHECKOUT_SPEC.start_x.0, CHECKOUT_SPEC.start_x.1),
        vh * rng.range(CHECKOUT_SPEC.start_y.0, CHECKOUT_SPEC.start_y.1),
    );
    let add_cart = rect_in_viewport(vw, vh, &CHECKOUT_SPEC.add_cart);
    let promo_field = rect_in_viewport(vw, vh, &CHECKOUT_SPEC.promo_field);
    let note_field = rect_in_viewport(vw, vh, &CHECKOUT_SPEC.note_field);
    let place_order = rect_in_viewport(vw, vh, &CHECKOUT_SPEC.place_order);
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
