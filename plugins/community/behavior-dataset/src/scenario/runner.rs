//! Human-simulated and linear baseline scenario execution engines.

use seleniumbase_rs::sb_cdp::human::behavior::{Humanizer, KeyAction};
use seleniumbase_rs::sb_cdp::human::humanize::Rng;
use seleniumbase_rs::sb_cdp::{Point, Rect};

use crate::error::Result;
use crate::event::TimelineBuilder;
use crate::persona::PersonaProfile;

use super::plan::build_plan;
use super::specs::{
    APPROACH_RNG_XOR_SALT, CENTER_FACTOR, HUMAN_TIMING, LINEAR_BASELINE,
    MIN_RECORDED_TARGET_WIDTH_PX, MS_PER_MINUTE, MS_PER_SEC, SIMULATE_RNG_XOR_SALT,
};
use super::types::{PlanStep, PointerAction, ScenarioKind, ScenarioOutput};

/// Simulates a single human pointer approach and click using `profile` and core `Humanizer`.
///
/// # Errors
///
/// Returns [`DatasetError::InvalidBehavior`](crate::DatasetError::InvalidBehavior) if `profile` parameters fail validation.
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
/// Returns [`DatasetError::InvalidBehavior`](crate::DatasetError::InvalidBehavior) if `profile` parameters fail validation.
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
                emit_human_typing(
                    &mut humanizer,
                    profile,
                    &mut rng,
                    &mut timeline,
                    &text,
                    if submit_enter {
                        SubmitBehavior::PressEnter
                    } else {
                        SubmitBehavior::None
                    },
                );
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum SubmitBehavior {
    None,
    PressEnter,
}

fn emit_human_typing(
    humanizer: &mut Humanizer,
    profile: &PersonaProfile,
    rng: &mut Rng,
    timeline: &mut TimelineBuilder,
    text: &str,
    submit: SubmitBehavior,
) {
    let reaction_ms = humanizer.reaction().as_secs_f64() * MS_PER_SEC * profile.reaction_scale;
    timeline.push_pause(reaction_ms);

    for keystroke in humanizer.typing_plan(text) {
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
    if submit == SubmitBehavior::PressEnter {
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
        let count = ceil_to_u32(total_ms / LINEAR_BASELINE.frame_step_ms).max(2);
        let count_f64 = f64::from(count);
        let dt_ms = total_ms / count_f64;

        for idx in 1..=count {
            let progress = f64::from(idx) / count_f64;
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

fn ceil_to_u32(value: f64) -> u32 {
    const MANTISSA_BITS: u32 = 52;
    const EXP_MASK: u64 = 0x7FF;
    const EXP_BIAS: u32 = 1023;
    const MANTISSA_MASK: u64 = (1_u64 << MANTISSA_BITS) - 1;

    let ceiled = value.ceil();
    if ceiled.is_nan() || ceiled <= 0.0 {
        return 0;
    }
    if ceiled >= f64::from(u32::MAX) {
        return u32::MAX;
    }
    let bits = ceiled.to_bits();
    let biased_exp = u32::try_from((bits >> MANTISSA_BITS) & EXP_MASK).unwrap_or(0);
    let Some(unbiased) = biased_exp.checked_sub(EXP_BIAS) else {
        return 0;
    };
    let mantissa = (bits & MANTISSA_MASK) | (1_u64 << MANTISSA_BITS);
    let shift = MANTISSA_BITS.saturating_sub(unbiased);
    u32::try_from(mantissa >> shift).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::ceil_to_u32;

    #[test]
    fn ceil_to_u32_handles_boundaries_and_special_floats() {
        assert_eq!(ceil_to_u32(f64::NEG_INFINITY), 0);
        assert_eq!(ceil_to_u32(-1.5), 0);
        assert_eq!(ceil_to_u32(-0.0), 0);
        assert_eq!(ceil_to_u32(0.0), 0);
        assert_eq!(ceil_to_u32(f64::MIN_POSITIVE), 1);
        assert_eq!(ceil_to_u32(1.0), 1);
        assert_eq!(ceil_to_u32(1.1), 2);
        assert_eq!(ceil_to_u32(f64::from(u32::MAX - 1)), u32::MAX - 1);
        assert_eq!(ceil_to_u32(f64::from(u32::MAX)), u32::MAX);
        assert_eq!(ceil_to_u32(1e300), u32::MAX);
        assert_eq!(ceil_to_u32(f64::INFINITY), u32::MAX);
        assert_eq!(ceil_to_u32(f64::NAN), 0);
    }
}
