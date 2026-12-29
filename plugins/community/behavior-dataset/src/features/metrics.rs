//! Stroke accumulation and kinematic metric calculations for feature extraction.

use crate::event::{
    BehaviorEvent, EventKind, GEOMETRY_EPSILON, MIN_DT_EPSILON, MIN_TARGET_WIDTH_PX,
};

const DEFAULT_TARGET_WIDTH_PX: f64 = 48.0;
const OVERSHOOT_MIN_DISTANCE_PX: f64 = 50.0;
const OVERSHOOT_THRESHOLD_PX: f64 = 2.0;
const TREMOR_WINDOW_LEN: usize = 3;

#[derive(Debug, Clone, Copy)]
struct StrokePoint {
    x: f64,
    y: f64,
    t_ms: f64,
}

#[derive(Debug, Default)]
pub(super) struct FeatureAccumulator {
    pub(super) pointer_event_count: usize,
    pub(super) scroll_event_count: usize,
    current_stroke: Vec<StrokePoint>,
    strokes: Vec<Vec<StrokePoint>>,
    velocities: Vec<f64>,
    accelerations: Vec<f64>,
    jerks: Vec<f64>,
    abs_curvatures: Vec<f64>,
    pub(super) key_dts: Vec<f64>,
    key_dwells: Vec<f64>,
    pub(super) backspace_count: usize,
    click_dwells: Vec<f64>,
    pub(super) total_scroll_dy: f64,
}

impl FeatureAccumulator {
    pub(super) fn visit(&mut self, event: &BehaviorEvent) {
        match event.kind {
            EventKind::PointerMove => {
                self.pointer_event_count += 1;
                if let (Some(x), Some(y)) = (event.x, event.y) {
                    let dx = event.dx.unwrap_or(0.0);
                    let dy = event.dy.unwrap_or(0.0);
                    if self.current_stroke.is_empty()
                        && (dx.abs() > GEOMETRY_EPSILON || dy.abs() > GEOMETRY_EPSILON)
                    {
                        self.current_stroke.push(StrokePoint {
                            x: x - dx,
                            y: y - dy,
                            t_ms: (event.timestamp_ms - event.dt_ms).max(0.0),
                        });
                    }
                    self.current_stroke.push(StrokePoint {
                        x,
                        y,
                        t_ms: event.timestamp_ms,
                    });
                }
                if event.dt_ms > 0.0 {
                    if let Some(velocity) = event.velocity_px_s {
                        self.velocities.push(velocity);
                    }
                    if let Some(accel) = event.acceleration_px_s2 {
                        self.accelerations.push(accel);
                    }
                    if let Some(jerk) = event.jerk_px_s3 {
                        self.jerks.push(jerk.abs());
                    }
                    if let Some(curvature) = event.curvature_rad {
                        self.abs_curvatures.push(curvature.abs());
                    }
                }
            }
            EventKind::MouseDown | EventKind::Pause => {
                self.flush_stroke();
            }
            EventKind::MouseUp => {
                self.flush_stroke();
                if let Some(dwell) = event.dwell_ms {
                    self.click_dwells.push(dwell);
                }
            }
            EventKind::KeyPress => {
                self.flush_stroke();
                self.key_dts.push(event.dt_ms);
                if let Some(dwell) = event.dwell_ms {
                    self.key_dwells.push(dwell);
                }
                if event.key.as_deref() == Some("Backspace") {
                    self.backspace_count += 1;
                }
            }
            EventKind::WheelScroll => {
                self.flush_stroke();
                self.scroll_event_count += 1;
                if let Some(dy) = event.scroll_dy {
                    self.total_scroll_dy += dy.abs();
                }
            }
        }
    }

    pub(super) fn flush_stroke(&mut self) {
        if self.current_stroke.len() >= 2 {
            let stroke = std::mem::take(&mut self.current_stroke);
            let arc = stroke_arc_length(&stroke);
            if arc > GEOMETRY_EPSILON {
                self.strokes.push(stroke);
            }
        } else {
            self.current_stroke.clear();
        }
    }

    pub(super) fn finalize(&self, target_widths: &[f64]) -> FinalizedMetrics {
        let mut euclidean_sum = 0.0;
        let mut arc_sum = 0.0;
        let mut fitts_sum = 0.0;
        let mut overshoot_count = 0usize;
        let mut tremor_sum = 0.0;
        let mut tremor_samples = 0usize;

        for (idx, stroke) in self.strokes.iter().enumerate() {
            let (Some(first), Some(last)) = (stroke.first(), stroke.last()) else {
                continue;
            };
            let euclid = (last.x - first.x).hypot(last.y - first.y);
            euclidean_sum += euclid;
            arc_sum += stroke_arc_length(stroke);

            let width = target_widths
                .get(idx)
                .copied()
                .unwrap_or(DEFAULT_TARGET_WIDTH_PX)
                .max(MIN_TARGET_WIDTH_PX);
            fitts_sum += (euclid / width + 1.0).log2();

            if stroke_overshoots(stroke, euclid) {
                overshoot_count += 1;
            }

            let (energy, count) = stroke_tremor_energy(stroke);
            tremor_sum += energy;
            tremor_samples += count;
        }

        let stroke_count = self.strokes.len();
        let straightness_index = if arc_sum > GEOMETRY_EPSILON {
            (euclidean_sum / arc_sum).clamp(0.0, 1.0)
        } else {
            1.0
        };
        let fitts_index_of_difficulty = safe_ratio(fitts_sum, stroke_count);
        let tremor_high_freq_energy = safe_ratio(tremor_sum, tremor_samples);
        let (mean_velocity_px_s, std_velocity_px_s) = mean_std(&self.velocities);
        let peak_velocity_px_s = self.velocities.iter().copied().fold(0.0, f64::max);
        let (mean_acceleration_px_s2, std_acceleration_px_s2) = mean_std(&self.accelerations);
        let peak_jerk_px_s3 = self.jerks.iter().copied().fold(0.0, f64::max);
        let (mean_abs_curvature_rad, std_curvature_rad) = mean_std(&self.abs_curvatures);
        let (inter_key_mean_ms, inter_key_std_ms) = mean_std(&self.key_dts);
        let (mean_key_dwell_ms, _) = mean_std(&self.key_dwells);
        let (mean_click_dwell_ms, _) = mean_std(&self.click_dwells);
        let typo_correction_rate = safe_count_ratio(self.backspace_count, self.key_dts.len());

        FinalizedMetrics {
            stroke_count,
            euclidean_distance_px: euclidean_sum,
            arc_length_px: arc_sum,
            straightness_index,
            fitts_index_of_difficulty,
            overshoot_count,
            peak_velocity_px_s,
            mean_velocity_px_s,
            std_velocity_px_s,
            mean_acceleration_px_s2,
            std_acceleration_px_s2,
            peak_jerk_px_s3,
            mean_abs_curvature_rad,
            std_curvature_rad,
            tremor_high_freq_energy,
            inter_key_mean_ms,
            inter_key_std_ms,
            mean_key_dwell_ms,
            typo_correction_rate,
            mean_click_dwell_ms,
        }
    }
}

pub(super) struct FinalizedMetrics {
    pub(super) stroke_count: usize,
    pub(super) euclidean_distance_px: f64,
    pub(super) arc_length_px: f64,
    pub(super) straightness_index: f64,
    pub(super) fitts_index_of_difficulty: f64,
    pub(super) overshoot_count: usize,
    pub(super) peak_velocity_px_s: f64,
    pub(super) mean_velocity_px_s: f64,
    pub(super) std_velocity_px_s: f64,
    pub(super) mean_acceleration_px_s2: f64,
    pub(super) std_acceleration_px_s2: f64,
    pub(super) peak_jerk_px_s3: f64,
    pub(super) mean_abs_curvature_rad: f64,
    pub(super) std_curvature_rad: f64,
    pub(super) tremor_high_freq_energy: f64,
    pub(super) inter_key_mean_ms: f64,
    pub(super) inter_key_std_ms: f64,
    pub(super) mean_key_dwell_ms: f64,
    pub(super) typo_correction_rate: f64,
    pub(super) mean_click_dwell_ms: f64,
}

fn stroke_arc_length(stroke: &[StrokePoint]) -> f64 {
    stroke
        .windows(2)
        .map(|pair| (pair[1].x - pair[0].x).hypot(pair[1].y - pair[0].y))
        .sum()
}

fn stroke_overshoots(stroke: &[StrokePoint], euclidean: f64) -> bool {
    if euclidean < OVERSHOOT_MIN_DISTANCE_PX {
        return false;
    }
    let Some(first) = stroke.first() else {
        return false;
    };
    let Some(last) = stroke.last() else {
        return false;
    };
    let ux = (last.x - first.x) / euclidean;
    let uy = (last.y - first.y) / euclidean;

    let max_excess = stroke
        .iter()
        .map(|pt| (pt.x - first.x) * ux + (pt.y - first.y) * uy - euclidean)
        .fold(0.0, f64::max);
    max_excess > OVERSHOOT_THRESHOLD_PX
}

fn stroke_tremor_energy(stroke: &[StrokePoint]) -> (f64, usize) {
    let mut sum = 0.0;
    let mut count = 0usize;
    for win in stroke.windows(TREMOR_WINDOW_LEN) {
        let dt1 = (win[1].t_ms - win[0].t_ms).max(0.0);
        let dt2 = (win[2].t_ms - win[1].t_ms).max(0.0);
        let span = dt1 + dt2;
        if span <= MIN_DT_EPSILON {
            continue;
        }
        let alpha = dt1 / span;
        let pred_x = win[0].x + (win[2].x - win[0].x) * alpha;
        let pred_y = win[0].y + (win[2].y - win[0].y) * alpha;
        let err_sq = (win[1].x - pred_x).powi(2) + (win[1].y - pred_y).powi(2);
        sum += err_sq;
        count += 1;
    }
    (sum, count)
}

pub(crate) fn usize_to_f64(value: usize) -> f64 {
    const TWO_POW_32: f64 = 4_294_967_296.0;
    let wide = u64::try_from(value).unwrap_or(u64::MAX);
    let hi = u32::try_from(wide >> 32).unwrap_or(u32::MAX);
    let lo = u32::try_from(wide & u64::from(u32::MAX)).unwrap_or(u32::MAX);
    f64::from(hi) * TWO_POW_32 + f64::from(lo)
}

fn safe_ratio(total: f64, count: usize) -> f64 {
    if count > 0 {
        total / usize_to_f64(count)
    } else {
        0.0
    }
}

fn safe_count_ratio(numerator: usize, denominator: usize) -> f64 {
    if denominator > 0 {
        usize_to_f64(numerator) / usize_to_f64(denominator)
    } else {
        0.0
    }
}

fn mean_std(values: &[f64]) -> (f64, f64) {
    if values.is_empty() {
        return (0.0, 0.0);
    }
    let count = usize_to_f64(values.len());
    let mean = values.iter().sum::<f64>() / count;
    let variance = values.iter().map(|val| (val - mean).powi(2)).sum::<f64>() / count;
    (mean, variance.sqrt())
}
