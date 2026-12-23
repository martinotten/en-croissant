//! Analysis → Report summary: accuracy cards, React-style evaluation chart
//! and annotation table.
//!
//! All formulas and series come from `ec_domain::report` (a port of
//! `EvalChart.tsx`, `gameStats.ts` and `phase.ts`). This module only draws the
//! chart with GPUI paths/canvas, maps pointer events to points and lays out
//! the React panel.

use crate::fonts::SymbolFallback;
use crate::i18n::text as t;
use crate::theme;
use crate::ui::activate_with_key;
use ec_domain::report::{
    AnnotationRow, ENDGAME_LABEL_KEY, EvalChartMode, EvalChartPoint, EvalChartSeries, GameStats,
    MIDDLEGAME_LABEL_KEY, TerminalKind, eval_chart_series, get_game_stats,
};
use ec_domain::{ScoreValue, Tree};
use gpui::{Bounds, Context, Div, PathBuilder, Pixels, Rgba, canvas, div, point, prelude::*, px};
use std::cell::RefCell;
use std::rc::Rc;

pub(crate) const CHART_HEIGHT: f32 = 210.0;
pub(crate) const CHART_PAD_X: f32 = 4.0;
pub(crate) const CHART_PAD_Y: f32 = 4.0;
const MATE_SCORE: f32 = 100.0;

// --- legacy comment-score helpers used by the eval bar and review ---------

pub(crate) fn eval_from_comment(comment: &str) -> Option<f32> {
    let marker = "[%eval";
    let mut found = None;
    let mut rest = comment;
    while let Some(start) = rest.find(marker) {
        let after = &rest[start + marker.len()..];
        let Some(end) = after.find(']') else {
            break;
        };
        if let Some(value) = parse_eval_token(after[..end].trim()) {
            found = Some(value);
        }
        rest = &after[end + 1..];
    }
    found
}

pub(crate) fn parse_eval_token(token: &str) -> Option<f32> {
    let token = token.split(',').next()?.trim();
    if let Ok(value) = token.parse::<f32>()
        && value.is_finite()
    {
        return Some(value);
    }
    let (outer_sign, body) = if let Some(rest) = token.strip_prefix('-') {
        (-1.0f32, rest.trim())
    } else if let Some(rest) = token.strip_prefix('+') {
        (1.0, rest.trim())
    } else {
        (1.0, token)
    };
    let mate = if let Some(rest) = body.strip_prefix('#') {
        rest
    } else {
        body.strip_prefix('M').or_else(|| body.strip_prefix('m'))?
    };
    let (inner_sign, digits) = if let Some(rest) = mate.strip_prefix('-') {
        (-1.0f32, rest.trim())
    } else if let Some(rest) = mate.strip_prefix('+') {
        (1.0, rest.trim())
    } else {
        (1.0, mate.trim())
    };
    let distance = digits.parse::<u32>().ok()?;
    if distance == 0 {
        return None;
    }
    Some(outer_sign * inner_sign * MATE_SCORE)
}

/// Parses an engine evaluation token (for example `+0.35`, `-M3` or `#-2`)
/// into a [`ScoreValue`] (centipawns or mate distance).
pub(crate) fn parse_engine_score(token: &str) -> Option<ScoreValue> {
    let token = token.split(',').next()?.trim();
    if let Ok(value) = token.parse::<f64>()
        && value.is_finite()
    {
        return Some(ScoreValue::Cp(value * 100.0));
    }
    let (outer_sign, body) = if let Some(rest) = token.strip_prefix('-') {
        (-1i32, rest.trim())
    } else if let Some(rest) = token.strip_prefix('+') {
        (1, rest.trim())
    } else {
        (1, token)
    };
    let mate = if let Some(rest) = body.strip_prefix('#') {
        rest
    } else {
        body.strip_prefix('M').or_else(|| body.strip_prefix('m'))?
    };
    let (inner_sign, digits) = if let Some(rest) = mate.strip_prefix('-') {
        (-1, rest.trim())
    } else if let Some(rest) = mate.strip_prefix('+') {
        (1, rest.trim())
    } else {
        (1, mate.trim())
    };
    let distance = digits.parse::<i32>().ok()?;
    if distance == 0 {
        return None;
    }
    Some(ScoreValue::Mate(outer_sign * inner_sign * distance))
}

/// React `formatScore` (`src/domain/score/format.ts`).
pub(crate) fn format_score(score: ScoreValue, precision: usize) -> String {
    match score {
        ScoreValue::Cp(cp) => {
            let magnitude = format!("{:.precision$}", (cp / 100.0).abs());
            if cp > 0.0 {
                format!("+{magnitude}")
            } else if cp < 0.0 {
                format!("-{magnitude}")
            } else {
                magnitude
            }
        }
        ScoreValue::Mate(mate) => {
            let magnitude = format!("M{}", mate.abs());
            if mate > 0 {
                format!("+{magnitude}")
            } else if mate < 0 {
                format!("-{magnitude}")
            } else {
                magnitude
            }
        }
    }
}

/// Evaluation number shown inside the eval bar (React `EvalBar` strips the
/// sign and shows one decimal / mate distance).
pub(crate) fn format_eval_bar_number(score: Option<ScoreValue>) -> String {
    let Some(score) = score else {
        return String::new();
    };
    match score {
        ScoreValue::Cp(cp) => format!("{:.1}", (cp / 100.0).abs()),
        ScoreValue::Mate(mate) => format!("M{}", mate.abs()),
    }
}

pub(crate) fn win_chance_percent(score: Option<ScoreValue>) -> f32 {
    match score {
        Some(ScoreValue::Cp(cp)) => ec_domain::get_win_chance(cp.clamp(-1000.0, 1000.0)) as f32,
        Some(ScoreValue::Mate(mate)) => {
            if mate > 0 {
                100.0
            } else {
                0.0
            }
        }
        None => 50.0,
    }
}

// --- chart geometry helpers (pure, unit-tested) ---------------------------

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct ChartGeometry {
    pub width: f32,
    pub height: f32,
    pub left: f32,
    pub top: f32,
    pub plot_w: f32,
    pub plot_h: f32,
}

impl ChartGeometry {
    pub(crate) fn new(width: f32) -> Self {
        let width = width.max(1.0);
        let plot_w = (width - CHART_PAD_X * 2.0).max(1.0);
        let plot_h = (CHART_HEIGHT - CHART_PAD_Y * 2.0).max(1.0);
        Self {
            width,
            height: CHART_HEIGHT,
            left: CHART_PAD_X,
            top: CHART_PAD_Y,
            plot_w,
            plot_h,
        }
    }

    /// Pixel x of data index `index` out of `count` points (Recharts category
    /// axis with zero padding; a single point sits at the centre).
    pub(crate) fn x_for_index(&self, index: usize, count: usize) -> f32 {
        if count <= 1 {
            return self.left + self.plot_w / 2.0;
        }
        let fraction = index as f32 / (count - 1) as f32;
        self.left + fraction * self.plot_w
    }

    /// Pixel y for a CP-mode y value in `[-1, 1]` (`+1` at the top).
    pub(crate) fn y_for_cp(&self, value: f32) -> f32 {
        let normalized = if value.is_finite() {
            value.clamp(-1.0, 1.0)
        } else {
            0.0
        };
        self.top + (1.0 - normalized) * 0.5 * self.plot_h
    }

    pub(crate) fn zero_y(&self) -> f32 {
        self.y_for_cp(0.0)
    }

    /// Point-to-pixel mapping for a CP chart point.
    pub(crate) fn point_for_cp(&self, index: usize, count: usize, value: f32) -> (f32, f32) {
        (self.x_for_index(index, count), self.y_for_cp(value))
    }

    /// Nearest data index for a pointer x coordinate (React uses the active
    /// categorical x label for hover/click). Returns `None` outside the plot.
    pub(crate) fn nearest_index(&self, x: f32, count: usize) -> Option<usize> {
        if count == 0 || !x.is_finite() {
            return None;
        }
        let right = self.left + self.plot_w;
        if x < self.left - 4.0 || x > right + 4.0 {
            return None;
        }
        if count == 1 {
            return Some(0);
        }
        let fraction = ((x - self.left) / self.plot_w).clamp(0.0, 1.0);
        Some((fraction * (count - 1) as f32).round() as usize)
    }
}

/// React's split-gradient boundary inside the area path's vertical bounds.
pub(crate) fn fill_split_y(area_top: f32, area_bottom: f32, gradient_offset: f64) -> f32 {
    let offset = if gradient_offset.is_finite() {
        gradient_offset.clamp(0.0, 1.0) as f32
    } else {
        0.0
    };
    area_top + offset * (area_bottom - area_top)
}

/// Monotone cubic segments (d3 `curveMonotoneX`-like) as cubic Bézier
/// control points `[start, control_a, control_b, end]`.
pub(crate) fn monotone_segments(points: &[(f32, f32)]) -> Vec<[(f32, f32); 4]> {
    let n = points.len();
    if n < 2 {
        return Vec::new();
    }
    let mut dx = Vec::with_capacity(n - 1);
    let mut slope = Vec::with_capacity(n - 1);
    for i in 0..n - 1 {
        let delta_x = (points[i + 1].0 - points[i].0).max(1e-6);
        dx.push(delta_x);
        slope.push((points[i + 1].1 - points[i].1) / delta_x);
    }
    let mut tangent = vec![0.0f32; n];
    tangent[0] = slope[0];
    tangent[n - 1] = slope[n - 2];
    for i in 1..n - 1 {
        let left = slope[i - 1];
        let right = slope[i];
        if left * right <= 0.0 {
            tangent[i] = 0.0;
        } else {
            let a = dx[i - 1];
            let b = dx[i];
            let w1 = (2.0 * b + a) / left;
            let w2 = (b + 2.0 * a) / right;
            tangent[i] = 3.0 * (a + b) / (w1 + w2);
        }
    }
    let mut segments = Vec::with_capacity(n - 1);
    for i in 0..n - 1 {
        let (x0, y0) = points[i];
        let (x1, y1) = points[i + 1];
        let step = dx[i] / 3.0;
        segments.push([
            (x0, y0),
            (x0 + step, y0 + tangent[i] * step),
            (x1 - step, y1 - tangent[i + 1] * step),
            (x1, y1),
        ]);
    }
    segments
}

fn cubic_at(segment: &[(f32, f32); 4], t: f32) -> (f32, f32) {
    let u = 1.0 - t;
    let [p0, c1, c2, p1] = *segment;
    let x = u * u * u * p0.0 + 3.0 * u * u * t * c1.0 + 3.0 * u * t * t * c2.0 + t * t * t * p1.0;
    let y = u * u * u * p0.1 + 3.0 * u * u * t * c1.1 + 3.0 * u * t * t * c2.1 + t * t * t * p1.1;
    (x, y)
}

/// Samples a monotone curve into a polyline (used for the split fill).
pub(crate) fn sample_monotone(points: &[(f32, f32)], steps_per_segment: usize) -> Vec<(f32, f32)> {
    let segments = monotone_segments(points);
    if segments.is_empty() {
        return points.to_vec();
    }
    let steps = steps_per_segment.max(1);
    let mut sampled = Vec::with_capacity(segments.len() * steps + 1);
    sampled.push(points[0]);
    for segment in &segments {
        for step in 1..=steps {
            sampled.push(cubic_at(segment, step as f32 / steps as f32));
        }
    }
    sampled
}

/// Clips a polygon to the half-plane above or below `split_y`.
pub(crate) fn clip_polygon(
    polygon: &[(f32, f32)],
    split_y: f32,
    keep_above: bool,
) -> Vec<(f32, f32)> {
    if polygon.is_empty() {
        return Vec::new();
    }
    let inside = |y: f32| {
        if keep_above {
            y <= split_y
        } else {
            y >= split_y
        }
    };
    let mut output = Vec::new();
    let mut previous = *polygon.last().unwrap();
    let mut previous_inside = inside(previous.1);
    for &current in polygon {
        let current_inside = inside(current.1);
        if current_inside != previous_inside {
            let dy = current.1 - previous.1;
            let t = if dy.abs() < 1e-6 {
                0.0
            } else {
                (split_y - previous.1) / dy
            };
            let x = previous.0 + (current.0 - previous.0) * t.clamp(0.0, 1.0);
            output.push((x, split_y));
        }
        if current_inside {
            output.push(current);
        }
        previous = current;
        previous_inside = current_inside;
    }
    output
}

fn build_fill_path(points: &[(f32, f32)], origin: (f32, f32), scale: f32) -> Option<gpui::Path> {
    if points.len() < 3 {
        return None;
    }
    let mut builder = PathBuilder::fill();
    let map = |p: (f32, f32)| point(px(origin.0 + p.0 * scale), px(origin.1 + p.1 * scale));
    builder.move_to(map(points[0]));
    for &p in points.iter().skip(1) {
        builder.line_to(map(p));
    }
    builder.close();
    builder.build().ok()
}

fn circle_points(cx: f32, cy: f32, radius: f32) -> Vec<(f32, f32)> {
    let mut points = Vec::with_capacity(20);
    for index in 0..20 {
        let angle = index as f32 / 20.0 * std::f32::consts::TAU;
        points.push((cx + radius * angle.cos(), cy + radius * angle.sin()));
    }
    points
}

fn draw_chart(
    bounds: Bounds<Pixels>,
    window: &mut gpui::Window,
    series: &EvalChartSeries,
    mode: EvalChartMode,
    hover: Option<usize>,
    current_node: usize,
) {
    let origin = (f32::from(bounds.origin.x), f32::from(bounds.origin.y));
    let width = f32::from(bounds.size.width);
    let geometry = ChartGeometry::new(width);
    let count = series.points.len();
    if count == 0 {
        return;
    }

    // Phase reference lines (dashed) and current-move line.
    for marker in series.phases.markers() {
        let Some(chart_point) = series.points.get(marker.ply) else {
            continue;
        };
        let x = geometry.x_for_index(chart_point.data_index, count);
        let mut builder = PathBuilder::stroke(px(1.)).dash_array(&[px(5.), px(5.)]);
        builder.move_to(point(px(origin.0 + x), px(origin.1 + geometry.top)));
        builder.line_to(point(
            px(origin.0 + x),
            px(origin.1 + geometry.top + geometry.plot_h),
        ));
        if let Ok(path) = builder.build() {
            window.paint_path(path, theme::chart_line());
        }
    }
    if let Some(current) = series
        .points
        .iter()
        .find(|point| point.node_id == current_node)
    {
        let x = geometry.x_for_index(current.data_index, count);
        let mut builder = PathBuilder::stroke(px(1.));
        builder.move_to(point(px(origin.0 + x), px(origin.1 + geometry.top)));
        builder.line_to(point(
            px(origin.0 + x),
            px(origin.1 + geometry.top + geometry.plot_h),
        ));
        if let Ok(path) = builder.build() {
            window.paint_path(path, theme::chart_current());
        }
    }
    if mode == EvalChartMode::Cp && series.points.iter().any(|point| point.y_value.is_some()) {
        let zero_y = geometry.zero_y();
        let mut builder = PathBuilder::stroke(px(1.));
        builder.move_to(point(px(origin.0 + geometry.left), px(origin.1 + zero_y)));
        builder.line_to(point(
            px(origin.0 + geometry.left + geometry.plot_w),
            px(origin.1 + zero_y),
        ));
        if let Ok(path) = builder.build() {
            window.paint_path(path, theme::chart_line().opacity(0.35));
        }
    }

    match mode {
        EvalChartMode::Cp => {
            // Split the series at missing ("none") values like connectNulls=false.
            let mut runs: Vec<Vec<(usize, f32)>> = Vec::new();
            let mut run: Vec<(usize, f32)> = Vec::new();
            for (index, point) in series.points.iter().enumerate() {
                if let Some(value) = point.y_value {
                    run.push((index, value as f32));
                } else if !run.is_empty() {
                    runs.push(std::mem::take(&mut run));
                }
            }
            if !run.is_empty() {
                runs.push(run);
            }
            for run in &runs {
                let pixel_points: Vec<(f32, f32)> = run
                    .iter()
                    .map(|&(index, value)| geometry.point_for_cp(index, count, value))
                    .collect();
                if pixel_points.len() >= 2 {
                    let sampled = sample_monotone(&pixel_points, 12);
                    let mut polygon = sampled.clone();
                    let zero_y = geometry.zero_y();
                    if let Some(last) = sampled.last() {
                        polygon.push((last.0, zero_y));
                    }
                    if let Some(first) = sampled.first() {
                        polygon.push((first.0, zero_y));
                    }
                    let min_y = pixel_points.iter().map(|p| p.1).fold(zero_y, f32::min);
                    let max_y = pixel_points.iter().map(|p| p.1).fold(zero_y, f32::max);
                    let split_y = fill_split_y(min_y, max_y, series.gradient_offset);
                    let above = clip_polygon(&polygon, split_y, true);
                    let below = clip_polygon(&polygon, split_y, false);
                    if let Some(path) = build_fill_path(&above, origin, 1.0) {
                        window.paint_path(path, theme::chart_white_fill().opacity(0.8));
                    }
                    if let Some(path) = build_fill_path(&below, origin, 1.0) {
                        window.paint_path(path, theme::chart_black_fill().opacity(0.8));
                    }
                    let mut builder = PathBuilder::stroke(px(2.));
                    let map = |p: (f32, f32)| point(px(origin.0 + p.0), px(origin.1 + p.1));
                    builder.move_to(map(pixel_points[0]));
                    for segment in monotone_segments(&pixel_points) {
                        builder.cubic_bezier_to(map(segment[3]), map(segment[1]), map(segment[2]));
                    }
                    if let Ok(path) = builder.build() {
                        window.paint_path(path, theme::chart_line());
                    }
                }
            }
            // Hover active dot (Recharts activeDot: white fill, series stroke).
            if let Some(index) = hover
                && let Some(point) = series.points.get(index)
                && let Some(value) = point.y_value
            {
                let (x, y) = geometry.point_for_cp(index, count, value as f32);
                let outer = circle_points(x, y, 4.5);
                if let Some(path) = build_fill_path(&outer, origin, 1.0) {
                    window.paint_path(path, theme::chart_line());
                }
                let inner = circle_points(x, y, 3.5);
                if let Some(path) = build_fill_path(&inner, origin, 1.0) {
                    window.paint_path(path, theme::background());
                }
            }
            // Coloured dots on annotated moves.
            for point in &series.points {
                if !point.is_basic_annotation {
                    continue;
                }
                let Some(value) = point.y_value else {
                    continue;
                };
                let Some(nag) = point.annotation_nag else {
                    continue;
                };
                let Some(color) = theme::annotation_color_strong(nag) else {
                    continue;
                };
                let (x, y) = geometry.point_for_cp(point.data_index, count, value as f32);
                let outer = circle_points(x, y, 4.5);
                if let Some(path) = build_fill_path(&outer, origin, 1.0) {
                    window.paint_path(path, theme::background());
                }
                let inner = circle_points(x, y, 3.5);
                if let Some(path) = build_fill_path(&inner, origin, 1.0) {
                    window.paint_path(path, color);
                }
            }
        }
        EvalChartMode::Wdl => {
            if !series.is_wdl_available() {
                return;
            }
            let y_from_percent = |percent: f32| {
                geometry.top + (1.0 - percent.clamp(0.0, 100.0) / 100.0) * geometry.plot_h
            };
            let mut runs: Vec<Vec<(usize, [f32; 3])>> = Vec::new();
            let mut run = Vec::new();
            for (index, point) in series.points.iter().enumerate() {
                if let Some(wdl) = point.wdl {
                    run.push((
                        index,
                        [
                            (wdl[0] / 10.0) as f32,
                            (wdl[1] / 10.0) as f32,
                            (wdl[2] / 10.0) as f32,
                        ],
                    ));
                } else if !run.is_empty() {
                    runs.push(std::mem::take(&mut run));
                }
            }
            if !run.is_empty() {
                runs.push(run);
            }
            let bands: [Rgba; 3] = theme::chart_wdl_bands();
            for run in &runs {
                if run.len() < 2 {
                    continue;
                }
                // Recharts percentage mode normalizes each point and stacks
                // White, Draw and Black from the bottom up.
                let mut white_outline: Option<Vec<(f32, f32)>> = None;
                for (band, color) in bands.iter().enumerate() {
                    let mut lower = Vec::new();
                    let mut upper = Vec::new();
                    for &(index, wdl) in run {
                        let x = geometry.x_for_index(index, count);
                        let total: f32 = wdl.iter().sum();
                        let scale = if total > 0.0 { 100.0 / total } else { 0.0 };
                        let bottom: f32 = wdl[..band].iter().sum::<f32>() * scale;
                        let top = bottom + wdl[band] * scale;
                        lower.push((x, y_from_percent(bottom)));
                        upper.push((x, y_from_percent(top)));
                    }
                    // Sample the band boundary curves for a smooth fill.
                    let lower_sampled = sample_monotone(&lower, 8);
                    let upper_sampled = sample_monotone(&upper, 8);
                    let mut polygon = lower_sampled;
                    polygon.extend(upper_sampled.into_iter().rev());
                    if let Some(path) = build_fill_path(&polygon, origin, 1.0) {
                        window.paint_path(path, *color);
                    }
                    if band == 0 {
                        white_outline = Some(polygon);
                    }
                }
                // The React white band is white at 0.8 opacity; a subtle 1px
                // outline keeps it legible on the white light-mode card.
                if let Some(polygon) = white_outline {
                    let mut builder = PathBuilder::stroke(px(1.));
                    let map = |p: (f32, f32)| point(px(origin.0 + p.0), px(origin.1 + p.1));
                    if let Some(&first) = polygon.first() {
                        builder.move_to(map(first));
                        for &p in polygon.iter().skip(1) {
                            builder.line_to(map(p));
                        }
                        builder.close();
                        if let Ok(path) = builder.build() {
                            window.paint_path(path, theme::chart_wdl_outline());
                        }
                    }
                }
            }
        }
    }
}

/// Places the hover tooltip inside the chart bounds, on the side of the
/// hovered point (flipping horizontally near the right edge and vertically
/// near the top/bottom), while keeping `avoid_top` clear for phase labels.
pub(crate) fn tooltip_position(
    point_x: f32,
    point_y: f32,
    chart_width: f32,
    chart_height: f32,
    tooltip_width: f32,
    tooltip_height: f32,
    avoid_top: f32,
) -> (f32, f32) {
    const MARGIN: f32 = 4.0;
    const GAP: f32 = 12.0;
    let max_x = (chart_width - tooltip_width - MARGIN).max(MARGIN);
    let right = point_x + GAP;
    let left = point_x - GAP - tooltip_width;
    let x = if right <= max_x {
        right
    } else if left >= MARGIN {
        left
    } else {
        (point_x - tooltip_width / 2.0).clamp(MARGIN, max_x)
    };
    let min_y = avoid_top.max(MARGIN);
    let max_y = (chart_height - tooltip_height - MARGIN).max(min_y);
    let below = point_y + GAP;
    let above = point_y - GAP - tooltip_height;
    let y = if point_y < chart_height * 0.5 {
        if below + tooltip_height <= chart_height - MARGIN {
            below
        } else {
            above
        }
    } else if above >= min_y {
        above
    } else if below + tooltip_height <= chart_height - MARGIN {
        below
    } else {
        above
    };
    (x.clamp(MARGIN, max_x), y.clamp(min_y, max_y))
}

/// Phase labels in the right third of the chart sit left of their line.
fn phase_label_on_left(fraction: f32) -> bool {
    fraction > 2.0 / 3.0
}

fn phase_label(key: &str) -> String {
    if key == MIDDLEGAME_LABEL_KEY {
        t("Middlegame").to_string()
    } else if key == ENDGAME_LABEL_KEY {
        t("Endgame").to_string()
    } else {
        t("Middlegame").to_string()
    }
}

fn point_annotation_color(point: &EvalChartPoint) -> Option<Rgba> {
    if point.annotation_color == "gray" {
        None
    } else {
        point.annotation_nag.and_then(theme::annotation_color_text)
    }
}

fn tooltip_eval_lines(point: &EvalChartPoint, mode: EvalChartMode) -> Vec<String> {
    // A `#0` on a checkmated position says "Checkmate", not "M0".
    if let Some(score) = point.score.filter(|_| point.terminal.is_none()) {
        match mode {
            EvalChartMode::Cp => {
                return vec![format!("{}: {}", t("Advantage"), format_score(score, 2))];
            }
            EvalChartMode::Wdl => {
                if let Some(percentages) = point.wdl_percentages() {
                    let format_percent = |value: f64| {
                        if (value.fract()).abs() < 1e-9 {
                            format!("{value:.0}")
                        } else {
                            format!("{value:.1}")
                        }
                    };
                    return vec![
                        format!("White: {}%", format_percent(percentages[0])),
                        format!("Draw: {}%", format_percent(percentages[1])),
                        format!("Black: {}%", format_percent(percentages[2])),
                    ];
                }
            }
        }
    }
    if let Some(terminal) = point.terminal {
        return vec![match terminal {
            TerminalKind::Checkmate => t("Checkmate").to_string(),
            TerminalKind::Stalemate => t("Stalemate").to_string(),
        }];
    }
    vec![t("Not analysed").to_string()]
}

/// Builds the report summary panel for `tree`.
pub(crate) fn panel(
    tree: &Tree,
    mode: EvalChartMode,
    hover: Option<usize>,
    chart_width: f32,
    current_node: usize,
    cx: &mut Context<super::Workspace>,
) -> Div {
    let stats: GameStats = get_game_stats(tree);
    let series = eval_chart_series(tree, mode);
    let mut content = div().flex().flex_col().gap(px(4.)).min_w_0().w_full();

    if stats.shows_accuracy_cards() {
        content = content.child(
            div()
                .flex()
                .gap(px(8.))
                .min_w_0()
                .w_full()
                .child(accuracy_card(
                    "white",
                    "White",
                    stats.white_cpl,
                    stats.white_accuracy,
                ))
                .child(accuracy_card(
                    "black",
                    "Black",
                    stats.black_cpl,
                    stats.black_accuracy,
                )),
        );
    }

    // Chart card.
    let mut mode_buttons = div().flex().items_center().gap(px(0.));
    for (value, label, debug) in [
        (EvalChartMode::Cp, "CP", "report-mode-cp"),
        (EvalChartMode::Wdl, "WDL", "report-mode-wdl"),
    ] {
        let selected = mode == value;
        let button = div()
            .id(debug)
            .debug_selector(move || debug.into())
            .role(gpui::Role::Button)
            .aria_label(label)
            .aria_selected(selected)
            .tab_index(0)
            .focus(|s| s.border_1().border_color(theme::focus_ring()))
            .flex()
            .items_center()
            .justify_center()
            .h(px(24.))
            .px(px(10.))
            .rounded(px(theme::RADIUS_XS))
            .cursor_pointer()
            .text_size(px(theme::scaled_font(theme::FONT_XS)))
            .font_weight(if selected {
                theme::WEIGHT_SEMIBOLD
            } else {
                theme::WEIGHT_REGULAR
            })
            .text_color(if selected {
                theme::text_bright()
            } else {
                theme::text()
            })
            .when(selected, |d| d.bg(theme::surface_hover()))
            .when(!selected, |d| d.hover(|s| s.bg(theme::surface_hover())))
            .child(label);
        let button = activate_with_key(button, cx, move |view, _, cx| {
            view.report_mode = value;
            view.chart_hover = None;
            cx.notify();
        })
        .on_click(cx.listener(move |view, _, _, cx| {
            view.report_mode = value;
            view.chart_hover = None;
            cx.notify();
        }));
        mode_buttons = mode_buttons.child(button);
    }
    let segmented = div()
        .flex()
        .items_center()
        .p(px(2.))
        .rounded(px(theme::RADIUS_XS))
        .bg(theme::surface_deep())
        .flex_none()
        .child(mode_buttons);

    let mut chart_card = div()
        .flex()
        .flex_col()
        .gap(px(6.))
        .min_w_0()
        .w_full()
        .p(px(10.))
        .rounded(px(theme::RADIUS_SM))
        .border_1()
        .border_color(theme::border())
        .bg(theme::background())
        .child(div().flex().items_center().min_w_0().child(segmented));

    if mode == EvalChartMode::Wdl && !series.is_wdl_available() {
        chart_card = chart_card.child(
            div()
                .debug_selector(|| "report-wdl-alert".into())
                .flex()
                .flex_col()
                .gap(px(4.))
                .min_w_0()
                .p(px(12.))
                .rounded(px(theme::RADIUS_SM))
                .border_1()
                .border_color(theme::border())
                .child(
                    div()
                        .text_size(px(theme::scaled_font(theme::FONT_SM)))
                        .font_weight(theme::WEIGHT_MEDIUM)
                        .text_color(theme::text())
                        .child(t("Enable WDL")),
                )
                .child(
                    div()
                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                        .text_color(theme::dimmed())
                        .child(t(
                            "You have to enable UCI_ShowWDL in the engine settings to use this feature.",
                        )),
                ),
        );
    } else {
        let bounds_rc: Rc<RefCell<Option<Bounds<Pixels>>>> = Rc::new(RefCell::new(None));
        let bounds_prepaint = Rc::clone(&bounds_rc);
        let bounds_move = Rc::clone(&bounds_rc);
        let bounds_click = Rc::clone(&bounds_rc);
        let paint_series = series.clone();
        let move_count = series.points.len();
        let click_nodes: Vec<usize> = series.points.iter().map(|point| point.node_id).collect();
        let move_nodes = click_nodes.clone();
        let chart_canvas = canvas(
            move |bounds, _, _| {
                *bounds_prepaint.borrow_mut() = Some(bounds);
            },
            move |bounds, _, window, _| {
                draw_chart(bounds, window, &paint_series, mode, hover, current_node);
            },
        )
        .absolute()
        .size_full();
        let hit_layer = div()
            .id("report-chart-hit")
            .debug_selector(|| "report-chart-hit".into())
            .absolute()
            .inset_0()
            .cursor_pointer()
            .on_mouse_move(
                cx.listener(move |view, event: &gpui::MouseMoveEvent, _, cx| {
                    let Some(bounds) = *bounds_move.borrow() else {
                        return;
                    };
                    let geometry = ChartGeometry::new(f32::from(bounds.size.width));
                    let x = f32::from(event.position.x - bounds.origin.x);
                    let next = geometry.nearest_index(x, move_count);
                    let width = f32::from(bounds.size.width);
                    if view.chart_hover != next || view.chart_width != width {
                        view.chart_hover = next;
                        view.chart_width = width;
                        cx.notify();
                    }
                }),
            )
            .on_hover(cx.listener(|view, hovered, _, cx| {
                if !hovered && view.chart_hover.is_some() {
                    view.chart_hover = None;
                    cx.notify();
                }
            }))
            .on_click(cx.listener(move |view, event: &gpui::ClickEvent, _, cx| {
                let Some(bounds) = *bounds_click.borrow() else {
                    return;
                };
                let geometry = ChartGeometry::new(f32::from(bounds.size.width));
                let x = f32::from(event.position().x - bounds.origin.x);
                if let Some(index) = geometry.nearest_index(x, move_count)
                    && let Some(&node_id) = move_nodes.get(index)
                {
                    view.navigate(
                        |tree| {
                            tree.select(node_id);
                        },
                        cx,
                    );
                }
            }));

        let mut chart_area = div()
            .relative()
            .w_full()
            .min_w_0()
            .h(px(CHART_HEIGHT))
            .when(mode == EvalChartMode::Wdl, |area| {
                area.bg(theme::chart_wdl_background())
            })
            .child(chart_canvas)
            .child(hit_layer);

        // Phase labels ("Middlegame", "Endgame") drawn at the top of each
        // dashed reference line.
        for marker in series.phases.markers() {
            let Some(point) = series.points.get(marker.ply) else {
                continue;
            };
            let fraction = if move_count <= 1 {
                0.5
            } else {
                point.data_index as f32 / (move_count - 1) as f32
            };
            let label = div()
                .debug_selector(move || format!("report-phase-{:?}", marker.phase))
                .absolute()
                .top(px(4.));
            // Labels go right of the line, or left of it near the right edge
            // so they are never clipped by the chart bounds.
            let label = if phase_label_on_left(fraction) {
                label.right(gpui::relative(1.0 - fraction)).mr(px(4.))
            } else {
                label.left(gpui::relative(fraction)).ml(px(4.))
            };
            chart_area = chart_area.child(
                label
                    .flex_none()
                    .whitespace_nowrap()
                    .text_size(px(theme::scaled_font(12.)))
                    .text_color(theme::chart_line())
                    .child(phase_label(marker.label_key)),
            );
        }

        // Hover tooltip.
        if let Some(index) = hover
            && let Some(point) = series.points.get(index)
            && (mode == EvalChartMode::Cp || series.is_wdl_available())
        {
            let geometry = ChartGeometry::new(chart_width.max(1.0));
            let x = geometry.x_for_index(index, move_count);
            let y = point
                .y_value
                .map(|value| geometry.y_for_cp(value as f32))
                .unwrap_or(geometry.zero_y());
            let title_color = point_annotation_color(point).unwrap_or_else(theme::text);
            let lines = tooltip_eval_lines(point, mode);
            let tooltip_width = 168.0f32.min((chart_width - 8.0).max(96.0));
            let tooltip_height = 16.0 + 2.0 + 18.0 * (1.0 + lines.len() as f32);
            let avoid_top = if series.phases.markers().is_empty() {
                4.0
            } else {
                22.0
            };
            let (left, top) = tooltip_position(
                x,
                y,
                chart_width.max(tooltip_width + 8.0),
                CHART_HEIGHT,
                tooltip_width,
                tooltip_height,
                avoid_top,
            );
            let mut tooltip = div()
                .id("report-chart-tooltip")
                .debug_selector(|| "report-chart-tooltip".into())
                .absolute()
                .left(px(left))
                .top(px(top))
                .w(px(tooltip_width))
                .flex()
                .flex_col()
                .gap(px(2.))
                .px(px(12.))
                .py(px(8.))
                .rounded(px(theme::RADIUS_MD))
                .border_1()
                .border_color(theme::border())
                .bg(theme::background())
                .shadow_md()
                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                .line_height(px(theme::scaled_font(18.)))
                .text_color(theme::text())
                .child(
                    div()
                        .font_weight(theme::WEIGHT_BOLD)
                        .text_color(title_color)
                        .child(point.label.clone()),
                );
            for line in lines {
                tooltip = tooltip.child(div().child(line));
            }
            chart_area = chart_area.child(tooltip);
        }

        // Invisible per-node hit markers keep the legacy `report-move-{id}`
        // debug selectors (and direct clicks) working alongside the canvas.
        if !tree.nodes()[0].children.is_empty() {
            let root_marker = div()
                .id("report-hit-root")
                .debug_selector(|| "report-move-0".into())
                .absolute()
                .left(px(0.))
                .top(px(CHART_HEIGHT / 2.0))
                .size(px(1.))
                .occlude()
                .on_click(cx.listener(|view, _, _, cx| {
                    cx.stop_propagation();
                    view.navigate(
                        |tree| {
                            tree.select(0);
                        },
                        cx,
                    );
                }));
            chart_area = chart_area.child(root_marker);
        }
        for (index, point) in series.points.iter().enumerate() {
            let fraction = if move_count <= 1 {
                0.5
            } else {
                point.data_index as f32 / (move_count - 1) as f32
            };
            let y = point
                .y_value
                .map(|value| ChartGeometry::new(1000.0).y_for_cp(value as f32))
                .unwrap_or(CHART_HEIGHT / 2.0);
            let node_id = point.node_id;
            let marker = div()
                .id(("report-hit", index))
                .debug_selector(move || format!("report-move-{node_id}"))
                .absolute()
                .left(gpui::relative(fraction))
                .top(px(y))
                .size(px(1.))
                .occlude()
                .on_click(cx.listener(move |view, _, _, cx| {
                    cx.stop_propagation();
                    view.navigate(
                        |tree| {
                            tree.select(node_id);
                        },
                        cx,
                    );
                }));
            chart_area = chart_area.child(marker);
        }

        chart_card = chart_card.child(chart_area);
    }

    content = content.child(chart_card);
    content = content.child(annotation_stats(&stats, cx));
    content
}

fn accuracy_card(side: &'static str, label: &'static str, cpl: f64, accuracy: f64) -> Div {
    div()
        .flex()
        .items_center()
        .justify_between()
        .gap(px(8.))
        .flex_1()
        .min_w_0()
        .p(px(8.))
        .rounded(px(theme::RADIUS_SM))
        .border_1()
        .border_color(theme::border())
        .bg(theme::background())
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(0.))
                .min_w_0()
                .child(
                    div()
                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                        .text_color(theme::dimmed())
                        .child(t(label).to_uppercase()),
                )
                .child(
                    div()
                        .text_size(px(theme::scaled_font(theme::FONT_SM)))
                        .text_color(theme::text())
                        .child(format!("{cpl:.1} ACPL")),
                ),
        )
        .child(
            div()
                .flex()
                .flex_col()
                .items_center()
                .gap(px(0.))
                .flex_none()
                .child(
                    div()
                        .debug_selector(move || format!("report-accuracy-{side}"))
                        .text_size(px(theme::scaled_font(theme::FONT_XL)))
                        .line_height(px(theme::scaled_font(24.)))
                        .text_color(theme::text())
                        .child(format!("{accuracy:.1}%")),
                )
                .child(
                    div()
                        .text_size(px(theme::scaled_font(theme::FONT_SM)))
                        .text_color(theme::dimmed())
                        .child(t("Accuracy")),
                ),
        )
}

fn annotation_stats(stats: &GameStats, cx: &mut Context<super::Workspace>) -> Div {
    let mut rows = div().flex().flex_col().w_full().min_w_0().p(px(12.));
    for row in &stats.annotation_rows {
        rows = rows.child(annotation_row(row, cx));
    }
    div()
        .flex()
        .flex_col()
        .w_full()
        .min_w_0()
        .rounded(px(theme::RADIUS_SM))
        .border_1()
        .border_color(theme::border())
        .bg(theme::background())
        .child(rows)
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct AnnotationRowColors {
    white: Rgba,
    glyph: Rgba,
    name: Rgba,
    black: Rgba,
}

/// React's ReportPanel `GameStats` colour rules: a row with any count colours
/// its glyph and name, each non-zero count is coloured, and zero counts stay
/// default text; rows with both counts zero are completely uncoloured.
fn annotation_row_colors(row: &AnnotationRow) -> AnnotationRowColors {
    let default = theme::text();
    let colored = theme::annotation_color(row.nag).unwrap_or(default);
    let row_has_moves = row.white + row.black > 0;
    AnnotationRowColors {
        white: if row.white > 0 { colored } else { default },
        glyph: if row_has_moves { colored } else { default },
        name: if row_has_moves { colored } else { default },
        black: if row.black > 0 { colored } else { default },
    }
}

fn annotation_row(row: &AnnotationRow, cx: &mut Context<super::Workspace>) -> Div {
    let colors = annotation_row_colors(row);
    let count_cell = |count: usize, is_white: bool, cx: &mut Context<super::Workspace>| {
        let clickable = count > 0;
        let count_color = if is_white { colors.white } else { colors.black };
        let glyph = row.glyph.to_string();
        let glyph_click = row.glyph.to_string();
        let aria = format!(
            "{} {} {}",
            count,
            t(row.translation_key),
            t(if is_white { "White" } else { "Black" })
        );
        let id = format!(
            "report-annotation-{}-{}",
            row.glyph,
            if is_white { "white" } else { "black" }
        );
        let cell = div()
            .id(id.clone())
            .debug_selector(move || id.clone())
            .role(gpui::Role::Button)
            .aria_label(aria)
            .tab_index(0)
            .focus(|s| s.border_1().border_color(theme::focus_ring()))
            .flex()
            .items_center()
            .justify_center()
            .w(gpui::relative(0.25))
            .flex_none()
            .py(px(4.))
            .rounded(px(theme::RADIUS_XS))
            .text_size(px(theme::scaled_font(theme::FONT_SM)))
            .text_color(count_color)
            .when(clickable, |d| {
                d.cursor_pointer().hover(|s| s.bg(theme::surface_hover()))
            })
            .child(count.to_string());
        if clickable {
            activate_with_key(cell, cx, move |view, _, cx| {
                view.go_to_annotation(&glyph, is_white, cx);
            })
            .on_click(cx.listener(move |view, _, _, cx| {
                view.go_to_annotation(&glyph_click, is_white, cx);
            }))
        } else {
            cell
        }
    };
    div()
        .flex()
        .items_center()
        .w_full()
        .min_w_0()
        .gap(px(0.))
        .child(count_cell(row.white, true, cx))
        .child(
            div()
                .flex()
                .items_center()
                .justify_center()
                .w(gpui::relative(0.17))
                .flex_none()
                .py(px(4.))
                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                .font_weight(theme::WEIGHT_BOLD)
                .text_color(colors.glyph)
                .symbol_fallback()
                .child(row.glyph),
        )
        .child(
            div()
                .flex()
                .items_center()
                .flex_1()
                .min_w_0()
                .py(px(4.))
                .truncate()
                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                .text_color(colors.name)
                .child(t(row.translation_key)),
        )
        .child(count_cell(row.black, false, cx))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ec_domain::Tree;

    #[test]
    fn parses_numeric_and_mate_eval_markup() {
        assert_eq!(eval_from_comment("[%eval +0.35,18]"), Some(0.35));
        assert_eq!(
            eval_from_comment("[%eval -1.25] [%clk 0:00:12]"),
            Some(-1.25)
        );
        assert_eq!(eval_from_comment("[%eval +0.3][%eval 0.75]"), Some(0.75));
        assert_eq!(eval_from_comment("[%eval #3]"), Some(MATE_SCORE));
        assert_eq!(eval_from_comment("[%eval #-2]"), Some(-MATE_SCORE));
        assert_eq!(eval_from_comment("[%eval -#4]"), Some(-MATE_SCORE));
        assert_eq!(eval_from_comment("[%eval M2]"), Some(MATE_SCORE));
        assert_eq!(eval_from_comment("[%eval -M5]"), Some(-MATE_SCORE));
        assert_eq!(eval_from_comment("[%eval nonsense]"), None);
        assert_eq!(eval_from_comment("[%eval #0]"), None);
        assert_eq!(eval_from_comment("[%clk 0:01:00]"), None);
        assert_eq!(parse_eval_token("NaN"), None);
    }

    #[test]
    fn engine_scores_and_react_format_score() {
        assert_eq!(parse_engine_score("+0.35"), Some(ScoreValue::Cp(35.0)));
        assert_eq!(parse_engine_score("-M3"), Some(ScoreValue::Mate(-3)));
        assert_eq!(parse_engine_score("#2"), Some(ScoreValue::Mate(2)));
        assert_eq!(parse_engine_score("0.00"), Some(ScoreValue::Cp(0.0)));
        assert_eq!(parse_engine_score("bestmove"), None);
        assert_eq!(format_score(ScoreValue::Cp(35.0), 2), "+0.35");
        assert_eq!(format_score(ScoreValue::Cp(-125.0), 2), "-1.25");
        assert_eq!(format_score(ScoreValue::Cp(0.0), 2), "0.00");
        assert_eq!(format_score(ScoreValue::Mate(3), 2), "+M3");
        assert_eq!(format_score(ScoreValue::Mate(-2), 2), "-M2");
        assert_eq!(format_eval_bar_number(Some(ScoreValue::Cp(40.0))), "0.4");
        assert_eq!(format_eval_bar_number(Some(ScoreValue::Mate(-3))), "M3");
        assert_eq!(format_eval_bar_number(None), "");
    }

    #[test]
    fn chart_geometry_maps_points_and_hit_tests() {
        let geometry = ChartGeometry::new(300.0);
        assert_eq!(geometry.left, CHART_PAD_X);
        assert_eq!(geometry.top, CHART_PAD_Y);
        assert!((geometry.x_for_index(0, 5) - CHART_PAD_X).abs() < 1e-5);
        assert!((geometry.x_for_index(4, 5) - (CHART_PAD_X + geometry.plot_w)).abs() < 1e-5);
        assert!((geometry.x_for_index(2, 5) - geometry.width / 2.0).abs() < 1e-5);
        assert!((geometry.y_for_cp(1.0) - CHART_PAD_Y).abs() < 1e-5);
        assert!((geometry.y_for_cp(-1.0) - (CHART_PAD_Y + geometry.plot_h)).abs() < 1e-5);
        assert!((geometry.zero_y() - geometry.height / 2.0).abs() < 1e-5);
        let (x, y) = geometry.point_for_cp(2, 5, 0.0);
        assert!((x - 150.0).abs() < 1e-5);
        assert!((y - geometry.zero_y()).abs() < 1e-5);

        assert_eq!(geometry.nearest_index(geometry.left, 5), Some(0));
        assert_eq!(
            geometry.nearest_index(geometry.width - geometry.left, 5),
            Some(4)
        );
        assert_eq!(geometry.nearest_index(geometry.width / 2.0, 5), Some(2));
        assert_eq!(geometry.nearest_index(0.0, 5), Some(0));
        assert_eq!(geometry.nearest_index(-20.0, 5), None);
        assert_eq!(geometry.nearest_index(400.0, 5), None);
        assert_eq!(geometry.nearest_index(150.0, 0), None);
    }

    #[test]
    fn gradient_split_and_polygon_clipping_follow_zero_line() {
        assert_eq!(fill_split_y(10.0, 110.0, 0.0), 10.0);
        assert_eq!(fill_split_y(10.0, 110.0, 1.0), 110.0);
        assert_eq!(fill_split_y(10.0, 110.0, 0.5), 60.0);

        let polygon = [(0.0, 0.0), (10.0, 0.0), (10.0, 10.0), (0.0, 10.0)];
        let above = clip_polygon(&polygon, 5.0, true);
        let below = clip_polygon(&polygon, 5.0, false);
        assert!(above.iter().all(|p| p.1 <= 5.0 + 1e-5));
        assert!(below.iter().all(|p| p.1 >= 5.0 - 1e-5));
        let area = |poly: &[(f32, f32)]| -> f32 {
            let mut sum = 0.0;
            for index in 0..poly.len() {
                let a = poly[index];
                let b = poly[(index + 1) % poly.len()];
                sum += a.0 * b.1 - b.0 * a.1;
            }
            sum.abs() / 2.0
        };
        assert!((area(&above) - 50.0).abs() < 1e-3);
        assert!((area(&below) - 50.0).abs() < 1e-3);
    }

    #[test]
    fn monotone_curve_passes_through_points() {
        let points = [(0.0, 50.0), (100.0, 20.0), (200.0, 70.0), (300.0, 30.0)];
        let sampled = sample_monotone(&points, 8);
        assert_eq!(sampled.first().copied(), Some(points[0]));
        assert_eq!(sampled.last().copied(), Some(points[3]));
        for point in &points {
            assert!(
                sampled
                    .iter()
                    .any(|sample| (sample.0 - point.0).abs() < 1e-3
                        && (sample.1 - point.1).abs() < 1e-3),
                "missing {point:?}"
            );
        }
        let segments = monotone_segments(&points);
        assert_eq!(segments.len(), 3);
        assert_eq!(segments[0][0], points[0]);
        assert_eq!(segments[2][3], points[3]);
        assert!(monotone_segments(&points[..1]).is_empty());
    }

    #[test]
    fn phase_labels_near_the_right_edge_flip_left() {
        assert!(!phase_label_on_left(0.0));
        assert!(!phase_label_on_left(0.6));
        assert!(phase_label_on_left(0.9));
        assert!(phase_label_on_left(1.0));
    }

    #[test]
    fn tooltip_stays_inside_chart_and_avoids_the_hovered_point() {
        // Right of the point when there is room.
        let (x, y) = tooltip_position(120.0, 100.0, 500.0, 210.0, 168.0, 54.0, 22.0);
        assert!(x > 120.0);
        assert!(x + 168.0 <= 496.0);
        assert!(y >= 22.0 && y + 54.0 <= 206.0);
        // Flips to the left near the right edge and stays inside bounds.
        let (x, y) = tooltip_position(470.0, 100.0, 500.0, 210.0, 168.0, 54.0, 22.0);
        assert!(x + 168.0 < 470.0);
        assert!(x >= 4.0);
        assert!(y + 54.0 <= 206.0);
        // Near the top, below the point so it clears the phase label area.
        let (_, y) = tooltip_position(200.0, 10.0, 500.0, 210.0, 168.0, 54.0, 22.0);
        assert!(y >= 22.0);
        assert!(y > 10.0);
        // Near the bottom, above the point.
        let (_, y) = tooltip_position(200.0, 195.0, 500.0, 210.0, 168.0, 54.0, 22.0);
        assert!(y + 54.0 < 195.0);
        assert!(y >= 22.0);
        // Taller WDL tooltip still clamps inside the chart.
        let (_, y) = tooltip_position(200.0, 10.0, 500.0, 210.0, 168.0, 90.0, 22.0);
        assert!(y + 90.0 <= 206.0);
    }

    #[test]
    fn annotation_row_colors_follow_react_rules() {
        let row = AnnotationRow {
            glyph: "!",
            name: "Good",
            translation_key: "Good",
            color: "teal",
            nag: 1,
            white: 2,
            black: 0,
        };
        let colored = theme::annotation_color(1).unwrap();
        let colors = annotation_row_colors(&row);
        assert_eq!(colors.white, colored);
        assert_eq!(colors.glyph, colored);
        assert_eq!(colors.name, colored);
        assert_eq!(colors.black, theme::text());

        let black_only = AnnotationRow {
            white: 0,
            black: 3,
            ..row
        };
        let colors = annotation_row_colors(&black_only);
        assert_eq!(colors.white, theme::text());
        assert_eq!(colors.glyph, colored);
        assert_eq!(colors.name, colored);
        assert_eq!(colors.black, colored);

        let zero = AnnotationRow {
            white: 0,
            black: 0,
            ..row
        };
        let colors = annotation_row_colors(&zero);
        assert_eq!(colors.white, theme::text());
        assert_eq!(colors.glyph, theme::text());
        assert_eq!(colors.name, theme::text());
        assert_eq!(colors.black, theme::text());
    }

    #[test]
    fn mixed_series_fill_split_matches_the_zero_line() {
        let tree = Tree::parse("1. e4 {[%eval +2.00]} e5 {[%eval -3.00]} 2. Nf3 {[%eval -1.00]} *")
            .unwrap();
        let series = eval_chart_series(&tree, EvalChartMode::Cp);
        let geometry = ChartGeometry::new(400.0);
        let zero_y = geometry.zero_y();
        let min_y = series
            .points
            .iter()
            .filter_map(|p| p.y_value)
            .map(|value| geometry.y_for_cp(value as f32))
            .fold(zero_y, f32::min);
        let max_y = series
            .points
            .iter()
            .filter_map(|p| p.y_value)
            .map(|value| geometry.y_for_cp(value as f32))
            .fold(zero_y, f32::max);
        let split_y = fill_split_y(min_y, max_y, series.gradient_offset);
        assert!((split_y - zero_y).abs() < 1e-3);
        assert!(series.gradient_offset > 0.0 && series.gradient_offset < 1.0);
    }

    #[test]
    fn tooltip_text_matches_react_eval_text() {
        let tree = Tree::parse("1. e4 {[%eval +0.50]} e5 {[%eval #-2]} 2. Nf3 *").unwrap();
        let series = eval_chart_series(&tree, EvalChartMode::Cp);
        assert_eq!(
            tooltip_eval_lines(&series.points[0], EvalChartMode::Cp),
            vec!["Advantage: +0.50"]
        );
        assert_eq!(
            tooltip_eval_lines(&series.points[1], EvalChartMode::Cp),
            vec!["Advantage: -M2"]
        );
        assert_eq!(
            tooltip_eval_lines(&series.points[2], EvalChartMode::Cp),
            vec!["Not analysed"]
        );
    }

    #[test]
    fn report_series_uses_stored_wdl_and_wdl_tooltip() {
        let mut tree = Tree::parse("1. e4 {[%eval +0.50]} e5 {[%eval -0.20]} *").unwrap();
        let analysis = vec![
            ec_domain::AnalysisStep {
                best: vec![ec_domain::AnalysisMove {
                    score: ScoreValue::Cp(20.0),
                    wdl: None,
                    uci_moves: Vec::new(),
                    san_moves: Vec::new(),
                }],
                novelty: false,
                is_sacrifice: false,
            },
            ec_domain::AnalysisStep {
                best: vec![ec_domain::AnalysisMove {
                    score: ScoreValue::Cp(50.0),
                    wdl: Some([650, 250, 100]),
                    uci_moves: Vec::new(),
                    san_moves: Vec::new(),
                }],
                novelty: false,
                is_sacrifice: false,
            },
            ec_domain::AnalysisStep {
                best: vec![ec_domain::AnalysisMove {
                    score: ScoreValue::Cp(-20.0),
                    wdl: None,
                    uci_moves: Vec::new(),
                    san_moves: Vec::new(),
                }],
                novelty: false,
                is_sacrifice: false,
            },
        ];
        tree.select(0);
        tree.apply_analysis(&analysis, ec_domain::ApplyOptions::default());
        let series = eval_chart_series(&tree, EvalChartMode::Wdl);
        assert!(series.is_wdl_available());
        assert_eq!(series.wdl_values(), vec![Some([650.0, 250.0, 100.0]), None]);
        assert_eq!(
            tooltip_eval_lines(&series.points[0], EvalChartMode::Wdl),
            vec!["White: 65%", "Draw: 25%", "Black: 10%"]
        );
        // Like React's getEvalText("wdl"), a scored node without WDL falls
        // back to "Not analysed".
        assert_eq!(
            tooltip_eval_lines(&series.points[1], EvalChartMode::Wdl),
            vec!["Not analysed"]
        );
    }

    #[test]
    fn panel_uses_domain_stats_and_annotation_rows() {
        let tree = Tree::parse("1. e4 {[%eval -1.00]} e5 {[%eval 0.00]} *").unwrap();
        let stats = get_game_stats(&tree);
        assert_eq!(stats.annotation_rows.len(), 6);
        assert_eq!(stats.annotation_rows[0].glyph, "!!");
        assert_eq!(stats.annotation_rows[5].glyph, "??");
        assert!(stats.white_accuracy > 0.0);
        assert!(stats.black_accuracy > 0.0);
    }
}
