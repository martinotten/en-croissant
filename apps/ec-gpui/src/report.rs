//! Main-line evaluation graph and game report summary.
//!
//! The report annotations write `[%eval ...]` comments and move-quality NAGs
//! directly into the game tree, so this module derives the graph, accuracy and
//! annotation counts from the tree itself (including `[%eval ...]` comments
//! imported from PGN). It only renders and navigates; it never starts an
//! engine.

use crate::i18n::text as t;
use crate::theme;
use crate::ui::activate_with_key;
use ec_domain::{Node, ScoreValue, Tree, get_accuracy, get_cp_loss};
use gpui::{Div, Rgba, div, prelude::*, px};
use shakmaty::Color;

const PLOT_HEIGHT: f32 = 144.0;
const PLOT_HALF: f32 = PLOT_HEIGHT / 2.0;
const MAX_PLOT_LIMIT: f32 = 6.0;
const MATE_SCORE: f32 = 100.0;
const INITIAL_CP: f32 = 15.0;

/// Basic move-quality annotations in the React `ANNOTATION_INFO` order:
/// glyph, NAG, translation key.
const BASIC_ANNOTATIONS: [(&str, u8, &str); 6] = [
    ("!!", 3, "Brilliant"),
    ("!", 1, "Good"),
    ("!?", 5, "Interesting"),
    ("?!", 6, "Dubious"),
    ("?", 2, "Mistake"),
    ("??", 4, "Blunder"),
];

#[derive(Clone, Debug, PartialEq)]
struct MainlineMove {
    id: usize,
    label: String,
    /// `Some(true)` for a white move, `Some(false)` for black, `None` for the
    /// starting position.
    white_moved: Option<bool>,
    score: Option<f32>,
    score_value: Option<ScoreValue>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct GameStats {
    pub(crate) white_cpl: f64,
    pub(crate) black_cpl: f64,
    pub(crate) white_accuracy: f64,
    pub(crate) black_accuracy: f64,
    /// Counts indexed like [`BASIC_ANNOTATIONS`].
    pub(crate) white_annotations: [usize; 6],
    pub(crate) black_annotations: [usize; 6],
}

impl Default for GameStats {
    fn default() -> Self {
        Self {
            white_cpl: 0.0,
            black_cpl: 0.0,
            white_accuracy: 0.0,
            black_accuracy: 0.0,
            white_annotations: [0; 6],
            black_annotations: [0; 6],
        }
    }
}

/// Renders the report summary (accuracy, eval graph and annotation counts) for
/// the active game.
pub fn panel(tree: &ec_domain::Tree, cx: &mut gpui::Context<super::Workspace>) -> gpui::Div {
    let line = mainline(tree);
    let stats = stats_for(tree, &line);
    let limit = plot_limit(line.iter().filter_map(|entry| entry.score));
    let has_scores = line.iter().any(|entry| entry.score.is_some());
    let current = tree.current();

    let mut content = div().flex().flex_col().gap_3().min_w_0();

    if stats.white_accuracy > 0.0 && stats.black_accuracy > 0.0 {
        content = content.child(
            div()
                .flex()
                .gap(px(8.))
                .min_w_0()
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

    let mut legend = div()
        .flex()
        .flex_col()
        .gap_1()
        .min_w_0()
        .child(
            div()
                .text_size(px(theme::FONT_SM))
                .font_weight(theme::WEIGHT_MEDIUM)
                .child(t("Evaluation plot")),
        )
        .child(
            div()
                .text_size(px(theme::FONT_XS))
                .text_color(theme::dimmed())
                .child(
                    t("White perspective · ±{limit} pawns · click a column to open the position")
                        .replace("{limit}", &format!("{limit:.1}")),
                ),
        );
    if !has_scores {
        legend = legend.child(
            div()
                .text_size(px(theme::FONT_XS))
                .text_color(theme::warning())
                .child(t(
                    "No evaluations yet — generate a report or add [%eval ...] PGN comments.",
                )),
        );
    }

    let mut plot = div().flex().flex_none().gap_1();
    for entry in &line {
        let selected = entry.id == current;
        let (top, bar_height, remaining, color) = bar_layout(entry.score, limit);
        let value_color: Rgba = match entry.score {
            Some(score) if score > 0.0 => theme::success(),
            Some(score) if score < 0.0 => theme::danger(),
            _ => theme::dimmed(),
        };
        let value = entry
            .score
            .map(format_eval)
            .unwrap_or_else(|| "—".to_owned());
        let id = entry.id;
        let track = div()
            .w(px(42.))
            .h(px(PLOT_HEIGHT))
            .flex()
            .flex_col()
            .items_center()
            .rounded_md()
            .bg(theme::surface_deep())
            .child(div().h(px(top)))
            .child(div().w(px(28.)).h(px(bar_height)).rounded_md().bg(color))
            .child(div().h(px(remaining)));
        let column = div()
            .id(("report-move", id))
            .debug_selector(|| format!("report-move-{id}"))
            .role(gpui::Role::Button)
            .aria_label(format!("{} {}", entry.label, value))
            .aria_selected(selected)
            .tab_index(0)
            .focus(|style| style.bg(theme::surface_hover()))
            .flex()
            .flex_col()
            .items_center()
            .gap_1()
            .w(px(58.))
            .flex_none()
            .p_1()
            .rounded_md()
            .cursor_pointer()
            .hover(|style| style.bg(theme::surface_hover()))
            .when(selected, |column| column.bg(theme::primary()))
            .child(
                div()
                    .text_size(px(theme::FONT_XS))
                    .whitespace_nowrap()
                    .child(entry.label.clone()),
            )
            .child(track)
            .child(
                div()
                    .text_size(px(theme::FONT_XS))
                    .text_color(value_color)
                    .child(value),
            );
        let column = activate_with_key(column, cx, move |view, _, cx| {
            view.navigate(
                |tree| {
                    tree.select(id);
                },
                cx,
            );
        })
        .on_click(cx.listener(move |view, _, _, cx| {
            view.navigate(
                |tree| {
                    tree.select(id);
                },
                cx,
            );
        }));
        plot = plot.child(column);
    }

    let plot_scroll = div()
        .id("report-plot")
        .flex()
        .min_w_0()
        .overflow_x_scroll()
        .child(plot);

    content = content.child(
        div()
            .flex()
            .flex_col()
            .gap_2()
            .min_w_0()
            .p(px(theme::SPACE_MD))
            .rounded(px(theme::RADIUS_SM))
            .border_1()
            .border_color(theme::border())
            .bg(theme::surface())
            .child(legend)
            .child(plot_scroll),
    );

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
        .p(px(theme::SPACE_SM))
        .rounded(px(theme::RADIUS_SM))
        .border_1()
        .border_color(theme::border())
        .bg(theme::surface())
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(2.))
                .min_w_0()
                .child(
                    div()
                        .text_size(px(theme::FONT_XS))
                        .text_color(theme::dimmed())
                        .child(t(label)),
                )
                .child(
                    div()
                        .text_size(px(theme::FONT_SM))
                        .text_color(theme::text())
                        .child(format!("{cpl:.1} ACPL")),
                ),
        )
        .child(
            div()
                .flex()
                .flex_col()
                .items_center()
                .gap(px(2.))
                .flex_none()
                .child(
                    div()
                        .debug_selector(move || format!("report-accuracy-{side}"))
                        .text_size(px(theme::FONT_XL))
                        .child(format!("{accuracy:.1}%")),
                )
                .child(
                    div()
                        .text_size(px(theme::FONT_SM))
                        .text_color(theme::dimmed())
                        .child(t("Accuracy")),
                ),
        )
}

fn annotation_stats(stats: &GameStats, cx: &mut gpui::Context<super::Workspace>) -> Div {
    let mut rows = div()
        .flex()
        .flex_col()
        .gap(px(2.))
        .min_w_0()
        .p(px(theme::SPACE_MD));
    for (index, (glyph, nag, label)) in BASIC_ANNOTATIONS.into_iter().enumerate() {
        let white = stats.white_annotations[index];
        let black = stats.black_annotations[index];
        let color = theme::annotation_color(nag);
        let text_color = if white + black > 0 {
            color.unwrap_or_else(theme::text)
        } else {
            theme::dimmed()
        };
        let mut count_cell = |id: String, count: usize, is_white: bool| {
            let clickable = count > 0;
            let aria = format!(
                "{} {} {}",
                count,
                t(label),
                t(if is_white { "White" } else { "Black" })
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
                .flex_1()
                .min_w_0()
                .py(px(4.))
                .rounded(px(theme::RADIUS_XS))
                .text_size(px(theme::FONT_SM))
                .text_color(if clickable {
                    text_color
                } else {
                    theme::dimmed()
                })
                .when(clickable, |d| {
                    d.cursor_pointer().hover(|s| s.bg(theme::surface_hover()))
                })
                .child(count.to_string());
            if clickable {
                let glyph_key = glyph.to_string();
                let glyph_click = glyph.to_string();
                activate_with_key(cell, cx, move |view, _, cx| {
                    view.go_to_annotation(&glyph_key, is_white, cx);
                })
                .on_click(cx.listener(move |view, _, _, cx| {
                    view.go_to_annotation(&glyph_click, is_white, cx);
                }))
            } else {
                cell
            }
        };
        rows = rows.child(
            div()
                .flex()
                .items_center()
                .min_w_0()
                .gap(px(4.))
                .child(count_cell(
                    format!("report-annotation-{glyph}-white"),
                    white,
                    true,
                ))
                .child(
                    div()
                        .w(px(42.))
                        .flex_none()
                        .text_center()
                        .text_size(px(theme::FONT_SM))
                        .font_weight(theme::WEIGHT_BOLD)
                        .text_color(text_color)
                        .child(glyph),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .text_size(px(theme::FONT_SM))
                        .text_color(text_color)
                        .child(t(label)),
                )
                .child(count_cell(
                    format!("report-annotation-{glyph}-black"),
                    black,
                    false,
                )),
        );
    }
    div()
        .flex()
        .flex_col()
        .min_w_0()
        .rounded(px(theme::RADIUS_SM))
        .border_1()
        .border_color(theme::border())
        .bg(theme::surface())
        .child(rows)
}

fn mainline(tree: &Tree) -> Vec<MainlineMove> {
    let nodes = tree.nodes();
    let mut line = Vec::new();
    let mut id = 0usize;
    loop {
        let node = &nodes[id];
        let fields: Vec<&str> = node.fen.split_whitespace().collect();
        let side_to_move = fields.get(1).copied().unwrap_or("w");
        let fallback_number = fields
            .get(5)
            .and_then(|value| value.parse::<u32>().ok())
            .unwrap_or(1);
        let (label, white_moved) = if id == 0 {
            ("Start".to_owned(), None)
        } else if side_to_move == "b" {
            (format!("{fallback_number}. {}", node.san), Some(true))
        } else {
            (
                format!("{}… {}", fallback_number.saturating_sub(1), node.san),
                Some(false),
            )
        };
        let score_value = score_for(node);
        line.push(MainlineMove {
            id,
            label,
            white_moved,
            score: score_value.map(score_to_f32),
            score_value,
        });
        let Some(&next) = node.children.first() else {
            break;
        };
        id = next;
    }
    line
}

fn score_to_f32(score: ScoreValue) -> f32 {
    match score {
        ScoreValue::Cp(cp) => (cp / 100.0) as f32,
        ScoreValue::Mate(mate) if mate > 0 => MATE_SCORE,
        ScoreValue::Mate(_) => -MATE_SCORE,
    }
}

fn score_for(node: &Node) -> Option<ScoreValue> {
    let mut found = None;
    for comment in node.starting_comments.iter().chain(node.comments.iter()) {
        if let Some(value) = score_from_comment(comment) {
            found = Some(value);
        }
    }
    found
}

fn score_from_comment(comment: &str) -> Option<ScoreValue> {
    let marker = "[%eval";
    let mut found = None;
    let mut rest = comment;
    while let Some(start) = rest.find(marker) {
        let after = &rest[start + marker.len()..];
        let Some(end) = after.find(']') else {
            break;
        };
        if let Some(value) = parse_score_token(after[..end].trim()) {
            found = Some(value);
        }
        rest = &after[end + 1..];
    }
    found
}

fn parse_score_token(token: &str) -> Option<ScoreValue> {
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

fn stats_for(tree: &Tree, line: &[MainlineMove]) -> GameStats {
    let mut stats = GameStats::default();
    if line.len() <= 1 {
        return stats;
    }

    let nodes = tree.nodes();
    let mut prev_score = line[0]
        .score_value
        .unwrap_or(ScoreValue::Cp(f64::from(INITIAL_CP)));
    let mut white_cpl = Vec::new();
    let mut black_cpl = Vec::new();
    let mut white_acc = Vec::new();
    let mut black_acc = Vec::new();

    for entry in line.iter().skip(1) {
        let is_white = entry.white_moved == Some(true);
        if let Some(node) = nodes.get(entry.id) {
            for &nag in &node.nags {
                if let Some(position) = BASIC_ANNOTATIONS
                    .iter()
                    .position(|(_, value, _)| *value == nag)
                {
                    if is_white {
                        stats.white_annotations[position] += 1;
                    } else {
                        stats.black_annotations[position] += 1;
                    }
                }
            }
        }
        if let Some(score) = entry.score_value {
            let color = if is_white { Color::White } else { Color::Black };
            let cpl = get_cp_loss(prev_score, score, color);
            let accuracy = get_accuracy(prev_score, score, color);
            if is_white {
                white_cpl.push(cpl);
                white_acc.push(accuracy);
            } else {
                black_cpl.push(cpl);
                black_acc.push(accuracy);
            }
            prev_score = score;
        }
    }

    stats.white_cpl = mean(&white_cpl);
    stats.black_cpl = mean(&black_cpl);
    stats.white_accuracy = harmonic_mean(&white_acc);
    stats.black_accuracy = harmonic_mean(&black_acc);
    stats
}

fn mean(values: &[f64]) -> f64 {
    if values.is_empty() {
        0.0
    } else {
        values.iter().sum::<f64>() / values.len() as f64
    }
}

fn harmonic_mean(values: &[f64]) -> f64 {
    if values.is_empty() {
        0.0
    } else {
        let sum: f64 = values.iter().map(|value| 1.0 / value.max(1.0)).sum();
        values.len() as f64 / sum
    }
}

fn plot_limit(scores: impl Iterator<Item = f32>) -> f32 {
    let maximum = scores
        .filter(|score| score.is_finite())
        .map(|score| score.abs())
        .fold(0.0f32, f32::max);
    let rounded = (maximum * 2.0).ceil() / 2.0;
    rounded.clamp(1.0, MAX_PLOT_LIMIT)
}

fn bar_layout(score: Option<f32>, limit: f32) -> (f32, f32, f32, Rgba) {
    let limit = if limit.is_finite() && limit > 0.0 {
        limit
    } else {
        1.0
    };
    let (top, height, color) = match score.filter(|score| score.is_finite()) {
        None => (PLOT_HALF - 1.0, 2.0, theme::dimmed()),
        Some(score) => {
            let normalized = (score / limit).clamp(-1.0, 1.0);
            if normalized >= 0.0 {
                let height = (normalized * PLOT_HALF).max(2.0);
                (
                    PLOT_HALF - height,
                    height,
                    if score > 0.0 {
                        theme::success()
                    } else {
                        theme::dimmed()
                    },
                )
            } else {
                let height = (-normalized * PLOT_HALF).max(2.0);
                (PLOT_HALF, height, theme::danger())
            }
        }
    };
    let remaining = (PLOT_HEIGHT - top - height).max(0.0);
    (top, height, remaining, color)
}

fn format_eval(score: f32) -> String {
    if score.abs() >= MATE_SCORE - 0.5 {
        if score > 0.0 {
            "+M".to_owned()
        } else {
            "-M".to_owned()
        }
    } else if score == 0.0 {
        "0.00".to_owned()
    } else {
        format!("{score:+.2}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ec_domain::Tree;

    fn close(left: Option<f32>, right: f32) {
        assert!(
            (left.expect("expected score") - right).abs() < 1e-5,
            "{left:?} != {right}"
        );
    }

    #[test]
    fn mainline_labels_follow_first_children_only() {
        let tree = Tree::parse("1. e4 e5 (1... c5 2. Nf3) 2. Nf3 *").unwrap();
        let line = mainline(&tree);
        let labels: Vec<&str> = line.iter().map(|entry| entry.label.as_str()).collect();
        assert_eq!(labels, ["Start", "1. e4", "1… e5", "2. Nf3"]);
        assert_eq!(line[0].id, 0);
        assert_eq!(line[0].white_moved, None);
        assert_eq!(line[1].white_moved, Some(true));
        assert_eq!(line[2].white_moved, Some(false));
        assert_eq!(line[1].id, 1);
    }

    #[test]
    fn report_reads_the_new_eval_comments() {
        let tree = Tree::parse("1. e4 {[%eval +0.50]} e5 {[%eval -5.00]} *").unwrap();
        let line = mainline(&tree);
        assert_eq!(line.len(), 3);
        assert_eq!(line[0].score, None);
        close(line[1].score, 0.5);
        close(line[2].score, -5.0);
        assert_eq!(line[1].score_value, Some(ScoreValue::Cp(50.0)));
        assert_eq!(line[2].score_value, Some(ScoreValue::Cp(-500.0)));
    }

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
        assert_eq!(
            score_from_comment("[%eval #-2]"),
            Some(ScoreValue::Mate(-2))
        );
        assert_eq!(
            score_from_comment("[%eval +0.50,18]"),
            Some(ScoreValue::Cp(50.0))
        );
    }

    #[test]
    fn summary_counts_annotations_and_accuracy_from_comments() {
        let mut tree = Tree::parse("1. e4 {[%eval -1.00]} e5 {[%eval 0.00]} *").unwrap();
        tree.select(1);
        tree.annotate(3);
        tree.select(2);
        tree.annotate(4);
        let line = mainline(&tree);
        let stats = stats_for(&tree, &line);
        assert_eq!(stats.white_annotations[0], 1);
        assert_eq!(stats.black_annotations[5], 1);
        assert!(stats.white_accuracy > 0.0);
        assert!(stats.black_accuracy > 0.0);
        assert!(stats.white_cpl > 0.0);
        assert!(stats.black_cpl > 0.0);
    }

    #[test]
    fn summary_counts_only_basic_annotations() {
        let mut tree = Tree::parse("1. e4 {[%eval 0.20]} e5 {[%eval 0.00]} *").unwrap();
        tree.select(1);
        tree.toggle_nag(146);
        let line = mainline(&tree);
        let stats = stats_for(&tree, &line);
        assert_eq!(stats.white_annotations, [0; 6]);
        assert_eq!(stats.black_annotations, [0; 6]);
    }

    #[test]
    fn fallback_handles_missing_scores_and_ignores_bad_markup() {
        let tree = Tree::parse(
            "1. e4 {[%eval -1.25]} e5 {[%eval #3]} Nf3 {[%eval M2]} Nc6 {[%eval bad]} *",
        )
        .unwrap();
        let line = mainline(&tree);
        let scores: Vec<Option<f32>> = line.iter().map(|entry| entry.score).collect();
        assert_eq!(
            scores,
            [None, Some(-1.25), Some(MATE_SCORE), Some(MATE_SCORE), None]
        );
    }

    #[test]
    fn plot_scales_and_bars_clip_to_the_track() {
        assert_eq!(plot_limit(std::iter::empty()), 1.0);
        assert_eq!(plot_limit([0.25f32].into_iter()), 1.0);
        assert_eq!(plot_limit([1.8f32].into_iter()), 2.0);
        assert_eq!(plot_limit([MATE_SCORE].into_iter()), MAX_PLOT_LIMIT);

        let (top, height, remaining, _) = bar_layout(Some(2.0), 2.0);
        assert!((top - 0.0).abs() < 1e-5);
        assert!((height - PLOT_HALF).abs() < 1e-5);
        assert!((remaining - PLOT_HALF).abs() < 1e-5);

        let (top, height, remaining, _) = bar_layout(Some(-1.0), 2.0);
        assert!((top - PLOT_HALF).abs() < 1e-5);
        assert!((height - PLOT_HALF / 2.0).abs() < 1e-5);
        assert!((remaining - (PLOT_HEIGHT - PLOT_HALF - PLOT_HALF / 2.0)).abs() < 1e-5);

        let (top, height, remaining, _) = bar_layout(None, 2.0);
        assert!((top + height + remaining - PLOT_HEIGHT).abs() < 1e-5);
    }

    #[test]
    fn harmonic_mean_matches_react_semantics() {
        assert_eq!(mean(&[]), 0.0);
        assert_eq!(mean(&[1.0, 2.0, 3.0]), 2.0);
        assert_eq!(harmonic_mean(&[]), 0.0);
        assert!((harmonic_mean(&[1.0, 2.0, 4.0]) - 3.0 / 1.75).abs() < 1e-9);
        assert_eq!(harmonic_mean(&[0.0, 0.0]), 1.0);
    }
}
