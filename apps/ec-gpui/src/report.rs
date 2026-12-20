//! Main-line evaluation plot and game report.
//!
//! Scores come from the engine-backed review task, keyed by the exact FEN of a
//! node and expressed in white-perspective pawns. When a position has not been
//! evaluated yet, numeric PGN `[%eval ...]` comments are used as a fallback.
//! This module only renders and navigates; it never starts an engine.

use crate::theme;
use ec_domain::{Node, Tree};
use gpui::{Div, Rgba, div, prelude::*, px};
use std::collections::HashMap;

const PLOT_HEIGHT: f32 = 144.0;
const PLOT_HALF: f32 = PLOT_HEIGHT / 2.0;
const MAX_PLOT_LIMIT: f32 = 6.0;
const MATE_SCORE: f32 = 100.0;
const BLUNDER_THRESHOLD: f32 = 1.5;

#[derive(Clone, Debug, PartialEq)]
struct MainlineMove {
    id: usize,
    label: String,
    /// `Some(true)` for a white move, `Some(false)` for black, `None` for the
    /// starting position.
    white_moved: Option<bool>,
    score: Option<f32>,
}

#[derive(Clone, Debug, PartialEq)]
struct GameStats {
    plies: usize,
    full_moves: usize,
    positions: usize,
    evaluated: usize,
    final_eval: Option<f32>,
    average_eval: Option<f32>,
    biggest_swing: Option<(f32, String)>,
    blunders: usize,
    white_blunders: usize,
    black_blunders: usize,
}

/// Renders the main-line evaluation graph and summary for the active game.
pub fn panel(
    tree: &ec_domain::Tree,
    scores: &std::collections::HashMap<String, f32>,
    cx: &gpui::Context<super::Workspace>,
) -> gpui::Div {
    let line = mainline(tree, scores);
    let stats = summarize(&line);
    let limit = plot_limit(line.iter().filter_map(|entry| entry.score));
    let has_scores = line.iter().any(|entry| entry.score.is_some());
    let current = tree.current();

    let heading = match (tag(tree, "White"), tag(tree, "Black")) {
        (Some(white), Some(black)) => format!("{white} vs {black}"),
        (Some(white), None) => white.to_owned(),
        (None, Some(black)) => format!("vs {black}"),
        (None, None) => "Game report".to_owned(),
    };
    let mut meta = format!("Result {}", tree.result());
    if let Some(event) = tag(tree, "Event").filter(|value| !value.is_empty() && *value != "?") {
        meta.push_str(&format!(" · {event}"));
    }

    let cards = div()
        .flex()
        .flex_wrap()
        .gap_2()
        .child(stat_card(
            "Moves",
            format!("{} plies · {} full moves", stats.plies, stats.full_moves),
        ))
        .child(stat_card(
            "Evaluated positions",
            format!("{} / {}", stats.evaluated, stats.positions),
        ))
        .child(stat_card(
            "Final eval",
            stats
                .final_eval
                .map(format_eval)
                .unwrap_or_else(|| "—".to_owned()),
        ))
        .child(stat_card(
            "Average eval",
            stats
                .average_eval
                .map(format_eval)
                .unwrap_or_else(|| "—".to_owned()),
        ))
        .child(stat_card(
            "Biggest swing",
            stats
                .biggest_swing
                .as_ref()
                .map(|(delta, label)| format!("{} · {label}", format_eval(*delta)))
                .unwrap_or_else(|| "—".to_owned()),
        ))
        .child(stat_card(
            "Blunders ≥ 1.50",
            format!(
                "{} (W {} · B {})",
                stats.blunders, stats.white_blunders, stats.black_blunders
            ),
        ));

    let mut legend = div()
        .flex()
        .flex_col()
        .gap_1()
        .child(div().text_sm().child("Evaluation plot"))
        .child(div().text_xs().text_color(theme::dimmed()).child(format!(
            "White perspective · ±{limit:.1} pawns · click a column to open the position"
        )));
    if !has_scores {
        legend =
            legend.child(div().text_xs().text_color(theme::warning()).child(
                "No evaluations yet — evaluate the main line or add [%eval ...] PGN comments.",
            ));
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
        plot = plot.child(
            div()
                .id(("report-move", id))
                .debug_selector(|| format!("report-move-{id}"))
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
                        .text_xs()
                        .whitespace_nowrap()
                        .child(entry.label.clone()),
                )
                .child(track)
                .child(div().text_xs().text_color(value_color).child(value))
                .on_click(cx.listener(move |view, _, _, cx| {
                    view.navigate(
                        |t| {
                            t.select(id);
                        },
                        cx,
                    );
                })),
        );
    }

    let plot_scroll = div()
        .id("report-plot")
        .flex()
        .overflow_x_scroll()
        .child(plot);

    div()
        .flex()
        .flex_col()
        .gap_3()
        .child(
            div()
                .flex()
                .flex_col()
                .gap_1()
                .child(heading)
                .child(div().text_xs().text_color(theme::dimmed()).child(meta)),
        )
        .child(cards)
        .child(
            div()
                .flex()
                .flex_col()
                .gap_2()
                .child(legend)
                .child(plot_scroll),
        )
}

fn stat_card(label: &'static str, value: String) -> Div {
    div()
        .flex()
        .flex_col()
        .gap_1()
        .px_3()
        .py_2()
        .rounded(px(theme::RADIUS_SM))
        .border_1()
        .border_color(theme::border())
        .bg(theme::surface())
        .child(div().text_xs().text_color(theme::dimmed()).child(label))
        .child(div().text_sm().child(value))
}

fn tag<'a>(tree: &'a Tree, name: &str) -> Option<&'a str> {
    tree.tags()
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

fn mainline(tree: &Tree, scores: &HashMap<String, f32>) -> Vec<MainlineMove> {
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
        line.push(MainlineMove {
            id,
            label,
            white_moved,
            score: score_for(node, scores),
        });
        let Some(&next) = node.children.first() else {
            break;
        };
        id = next;
    }
    line
}

fn score_for(node: &Node, scores: &HashMap<String, f32>) -> Option<f32> {
    if let Some(&score) = scores.get(&node.fen)
        && score.is_finite()
    {
        return Some(score);
    }
    pgn_eval(node)
}

fn pgn_eval(node: &Node) -> Option<f32> {
    let mut found = None;
    for comment in node.starting_comments.iter().chain(node.comments.iter()) {
        if let Some(value) = eval_from_comment(comment) {
            found = Some(value);
        }
    }
    found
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

fn summarize(line: &[MainlineMove]) -> GameStats {
    let plies = line.len().saturating_sub(1);
    let mut evaluated = 0usize;
    let mut total = 0.0f32;
    let mut numeric_count = 0;
    let mut biggest_swing: Option<(f32, String)> = None;
    let mut blunders = 0usize;
    let mut white_blunders = 0usize;
    let mut black_blunders = 0usize;

    for (index, entry) in line.iter().enumerate() {
        if let Some(score) = entry.score {
            evaluated += 1;
            if score.abs() < MATE_SCORE {
                total += score;
                numeric_count += 1;
            }

            if index > 0
                && let Some(previous) = line[index - 1].score
            {
                let delta = score - previous;
                if biggest_swing
                    .as_ref()
                    .is_none_or(|(best, _)| delta.abs() >= best.abs())
                {
                    biggest_swing = Some((delta, entry.label.clone()));
                }
            }
        }

        if index > 0
            && let (Some(previous), Some(score)) = (line[index - 1].score, entry.score)
        {
            let loss = match entry.white_moved {
                Some(true) => previous - score,
                Some(false) => score - previous,
                None => 0.0,
            };
            if loss + 1e-6 >= BLUNDER_THRESHOLD {
                blunders += 1;
                match entry.white_moved {
                    Some(true) => white_blunders += 1,
                    Some(false) => black_blunders += 1,
                    None => {}
                }
            }
        }
    }

    GameStats {
        plies,
        full_moves: plies.div_ceil(2),
        positions: line.len(),
        evaluated,
        final_eval: line.last().and_then(|entry| entry.score),
        average_eval: (numeric_count > 0).then(|| total / numeric_count as f32),
        biggest_swing,
        blunders,
        white_blunders,
        black_blunders,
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
        let line = mainline(&tree, &HashMap::new());
        let labels: Vec<&str> = line.iter().map(|entry| entry.label.as_str()).collect();
        assert_eq!(labels, ["Start", "1. e4", "1… e5", "2. Nf3"]);
        assert_eq!(line[0].id, 0);
        assert_eq!(line[0].white_moved, None);
        assert_eq!(line[1].white_moved, Some(true));
        assert_eq!(line[2].white_moved, Some(false));
        assert_eq!(line[1].id, 1);
    }

    #[test]
    fn scores_map_precedes_and_pgn_comment_is_fallback() {
        let tree = Tree::parse("1. e4 {[%eval 0.4] [%clk 0:01:00]} e5 {[%eval #-2]} *").unwrap();
        let nodes = tree.nodes();
        let scores = HashMap::from([(nodes[0].fen.clone(), 0.15), (nodes[2].fen.clone(), 1.25)]);
        let line = mainline(&tree, &scores);
        assert_eq!(line.len(), 3);
        assert_eq!(line[0].score, Some(0.15));
        assert_eq!(line[1].score, Some(0.4));
        assert_eq!(line[2].score, Some(1.25));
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
    }

    #[test]
    fn fallback_handles_missing_scores_and_ignores_bad_markup() {
        let tree = Tree::parse(
            "1. e4 {[%eval -1.25]} e5 {[%eval #3]} Nf3 {[%eval M2]} Nc6 {[%eval bad]} *",
        )
        .unwrap();
        let line = mainline(&tree, &HashMap::new());
        let scores: Vec<Option<f32>> = line.iter().map(|entry| entry.score).collect();
        assert_eq!(
            scores,
            [None, Some(-1.25), Some(MATE_SCORE), Some(MATE_SCORE), None]
        );
    }

    #[test]
    fn summary_reports_coverage_eval_swings_and_blunders() {
        let mut tree = Tree::default();
        for san in ["e4", "e5", "Nf3", "Nc6"] {
            tree.play(san).unwrap();
        }
        let nodes = tree.nodes();
        let values = [0.0f32, 2.0, 0.2, -1.8, -0.2];
        let scores: HashMap<String, f32> = (0..5)
            .map(|index| (nodes[index].fen.clone(), values[index]))
            .collect();
        let line = mainline(&tree, &scores);
        let stats = summarize(&line);

        assert_eq!(stats.plies, 4);
        assert_eq!(stats.full_moves, 2);
        assert_eq!(stats.positions, 5);
        assert_eq!(stats.evaluated, 5);
        assert_eq!(stats.final_eval, Some(-0.2));
        close(stats.average_eval, 0.04);
        let (delta, label) = stats.biggest_swing.as_ref().unwrap();
        assert!((delta - (-2.0)).abs() < 1e-5);
        assert_eq!(label, "2. Nf3");
        assert_eq!(stats.blunders, 2);
        assert_eq!(stats.white_blunders, 1);
        assert_eq!(stats.black_blunders, 1);
    }

    #[test]
    fn summary_uses_only_available_evals_and_formats_scores() {
        let tree = Tree::parse("1. e4 {[%eval 0.5]} *").unwrap();
        let nodes = tree.nodes();
        let scores = HashMap::from([(nodes[0].fen.clone(), 0.25)]);
        let line = mainline(&tree, &scores);
        let stats = summarize(&line);
        assert_eq!(stats.plies, 1);
        assert_eq!(stats.full_moves, 1);
        assert_eq!(stats.evaluated, 2);
        assert_eq!(stats.final_eval, Some(0.5));
        close(stats.average_eval, 0.375);
        assert_eq!(stats.biggest_swing, Some((0.25, "1. e4".to_owned())));
        assert_eq!(stats.blunders, 0);

        assert_eq!(format_eval(0.0), "0.00");
        assert_eq!(format_eval(0.35), "+0.35");
        assert_eq!(format_eval(-1.2), "-1.20");
        assert_eq!(format_eval(MATE_SCORE), "+M");
        assert_eq!(format_eval(-MATE_SCORE), "-M");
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
}
