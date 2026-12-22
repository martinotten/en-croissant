//! Port of React's score evaluation and `addAnalysis` tree annotations.
//!
//! This module is pure domain logic: it has no engine or IO dependency. The
//! engine service converts its report into [`AnalysisStep`] values and calls
//! [`Tree::apply_analysis`].

use shakmaty::{san::SanPlus, uci::UciMove, Color, Position};

use crate::{is_move_quality_nag, position_from_fen, Tree};

const CP_CEILING: f64 = 1000.0;

/// Score value consumed by the annotation and eval-comment logic.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ScoreValue {
    /// Centipawns from White's point of view.
    Cp(f64),
    /// Mate in `value` moves (negative when the side to move is mated).
    Mate(i32),
}

/// One engine line, the minimal input needed for tree analysis.
#[derive(Clone, Debug, PartialEq)]
pub struct AnalysisMove {
    pub score: ScoreValue,
    /// Optional engine WDL triple `[White, Draw, Black]` in tenths of a
    /// percent (`UCI_ShowWDL`), mirroring React's `Score.wdl`.
    pub wdl: Option<[u16; 3]>,
    pub uci_moves: Vec<String>,
    pub san_moves: Vec<String>,
}

/// One analysed position of the main line.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AnalysisStep {
    pub best: Vec<AnalysisMove>,
    pub novelty: bool,
    pub is_sacrifice: bool,
}

/// Alias matching the "MoveAnalysis-like" wording in the service boundary.
pub type MoveAnalysisLike = AnalysisStep;

/// Options for [`Tree::apply_analysis`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ApplyOptions {
    pub show_variations: bool,
}

/// Same as React's `getWinChance`: convert centipawns into a 0..100 win chance.
pub fn get_win_chance(centipawns: f64) -> f64 {
    50.0 + 50.0 * (2.0 / (1.0 + (-0.00368208 * centipawns).exp()) - 1.0)
}

fn js_sign(value: f64) -> f64 {
    if value > 0.0 {
        1.0
    } else if value < 0.0 {
        -1.0
    } else {
        0.0
    }
}

/// JavaScript `Math.min(Math.max(value, min), max)`: NaN stays NaN.
fn js_clamp(value: f64, min: f64, max: f64) -> f64 {
    if value.is_nan() {
        f64::NAN
    } else {
        value.max(min).min(max)
    }
}

/// Port of React's `normalizeScore`: mover-perspective centipawns clamped to
/// +/-1000, with mate scores pinned to the ceiling.
pub fn normalize_score(score: ScoreValue, color: Color) -> f64 {
    let mut cp = match score {
        ScoreValue::Cp(cp) => cp,
        ScoreValue::Mate(mate) => mate as f64,
    };
    if color == Color::Black {
        cp *= -1.0;
    }
    if matches!(score, ScoreValue::Mate(_)) {
        cp = CP_CEILING * js_sign(cp);
    }
    js_clamp(cp, -CP_CEILING, CP_CEILING)
}

fn normalize_scores(prev: ScoreValue, next: ScoreValue, color: Color) -> (f64, f64) {
    (normalize_score(prev, color), normalize_score(next, color))
}

/// Port of React's `getAccuracy`.
pub fn get_accuracy(prev: ScoreValue, next: ScoreValue, color: Color) -> f64 {
    let (prev_cp, next_cp) = normalize_scores(prev, next, color);
    js_clamp(
        103.1668 * (-0.04354 * (get_win_chance(prev_cp) - get_win_chance(next_cp))).exp() - 3.1669
            + 1.0,
        0.0,
        100.0,
    )
}

/// Port of React's `getCPLoss`.
pub fn get_cp_loss(prev: ScoreValue, next: ScoreValue, color: Color) -> f64 {
    let (prev_cp, next_cp) = normalize_scores(prev, next, color);
    (prev_cp - next_cp).max(0.0)
}

/// Port of React's `getAnnotation`. Returns `""` when no annotation applies,
/// otherwise one of `"??"`, `"?"`, `"?!"`, `"!!"`, `"!"`, `"!?"`.
#[allow(clippy::too_many_arguments)]
pub fn get_annotation(
    prevprev: Option<ScoreValue>,
    prev: Option<ScoreValue>,
    next: ScoreValue,
    color: Color,
    prev_moves: &[AnalysisMove],
    is_sacrifice: bool,
    mv: Option<&str>,
) -> &'static str {
    let (prev_cp, next_cp) = normalize_scores(prev.unwrap_or(ScoreValue::Cp(0.0)), next, color);
    let win_chance_diff = get_win_chance(prev_cp) - get_win_chance(next_cp);

    if win_chance_diff > 20.0 {
        return "??";
    }
    if win_chance_diff > 10.0 {
        return "?";
    }
    if win_chance_diff > 5.0 {
        return "?!";
    }

    if prev_moves.len() > 1 {
        let (best_cp, fallback_cp) =
            normalize_scores(prev_moves[0].score, prev_moves[1].score, color);
        let first_san = prev_moves[0].san_moves.first().map(String::as_str);
        if get_win_chance(best_cp) - get_win_chance(fallback_cp) > 10.0 && first_san == mv {
            let (prevprev_cp, best_cp) = normalize_scores(
                prevprev.unwrap_or(ScoreValue::Cp(0.0)),
                prev_moves[0].score,
                color,
            );
            if is_sacrifice {
                return "!!";
            }
            if get_win_chance(best_cp) - get_win_chance(prevprev_cp) > 5.0 {
                return "!";
            }
        } else if is_sacrifice && next_cp > -200.0 {
            return "!?";
        }
    }

    ""
}

/// Map an annotation glyph to its numeric annotation glyph.
pub fn annotation_nag(annotation: &str) -> Option<u8> {
    Some(match annotation {
        "!" => 1,
        "?" => 2,
        "!!" => 3,
        "??" => 4,
        "!?" => 5,
        "?!" => 6,
        "□" => 7,
        "⊗" => 9,
        "=" => 10,
        "∞" => 13,
        "⩲" => 14,
        "⩱" => 15,
        "±" => 16,
        "∓" => 17,
        "+-" => 18,
        "-+" => 19,
        "⨀" => 22,
        "↑↑" => 32,
        "↑" => 36,
        "→" => 40,
        "=∞" => 44,
        "⇆" => 132,
        "⊕" => 138,
        "∆" => 140,
        "N" => 146,
        _ => return None,
    })
}

fn format_eval(score: ScoreValue) -> String {
    match score {
        ScoreValue::Cp(cp) => {
            let magnitude = format!("{:.2}", cp.abs() / 100.0);
            let text = if cp > 0.0 {
                format!("+{magnitude}")
            } else if cp < 0.0 {
                format!("-{magnitude}")
            } else {
                magnitude
            };
            format!("[%eval {text}]")
        }
        ScoreValue::Mate(mate) => format!("[%eval #{mate}]"),
    }
}

fn strip_eval_markup(text: &str) -> String {
    let mut result = String::with_capacity(text.len());
    let mut i = 0;
    while i < text.len() {
        if text[i..].starts_with("[%eval") {
            let after = i + "[%eval".len();
            let boundary = text
                .as_bytes()
                .get(after)
                .is_none_or(|byte| matches!(byte, b' ' | b'\t' | b']'));
            if boundary {
                if let Some(relative_end) = text[after..].find(']') {
                    let mut end = after + relative_end + 1;
                    if text.as_bytes().get(end) == Some(&b' ') {
                        end += 1;
                    }
                    if result.ends_with(' ') && text.as_bytes().get(end) == Some(&b' ') {
                        end += 1;
                    }
                    i = end;
                    continue;
                }
            }
        }
        let Some(ch) = text[i..].chars().next() else {
            break;
        };
        result.push(ch);
        i += ch.len_utf8();
    }
    result.trim().to_string()
}

fn set_eval_markup(comments: &mut Vec<String>, eval: String) {
    for comment in comments.iter_mut() {
        *comment = strip_eval_markup(comment);
    }
    comments.retain(|comment| !comment.is_empty());
    if let Some(first) = comments.first_mut() {
        *first = format!("{eval} {}", first.as_str());
    } else {
        comments.push(eval);
    }
}

fn parse_uci_move(pos: &shakmaty::Chess, input: &str) -> Option<shakmaty::Move> {
    let uci = UciMove::from_ascii(input.as_bytes()).ok()?;
    let mv = uci.to_move(pos).ok()?;
    pos.is_legal(mv).then_some(mv)
}

fn add_best_move_variation(tree: &mut Tree, parent: usize, best: &AnalysisMove) {
    let Some(first_uci) = best.uci_moves.first() else {
        return;
    };
    let Ok(parent_pos) = position_from_fen(&tree.nodes[parent].fen) else {
        return;
    };
    let Some(first_move) = parse_uci_move(&parent_pos, first_uci) else {
        return;
    };
    let first_san = SanPlus::from_move(parent_pos.clone(), first_move).to_string();
    if tree.nodes[parent]
        .children
        .iter()
        .any(|&child| tree.nodes[child].san == first_san)
    {
        return;
    }
    let Ok(mut current) = tree.add_move(parent, first_move, first_san, &parent_pos) else {
        return;
    };

    let limit = best.uci_moves.len().min(10);
    for uci in best.uci_moves.iter().take(limit).skip(1) {
        let Ok(pos) = position_from_fen(&tree.nodes[current].fen) else {
            break;
        };
        let Some(mv) = parse_uci_move(&pos, uci) else {
            break;
        };
        let san = SanPlus::from_move(pos.clone(), mv).to_string();
        match tree.add_move(current, mv, san, &pos) {
            Ok(next) => current = next,
            Err(_) => break,
        }
    }
}

fn add_mistake_variation(
    tree: &mut Tree,
    parent: usize,
    analysis: &[AnalysisStep],
    i: usize,
    annotation: &str,
    options: ApplyOptions,
) {
    if !options.show_variations || i == 0 {
        return;
    }
    if !matches!(annotation, "??" | "?" | "?!") {
        return;
    }
    let Some(previous_best) = analysis[i - 1].best.first() else {
        return;
    };
    add_best_move_variation(tree, parent, previous_best);
}

fn get_trend_annotation(
    analysis: &[AnalysisStep],
    i: usize,
    node_fen: &str,
    node_san: &str,
) -> &'static str {
    let mut prev_score = None;
    let mut prevprev_score = None;
    let mut prev_moves: &[AnalysisMove] = &[];
    if i > 0 {
        if let Some(prev) = analysis[i - 1].best.first() {
            prev_score = Some(prev.score);
            prev_moves = &analysis[i - 1].best;
        }
    }
    if i > 1 {
        if let Some(prevprev) = analysis[i - 2].best.first() {
            prevprev_score = Some(prevprev.score);
        }
    }
    let cur_score = analysis[i].best[0].score;
    let color = position_from_fen(node_fen)
        .map(|pos| {
            if pos.turn() == Color::Black {
                Color::White
            } else {
                Color::Black
            }
        })
        .unwrap_or(Color::Black);
    get_annotation(
        prevprev_score,
        prev_score,
        cur_score,
        color,
        prev_moves,
        analysis[i].is_sacrifice,
        Some(node_san),
    )
}

fn apply_analysis_step(
    tree: &mut Tree,
    cur: usize,
    parent: Option<usize>,
    analysis: &[AnalysisStep],
    i: usize,
    options: ApplyOptions,
) -> bool {
    let step = &analysis[i];
    if step.best.is_empty() {
        return false;
    }
    let Ok(pos) = position_from_fen(&tree.nodes[cur].fen) else {
        return false;
    };
    if pos.is_game_over() {
        return false;
    }

    let best = &step.best[0];
    let score = best.score;
    tree.nodes[cur].score = Some(score);
    tree.nodes[cur].wdl = best.wdl;
    set_eval_markup(&mut tree.nodes[cur].comments, format_eval(score));

    let annotation = get_trend_annotation(analysis, i, &tree.nodes[cur].fen, &tree.nodes[cur].san);
    let mut nags = tree.nodes[cur].nags.clone();
    if !annotation.is_empty() {
        if let Some(nag) = annotation_nag(annotation) {
            if is_move_quality_nag(nag) {
                nags.retain(|existing| !is_move_quality_nag(*existing));
            }
            nags.push(nag);
        }
        if let Some(parent) = parent {
            add_mistake_variation(tree, parent, analysis, i, annotation, options);
        }
    }
    if step.novelty {
        nags.push(146);
    }
    nags.sort_unstable();
    nags.dedup();
    tree.nodes[cur].nags = nags;
    true
}

impl Tree {
    /// Apply a game report to the main line, mirroring React's `addAnalysis`.
    ///
    /// For each step the node's `[%eval ...]` comment is replaced, a trend
    /// annotation NAG is added (replacing existing move-quality NAGs), and a
    /// novelty `N` NAG is added when requested. When `show_variations` is set,
    /// a move-quality annotation adds the previous position's best line as a
    /// variation under the parent node. Returns `true` when any step was
    /// applied.
    pub fn apply_analysis(&mut self, analysis: &[AnalysisStep], options: ApplyOptions) -> bool {
        let mut changed = false;
        let mut cur = Some(0usize);
        let mut parent = None;
        let mut i = 0;
        while let Some(index) = cur {
            if i >= analysis.len() {
                break;
            }
            if apply_analysis_step(self, index, parent, analysis, i, options) {
                changed = true;
            }
            parent = Some(index);
            cur = self.nodes[index].children.first().copied();
            i += 1;
        }
        changed
    }

    /// FENs of the main line, root first.
    pub fn mainline_fens(&self) -> Vec<String> {
        let mut fens = Vec::new();
        let mut cur = Some(0usize);
        while let Some(node) = cur.and_then(|index| self.nodes.get(index)) {
            fens.push(node.fen.clone());
            cur = node.children.first().copied();
        }
        fens
    }

    /// The part of a report that still fits the main line, given the
    /// [`Tree::mainline_fens`] the report was started on. Steps are matched to
    /// nodes by index, so everything after the first changed position belongs
    /// to other moves and must not reach [`Tree::apply_analysis`].
    pub fn matching_analysis<'a>(
        &self,
        analysis: &'a [AnalysisStep],
        analysed_fens: &[String],
    ) -> &'a [AnalysisStep] {
        let matching = self
            .mainline_fens()
            .iter()
            .zip(analysed_fens)
            .take_while(|(current, analysed)| current == analysed)
            .count();
        &analysis[..matching.min(analysis.len())]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn score(cp: f64) -> ScoreValue {
        ScoreValue::Cp(cp)
    }

    fn analysis_move(cp: f64, san: &str) -> AnalysisMove {
        AnalysisMove {
            score: score(cp),
            wdl: None,
            uci_moves: Vec::new(),
            san_moves: vec![san.to_string()],
        }
    }

    fn entry(uci: &str, cp: f64) -> AnalysisMove {
        AnalysisMove {
            score: score(cp),
            wdl: None,
            uci_moves: vec![uci.to_string()],
            san_moves: Vec::new(),
        }
    }

    fn step(uci: &str, cp: f64) -> AnalysisStep {
        AnalysisStep {
            best: vec![entry(uci, cp)],
            novelty: false,
            is_sacrifice: false,
        }
    }

    fn tree_with_moves(moves: &[&str]) -> Tree {
        let mut tree = Tree::default();
        for mv in moves {
            tree.play(mv).unwrap();
        }
        tree
    }

    #[test]
    fn apply_analysis_stores_eval_and_wdl_in_memory_only() {
        let mut tree = tree_with_moves(&["e4"]);
        let analysis = vec![
            AnalysisStep {
                best: vec![AnalysisMove {
                    score: score(20.0),
                    wdl: Some([500, 300, 200]),
                    uci_moves: vec!["e2e4".to_string()],
                    san_moves: vec!["e4".to_string()],
                }],
                novelty: false,
                is_sacrifice: false,
            },
            AnalysisStep {
                best: vec![AnalysisMove {
                    score: score(50.0),
                    wdl: Some([700, 200, 100]),
                    uci_moves: Vec::new(),
                    san_moves: Vec::new(),
                }],
                novelty: false,
                is_sacrifice: false,
            },
        ];
        tree.apply_analysis(&analysis, ApplyOptions::default());
        assert_eq!(tree.nodes()[0].score, Some(score(20.0)));
        assert_eq!(tree.nodes()[0].wdl, Some([500, 300, 200]));
        assert_eq!(tree.nodes()[1].score, Some(score(50.0)));
        assert_eq!(tree.nodes()[1].wdl, Some([700, 200, 100]));
        // React writes only the eval score to PGN, never the WDL triple.
        let pgn = tree.to_pgn();
        assert!(pgn.contains("[%eval +0.20]"));
        assert!(pgn.contains("[%eval +0.50]"));
        assert!(!pgn.to_ascii_lowercase().contains("wdl"));
        assert!(!pgn.contains("700"));
        assert_eq!(pgn, "{[%eval +0.20]} 1. e4 {[%eval +0.50]} *");

        // WDL does not round-trip through PGN; the eval score does.
        let reparsed = Tree::parse(&pgn).unwrap();
        assert_eq!(reparsed.to_pgn(), pgn);
        assert_eq!(reparsed.nodes()[0].score, Some(score(20.0)));
        assert_eq!(reparsed.nodes()[0].wdl, None);
        assert_eq!(reparsed.nodes()[1].score, Some(score(50.0)));
        assert_eq!(reparsed.nodes()[1].wdl, None);

        // Re-applying equal evals still produces byte-identical PGN without WDL.
        let mut without_wdl = tree.clone();
        without_wdl.nodes[0].wdl = None;
        without_wdl.nodes[1].wdl = None;
        assert_eq!(without_wdl.to_pgn(), pgn);
    }

    #[test]
    fn apply_analysis_without_wdl_clears_a_previous_triple() {
        let mut tree = tree_with_moves(&["e4"]);
        let with_wdl = vec![
            AnalysisStep {
                best: vec![AnalysisMove {
                    score: score(20.0),
                    wdl: Some([500, 300, 200]),
                    uci_moves: vec!["e2e4".to_string()],
                    san_moves: vec!["e4".to_string()],
                }],
                novelty: false,
                is_sacrifice: false,
            },
            AnalysisStep {
                best: vec![AnalysisMove {
                    score: score(50.0),
                    wdl: Some([700, 200, 100]),
                    uci_moves: Vec::new(),
                    san_moves: Vec::new(),
                }],
                novelty: false,
                is_sacrifice: false,
            },
        ];
        tree.apply_analysis(&with_wdl, ApplyOptions::default());
        assert_eq!(tree.nodes()[0].wdl, Some([500, 300, 200]));
        assert_eq!(tree.nodes()[1].wdl, Some([700, 200, 100]));
        let without_wdl = vec![step("e2e4", 20.0), step("e2e4", 50.0)];
        tree.apply_analysis(&without_wdl, ApplyOptions::default());
        assert_eq!(tree.nodes()[0].wdl, None);
        assert_eq!(tree.nodes()[1].wdl, None);
        assert_eq!(tree.to_pgn(), "{[%eval +0.20]} 1. e4 {[%eval +0.50]} *");
    }

    #[test]
    fn wdl_only_step_keeps_the_wdl_triple() {
        let mut tree = tree_with_moves(&["e4"]);
        let analysis = vec![
            AnalysisStep {
                best: vec![AnalysisMove {
                    score: score(20.0),
                    wdl: None,
                    uci_moves: Vec::new(),
                    san_moves: Vec::new(),
                }],
                novelty: false,
                is_sacrifice: false,
            },
            AnalysisStep {
                best: vec![AnalysisMove {
                    score: score(50.0),
                    wdl: Some([700, 200, 100]),
                    uci_moves: Vec::new(),
                    san_moves: Vec::new(),
                }],
                novelty: false,
                is_sacrifice: false,
            },
        ];
        tree.apply_analysis(&analysis, ApplyOptions::default());
        assert_eq!(tree.nodes()[1].wdl, Some([700, 200, 100]));
        let series = crate::eval_chart_series(&tree, crate::EvalChartMode::Wdl);
        assert!(series.is_wdl_available());
        assert_eq!(series.wdl_values(), vec![Some([700.0, 200.0, 100.0])]);
    }

    #[test]
    fn should_calculate_the_win_chance_correctly() {
        assert_eq!(get_win_chance(0.0), 50.0);
        assert!((get_win_chance(100.0) - 59.1).abs() < 0.01);
        assert!((get_win_chance(-500.0) - 13.69).abs() < 0.01);
    }

    #[test]
    fn should_calculate_the_accuracy_correctly() {
        assert_eq!(get_accuracy(score(0.0), score(0.0), Color::White), 100.0);
        assert!((get_accuracy(score(0.0), score(-500.0), Color::White) - 19.07).abs() < 0.01);
    }

    #[test]
    fn should_calculate_the_cp_loss_correctly() {
        assert_eq!(get_cp_loss(score(0.0), score(50.0), Color::Black), 50.0);
        assert_eq!(
            get_cp_loss(ScoreValue::Mate(-1), score(0.0), Color::Black),
            1000.0
        );
    }

    #[test]
    fn should_annotate_as_blunder() {
        assert_eq!(
            get_annotation(None, None, score(-500.0), Color::White, &[], false, None),
            "??"
        );
        assert_eq!(
            get_annotation(None, None, score(500.0), Color::Black, &[], false, None),
            "??"
        );
    }

    #[test]
    fn should_annotate_as_mistake() {
        assert_eq!(
            get_annotation(None, None, score(-200.0), Color::White, &[], false, None),
            "?"
        );
        assert_eq!(
            get_annotation(None, None, score(200.0), Color::Black, &[], false, None),
            "?"
        );
    }

    #[test]
    fn should_annotate_as_dubious() {
        assert_eq!(
            get_annotation(None, None, score(-100.0), Color::White, &[], false, None),
            "?!"
        );
        assert_eq!(
            get_annotation(None, None, score(100.0), Color::Black, &[], false, None),
            "?!"
        );
    }

    #[test]
    fn should_not_annotate() {
        assert_eq!(
            get_annotation(None, None, score(-50.0), Color::White, &[], false, None),
            ""
        );
        assert_eq!(
            get_annotation(None, None, score(50.0), Color::Black, &[], false, None),
            ""
        );
    }

    #[test]
    fn should_annotate_a_sacrifice_among_the_best_moves_as_brilliant() {
        let prev_moves = vec![analysis_move(500.0, "Rxh7"), analysis_move(0.0, "Nf3")];
        assert_eq!(
            get_annotation(
                Some(score(100.0)),
                Some(score(100.0)),
                score(500.0),
                Color::White,
                &prev_moves,
                true,
                Some("Rxh7")
            ),
            "!!"
        );
    }

    #[test]
    fn should_annotate_a_best_move_that_swings_the_game_as_good() {
        let prev_moves = vec![analysis_move(500.0, "Rxh7"), analysis_move(0.0, "Nf3")];
        assert_eq!(
            get_annotation(
                Some(score(100.0)),
                Some(score(100.0)),
                score(500.0),
                Color::White,
                &prev_moves,
                false,
                Some("Rxh7")
            ),
            "!"
        );
    }

    #[test]
    fn should_annotate_a_sacrifice_that_is_not_the_best_move_as_interesting() {
        let prev_moves = vec![analysis_move(500.0, "Rxh7"), analysis_move(0.0, "Nf3")];
        assert_eq!(
            get_annotation(
                Some(score(100.0)),
                Some(score(100.0)),
                score(100.0),
                Color::White,
                &prev_moves,
                true,
                Some("Qh5")
            ),
            "!?"
        );
    }

    #[test]
    fn should_not_annotate_without_best_moves() {
        let prev_moves = vec![analysis_move(500.0, "Rxh7")];
        assert_eq!(
            get_annotation(
                None,
                None,
                score(500.0),
                Color::White,
                &prev_moves,
                true,
                Some("Rxh7")
            ),
            ""
        );
    }

    #[test]
    fn matching_analysis_stops_at_the_first_changed_move() {
        let analysed = tree_with_moves(&["e4", "e5", "Nf3"]);
        let fens = analysed.mainline_fens();
        assert_eq!(fens.len(), 4);
        let steps: Vec<_> = [20.0, 30.0, 40.0, 50.0].map(|cp| step("e2e4", cp)).into();

        assert_eq!(analysed.matching_analysis(&steps, &fens).len(), 4);
        // Playing on keeps every result valid.
        let longer = tree_with_moves(&["e4", "e5", "Nf3", "Nc6"]);
        assert_eq!(longer.matching_analysis(&steps, &fens).len(), 4);

        let mut changed = tree_with_moves(&["e4", "c5", "Nf3"]);
        let matching = changed.matching_analysis(&steps, &fens);
        assert_eq!(matching.len(), 2);
        changed.apply_analysis(matching, ApplyOptions::default());
        assert_eq!(changed.nodes()[1].score, Some(score(30.0)));
        assert_eq!(changed.nodes()[2].score, None);
        assert_eq!(changed.nodes()[3].score, None);

        let other = Tree::from_fen("4k3/8/8/8/8/8/8/4K2R w - - 0 1").unwrap();
        assert!(other.matching_analysis(&steps, &fens).is_empty());
    }

    #[test]
    fn normalises_a_zero_mate_to_zero_not_to_the_ceiling() {
        assert_eq!(normalize_score(ScoreValue::Mate(0), Color::White), 0.0);
    }

    #[test]
    fn normalize_score_keeps_nan() {
        assert!(normalize_score(ScoreValue::Cp(f64::NAN), Color::White).is_nan());
    }

    #[test]
    fn the_best_move_gate_only_opens_on_a_real_swing() {
        let prev_moves = vec![analysis_move(0.0, "Rxh7"), analysis_move(0.0, "Nf3")];
        assert_eq!(
            get_annotation(
                Some(score(500.0)),
                Some(score(500.0)),
                score(500.0),
                Color::White,
                &prev_moves,
                true,
                Some("Rxh7")
            ),
            "!?"
        );
    }

    #[test]
    fn a_best_move_is_only_praised_when_it_beats_the_fallback_score() {
        let prev_moves = vec![analysis_move(100.0, "Rxh7"), analysis_move(-500.0, "Nf3")];
        assert_eq!(
            get_annotation(
                Some(score(100.0)),
                Some(score(100.0)),
                score(100.0),
                Color::White,
                &prev_moves,
                false,
                Some("Rxh7")
            ),
            ""
        );
    }

    #[test]
    fn a_sacrifice_at_the_minus_200_boundary_is_not_interesting() {
        let prev_moves = vec![analysis_move(0.0, "a"), analysis_move(0.0, "b")];
        assert_eq!(
            get_annotation(
                Some(score(-200.0)),
                Some(score(-200.0)),
                score(-200.0),
                Color::White,
                &prev_moves,
                true,
                Some("a")
            ),
            ""
        );
    }

    #[test]
    fn a_black_best_move_is_measured_against_the_zero_fallback() {
        let prev_moves = vec![analysis_move(-500.0, "Rxh7"), analysis_move(0.0, "Nf3")];
        assert_eq!(
            get_annotation(
                None,
                Some(score(-500.0)),
                score(-500.0),
                Color::Black,
                &prev_moves,
                false,
                Some("Rxh7")
            ),
            "!"
        );
    }

    #[test]
    fn should_handle_add_analysis() {
        let mut tree = tree_with_moves(&["e4", "e5"]);
        let analysis = vec![
            AnalysisStep {
                best: vec![AnalysisMove {
                    score: score(10.0),
                    wdl: None,
                    uci_moves: vec!["e2e4".to_string()],
                    san_moves: vec!["e4".to_string()],
                }],
                novelty: false,
                is_sacrifice: false,
            },
            AnalysisStep {
                best: vec![AnalysisMove {
                    score: score(20.0),
                    wdl: None,
                    uci_moves: vec!["d7d5".to_string()],
                    san_moves: vec!["d5".to_string()],
                }],
                novelty: false,
                is_sacrifice: false,
            },
        ];
        tree.apply_analysis(&analysis, ApplyOptions::default());
        assert_eq!(tree.nodes()[0].comments, vec!["[%eval +0.10]"]);
        assert_eq!(tree.nodes()[1].comments, vec!["[%eval +0.20]"]);
        assert!(tree.nodes()[2].comments.is_empty());
    }

    #[test]
    fn annotates_a_mistake_and_adds_the_previous_best_move_as_a_variation() {
        let mut tree = tree_with_moves(&["e4"]);
        let analysis = vec![
            AnalysisStep {
                best: vec![AnalysisMove {
                    score: score(500.0),
                    wdl: None,
                    uci_moves: vec!["d2d4".to_string(), "d7d5".to_string()],
                    san_moves: vec!["d4".to_string(), "d5".to_string()],
                }],
                novelty: false,
                is_sacrifice: false,
            },
            AnalysisStep {
                best: vec![AnalysisMove {
                    score: score(-500.0),
                    wdl: None,
                    uci_moves: vec!["e2e4".to_string()],
                    san_moves: vec!["e4".to_string()],
                }],
                novelty: true,
                is_sacrifice: false,
            },
        ];
        tree.apply_analysis(
            &analysis,
            ApplyOptions {
                show_variations: true,
            },
        );
        let e4 = tree.nodes()[1].clone();
        assert_eq!(e4.comments, vec!["[%eval -5.00]"]);
        assert!(e4.nags.contains(&146));
        assert!(e4.nags.iter().any(|nag| (1..=6).contains(nag)));
        let root_children: Vec<&str> = tree.nodes()[0]
            .children
            .iter()
            .map(|&child| tree.nodes()[child].san.as_str())
            .collect();
        assert_eq!(root_children, vec!["e4", "d4"]);
        let d4 = tree.nodes()[0].children[1];
        let d4_children: Vec<&str> = tree.nodes()[d4]
            .children
            .iter()
            .map(|&child| tree.nodes()[child].san.as_str())
            .collect();
        assert_eq!(d4_children, vec!["d5"]);
    }

    #[test]
    fn does_nothing_when_a_step_has_no_best_move() {
        let mut tree = tree_with_moves(&["e4"]);
        tree.apply_analysis(&[AnalysisStep::default()], ApplyOptions::default());
        assert!(tree.nodes()[0].comments.is_empty());
    }

    #[test]
    fn skips_nodes_at_the_end_of_the_game() {
        let mut tree = Tree::from_fen("6k1/5ppp/8/8/8/8/8/R6K w - - 0 1").unwrap();
        tree.play("a1a8").unwrap();
        let analysis = vec![step("a1a8", 10.0), step("a1a8", 10.0)];
        tree.apply_analysis(&analysis, ApplyOptions::default());
        assert!(tree.nodes()[1].comments.is_empty());
    }

    #[test]
    fn stops_when_the_analysis_is_longer_than_the_main_line() {
        let mut tree = tree_with_moves(&["e4", "e5"]);
        let analysis = vec![step("e2e4", 10.0), step("d7d5", 10.0), step("g1f3", 10.0)];
        tree.apply_analysis(&analysis, ApplyOptions::default());
        assert!(tree.nodes()[2].children.is_empty());
    }

    #[test]
    fn does_not_duplicate_a_best_move_that_is_already_the_played_child() {
        let mut tree = tree_with_moves(&["d4"]);
        let analysis = vec![
            AnalysisStep {
                best: vec![AnalysisMove {
                    score: score(500.0),
                    wdl: None,
                    uci_moves: vec!["d2d4".to_string(), "d7d5".to_string()],
                    san_moves: vec!["d4".to_string(), "d5".to_string()],
                }],
                novelty: false,
                is_sacrifice: false,
            },
            step("e2e4", -500.0),
        ];
        tree.apply_analysis(
            &analysis,
            ApplyOptions {
                show_variations: true,
            },
        );
        let root_children: Vec<&str> = tree.nodes()[0]
            .children
            .iter()
            .map(|&child| tree.nodes()[child].san.as_str())
            .collect();
        assert_eq!(root_children, vec!["d4"]);
    }

    #[test]
    fn reuses_a_castled_child_when_the_best_move_castles_with_the_other_shape() {
        let fen = "r3k2r/pppppppp/8/8/8/8/PPPPPPPP/R3K2R w KQkq - 0 1";
        let mut tree = Tree::from_fen(fen).unwrap();
        tree.play("O-O").unwrap();
        let analysis = vec![
            AnalysisStep {
                best: vec![AnalysisMove {
                    score: score(500.0),
                    wdl: None,
                    uci_moves: vec!["e1g1".to_string()],
                    san_moves: vec!["O-O".to_string()],
                }],
                novelty: false,
                is_sacrifice: false,
            },
            step("e7e5", -500.0),
        ];
        tree.apply_analysis(
            &analysis,
            ApplyOptions {
                show_variations: true,
            },
        );
        let root_children: Vec<&str> = tree.nodes()[0]
            .children
            .iter()
            .map(|&child| tree.nodes()[child].san.as_str())
            .collect();
        assert_eq!(root_children, vec!["O-O"]);
        assert!(tree.nodes()[1].nags.contains(&4));
    }

    #[test]
    fn keeps_variations_hidden_when_asked_to() {
        let mut tree = tree_with_moves(&["e4"]);
        let analysis = vec![step("d2d4", 500.0), step("e2e4", -500.0)];
        tree.apply_analysis(
            &analysis,
            ApplyOptions {
                show_variations: false,
            },
        );
        let root_children: Vec<&str> = tree.nodes()[0]
            .children
            .iter()
            .map(|&child| tree.nodes()[child].san.as_str())
            .collect();
        assert_eq!(root_children, vec!["e4"]);
        assert_eq!(tree.nodes()[0].comments, vec!["[%eval +5.00]"]);
        assert!(tree.nodes()[0].nags.contains(&4));
        assert_eq!(tree.nodes()[1].comments, vec!["[%eval -5.00]"]);
    }

    #[test]
    fn skips_the_variation_for_a_node_that_is_not_a_mistake() {
        let mut tree = tree_with_moves(&["e4"]);
        let analysis = vec![step("e2e4", 10.0), step("e2e4", 20.0)];
        tree.apply_analysis(
            &analysis,
            ApplyOptions {
                show_variations: true,
            },
        );
        let root_children: Vec<&str> = tree.nodes()[0]
            .children
            .iter()
            .map(|&child| tree.nodes()[child].san.as_str())
            .collect();
        assert_eq!(root_children, vec!["e4"]);
        assert_eq!(tree.nodes()[0].comments, vec!["[%eval +0.10]"]);
        assert_eq!(tree.nodes()[1].comments, vec!["[%eval +0.20]"]);
    }

    #[test]
    fn stops_the_variation_at_an_unparsable_engine_move() {
        let mut tree = tree_with_moves(&["e4"]);
        let mut first = entry("d2d4", 500.0);
        first.uci_moves.push("not-a-move".to_string());
        let analysis = vec![
            AnalysisStep {
                best: vec![first],
                novelty: false,
                is_sacrifice: false,
            },
            step("e2e4", -500.0),
        ];
        tree.apply_analysis(
            &analysis,
            ApplyOptions {
                show_variations: true,
            },
        );
        let root_children: Vec<&str> = tree.nodes()[0]
            .children
            .iter()
            .map(|&child| tree.nodes()[child].san.as_str())
            .collect();
        assert_eq!(root_children, vec!["e4", "d4"]);
        let d4 = tree.nodes()[0].children[1];
        assert!(tree.nodes()[d4].children.is_empty());
        assert_eq!(tree.nodes()[0].comments, vec!["[%eval +5.00]"]);
        assert_eq!(tree.nodes()[1].comments, vec!["[%eval -5.00]"]);
        assert!(tree.nodes()[0].nags.contains(&4));
    }

    #[test]
    fn stops_the_pv_at_the_first_illegal_token() {
        let mut tree = tree_with_moves(&["e4"]);
        let best = AnalysisMove {
            score: score(500.0),
            wdl: None,
            uci_moves: vec!["d2d4".to_string(), "e7e4".to_string(), "d7d5".to_string()],
            san_moves: Vec::new(),
        };
        let analysis = vec![
            AnalysisStep {
                best: vec![best],
                novelty: false,
                is_sacrifice: false,
            },
            step("e2e4", -500.0),
        ];
        tree.apply_analysis(
            &analysis,
            ApplyOptions {
                show_variations: true,
            },
        );
        let d4 = tree.nodes()[0].children[1];
        assert!(tree.nodes()[d4].children.is_empty());
    }

    #[test]
    fn reuses_an_existing_variation_for_the_same_best_move() {
        let mut tree = tree_with_moves(&["e4"]);
        tree.back();
        tree.play("d4").unwrap();
        let analysis = vec![
            AnalysisStep {
                best: vec![AnalysisMove {
                    score: score(500.0),
                    wdl: None,
                    uci_moves: vec!["d2d4".to_string(), "d7d5".to_string()],
                    san_moves: vec!["d4".to_string()],
                }],
                novelty: false,
                is_sacrifice: false,
            },
            step("e2e4", -500.0),
        ];
        tree.apply_analysis(
            &analysis,
            ApplyOptions {
                show_variations: true,
            },
        );
        let root_children: Vec<&str> = tree.nodes()[0]
            .children
            .iter()
            .map(|&child| tree.nodes()[child].san.as_str())
            .collect();
        assert_eq!(root_children, vec!["e4", "d4"]);
        let d4 = tree.nodes()[0].children[1];
        assert!(tree.nodes()[d4].children.is_empty());
    }

    #[test]
    fn leaves_out_a_variation_whose_best_move_cannot_be_parsed() {
        let mut tree = tree_with_moves(&["e4"]);
        let broken = entry("zzz", 500.0);
        let analysis = vec![
            AnalysisStep {
                best: vec![broken],
                novelty: false,
                is_sacrifice: false,
            },
            step("d2d4", 500.0),
            step("e2e4", -500.0),
        ];
        tree.apply_analysis(
            &analysis,
            ApplyOptions {
                show_variations: true,
            },
        );
        let root_children: Vec<&str> = tree.nodes()[0]
            .children
            .iter()
            .map(|&child| tree.nodes()[child].san.as_str())
            .collect();
        assert_eq!(root_children, vec!["e4"]);
    }

    #[test]
    fn without_options_adds_no_variation() {
        let mut tree = tree_with_moves(&["e4"]);
        let analysis = vec![step("d2d4", 500.0), step("e2e4", -500.0)];
        tree.apply_analysis(&analysis, ApplyOptions::default());
        let root_children: Vec<&str> = tree.nodes()[0]
            .children
            .iter()
            .map(|&child| tree.nodes()[child].san.as_str())
            .collect();
        assert_eq!(root_children, vec!["e4"]);
        assert!(tree.nodes()[0].nags.contains(&4));
    }

    #[test]
    fn adds_a_variation_for_a_doubtful_move() {
        let mut tree = tree_with_moves(&["e4"]);
        let analysis = vec![step("d2d4", 100.0), step("e2e4", 40.0)];
        tree.apply_analysis(
            &analysis,
            ApplyOptions {
                show_variations: true,
            },
        );
        assert!(tree.nodes()[0].nags.contains(&6));
        let root_children: Vec<&str> = tree.nodes()[0]
            .children
            .iter()
            .map(|&child| tree.nodes()[child].san.as_str())
            .collect();
        assert_eq!(root_children, vec!["e4", "d4"]);
    }

    #[test]
    fn sorts_the_annotations_it_writes_by_nag() {
        let mut tree = tree_with_moves(&["e4"]);
        tree.nodes[1].nags = vec![146, 1];
        let analysis = vec![step("e2e4", 10.0), step("e2e4", 20.0)];
        tree.apply_analysis(
            &analysis,
            ApplyOptions {
                show_variations: true,
            },
        );
        assert_eq!(tree.nodes()[1].nags, vec![1, 146]);
    }

    #[test]
    fn replays_the_best_move_and_numbers_the_variation() {
        let mut tree = tree_with_moves(&["e4"]);
        let analysis = vec![
            AnalysisStep {
                best: vec![AnalysisMove {
                    score: score(500.0),
                    wdl: None,
                    uci_moves: vec!["d2d4".to_string(), "d7d5".to_string()],
                    san_moves: Vec::new(),
                }],
                novelty: false,
                is_sacrifice: false,
            },
            step("e2e4", -500.0),
        ];
        tree.apply_analysis(
            &analysis,
            ApplyOptions {
                show_variations: true,
            },
        );
        let d4 = tree.nodes()[0].children[1];
        assert_eq!(tree.nodes()[d4].san, "d4");
        assert_eq!(
            tree.nodes()[d4].fen,
            "rnbqkbnr/pppppppp/8/8/3P4/8/PPP1PPPP/RNBQKBNR b KQkq - 0 1"
        );
        let d5 = tree.nodes()[d4].children[0];
        assert_eq!(tree.nodes()[d5].san, "d5");
    }

    #[test]
    fn does_not_reuse_a_move_that_only_shares_a_square() {
        let mut tree = tree_with_moves(&["d4"]);
        let best = AnalysisMove {
            score: score(500.0),
            wdl: None,
            uci_moves: vec!["c2c4".to_string()],
            san_moves: vec!["c4".to_string()],
        };
        let analysis = vec![
            AnalysisStep {
                best: vec![best],
                novelty: false,
                is_sacrifice: false,
            },
            step("d2d4", -500.0),
        ];
        tree.apply_analysis(
            &analysis,
            ApplyOptions {
                show_variations: true,
            },
        );
        let root_children: Vec<&str> = tree.nodes()[0]
            .children
            .iter()
            .map(|&child| tree.nodes()[child].san.as_str())
            .collect();
        assert_eq!(root_children, vec!["d4", "c4"]);
    }

    #[test]
    fn extends_the_variation_along_the_whole_pv() {
        let mut tree = tree_with_moves(&["e4"]);
        let best = AnalysisMove {
            score: score(500.0),
            wdl: None,
            uci_moves: vec!["d2d4".to_string(), "d7d5".to_string(), "g1f3".to_string()],
            san_moves: vec!["d4".to_string(), "d5".to_string(), "Nf3".to_string()],
        };
        let analysis = vec![
            AnalysisStep {
                best: vec![best],
                novelty: false,
                is_sacrifice: false,
            },
            step("e2e4", -500.0),
        ];
        tree.apply_analysis(
            &analysis,
            ApplyOptions {
                show_variations: true,
            },
        );
        let d4 = tree.nodes()[0].children[1];
        let d5 = tree.nodes()[d4].children[0];
        assert_eq!(tree.nodes()[d5].san, "d5");
        let nf3 = tree.nodes()[d5].children[0];
        assert_eq!(tree.nodes()[nf3].san, "Nf3");
    }

    #[test]
    fn uses_the_two_previous_scores_for_a_sacrifice_annotation() {
        let mut tree = tree_with_moves(&["e4"]);
        let analysis = vec![
            AnalysisStep {
                best: vec![entry("d7d5", 0.0), entry("g8f6", 0.0)],
                novelty: false,
                is_sacrifice: false,
            },
            AnalysisStep {
                best: vec![entry("d2d4", 0.0)],
                novelty: false,
                is_sacrifice: true,
            },
            step("e2e4", -500.0),
        ];
        tree.apply_analysis(
            &analysis,
            ApplyOptions {
                show_variations: true,
            },
        );
        assert!(!tree.nodes()[1].nags.is_empty());
        assert!(tree.nodes()[1].nags.contains(&5));
    }

    #[test]
    fn replaces_existing_move_quality_nags_and_roundtrips_eval_comments() {
        let mut tree = Tree::parse("1. e4 $1 {note}").unwrap();
        let analysis = vec![
            AnalysisStep {
                best: vec![entry("d2d4", 500.0)],
                novelty: false,
                is_sacrifice: false,
            },
            AnalysisStep {
                best: vec![entry("e2e4", -500.0)],
                novelty: true,
                is_sacrifice: false,
            },
        ];
        tree.apply_analysis(
            &analysis,
            ApplyOptions {
                show_variations: true,
            },
        );
        let pgn = tree.to_pgn();
        assert!(tree.nodes()[1].nags.contains(&4));
        assert!(tree.nodes()[1].nags.contains(&146));
        assert!(!tree.nodes()[1].nags.contains(&1));
        assert!(pgn.contains("$4"));
        assert!(pgn.contains("$146"));
        assert!(pgn.contains("[%eval -5.00]"));
        let reparsed = Tree::parse(&pgn).unwrap();
        assert_eq!(reparsed.to_pgn(), pgn);
        assert_eq!(reparsed.nodes()[1].comments, tree.nodes()[1].comments);
        assert_eq!(reparsed.nodes()[1].nags, tree.nodes()[1].nags);
    }

    #[test]
    fn mate_eval_comments_use_the_react_pgn_form() {
        let mut tree = tree_with_moves(&["e4"]);
        let analysis = vec![
            AnalysisStep {
                best: vec![AnalysisMove {
                    score: ScoreValue::Mate(3),
                    wdl: None,
                    uci_moves: vec![],
                    san_moves: vec![],
                }],
                novelty: false,
                is_sacrifice: false,
            },
            AnalysisStep {
                best: vec![AnalysisMove {
                    score: ScoreValue::Mate(-2),
                    wdl: None,
                    uci_moves: vec![],
                    san_moves: vec![],
                }],
                novelty: false,
                is_sacrifice: false,
            },
        ];
        tree.apply_analysis(&analysis, ApplyOptions::default());
        assert_eq!(tree.nodes()[0].comments, vec!["[%eval #3]"]);
        assert_eq!(tree.nodes()[1].comments, vec!["[%eval #-2]"]);
    }

    #[test]
    fn eval_markup_merges_with_existing_markup_and_text() {
        let mut tree = Tree::parse("1. e4 {[%clk 0:01:00] old}").unwrap();
        let analysis = vec![step("e2e4", 0.0), step("e2e4", 50.0)];
        tree.apply_analysis(&analysis, ApplyOptions::default());
        assert_eq!(
            tree.nodes()[1].comments,
            vec!["[%eval +0.50] [%clk 0:01:00] old"]
        );
        // Re-applying replaces the eval token instead of duplicating it.
        let analysis = vec![step("e2e4", 0.0), step("e2e4", 75.0)];
        tree.apply_analysis(&analysis, ApplyOptions::default());
        assert_eq!(
            tree.nodes()[1].comments,
            vec!["[%eval +0.75] [%clk 0:01:00] old"]
        );
    }

    #[test]
    fn apply_analysis_ignores_invalid_fen_and_returns_whether_anything_changed() {
        let mut tree = Tree::default();
        tree.nodes[0].fen = "not-a-fen".to_string();
        assert!(!tree.apply_analysis(&[step("e2e4", 10.0)], ApplyOptions::default()));
        let mut empty = Tree::default();
        assert!(!empty.apply_analysis(&[], ApplyOptions::default()));
        let mut valid = tree_with_moves(&["e4"]);
        assert!(valid.apply_analysis(&[step("e2e4", 10.0)], ApplyOptions::default()));
    }
}
