//! Pure port of React's `buildEvalArrows` (`src/components/boards/evalArrows.ts`).
//!
//! Engine lines are keyed by engine index (0..3, matching the four chessground
//! arrow colours). The best line's first move is drawn with the strong colour
//! and the other MultiPV lines with the pale colour; the arrow width encodes
//! the win-chance drop from the best line. When `consecutive` is enabled, up
//! to three moves of the same piece on the best line are drawn as a chain.

use std::collections::BTreeMap;

/// One engine line as consumed by the arrow builder.
#[derive(Clone, Debug, PartialEq)]
pub struct EvalLine {
    /// Principal variation in UCI notation.
    pub pv: Vec<String>,
    /// White win chance in percent.
    pub win_chance: f64,
}

/// Brush of an evaluation arrow, corresponding to chessground's
/// `blue`/`paleBlue`, `green`/`paleGreen`, `red`/`paleRed` and
/// `yellow`/`paleYellow`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvalArrowBrush {
    StrongBlue,
    PaleBlue,
    StrongGreen,
    PaleGreen,
    StrongRed,
    PaleRed,
    StrongYellow,
    PaleYellow,
}

impl EvalArrowBrush {
    pub fn for_slot(slot: usize, strong: bool) -> Option<Self> {
        Some(match (slot, strong) {
            (0, true) => Self::StrongBlue,
            (0, false) => Self::PaleBlue,
            (1, true) => Self::StrongGreen,
            (1, false) => Self::PaleGreen,
            (2, true) => Self::StrongRed,
            (2, false) => Self::PaleRed,
            (3, true) => Self::StrongYellow,
            (3, false) => Self::PaleYellow,
            _ => return None,
        })
    }
}

/// One arrow to draw on the board. `orig`/`dest` are two-character square
/// names such as `"e2"` and `"e4"`.
#[derive(Clone, Debug, PartialEq)]
pub struct EvalArrow {
    pub orig: String,
    pub dest: String,
    pub brush: EvalArrowBrush,
    pub line_width: f32,
}

fn line_width(win_chance_drop: f64) -> f32 {
    if win_chance_drop < 2.5 {
        11.0
    } else if win_chance_drop < 5.0 {
        7.5
    } else {
        4.0
    }
}

/// Parse a normal UCI move (four square characters plus an optional promotion
/// piece). Drops and malformed tokens return `None`, stopping the line like
/// chessops' `parseUci` + `isNormal` guard.
fn normal_squares(uci: &str) -> Option<(&str, &str)> {
    let bytes = uci.as_bytes();
    if !(bytes.len() == 4 || bytes.len() == 5) {
        return None;
    }
    if !matches!(bytes[0], b'a'..=b'h')
        || !matches!(bytes[1], b'1'..=b'8')
        || !matches!(bytes[2], b'a'..=b'h')
        || !matches!(bytes[3], b'1'..=b'8')
    {
        return None;
    }
    if bytes.len() == 5 && !matches!(bytes[4], b'q' | b'r' | b'b' | b'n') {
        return None;
    }
    Some((&uci[0..2], &uci[2..4]))
}

fn append_line(
    shapes: &mut Vec<EvalArrow>,
    pv: &[String],
    count: usize,
    brush: EvalArrowBrush,
    width: f32,
) {
    let mut previous_destination: Option<&str> = None;
    for uci in pv.iter().step_by(2).take(count) {
        let Some((orig, dest)) = normal_squares(uci) else {
            break;
        };
        if let Some(previous) = previous_destination {
            if orig != previous {
                break;
            }
        }
        if shapes
            .iter()
            .any(|shape| shape.orig == orig && shape.dest == dest)
        {
            break;
        }
        shapes.push(EvalArrow {
            orig: orig.to_string(),
            dest: dest.to_string(),
            brush,
            line_width: width,
        });
        previous_destination = Some(dest);
    }
}

/// Build the ordered evaluation arrows for the active engines.
pub fn build_eval_arrows(
    arrows: &BTreeMap<usize, Vec<EvalLine>>,
    consecutive: bool,
) -> Vec<EvalArrow> {
    let mut shapes = Vec::new();
    for (&slot, lines) in arrows {
        let Some(best) = lines.first() else {
            continue;
        };
        for (index, line) in lines.iter().enumerate() {
            let is_best = index == 0;
            let Some(brush) = EvalArrowBrush::for_slot(slot, is_best) else {
                continue;
            };
            let count = if is_best && consecutive { 3 } else { 1 };
            let width = line_width(best.win_chance - line.win_chance);
            append_line(&mut shapes, &line.pv, count, brush, width);
        }
    }
    shapes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(pv: &[&str], win_chance: f64) -> EvalLine {
        EvalLine {
            pv: pv.iter().map(|m| m.to_string()).collect(),
            win_chance,
        }
    }

    #[test]
    fn keeps_engine_priority_brush_widths_and_unique_arrows() {
        let engines = BTreeMap::from([
            (4, vec![line(&["a2a3"], 50.0)]),
            (1, vec![line(&["e2e4"], 50.0)]),
            (
                0,
                vec![
                    line(&["e2e4"], 52.0),
                    line(&["d2d4"], 48.0),
                    line(&["c2c4"], 46.0),
                ],
            ),
        ]);
        assert_eq!(
            build_eval_arrows(&engines, false),
            vec![
                EvalArrow {
                    orig: "e2".into(),
                    dest: "e4".into(),
                    brush: EvalArrowBrush::StrongBlue,
                    line_width: 11.0,
                },
                EvalArrow {
                    orig: "d2".into(),
                    dest: "d4".into(),
                    brush: EvalArrowBrush::PaleBlue,
                    line_width: 7.5,
                },
                EvalArrow {
                    orig: "c2".into(),
                    dest: "c4".into(),
                    brush: EvalArrowBrush::PaleBlue,
                    line_width: 4.0,
                },
            ]
        );
    }

    #[test]
    fn follows_at_most_three_moves_of_the_same_piece_on_the_best_line() {
        let mut engines = BTreeMap::from([(
            0,
            vec![
                line(
                    &["e2e4", "a7a6", "e4e5", "a6a5", "e5e6", "h7h6", "e6e7"],
                    52.0,
                ),
                line(&["d2d4", "b7b6", "d4d5"], 50.0),
            ],
        )]);
        let moves: Vec<String> = build_eval_arrows(&engines, true)
            .into_iter()
            .map(|arrow| format!("{}{}", arrow.orig, arrow.dest))
            .collect();
        assert_eq!(moves, vec!["e2e4", "e4e5", "e5e6", "d2d4"]);
        assert_eq!(build_eval_arrows(&engines, false).len(), 2);

        // Breaking the chain (a different piece moving) stops the best line.
        engines.get_mut(&0).unwrap()[0].pv[2] = "d2d4".into();
        assert_eq!(build_eval_arrows(&engines, true).len(), 2);
    }

    #[test]
    fn skips_malformed_and_drop_moves_and_keeps_promotions() {
        let engines = BTreeMap::from([
            (
                0,
                vec![line(&["e2e4", "e7e5", "e4e5", "a7a6", "P@e4"], 50.0)],
            ),
            (1, vec![line(&["a7a8q"], 50.0)]),
        ]);
        let arrows = build_eval_arrows(&engines, true);
        assert_eq!(arrows.len(), 3);
        assert_eq!(
            (arrows[0].orig.as_str(), arrows[0].dest.as_str()),
            ("e2", "e4")
        );
        assert_eq!(
            (arrows[1].orig.as_str(), arrows[1].dest.as_str()),
            ("e4", "e5")
        );
        assert_eq!(
            (arrows[2].orig.as_str(), arrows[2].dest.as_str()),
            ("a7", "a8")
        );
    }

    #[test]
    fn ignores_engines_beyond_the_fourth_colour_slot() {
        let engines = BTreeMap::from([(4, vec![line(&["a2a3"], 50.0)])]);
        assert!(build_eval_arrows(&engines, false).is_empty());
    }
}
