use shakmaty::{fen::Fen, san::SanPlus, uci::UciMove, Color, Position};
use vampirc_uci::{
    uci::{Score, ScoreValue},
    UciInfoAttribute,
};

use crate::{chess::types::BestMoves, engine::parse_fen_and_apply_moves, error::Error};

pub(super) fn invert_score(score: Score) -> Score {
    let new_value = match score.value {
        ScoreValue::Cp(x) => ScoreValue::Cp(-x),
        ScoreValue::Mate(x) => ScoreValue::Mate(-x),
    };
    let new_wdl = score.wdl.map(|(w, d, l)| (l, d, w));
    Score {
        value: new_value,
        wdl: new_wdl,
        ..score
    }
}

pub(super) fn parse_uci_attrs(
    attrs: Vec<UciInfoAttribute>,
    fen: &Fen,
    moves: &[String],
) -> Result<BestMoves, Error> {
    let mut best_moves = BestMoves::default();

    let mut pos = parse_fen_and_apply_moves(&fen.to_string(), moves)?;
    let turn = pos.turn();

    for a in attrs {
        match a {
            UciInfoAttribute::Pv(m) => {
                for mv in m {
                    let uci: UciMove = mv.to_string().parse()?;
                    let m = uci.to_move(&pos)?;
                    let san = SanPlus::from_move_and_play_unchecked(&mut pos, m);
                    best_moves.san_moves.push(san.to_string());
                    best_moves.uci_moves.push(uci.to_string());
                }
            }
            UciInfoAttribute::Nps(nps) => {
                best_moves.nps = nps as u32;
            }
            UciInfoAttribute::Nodes(nodes) => {
                best_moves.nodes = nodes as u32;
            }
            UciInfoAttribute::Depth(depth) => {
                best_moves.depth = depth;
            }
            UciInfoAttribute::MultiPv(multipv) => {
                best_moves.multipv = multipv;
            }
            UciInfoAttribute::Score(score) => {
                best_moves.score = score;
            }
            _ => (),
        }
    }

    if best_moves.san_moves.is_empty() {
        return Err(Error::NoMovesFound);
    }

    if turn == Color::Black {
        best_moves.score = invert_score(best_moves.score);
    }

    Ok(best_moves)
}

#[cfg(test)]
mod tests {
    use shakmaty::fen::Fen;
    use vampirc_uci::{
        uci::{Score, ScoreValue},
        UciInfoAttribute, UciMove, UciSquare,
    };

    use super::*;

    #[test]
    fn invert_score_negates_cp_value() {
        let score = Score {
            value: ScoreValue::Cp(120),
            wdl: None,
            lower_bound: None,
            upper_bound: None,
        };
        let inverted = invert_score(score);
        assert_eq!(inverted.value, ScoreValue::Cp(-120));
    }

    #[test]
    fn invert_score_negates_mate_value() {
        let score = Score {
            value: ScoreValue::Mate(3),
            wdl: None,
            lower_bound: None,
            upper_bound: None,
        };
        let inverted = invert_score(score);
        assert_eq!(inverted.value, ScoreValue::Mate(-3));
    }

    #[test]
    fn invert_score_swaps_win_loss_wdl() {
        let score = Score {
            value: ScoreValue::Cp(0),
            wdl: Some((60, 30, 10)),
            lower_bound: None,
            upper_bound: None,
        };
        let inverted = invert_score(score);
        assert_eq!(inverted.wdl, Some((10, 30, 60)));
    }

    #[test]
    fn parse_uci_attrs_maps_pv_nps_nodes_depth_multipv_score() {
        let fen: Fen = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1"
            .parse()
            .unwrap();
        let uci = UciMove::from_to(UciSquare::from('e', 2), UciSquare::from('e', 4));
        let attrs = vec![
            UciInfoAttribute::Depth(12),
            UciInfoAttribute::Nodes(1_234_567),
            UciInfoAttribute::Nps(99_000),
            UciInfoAttribute::MultiPv(2),
            UciInfoAttribute::Score(Score {
                value: ScoreValue::Cp(35),
                wdl: None,
                lower_bound: None,
                upper_bound: None,
            }),
            UciInfoAttribute::Pv(vec![uci]),
        ];
        let best = parse_uci_attrs(attrs, &fen, &[]).unwrap();
        assert_eq!(best.depth, 12);
        assert_eq!(best.nodes, 1_234_567);
        assert_eq!(best.nps, 99_000);
        assert_eq!(best.multipv, 2);
        assert_eq!(best.score.value, ScoreValue::Cp(35));
        assert_eq!(best.uci_moves, vec!["e2e4".to_string()]);
        assert!(!best.san_moves.is_empty());
    }

    #[test]
    fn parse_uci_attrs_errors_without_pv_moves() {
        let fen: Fen = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1"
            .parse()
            .unwrap();
        let attrs = vec![UciInfoAttribute::Depth(1)];
        let result = parse_uci_attrs(attrs, &fen, &[]);
        assert!(matches!(result, Err(Error::NoMovesFound)));
    }

    #[test]
    fn parse_uci_attrs_inverts_score_for_black_to_move() {
        let fen: Fen = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR b KQkq - 0 1"
            .parse()
            .unwrap();
        let uci = UciMove::from_to(UciSquare::from('e', 7), UciSquare::from('e', 5));
        let attrs = vec![
            UciInfoAttribute::Score(Score {
                value: ScoreValue::Cp(50),
                wdl: None,
                lower_bound: None,
                upper_bound: None,
            }),
            UciInfoAttribute::Pv(vec![uci]),
        ];
        let best = parse_uci_attrs(attrs, &fen, &[]).unwrap();
        // Black to move: the engine scores are from black's perspective, so the
        // score is inverted back to white's perspective.
        assert_eq!(best.score.value, ScoreValue::Cp(-50));
    }

    #[test]
    fn parse_uci_attrs_ignores_attributes_it_does_not_map() {
        // SelDepth and friends fall through the catch-all arm.
        let fen: Fen = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1"
            .parse()
            .unwrap();
        let uci = UciMove::from_to(UciSquare::from('e', 2), UciSquare::from('e', 4));
        let attrs = vec![
            UciInfoAttribute::SelDepth(12),
            UciInfoAttribute::Pv(vec![uci]),
        ];
        let best = parse_uci_attrs(attrs, &fen, &[]).unwrap();
        assert_eq!(best.uci_moves, vec!["e2e4".to_string()]);
        assert_eq!(best.depth, 0);
    }
}
