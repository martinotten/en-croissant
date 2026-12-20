//! LAN formatting and board-move helpers ported from React's
//! `src/domain/chess/lan.ts` and `src/components/boards/boardMoves.ts`.

use shakmaty::{uci::UciMove, Move};

use crate::{parse_move, position_from_fen};

fn square_name(square: shakmaty::Square) -> String {
    let file = (b'a' + square.file() as u8) as char;
    let rank = (b'1' + square.rank() as u8) as char;
    format!("{file}{rank}")
}

/// Port of React `makeLan({ move, san })`.
///
/// Castling stays in SAN (`O-O`, `O-O-O`); other moves become
/// `<piece><from><-|x><to>[=P][+|#]`, e.g. `Nf3`, `d4xe5`, `d7-d8=Q+`.
pub fn make_lan(before_fen: &str, san: &str) -> String {
    if san.starts_with("O-O") {
        return san.to_string();
    }
    let Ok(pos) = position_from_fen(before_fen) else {
        return san.to_string();
    };
    let Ok(mv) = parse_move(&pos, san) else {
        return san.to_string();
    };
    if matches!(mv, Move::Put { .. }) {
        return san.to_string();
    }
    let Some(from) = mv.from() else {
        return san.to_string();
    };
    let to = mv.to();
    let piece = san
        .chars()
        .next()
        .filter(|ch| matches!(ch, 'N' | 'B' | 'R' | 'Q' | 'K'))
        .map(|ch| ch.to_string())
        .unwrap_or_default();
    let promotion = match mv {
        Move::Normal {
            promotion: Some(role),
            ..
        } => format!("={}", role.upper_char()),
        _ => String::new(),
    };
    let suffix = if san.ends_with('#') {
        "#"
    } else if san.ends_with('+') {
        "+"
    } else {
        ""
    };
    format!(
        "{piece}{}{}{}{promotion}{suffix}",
        square_name(from),
        if san.contains('x') { "x" } else { "-" },
        square_name(to)
    )
}

/// Origin and destination square names of a SAN move played from `before_fen`.
/// Castling uses the king and rook squares like chessops' `NormalMove`.
pub fn move_endpoints(before_fen: &str, san: &str) -> Option<(String, String)> {
    let pos = position_from_fen(before_fen).ok()?;
    let mv = parse_move(&pos, san).ok()?;
    let from = mv.from()?;
    Some((square_name(from), square_name(mv.to())))
}

/// Standard UCI move for a SAN move played from `before_fen`.
pub fn move_uci(before_fen: &str, san: &str) -> Option<String> {
    let pos = position_from_fen(before_fen).ok()?;
    let mv = parse_move(&pos, san).ok()?;
    Some(UciMove::from_standard(mv).to_string())
}

/// Port of React `forceEnPassant(dests, pos)`: when the position has an en
/// passant square, keep only moves targeting that square (and none when no
/// legal capture exists).
pub fn force_en_passant_moves(fen: &str, moves: &[String]) -> Vec<String> {
    use shakmaty::{EnPassantMode, Position};
    let Ok(pos) = position_from_fen(fen) else {
        return moves.to_vec();
    };
    let Some(ep) = pos.ep_square(EnPassantMode::Always) else {
        return moves.to_vec();
    };
    let target = square_name(ep);
    moves
        .iter()
        .filter(|mv| mv.len() >= 4 && mv[2..4] == *target)
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::INITIAL_FEN;

    #[test]
    fn make_lan_expands_moves() {
        assert_eq!(make_lan(INITIAL_FEN, "Nf3"), "Ng1-f3");
        assert_eq!(
            make_lan(
                "rnbqkbnr/pppp1ppp/8/4p3/3P4/8/PPP1PPPP/RNBQKBNR w KQkq - 0 2",
                "dxe5"
            ),
            "d4xe5"
        );
        assert_eq!(
            make_lan("r3k2r/pppppppp/8/8/8/8/PPPPPPPP/R3K2R w KQkq - 0 1", "O-O"),
            "O-O"
        );
        assert_eq!(
            make_lan("r3k2r/pppppppp/8/8/8/8/PPPPPPPP/R3K2R w KQkq - 0 1", "O-O+"),
            "O-O+"
        );
        assert_eq!(
            make_lan("8/P7/8/8/8/8/8/K6k w - - 0 1", "a8=Q+"),
            "a7-a8=Q+"
        );
        assert_eq!(make_lan("not a fen", "e4"), "e4");
    }

    #[test]
    fn move_endpoints_and_uci_resolve_san() {
        assert_eq!(
            move_endpoints(INITIAL_FEN, "Nf3"),
            Some(("g1".into(), "f3".into()))
        );
        assert_eq!(move_uci(INITIAL_FEN, "Nf3"), Some("g1f3".into()));
        assert_eq!(
            move_endpoints(INITIAL_FEN, "e2e4"),
            Some(("e2".into(), "e4".into()))
        );
        assert_eq!(move_endpoints(INITIAL_FEN, "Zz9"), None);
    }

    #[test]
    fn force_en_passant_leaves_other_positions_untouched() {
        let moves = vec!["a2a3".to_string(), "a2a4".to_string()];
        assert_eq!(force_en_passant_moves(INITIAL_FEN, &moves), moves);
    }

    #[test]
    fn force_en_passant_keeps_only_the_en_passant_capture() {
        let fen = "8/8/8/3pP3/8/8/8/4K2k w - d6 0 2";
        let moves = vec![
            "e5d6".to_string(),
            "e5e6".to_string(),
            "e1d1".to_string(),
            "e1f1".to_string(),
        ];
        assert_eq!(force_en_passant_moves(fen, &moves), vec!["e5d6"]);
        let no_ep = vec!["e1d1".to_string()];
        assert!(force_en_passant_moves(fen, &no_ep).is_empty());
    }
}
