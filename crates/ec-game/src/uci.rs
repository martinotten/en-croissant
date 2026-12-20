use shakmaty::{fen::Fen, uci::UciMove, CastlingMode, Chess, Position};

use crate::error::GameError;

pub fn parse_fen_to_position(fen: &str) -> Result<Chess, GameError> {
    let fen: Fen = fen.parse()?;
    let setup = fen.as_setup().clone();
    let castling_mode = CastlingMode::detect(&setup);
    match setup.position(castling_mode) {
        Ok(p) => Ok(p),
        Err(e) => Ok(e.ignore_too_much_material()?),
    }
}

#[cfg(test)]
pub fn apply_uci_moves(pos: &mut Chess, moves: &[String]) -> Result<(), GameError> {
    for m in moves {
        let uci = UciMove::from_ascii(m.as_bytes())?;
        let mv = uci.to_move(pos)?;
        pos.play_unchecked(mv);
    }
    Ok(())
}

pub fn normalize_uci_moves_for_fen(fen: &str, moves: &[String]) -> Result<Vec<String>, GameError> {
    let fen: Fen = fen.parse()?;
    let setup = fen.as_setup().clone();
    let castling_mode = CastlingMode::detect(&setup);
    let mut pos = match setup.position(castling_mode) {
        Ok(p) => p,
        Err(e) => e.ignore_too_much_material()?,
    };

    let mut normalized_moves = Vec::with_capacity(moves.len());
    for m in moves {
        let uci = UciMove::from_ascii(m.as_bytes())?;
        let mv = uci.to_move(&pos)?;
        normalized_moves.push(UciMove::from_move(mv, castling_mode).to_string());
        pos.play_unchecked(mv);
    }

    Ok(normalized_moves)
}

#[cfg(test)]
mod tests {
    use super::*;
    use shakmaty::{fen::Fen, EnPassantMode, Position};

    const START_FEN: &str = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1";

    fn fen_of(pos: &Chess) -> String {
        Fen::from_position(pos, EnPassantMode::Legal).to_string()
    }

    #[test]
    fn parse_fen_to_position_accepts_standard_startpos() {
        let pos = parse_fen_to_position(START_FEN).unwrap();
        assert_eq!(pos.turn(), shakmaty::Color::White);
        assert_eq!(pos.fullmoves().get(), 1);
    }

    #[test]
    fn parse_fen_to_position_rejects_garbage_fen() {
        let err = parse_fen_to_position("not-a-fen").unwrap_err();
        assert!(matches!(err, GameError::Fen(_)));
    }

    #[test]
    fn parse_fen_to_position_recovers_from_too_much_material() {
        let pos = parse_fen_to_position("8/8/P7/8/8/8/PPPPPPPP/K6k w - - 0 1").unwrap();
        assert_eq!(pos.turn(), shakmaty::Color::White);
    }

    #[test]
    fn apply_uci_moves_plays_moves_in_order() {
        let mut pos = parse_fen_to_position(START_FEN).unwrap();
        apply_uci_moves(&mut pos, &["e2e4".to_string(), "e7e5".to_string()]).unwrap();
        assert_eq!(
            fen_of(&pos),
            "rnbqkbnr/pppp1ppp/8/4p3/4P3/8/PPPP1PPP/RNBQKBNR w KQkq - 0 2"
        );
    }

    #[test]
    fn apply_uci_moves_rejects_illegal_move() {
        let mut pos = parse_fen_to_position(START_FEN).unwrap();
        let err = apply_uci_moves(&mut pos, &["e2e5".to_string()]).unwrap_err();
        assert!(matches!(
            err,
            GameError::ParseUciMove(_) | GameError::IllegalUciMove(_)
        ));
    }

    #[test]
    fn normalize_uci_moves_for_fen_disambiguates_promotions() {
        let moves = normalize_uci_moves_for_fen(
            "8/P7/8/8/8/8/8/K6k w - - 0 1",
            &["a7a8q".to_string(), "h1h2".to_string()],
        )
        .unwrap();
        assert_eq!(moves, vec!["a7a8q".to_string(), "h1h2".to_string()]);
    }

    #[test]
    fn normalize_uci_moves_for_fen_rejects_garbage_fen() {
        assert!(normalize_uci_moves_for_fen("bogus", &[]).is_err());
    }
}
