use shakmaty::{fen::Fen, CastlingMode, Chess, FromSetup};

/// Build a `Chess` position from a FEN string, always through the Chess960
/// castling mode (the setup carries the castling rights, so this matches how
/// the engine itself interprets the position).
pub(super) fn pos(fen: &str) -> Chess {
    let fen: Fen = fen.parse().unwrap();
    Chess::from_setup(fen.into_setup(), CastlingMode::Chess960).unwrap()
}
