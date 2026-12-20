//! Small FEN placement editor helpers used by the database position filter and
//! the Scoutfish Sub-FEN rule (React `SubFenEditor`/`Chessground` free editing).

use crate::board;

pub(crate) const EMPTY_PLACEMENT: &str = "8/8/8/8/8/8/8/8";
pub(crate) const START_FEN: &str = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1";

/// True when `placement` is a syntactically valid 8x8 FEN placement (it does
/// not require kings, so partially built positions can be edited).
pub(crate) fn placement_is_valid(placement: &str) -> bool {
    let ranks: Vec<&str> = placement.split('/').collect();
    if ranks.len() != 8 {
        return false;
    }
    ranks.into_iter().all(|rank| {
        let mut width = 0usize;
        for ch in rank.chars() {
            match ch {
                '1'..='8' => width += ch.to_digit(10).unwrap_or(0) as usize,
                'p' | 'n' | 'b' | 'r' | 'q' | 'k' | 'P' | 'N' | 'B' | 'R' | 'Q' | 'K' => width += 1,
                _ => return false,
            }
        }
        width == 8
    })
}

/// Returns the placement field of `fen`, or the empty board when invalid.
pub(crate) fn placement_from_fen(fen: &str) -> String {
    let placement = fen.split_whitespace().next().unwrap_or(EMPTY_PLACEMENT);
    if placement_is_valid(placement) {
        placement.to_string()
    } else {
        EMPTY_PLACEMENT.to_string()
    }
}

pub(crate) fn board_from_fen(fen: &str) -> [Option<char>; 64] {
    let placement = placement_from_fen(fen);
    let cells: Vec<char> = board::position(&format!("{placement} w - - 0 1"));
    let mut result = [None; 64];
    for (index, cell) in cells.into_iter().take(64).enumerate() {
        result[index] = (cell != ' ').then_some(cell);
    }
    result
}

pub(crate) fn placement_from_board(board: &[Option<char>; 64]) -> String {
    let mut ranks = Vec::with_capacity(8);
    for rank in 0..8 {
        let mut out = String::new();
        let mut empty = 0u8;
        for file in 0..8 {
            let cell = board[rank * 8 + file];
            match cell {
                Some(piece) => {
                    if empty > 0 {
                        out.push(char::from(b'0' + empty));
                        empty = 0;
                    }
                    out.push(piece);
                }
                None => empty += 1,
            }
        }
        if empty > 0 {
            out.push(char::from(b'0' + empty));
        }
        ranks.push(out);
    }
    ranks.join("/")
}

pub(crate) fn fen_from_board(board: &[Option<char>; 64]) -> String {
    format!("{} w - - 0 1", placement_from_board(board))
}

/// Sets (`Some(piece)`) or clears (`None`) one square in a FEN placement. The
/// returned FEN keeps a standard `w - - 0 1` suffix.
pub(crate) fn set_square(fen: &str, square: usize, piece: Option<char>) -> String {
    if square >= 64 {
        return fen.to_string();
    }
    let mut board = board_from_fen(fen);
    board[square] = piece;
    fen_from_board(&board)
}

pub(crate) fn set_start() -> String {
    START_FEN.to_string()
}

pub(crate) fn clear_board() -> String {
    EMPTY_PLACEMENT.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn board_round_trips_fen_placements() {
        let start = placement_from_fen(START_FEN);
        let board = board_from_fen(&start);
        assert_eq!(board[0], Some('r'));
        assert_eq!(board[4], Some('k'));
        assert_eq!(board[56], Some('R'));
        assert_eq!(board[60], Some('K'));
        assert_eq!(board[63], Some('R'));
        assert_eq!(placement_from_board(&board), start);
        assert_eq!(board_from_fen("not a fen"), [None; 64]);
        assert_eq!(placement_from_fen(""), EMPTY_PLACEMENT);
        assert!(placement_is_valid("Q7/8/8/8/8/8/8/4K2k"));
        assert!(!placement_is_valid("Q7/8/8/8/8/8/8"));
        assert!(!placement_is_valid("Q8/8/8/8/8/8/8/8"));
    }

    #[test]
    fn editing_squares_updates_placement_and_validates() {
        let empty = clear_board();
        let with_white_king = set_square(&empty, 60, Some('K'));
        assert_eq!(placement_from_fen(&with_white_king), "8/8/8/8/8/8/8/4K3");
        let with_black = set_square(&with_white_king, 63, Some('k'));
        assert_eq!(placement_from_fen(&with_black), "8/8/8/8/8/8/8/4K2k");
        // Clearing a square restores compressible empty runs.
        let cleared = set_square(&with_black, 63, None);
        assert_eq!(placement_from_fen(&cleared), "8/8/8/8/8/8/8/4K3");
        assert_eq!(set_square(&empty, 99, Some('Q')), empty);
        assert_eq!(
            placement_from_fen(&set_start()),
            placement_from_fen(START_FEN)
        );
        assert_eq!(placement_from_fen(&clear_board()), EMPTY_PLACEMENT);
    }
}
