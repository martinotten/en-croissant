//! Material balance port of React's `src/domain/chess/material.ts`.

use crate::position_from_fen;

/// Signed per-role piece counts (`white - black`) or captured counts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PiecesCount {
    pub p: i32,
    pub n: i32,
    pub b: i32,
    pub r: i32,
    pub q: i32,
}

/// Result of [`get_material_diff`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MaterialDiff {
    /// Signed counts (`white - black`) for each role.
    pub pieces: PiecesCount,
    /// Pieces captured by White (black pieces missing from the start set).
    pub white_captured: PiecesCount,
    /// Pieces captured by Black (white pieces missing from the start set).
    pub black_captured: PiecesCount,
    /// Net material score in pawns (positive favours White).
    pub diff: i32,
}

/// Counts selected for a player bar (`ShowMaterial.tsx`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MaterialDisplay {
    pub pawns: usize,
    pub knights: usize,
    pub bishops: usize,
    pub rooks: usize,
    pub queens: usize,
    /// Score label (`+N` / `-N`) when the shown side is ahead.
    pub diff_label: Option<i32>,
}

/// Port of `getMaterialDiff(fen)` from `src/domain/chess/material.ts`.
pub fn get_material_diff(fen: &str) -> Option<MaterialDiff> {
    let _position = position_from_fen(fen).ok()?;
    let placement = fen.split_whitespace().next().unwrap_or("");
    let mut white = PiecesCount::default();
    let mut black = PiecesCount::default();
    for ch in placement.chars() {
        let count = match ch {
            'P' => &mut white.p,
            'N' => &mut white.n,
            'B' => &mut white.b,
            'R' => &mut white.r,
            'Q' => &mut white.q,
            'p' => &mut black.p,
            'n' => &mut black.n,
            'b' => &mut black.b,
            'r' => &mut black.r,
            'q' => &mut black.q,
            _ => continue,
        };
        *count += 1;
    }
    let starting = PiecesCount {
        p: 8,
        n: 2,
        b: 2,
        r: 2,
        q: 1,
    };
    let diff_count = |w: i32, b: i32| w - b;
    let pieces = PiecesCount {
        p: diff_count(white.p, black.p),
        n: diff_count(white.n, black.n),
        b: diff_count(white.b, black.b),
        r: diff_count(white.r, black.r),
        q: diff_count(white.q, black.q),
    };
    let captured = |start: i32, remaining: i32| (start - remaining).max(0);
    let white_captured = PiecesCount {
        p: captured(starting.p, black.p),
        n: captured(starting.n, black.n),
        b: captured(starting.b, black.b),
        r: captured(starting.r, black.r),
        q: captured(starting.q, black.q),
    };
    let black_captured = PiecesCount {
        p: captured(starting.p, white.p),
        n: captured(starting.n, white.n),
        b: captured(starting.b, white.b),
        r: captured(starting.r, white.r),
        q: captured(starting.q, white.q),
    };
    let diff = pieces.p + pieces.n * 3 + pieces.b * 3 + pieces.r * 5 + pieces.q * 9;
    Some(MaterialDiff {
        pieces,
        white_captured,
        black_captured,
        diff,
    })
}

/// React `ShowMaterial` selection logic for one player bar. `white` selects
/// the player whose bar is rendered; `all` selects captured pieces instead of
/// the net difference.
pub fn material_display(diff: &MaterialDiff, white: bool, all: bool) -> MaterialDisplay {
    let source = if all {
        if white {
            diff.white_captured
        } else {
            diff.black_captured
        }
    } else {
        diff.pieces
    };
    let should_show = |value: i32| {
        if all || white {
            value > 0
        } else {
            value < 0
        }
    };
    let count = |value: i32| {
        if should_show(value) {
            value.unsigned_abs() as usize
        } else {
            0
        }
    };
    let ahead = if white { diff.diff > 0 } else { diff.diff < 0 };
    MaterialDisplay {
        pawns: count(source.p),
        knights: count(source.n),
        bishops: count(source.b),
        rooks: count(source.r),
        queens: count(source.q),
        diff_label: ahead.then_some(diff.diff),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const INITIAL: &str = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1";

    #[test]
    fn reports_the_material_balance() {
        assert_eq!(
            get_material_diff(INITIAL),
            Some(MaterialDiff {
                pieces: PiecesCount::default(),
                white_captured: PiecesCount::default(),
                black_captured: PiecesCount::default(),
                diff: 0,
            })
        );
        let after =
            get_material_diff("rnb1kbnr/pppppppp/8/8/8/8/PPPPPPPP/RNB1KBNR w KQkq - 0 1").unwrap();
        assert_eq!(after.pieces.q, 0);
        assert_eq!(after.diff, 0);
        assert_eq!(get_material_diff("not a fen"), None);
    }

    #[test]
    fn scores_a_full_material_advantage() {
        let advantage = get_material_diff("4k3/8/8/8/8/8/PPPPPPPP/RNBQKBNR w - - 0 1").unwrap();
        assert_eq!(
            advantage,
            MaterialDiff {
                pieces: PiecesCount {
                    p: 8,
                    n: 2,
                    b: 2,
                    r: 2,
                    q: 1
                },
                white_captured: PiecesCount {
                    p: 8,
                    n: 2,
                    b: 2,
                    r: 2,
                    q: 1
                },
                black_captured: PiecesCount::default(),
                diff: 39,
            }
        );
    }

    #[test]
    fn counts_pieces_each_side_lost() {
        let after =
            get_material_diff("rnb1kbnr/pppppppp/8/8/8/8/PPPPPPPP/RNB1KBNR w KQkq - 0 1").unwrap();
        assert_eq!(
            after.black_captured,
            PiecesCount {
                q: 1,
                ..Default::default()
            }
        );
    }

    #[test]
    fn display_selection_matches_show_material() {
        let diff = get_material_diff("4k3/8/8/8/8/8/PPPPPPPP/RNBQKBNR w - - 0 1").unwrap();
        let white_diff = material_display(&diff, true, false);
        assert_eq!(white_diff.pawns, 8);
        assert_eq!(white_diff.knights, 2);
        assert_eq!(white_diff.queens, 1);
        assert_eq!(white_diff.diff_label, Some(39));
        let black_diff = material_display(&diff, false, false);
        assert_eq!(black_diff.pawns, 0);
        assert_eq!(black_diff.diff_label, None);
        let white_all = material_display(&diff, true, true);
        assert_eq!(white_all.pawns, 8);
        assert_eq!(white_all.diff_label, Some(39));
        let black_all = material_display(&diff, false, true);
        assert_eq!(black_all.pawns, 0);
        assert_eq!(black_all.diff_label, None);
    }
}
