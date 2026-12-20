//! Board hint/shape rules for practice mode.
//!
//! Ports the practice-specific helpers in `src/components/boards/Board.tsx`:
//! while waiting for an answer, the node's own PGN shapes are hidden, and
//! variation arrows are hidden whenever a board is practicing so they cannot
//! give the answer away. Also ports the practice board lock.

use serde::{Deserialize, Serialize};

use crate::deck::Position;
use crate::session::{PracticePhase, PracticeSession};

/// Minimal board shape fields needed by the practice hint logic. The GPUI
/// board can map its richer draw-shape type onto this without depending on
/// chessground.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardShape {
    pub orig: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dest: Option<String>,
    pub brush: String,
}

/// Variation arrows are a study aid; practice hides them.
pub fn variation_arrows_wanted(show_variation_arrows: bool, practicing: bool) -> bool {
    show_variation_arrows && !practicing
}

/// Adds one "variation" arrow per child move, skipping duplicate from/to
/// pairs already present in `shapes` or among earlier children.
///
/// `current_children_moves` lists each child move as `(from_square, to_square)`
/// (for example `("e2", "e4")`), or `None` for a child without a move.
pub fn variation_arrows_shapes(
    current_children_moves: &[Option<(String, String)>],
    show_variation_arrows: bool,
    practicing: bool,
    shapes: &[BoardShape],
) -> Vec<BoardShape> {
    if !variation_arrows_wanted(show_variation_arrows, practicing) {
        return shapes.to_vec();
    }
    if current_children_moves.len() <= 1 {
        return shapes.to_vec();
    }
    let mut arrows: Vec<BoardShape> = Vec::new();
    for child_move in current_children_moves.iter().flatten() {
        let (from, to) = child_move;
        let duplicate = shapes
            .iter()
            .chain(arrows.iter())
            .any(|shape| shape.orig == *from && shape.dest.as_deref() == Some(to.as_str()));
        if duplicate {
            continue;
        }
        arrows.push(BoardShape {
            orig: from.clone(),
            dest: Some(to.clone()),
            brush: "variation".to_string(),
        });
    }
    if arrows.is_empty() {
        return shapes.to_vec();
    }
    let mut result = shapes.to_vec();
    result.extend(arrows);
    result
}

/// Appends the current node's shapes unless practice is awaiting a move (they
/// would give the answer away).
pub fn node_shapes(
    awaiting_move: bool,
    node_shapes: &[BoardShape],
    shapes: Vec<BoardShape>,
) -> Vec<BoardShape> {
    if awaiting_move || node_shapes.is_empty() {
        return shapes;
    }
    let mut result = shapes;
    result.extend_from_slice(node_shapes);
    result
}

/// `isPracticeLocked` in `Board.tsx`: practicing locks positions with no card.
pub fn is_practice_locked(practicing: bool, positions: &[Position], fen: &str) -> bool {
    practicing && !positions.iter().any(|position| position.fen == fen)
}

/// True while practicing and waiting for the player's move.
pub fn awaiting_move(practicing: bool, phase: PracticePhase) -> bool {
    practicing && phase == PracticePhase::Waiting
}

/// Convenience wrapper: current node shapes filtered for the session phase.
pub fn session_node_shapes(
    practicing: bool,
    session: &PracticeSession,
    current_node_shapes: &[BoardShape],
    shapes: Vec<BoardShape>,
) -> Vec<BoardShape> {
    node_shapes(
        awaiting_move(practicing, session.state.phase),
        current_node_shapes,
        shapes,
    )
}
