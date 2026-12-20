//! Pure helpers for the repertoire-build ("Build" tab) move list.
//!
//! Ports `src/components/panels/practice/MovesView/movesHelpers.ts` and the
//! `Opening`/`PositionMove` data used by the build view.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::repertoire::RepertoireTreeSource;
use crate::tree_utils::path_key;

/// Opening statistics returned by `searchPosition` (`src/utils/db.ts`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Opening {
    #[serde(rename = "move")]
    pub move_san: String,
    pub total: f64,
    pub white: f64,
    pub draw: f64,
    pub black: f64,
}

impl Opening {
    pub fn new(move_san: impl Into<String>, total: f64, white: f64, draw: f64, black: f64) -> Self {
        Opening {
            move_san: move_san.into(),
            total,
            white,
            draw,
            black,
        }
    }
}

/// A move row in the build view (`PositionMove` in `utils/repertoire.ts`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PositionMove {
    pub san: String,
    pub games: f64,
    pub total_games: f64,
    pub frequency: f64,
    pub white: f64,
    pub draw: f64,
    pub black: f64,
    pub in_repertoire: bool,
    pub coverage: f64,
    pub child_index: i64,
}

/// Child information needed for response rows.
#[derive(Debug, Clone, PartialEq)]
pub struct ChildNodeInfo {
    pub san: Option<String>,
    pub half_moves: i64,
}

/// One response row under the user's move.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResponseRow {
    pub san: String,
    pub half_moves: i64,
    pub db_games: f64,
    pub db_frequency: f64,
    pub white: f64,
    pub draw: f64,
    pub black: f64,
    pub coverage: f64,
    pub child_path: Vec<usize>,
}

/// Formats a move with the move number and dot style used by the build tab.
pub fn format_move_notation(half_moves: i64, san: &str) -> String {
    let move_num = (half_moves + 1) / 2;
    let is_white = half_moves.rem_euclid(2) == 1;
    format!("{move_num}{} {san}", if is_white { "." } else { "..." })
}

/// Maps coverage in `[0, 1]` to a UI color band.
pub fn get_coverage_color(coverage: f64) -> &'static str {
    if coverage <= 0.0 {
        "gray"
    } else if coverage < 0.33 {
        "red"
    } else if coverage < 0.67 {
        "yellow"
    } else {
        "green"
    }
}

/// Builds the build-tab move rows from database openings and tree children.
pub fn build_position_moves(
    raw_openings: &[Opening],
    current_children: &[Option<String>],
    position: &[usize],
    coverage_map: &HashMap<String, f64>,
) -> Vec<PositionMove> {
    let total: f64 = raw_openings.iter().map(|opening| opening.total).sum();

    let mut from_db: Vec<PositionMove> = raw_openings
        .iter()
        .map(|opening| {
            let games = opening.total;
            let completed_games = opening.white + opening.black + opening.draw;
            let child_index = current_children
                .iter()
                .position(|san| san.as_deref() == Some(opening.move_san.as_str()))
                .map(|index| index as i64)
                .unwrap_or(-1);
            let in_repertoire = child_index != -1;
            let coverage = if in_repertoire {
                let mut path = position.to_vec();
                path.push(child_index as usize);
                coverage_map.get(&path_key(&path)).copied().unwrap_or(0.0)
            } else {
                0.0
            };
            PositionMove {
                san: opening.move_san.clone(),
                games,
                total_games: total,
                frequency: if total > 0.0 { games / total } else { 0.0 },
                white: if completed_games > 0.0 {
                    opening.white / completed_games
                } else {
                    0.0
                },
                draw: if completed_games > 0.0 {
                    opening.draw / completed_games
                } else {
                    0.0
                },
                black: if completed_games > 0.0 {
                    opening.black / completed_games
                } else {
                    0.0
                },
                in_repertoire,
                coverage,
                child_index,
            }
        })
        .collect();

    from_db.sort_by(|a, b| {
        b.frequency
            .partial_cmp(&a.frequency)
            .unwrap_or(Ordering::Equal)
    });

    // Include repertoire children not found in the DB, in child order.
    let db_sans: HashSet<&str> = raw_openings
        .iter()
        .map(|opening| opening.move_san.as_str())
        .collect();
    let from_tree: Vec<PositionMove> = current_children
        .iter()
        .enumerate()
        .filter_map(|(index, san)| {
            let san = san.as_ref()?;
            if db_sans.contains(san.as_str()) {
                return None;
            }
            let mut path = position.to_vec();
            path.push(index);
            Some(PositionMove {
                san: san.clone(),
                games: 0.0,
                total_games: total,
                frequency: 0.0,
                white: 0.0,
                draw: 0.0,
                black: 0.0,
                in_repertoire: true,
                coverage: coverage_map.get(&path_key(&path)).copied().unwrap_or(0.0),
                child_index: index as i64,
            })
        })
        .collect();

    from_db.extend(from_tree);
    from_db
}

/// Builds the response rows shown for the user's moves.
pub fn build_responses(
    current_children: &[ChildNodeInfo],
    position_moves: &[PositionMove],
    position: &[usize],
    coverage_map: &HashMap<String, f64>,
    is_user_turn: bool,
    has_responses: bool,
) -> Vec<ResponseRow> {
    if !is_user_turn || !has_responses {
        return Vec::new();
    }
    current_children
        .iter()
        .enumerate()
        .map(|(index, child)| {
            let db_entry = child
                .san
                .as_ref()
                .and_then(|san| position_moves.iter().find(|pm| &pm.san == san));
            let mut path = position.to_vec();
            path.push(index);
            ResponseRow {
                san: child.san.clone().unwrap_or_default(),
                half_moves: child.half_moves,
                db_games: db_entry.map(|entry| entry.games).unwrap_or(0.0),
                db_frequency: db_entry.map(|entry| entry.frequency).unwrap_or(0.0),
                white: db_entry.map(|entry| entry.white).unwrap_or(0.0),
                draw: db_entry.map(|entry| entry.draw).unwrap_or(0.0),
                black: db_entry.map(|entry| entry.black).unwrap_or(0.0),
                coverage: coverage_map.get(&path_key(&path)).copied().unwrap_or(0.0),
                child_path: path,
            }
        })
        .collect()
}

/// Splits opponent moves into `>= min_games` and rarer ones. On the user's
/// turn both buckets are empty.
pub fn split_relevant_rare(
    position_moves: &[PositionMove],
    min_games: f64,
    is_user_turn: bool,
) -> (Vec<PositionMove>, Vec<PositionMove>) {
    if is_user_turn {
        return (Vec::new(), Vec::new());
    }
    let relevant = position_moves
        .iter()
        .filter(|pm| pm.games >= min_games)
        .cloned()
        .collect();
    let rare = position_moves
        .iter()
        .filter(|pm| pm.games < min_games)
        .cloned()
        .collect();
    (relevant, rare)
}

/// Formats a gap path's move notation, guarding missing nodes/SAN.
pub fn gap_label<T: RepertoireTreeSource + ?Sized>(
    tree: &T,
    gap: Option<&[usize]>,
) -> Option<String> {
    let gap = gap?;
    let node = tree.to_repertoire_node();
    let (target, _) = node.resolve_path(gap);
    let san = target.san.as_deref()?;
    if san.is_empty() {
        return None;
    }
    Some(format_move_notation(target.half_moves, san))
}
