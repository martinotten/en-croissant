//! Repertoire coverage, gap analysis and tree statistics.
//!
//! Ports the pure parts of `src/utils/repertoire.ts`: `getStats` (tree node
//! counts), `computeTreeCoverage`, `findNextGap` and `findBiggestGap`. The
//! database query is injected as a synchronous callback, so this crate stays
//! free of database/UI dependencies.

use std::collections::HashMap;

use ec_domain::Tree;
use serde::{Deserialize, Serialize};

use crate::deck::Color;
use crate::moves::Opening;
use crate::tree_utils::{half_moves_at, is_prefix, path_key, root_half_moves};

/// Minimal repertoire tree node matching the fields the TS algorithms inspect.
///
/// Callers with an `ec_domain::Tree` can pass it directly to the generic
/// functions below, which convert it via [`RepertoireNode::from_ec_tree`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RepertoireNode {
    pub fen: String,
    pub half_moves: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub san: Option<String>,
    #[serde(default)]
    pub children: Vec<RepertoireNode>,
}

impl RepertoireNode {
    pub fn new(
        fen: impl Into<String>,
        half_moves: i64,
        san: Option<impl Into<String>>,
        children: Vec<RepertoireNode>,
    ) -> Self {
        RepertoireNode {
            fen: fen.into(),
            half_moves,
            san: san.map(Into::into),
            children,
        }
    }

    /// Converts an `ec_domain::Tree` into the repertoire-node shape, deriving
    /// `halfMoves` from the root FEN plus path depth (the invariant TS
    /// maintains for nodes created from real moves).
    pub fn from_ec_tree(tree: &Tree) -> Self {
        let root_half = root_half_moves(tree);
        Self::from_ec_tree_at(tree, 0, &[], root_half)
    }

    fn from_ec_tree_at(tree: &Tree, node_index: usize, path: &[usize], root_half: i64) -> Self {
        let node = &tree.nodes()[node_index];
        let half_moves = half_moves_at(root_half, path);
        let san = if node.san.is_empty() {
            None
        } else {
            Some(node.san.clone())
        };
        let children = node
            .children
            .iter()
            .enumerate()
            .map(|(child_position, &child_id)| {
                let mut child_path = path.to_vec();
                child_path.push(child_position);
                Self::from_ec_tree_at(tree, child_id, &child_path, root_half)
            })
            .collect();
        RepertoireNode {
            fen: node.fen.clone(),
            half_moves,
            san,
            children,
        }
    }

    /// Resolves a child-index path, falling back to the nearest valid ancestor
    /// (matching `getNodeAtPath`), and returns the resolved node and real path.
    pub fn resolve_path(&self, path: &[usize]) -> (&RepertoireNode, Vec<usize>) {
        let mut node = self;
        let mut resolved = Vec::new();
        for &index in path {
            let Some(child) = node.children.get(index) else {
                break;
            };
            resolved.push(index);
            node = child;
        }
        (node, resolved)
    }
}

/// Conversion used by repertoire helpers so both `ec_domain::Tree` and
/// [`RepertoireNode`] inputs are accepted.
pub trait RepertoireTreeSource {
    fn to_repertoire_node(&self) -> RepertoireNode;
}

impl RepertoireTreeSource for RepertoireNode {
    fn to_repertoire_node(&self) -> RepertoireNode {
        self.clone()
    }
}

impl RepertoireTreeSource for Tree {
    fn to_repertoire_node(&self) -> RepertoireNode {
        RepertoireNode::from_ec_tree(self)
    }
}

#[derive(Debug, Clone)]
struct ArenaNode {
    fen: String,
    half_moves: i64,
    san: Option<String>,
    children: Vec<usize>,
}

#[derive(Debug, Clone)]
struct TreeArena {
    nodes: Vec<ArenaNode>,
}

impl TreeArena {
    fn from_node(node: &RepertoireNode) -> Self {
        let mut nodes = Vec::new();
        Self::push(node, &mut nodes);
        TreeArena { nodes }
    }

    fn push(node: &RepertoireNode, nodes: &mut Vec<ArenaNode>) -> usize {
        let id = nodes.len();
        nodes.push(ArenaNode {
            fen: node.fen.clone(),
            half_moves: node.half_moves,
            san: node.san.clone(),
            children: Vec::new(),
        });
        let children = node
            .children
            .iter()
            .map(|child| Self::push(child, nodes))
            .collect();
        nodes[id].children = children;
        id
    }

    fn resolve(&self, path: &[usize]) -> (usize, Vec<usize>) {
        let mut node_index = 0usize;
        let mut resolved = Vec::new();
        for &index in path {
            let Some(&child) = self.nodes[node_index].children.get(index) else {
                break;
            };
            resolved.push(index);
            node_index = child;
        }
        (node_index, resolved)
    }
}

/// Tree summary from `getStats` in `utils/repertoire.ts`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TreeStats {
    /// Non-root node count (`tree.length - 1` in TS).
    pub total: usize,
    /// Nodes without children (the TS implementation counts every leaf,
    /// including the root when the tree is empty).
    pub leafs: usize,
    /// Maximum path depth.
    pub depth: usize,
}

fn stats_of_node(root: &RepertoireNode) -> TreeStats {
    fn walk(
        node: &RepertoireNode,
        depth: usize,
        entries: &mut usize,
        leafs: &mut usize,
        max_depth: &mut usize,
    ) {
        *entries += 1;
        if node.children.is_empty() {
            *leafs += 1;
        }
        *max_depth = (*max_depth).max(depth);
        for child in &node.children {
            walk(child, depth + 1, entries, leafs, max_depth);
        }
    }
    let mut entries = 0usize;
    let mut leafs = 0usize;
    let mut depth = 0usize;
    walk(root, 0, &mut entries, &mut leafs, &mut depth);
    TreeStats {
        total: entries.saturating_sub(1),
        leafs,
        depth,
    }
}

/// Counts nodes, leaves and depth of a tree.
pub fn tree_stats<T: RepertoireTreeSource + ?Sized>(source: &T) -> TreeStats {
    stats_of_node(&source.to_repertoire_node())
}

/// `isBeforeStart` in `RepertoireInfo.tsx`: the selected position is on the
/// path to the marked start but above it.
pub fn is_before_start(position: &[usize], start_path: &[usize]) -> bool {
    !start_path.is_empty() && position.len() < start_path.len() && is_prefix(position, start_path)
}

/// Error returned when a coverage computation is aborted via its callback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CoverageError {
    #[error("coverage calculation aborted")]
    Aborted,
}

/// Maps keyed by `path.join(",")` produced by `computeTreeCoverage`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct CoverageMaps {
    pub coverage_map: HashMap<String, f64>,
    pub games_map: HashMap<String, f64>,
    pub missing_games_map: HashMap<String, f64>,
}

#[derive(Debug, Clone)]
struct DbMove {
    san: String,
    games: f64,
}

struct CoverageRunner<'a, F>
where
    F: FnMut(&str) -> Result<Vec<Opening>, ()>,
{
    arena: TreeArena,
    query: &'a mut F,
    should_abort: &'a dyn Fn() -> bool,
    min_games: f64,
    user_parity: i64,
    coverage_map: HashMap<String, f64>,
    games_map: HashMap<String, f64>,
    missing_games_map: HashMap<String, f64>,
    fen_coverage_cache: HashMap<String, f64>,
    fen_missing_cache: HashMap<String, f64>,
}

impl<'a, F> CoverageRunner<'a, F>
where
    F: FnMut(&str) -> Result<Vec<Opening>, ()>,
{
    fn get_db_moves(&mut self, fen: &str) -> Result<(Vec<DbMove>, f64), CoverageError> {
        if (self.should_abort)() {
            return Err(CoverageError::Aborted);
        }
        let result = (self.query)(fen);
        if (self.should_abort)() {
            return Err(CoverageError::Aborted);
        }
        let openings = match result {
            Ok(openings) => openings,
            Err(()) => return Ok((Vec::new(), 0.0)),
        };
        let games_ending_here = openings
            .iter()
            .find(|opening| opening.move_san == "*")
            .map(|opening| opening.total)
            .unwrap_or(0.0);
        let moves: Vec<DbMove> = openings
            .iter()
            .filter(|opening| opening.move_san != "*")
            .map(|opening| DbMove {
                san: opening.move_san.clone(),
                games: opening.total,
            })
            .collect();
        let games_continuing: f64 = moves.iter().map(|m| m.games).sum();
        let total = games_ending_here + games_continuing;
        Ok((moves, total))
    }

    fn compute(&mut self, node_index: usize, path: &[usize]) -> Result<f64, CoverageError> {
        let node = &self.arena.nodes[node_index];
        let fen = node.fen.clone();
        let children = node.children.clone();

        if children.is_empty() && self.fen_coverage_cache.contains_key(&fen) {
            let transposition_coverage = *self.fen_coverage_cache.get(&fen).unwrap();
            let key = path_key(path);
            self.coverage_map
                .insert(key.clone(), transposition_coverage);
            let (_, total_games) = self.get_db_moves(&fen)?;
            self.games_map.insert(key.clone(), total_games);
            let missing = self.fen_missing_cache.get(&fen).copied().unwrap_or(0.0);
            self.missing_games_map.insert(key, missing);
            return Ok(transposition_coverage);
        }

        if !children.is_empty() && !self.fen_coverage_cache.contains_key(&fen) {
            let result = self.compute_node(node_index, path)?;
            self.fen_coverage_cache.insert(fen, result);
            return Ok(result);
        }

        self.compute_node(node_index, path)
    }

    fn compute_node(&mut self, node_index: usize, path: &[usize]) -> Result<f64, CoverageError> {
        let key = path_key(path);
        let node = self.arena.nodes[node_index].clone();
        let fen = node.fen;
        let children = node.children;
        let half_moves = node.half_moves;
        let child_sans: Vec<String> = children
            .iter()
            .map(|&child_id| self.arena.nodes[child_id].san.clone().unwrap_or_default())
            .collect();

        let (db_moves, total_games) = self.get_db_moves(&fen)?;
        self.games_map.insert(key.clone(), total_games);

        if total_games < self.min_games {
            self.coverage_map.insert(key.clone(), 1.0);
            self.missing_games_map.insert(key.clone(), 0.0);
            self.fen_missing_cache.insert(fen, 0.0);
            return Ok(1.0);
        }

        let is_opponent_turn = half_moves.rem_euclid(2) != self.user_parity;

        if is_opponent_turn {
            if children.is_empty() {
                let partial_coverage = (self.min_games / total_games).min(1.0);
                let max_missing = db_moves
                    .iter()
                    .filter(|db_move| db_move.games >= self.min_games)
                    .map(|db_move| db_move.games)
                    .fold(0.0_f64, f64::max);
                self.coverage_map.insert(key.clone(), partial_coverage);
                self.missing_games_map.insert(key.clone(), max_missing);
                self.fen_missing_cache.insert(fen, max_missing);
                return Ok(partial_coverage);
            }

            let significant_moves: Vec<DbMove> = db_moves
                .into_iter()
                .filter(|db_move| db_move.games >= self.min_games)
                .collect();
            let significant_total: f64 = significant_moves.iter().map(|m| m.games).sum();

            if significant_total == 0.0 {
                self.coverage_map.insert(key.clone(), 1.0);
                self.missing_games_map.insert(key.clone(), 0.0);
                self.fen_missing_cache.insert(fen, 0.0);
                return Ok(1.0);
            }

            let mut coverage = 0.0_f64;
            let mut max_missing_child_games = 0.0_f64;
            for db_move in significant_moves {
                if let Some(child_index) = child_sans.iter().position(|san| san == &db_move.san) {
                    let frequency = db_move.games / significant_total;
                    let mut child_path = path.to_vec();
                    child_path.push(child_index);
                    let child_coverage = self.compute(children[child_index], &child_path)?;
                    coverage += frequency * child_coverage;
                } else if db_move.games > max_missing_child_games {
                    max_missing_child_games = db_move.games;
                }
            }
            self.coverage_map.insert(key.clone(), coverage);
            self.missing_games_map
                .insert(key.clone(), max_missing_child_games);
            self.fen_missing_cache.insert(fen, max_missing_child_games);
            return Ok(coverage);
        }

        if children.is_empty() {
            self.coverage_map.insert(key.clone(), 0.0);
            self.missing_games_map.insert(key.clone(), total_games);
            self.fen_missing_cache.insert(fen, total_games);
            return Ok(0.0);
        }

        let mut child_path = path.to_vec();
        child_path.push(0);
        let child_coverage = self.compute(children[0], &child_path)?;
        self.coverage_map.insert(key.clone(), child_coverage);
        self.missing_games_map.insert(key.clone(), 0.0);
        self.fen_missing_cache.insert(fen, 0.0);
        Ok(child_coverage)
    }
}

/// Computes coverage, total games and biggest missing reply counts for every
/// visited position, keyed by `path.join(",")`.
///
/// `query` receives a FEN and returns the raw database opening rows (including
/// an optional `"*"` summary entry, matching `searchPosition`). Errors from
/// `query` are treated as empty stats. `should_abort` is checked before and
/// after each query; when true the computation stops with
/// [`CoverageError::Aborted`].
pub fn compute_tree_coverage<T, F>(
    source: &T,
    user_color: Color,
    min_games: f64,
    start_path: &[usize],
    should_abort: &dyn Fn() -> bool,
    query: &mut F,
) -> Result<CoverageMaps, CoverageError>
where
    T: RepertoireTreeSource + ?Sized,
    F: FnMut(&str) -> Result<Vec<Opening>, ()>,
{
    let arena = TreeArena::from_node(&source.to_repertoire_node());
    let mut runner = CoverageRunner {
        arena,
        query,
        should_abort,
        min_games,
        user_parity: user_color.parity(),
        coverage_map: HashMap::new(),
        games_map: HashMap::new(),
        missing_games_map: HashMap::new(),
        fen_coverage_cache: HashMap::new(),
        fen_missing_cache: HashMap::new(),
    };
    let (start_node, resolved_start) = runner.arena.resolve(start_path);
    runner.compute(start_node, &resolved_start)?;
    Ok(CoverageMaps {
        coverage_map: runner.coverage_map,
        games_map: runner.games_map,
        missing_games_map: runner.missing_games_map,
    })
}

struct FindNextSearch<'a> {
    arena: &'a TreeArena,
    resolved_start_len: usize,
    user_parity: i64,
    coverage_map: &'a HashMap<String, f64>,
    games_map: &'a HashMap<String, f64>,
    min_games: f64,
}

impl FindNextSearch<'_> {
    fn find(&self, node_index: usize, path: &[usize]) -> Option<Vec<usize>> {
        let key = path_key(path);
        let coverage = self.coverage_map.get(&key).copied().unwrap_or(0.0);
        let games = self.games_map.get(&key).copied().unwrap_or(0.0);
        if coverage >= 1.0 || games < self.min_games {
            return None;
        }
        let node = &self.arena.nodes[node_index];
        let is_user_turn = node.half_moves.rem_euclid(2) == self.user_parity;
        let children = &node.children;

        for (child_index, &child_id) in children.iter().enumerate() {
            let mut child_path = path.to_vec();
            child_path.push(child_index);
            if let Some(result) = self.find(child_id, &child_path) {
                return Some(result);
            }
        }

        if path.len() > self.resolved_start_len {
            if is_user_turn && children.is_empty() {
                return Some(path.to_vec());
            }
            if !is_user_turn {
                return Some(path.to_vec());
            }
        }
        None
    }
}

/// First gap in the subtree starting at `start_path`, matching `findNextGap`.
pub fn find_next_gap<T: RepertoireTreeSource + ?Sized>(
    source: &T,
    start_path: &[usize],
    user_color: Color,
    coverage_map: &HashMap<String, f64>,
    games_map: &HashMap<String, f64>,
    min_games: f64,
) -> Option<Vec<usize>> {
    let arena = TreeArena::from_node(&source.to_repertoire_node());
    let (start_node, resolved_start) = arena.resolve(start_path);
    let search = FindNextSearch {
        arena: &arena,
        resolved_start_len: resolved_start.len(),
        user_parity: user_color.parity(),
        coverage_map,
        games_map,
        min_games,
    };
    search.find(start_node, &resolved_start)
}

struct BiggestGapSearch<'a> {
    arena: &'a TreeArena,
    resolved_start_len: usize,
    user_parity: i64,
    coverage_map: &'a HashMap<String, f64>,
    games_map: &'a HashMap<String, f64>,
    missing_games_map: &'a HashMap<String, f64>,
    min_games: f64,
    max_missing: f64,
    best_path: Option<Vec<usize>>,
}

impl BiggestGapSearch<'_> {
    fn traverse(&mut self, node_index: usize, path: &[usize]) -> bool {
        let key = path_key(path);
        let coverage = self.coverage_map.get(&key).copied().unwrap_or(0.0);
        let games = self.games_map.get(&key).copied().unwrap_or(0.0);
        let missing = self.missing_games_map.get(&key).copied().unwrap_or(0.0);
        if coverage >= 1.0 || games < self.min_games {
            return false;
        }
        let node = &self.arena.nodes[node_index];
        let is_user_turn = node.half_moves.rem_euclid(2) == self.user_parity;
        let children = &node.children;

        let mut child_has_gap = false;
        for (child_index, &child_id) in children.iter().enumerate() {
            let mut child_path = path.to_vec();
            child_path.push(child_index);
            let has_gap = self.traverse(child_id, &child_path);
            if has_gap {
                child_has_gap = true;
            }
        }

        if path.len() > self.resolved_start_len {
            let is_gap = if is_user_turn && children.is_empty() {
                true
            } else {
                !is_user_turn && !child_has_gap
            };
            if is_gap {
                if missing > self.max_missing {
                    self.max_missing = missing;
                    self.best_path = Some(path.to_vec());
                } else if missing == self.max_missing
                    && self.best_path.is_some()
                    && path.len()
                        < self
                            .best_path
                            .as_ref()
                            .map(|p| p.len())
                            .unwrap_or(usize::MAX)
                {
                    self.best_path = Some(path.to_vec());
                }
            }
        }
        true
    }
}

/// Gap with the most missing games, preferring the shortest path on ties and
/// the first encountered on equal length, matching `findBiggestGap`.
pub fn find_biggest_gap<T: RepertoireTreeSource + ?Sized>(
    source: &T,
    user_color: Color,
    coverage_map: &HashMap<String, f64>,
    games_map: &HashMap<String, f64>,
    missing_games_map: &HashMap<String, f64>,
    min_games: f64,
    start_path: &[usize],
) -> Option<Vec<usize>> {
    let arena = TreeArena::from_node(&source.to_repertoire_node());
    let (start_node, resolved_start) = arena.resolve(start_path);
    let mut search = BiggestGapSearch {
        arena: &arena,
        resolved_start_len: resolved_start.len(),
        user_parity: user_color.parity(),
        coverage_map,
        games_map,
        missing_games_map,
        min_games,
        max_missing: -1.0,
        best_path: None,
    };
    search.traverse(start_node, &resolved_start);
    search.best_path
}
