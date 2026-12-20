//! Pure tree navigation helpers ported from the shipping frontend.
//!
//! The TypeScript tree stores child arrays and a separate `position` path, so
//! paths are arrays of child indices. `ec_domain::Tree` stores nodes in a flat
//! vector with child node indices and the same child-order semantics; every
//! helper here translates between the two without mutating the tree.

use ec_domain::{Node, Tree};
use serde::{Deserialize, Serialize};

/// True when `shorter` is a prefix of `longer` (`src/domain/tree/path.ts`).
pub fn is_prefix<T: PartialEq>(shorter: &[T], longer: &[T]) -> bool {
    if shorter.len() > longer.len() {
        return false;
    }
    shorter.iter().zip(longer).all(|(a, b)| a == b)
}

/// One node reached by walking a child-index path from the tree root.
#[derive(Debug, Clone)]
pub struct TreeEntry<'a> {
    pub position: Vec<usize>,
    pub node: &'a Node,
}

/// Preorder iterator over a tree, matching `treeIterator` in
/// `src/utils/treeReducer.ts`.
pub struct TreeIter<'a> {
    tree: &'a Tree,
    stack: Vec<(Vec<usize>, usize)>,
}

impl<'a> Iterator for TreeIter<'a> {
    type Item = TreeEntry<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let (position, node_index) = self.stack.pop()?;
        let node = &self.tree.nodes()[node_index];
        for (child_index, &child_node) in node.children.iter().enumerate().rev() {
            let mut child_path = position.clone();
            child_path.push(child_index);
            self.stack.push((child_path, child_node));
        }
        Some(TreeEntry { position, node })
    }
}

/// Preorder traversal of `tree` (root first, mainline before variations).
pub fn tree_iterator(tree: &Tree) -> TreeIter<'_> {
    TreeIter {
        tree,
        stack: vec![(Vec::new(), 0)],
    }
}

/// Resolves `path` to a node, falling back to the last valid ancestor.
///
/// Returns the node index and the actual child-index prefix that was walked,
/// matching `getNodeAtPath` in `src/domain/tree/path.ts`.
pub fn resolve_node(tree: &Tree, path: &[usize]) -> (usize, Vec<usize>) {
    let nodes = tree.nodes();
    let mut node_index = 0usize;
    let mut resolved = Vec::new();
    for &index in path {
        let Some(&child) = nodes[node_index].children.get(index) else {
            break;
        };
        resolved.push(index);
        node_index = child;
    }
    (node_index, resolved)
}

/// Node at `path`, falling back to the nearest valid ancestor.
pub fn node_at_path<'a>(tree: &'a Tree, path: &[usize]) -> &'a Node {
    let (node_index, _) = resolve_node(tree, path);
    &tree.nodes()[node_index]
}

/// Returns the first preorder path whose node has exactly `fen`, or the root
/// path when no node matches (`findFen` in `src/utils/treeReducer.ts`).
pub fn find_fen(tree: &Tree, fen: &str) -> Vec<usize> {
    for entry in tree_iterator(tree) {
        if entry.node.fen == fen {
            return entry.position;
        }
    }
    Vec::new()
}

/// Root `halfMoves` derived from the root FEN's fullmove number and turn,
/// matching `rootHalfMovesFromSetup` in `src/domain/tree/tree.ts`.
pub fn root_half_moves(tree: &Tree) -> i64 {
    let fen = &tree.nodes()[0].fen;
    let mut parts = fen.split_whitespace();
    let _board = parts.next();
    let turn = parts.next().unwrap_or("w");
    let _castling = parts.next();
    let _ep = parts.next();
    let _halfmove = parts.next();
    let fullmove = parts.next().and_then(|value| value.parse::<i64>().ok());
    match fullmove {
        Some(fullmove) if fullmove >= 1 => (fullmove - 1) * 2 + if turn == "b" { 1 } else { 0 },
        _ => 0,
    }
}

/// Half-move counter of a node at `path` (root fullmoves plus path depth).
pub fn half_moves_at(root_half_moves: i64, path: &[usize]) -> i64 {
    root_half_moves + path.len() as i64
}

/// Child-index path from the root to `node_index` (`position` in the React
/// tree store). Returns the empty path for the root or an unknown node.
pub fn node_path(tree: &Tree, node_index: usize) -> Vec<usize> {
    fn walk(tree: &Tree, current: usize, target: usize, path: &mut Vec<usize>) -> bool {
        if current == target {
            return true;
        }
        for (index, &child) in tree.nodes()[current].children.iter().enumerate() {
            path.push(index);
            if walk(tree, child, target, path) {
                return true;
            }
            path.pop();
        }
        false
    }
    let mut path = Vec::new();
    if node_index < tree.nodes().len() && walk(tree, 0, node_index, &mut path) {
        path
    } else {
        Vec::new()
    }
}

/// Sound cue produced by advancing to a move node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoundCue {
    pub capture: bool,
    pub check: bool,
}

/// Result of `nextPosition` (`src/application/tree/nextPosition.ts`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NextPositionResult {
    pub position: Vec<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sound: Option<SoundCue>,
}

/// Computes the next tree position and sound cue without mutating UI state.
///
/// Outside practice (`practice_path == None`) it follows the first child.
/// During practice it follows the selected drill branch and stops once the
/// position reaches the practice boundary.
pub fn next_position(
    tree: &Tree,
    position: &[usize],
    practice_path: Option<&[usize]>,
) -> NextPositionResult {
    if let Some(practice_path) = practice_path {
        if position.len() >= practice_path.len() {
            return NextPositionResult {
                position: position.to_vec(),
                sound: None,
            };
        }
    }
    let child_index = match practice_path {
        Some(practice_path) => practice_path[position.len()],
        None => 0,
    };
    let node = node_at_path(tree, position);
    let Some(&child_id) = node.children.get(child_index) else {
        return NextPositionResult {
            position: position.to_vec(),
            sound: None,
        };
    };
    let child = &tree.nodes()[child_id];
    if child.san.is_empty() {
        return NextPositionResult {
            position: position.to_vec(),
            sound: None,
        };
    }
    let mut next = position.to_vec();
    next.push(child_index);
    NextPositionResult {
        position: next,
        sound: Some(SoundCue {
            capture: child.san.contains('x'),
            check: child.san.contains('+'),
        }),
    }
}

/// Map key used by repertoire coverage/gap maps: `path.join(",")` in TS.
pub fn path_key(path: &[usize]) -> String {
    let mut key = String::new();
    for (index, part) in path.iter().enumerate() {
        if index > 0 {
            key.push(',');
        }
        key.push_str(&part.to_string());
    }
    key
}
