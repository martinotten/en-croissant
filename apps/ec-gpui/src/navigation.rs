//! Move-tree navigation matching the React `MoveControls` shortcuts.
//!
//! The shared `ec-domain` tree intentionally exposes only node indices and
//! child links, so these helpers derive the root-to-current path locally and
//! select the target node. Every helper mirrors `src/state/store/tree.ts`.

use ec_domain::Tree;

/// Path of child indices from the root to `target`.
pub(crate) fn path_of(tree: &Tree, target: usize) -> Vec<usize> {
    let nodes = tree.nodes();
    if target >= nodes.len() {
        return Vec::new();
    }
    let mut parent = vec![None; nodes.len()];
    for (index, node) in nodes.iter().enumerate() {
        for &child in &node.children {
            if child < parent.len() {
                parent[child] = Some(index);
            }
        }
    }
    let mut path = Vec::new();
    let mut current = target;
    while let Some(p) = parent[current] {
        let Some(position) = nodes[p].children.iter().position(|&c| c == current) else {
            break;
        };
        path.push(position);
        current = p;
    }
    path.reverse();
    path
}

/// Resolves a child-index path to a node index, stopping at the closest node
/// when the path runs past the last move (matching `getNodeAtPath`).
pub(crate) fn node_at_path(tree: &Tree, path: &[usize]) -> usize {
    let mut node = 0usize;
    for &index in path {
        let Some(&child) = tree.nodes()[node].children.get(index) else {
            break;
        };
        node = child;
    }
    node
}

pub(crate) fn select_path(tree: &mut Tree, path: &[usize]) {
    let node = node_at_path(tree, path);
    tree.select(node);
}

/// Go to the start of the current branch (up to the last branching move).
pub(crate) fn go_to_branch_start(tree: &mut Tree) {
    let mut path = path_of(tree, tree.current());
    while path.last().is_some_and(|&index| index != 0) {
        path.pop();
    }
    while path.last().is_some_and(|&index| index == 0) {
        path.pop();
    }
    select_path(tree, &path);
}

/// Go to the end of the current branch by following mainline children.
pub(crate) fn go_to_branch_end(tree: &mut Tree) {
    let mut path = path_of(tree, tree.current());
    let mut node = tree.current();
    while let Some(&child) = tree.nodes()[node].children.first() {
        path.push(0);
        node = child;
    }
    select_path(tree, &path);
}

/// Cycle through sibling variations at the current branch point.
pub(crate) fn step_branch(tree: &mut Tree, offset: i8) {
    let path = path_of(tree, tree.current());
    let Some(&branch_index) = path.last() else {
        return;
    };
    let parent_path = &path[..path.len() - 1];
    let parent = node_at_path(tree, parent_path);
    let nodes = tree.nodes();
    let Some(&node) = nodes[parent].children.get(branch_index) else {
        return;
    };
    let sibling_count = nodes[parent].children.len();
    let mut position = path.clone();
    if nodes[node].children.len() >= 2 && sibling_count <= 1 {
        position.push(0);
    }
    position.pop();
    let next = (branch_index as isize + offset as isize + sibling_count as isize)
        .rem_euclid(sibling_count as isize) as usize;
    position.push(next);
    select_path(tree, &position);
}

pub(crate) fn next_branch(tree: &mut Tree) {
    step_branch(tree, 1);
}

pub(crate) fn previous_branch(tree: &mut Tree) {
    step_branch(tree, -1);
}

/// Jump forward to the next branching point (a node with 0 or 2+ children).
pub(crate) fn next_branching(tree: &mut Tree) {
    let mut path = path_of(tree, tree.current());
    let mut node = tree.current();
    if tree.nodes()[node].children.is_empty() {
        return;
    }
    loop {
        path.push(0);
        node = tree.nodes()[node].children[0];
        if tree.nodes()[node].children.len() != 1 {
            break;
        }
    }
    select_path(tree, &path);
}

/// Jump backward to the nearest branching point.
pub(crate) fn previous_branching(tree: &mut Tree) {
    let mut path = path_of(tree, tree.current());
    if path.is_empty() {
        return;
    }
    let mut node = tree.current();
    if tree.nodes()[node].children.is_empty() {
        return;
    }
    loop {
        path.pop();
        node = node_at_path(tree, &path);
        if !(tree.nodes()[node].children.len() == 1 && !path.is_empty()) {
            break;
        }
    }
    select_path(tree, &path);
}

/// Start of the game respecting the `[Start "[...]"]` header used by
/// repertoire files (falls back to the root).
pub(crate) fn go_to_start(tree: &mut Tree) {
    let start = tree
        .tags()
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("Start"))
        .and_then(|(_, value)| serde_json::from_str::<Vec<usize>>(value).ok());
    if let Some(path) = start {
        select_path(tree, &path);
    } else {
        tree.select(0);
    }
}

pub(crate) fn go_to_end(tree: &mut Tree) {
    let mut node = tree.current();
    while let Some(&child) = tree.nodes()[node].children.first() {
        node = child;
    }
    tree.select(node);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(moves: &[&str]) -> Tree {
        let mut t = Tree::default();
        for mv in moves {
            t.play(mv).unwrap();
        }
        t
    }

    #[test]
    fn branch_navigation_matches_react_store_tests() {
        // root -> e4 -> [e5, c5]: parent has one child and the move branches.
        let mut t = tree(&["e4", "e5"]);
        t.back();
        t.play("c5").unwrap();
        let e4 = t.nodes()[0].children[0];
        t.select(e4);
        next_branch(&mut t);
        assert_eq!(
            path_of(&t, t.current()),
            vec![0, 0],
            "nextBranch enters a branching move"
        );
        next_branch(&mut t);
        assert_eq!(path_of(&t, t.current()), vec![0, 1]);
        previous_branch(&mut t);
        assert_eq!(path_of(&t, t.current()), vec![0, 0]);
    }

    #[test]
    fn branch_start_and_end_follow_the_current_variation() {
        let mut t = tree(&["e4", "e5"]);
        t.back();
        t.play("c5").unwrap();
        t.play("Nf3").unwrap();
        let current_path = path_of(&t, t.current());
        assert_eq!(current_path, vec![0, 1, 0]);
        go_to_branch_start(&mut t);
        assert_eq!(path_of(&t, t.current()), vec![0, 1]);
        go_to_branch_end(&mut t);
        assert_eq!(path_of(&t, t.current()), vec![0, 1, 0]);
    }

    #[test]
    fn branching_point_navigation_skips_single_child_chains() {
        let mut t = tree(&["e4", "e5", "Nf3", "Nc6"]);
        next_branching(&mut t);
        assert_eq!(path_of(&t, t.current()), vec![0, 0, 0, 0]);
        t.select(3);
        previous_branching(&mut t);
        assert_eq!(path_of(&t, t.current()), Vec::<usize>::new());

        // A single move whose parent branches stays put on nextBranching.
        let mut branched = tree(&["e4"]);
        branched.back();
        branched.play("d4").unwrap();
        branched.select(0);
        next_branching(&mut branched);
        assert_eq!(branched.current(), 1);
        next_branching(&mut branched);
        assert_eq!(branched.current(), 1);
    }

    #[test]
    fn start_header_selects_repertoire_start_node() {
        let mut t = Tree::parse("[Start \"[0,0]\"]\n\n1. e4 e5 *").unwrap();
        t.select(2);
        go_to_start(&mut t);
        assert_eq!(path_of(&t, t.current()), vec![0, 0]);
        go_to_end(&mut t);
        assert_eq!(path_of(&t, t.current()), vec![0, 0]);
    }
}
