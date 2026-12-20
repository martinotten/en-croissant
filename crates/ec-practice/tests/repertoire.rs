use std::cell::Cell;
use std::collections::HashMap;

use ec_practice::{
    build_position_moves, build_responses, compute_tree_coverage, find_biggest_gap, find_next_gap,
    format_move_notation, gap_label, get_coverage_color, split_relevant_rare, tree_stats,
    ChildNodeInfo, Color, CoverageError, Opening, PositionMove, RepertoireNode,
};

fn node(
    fen: &str,
    half_moves: i64,
    san: Option<&str>,
    children: Vec<RepertoireNode>,
) -> RepertoireNode {
    RepertoireNode::new(fen, half_moves, san, children)
}

fn opening(move_san: &str, total: f64) -> Opening {
    Opening::new(move_san, total, 0.0, 0.0, 0.0)
}

fn maps(entries: &[(&str, f64)]) -> HashMap<String, f64> {
    entries
        .iter()
        .map(|(key, value)| ((*key).to_string(), *value))
        .collect()
}

fn assert_close(actual: f64, expected: f64) {
    assert!(
        (actual - expected).abs() <= 1e-9,
        "expected {expected}, got {actual}"
    );
}

#[test]
fn coverage_below_game_threshold_is_fully_covered() {
    let root = node("root", 0, None, vec![]);
    let mut query = |_: &str| Ok(vec![opening("*", 3.0), opening("e4", 2.0)]);
    let result =
        compute_tree_coverage(&root, Color::White, 10.0, &[], &|| false, &mut query).unwrap();
    assert_eq!(result.coverage_map.get(""), Some(&1.0));
    assert_eq!(result.games_map.get(""), Some(&5.0));
    assert_eq!(result.missing_games_map.get(""), Some(&0.0));
}

#[test]
fn coverage_uncovered_leaf_on_user_turn_is_zero() {
    let root = node("root", 0, None, vec![]);
    let mut query = |_: &str| Ok(vec![opening("*", 12.0), opening("e4", 8.0)]);
    let result =
        compute_tree_coverage(&root, Color::White, 10.0, &[], &|| false, &mut query).unwrap();
    assert_eq!(result.coverage_map.get(""), Some(&0.0));
    assert_eq!(result.missing_games_map.get(""), Some(&20.0));
}

#[test]
fn coverage_weights_covered_opponent_replies_by_frequency() {
    let leaf_e5 = node("e5", 2, Some("e5"), vec![]);
    let leaf_nf6 = node("nf6", 2, Some("Nf6"), vec![]);
    let black_reply = node("after-e4", 1, Some("e4"), vec![leaf_e5, leaf_nf6]);
    let root = node("root", 0, None, vec![black_reply]);
    let mut query = |fen: &str| {
        Ok(match fen {
            "root" => vec![opening("e4", 30.0)],
            "after-e4" => vec![
                opening("e5", 30.0),
                opening("Nf6", 30.0),
                opening("c5", 60.0),
            ],
            _ => vec![opening("Nf3", 3.0)],
        })
    };
    let result =
        compute_tree_coverage(&root, Color::White, 10.0, &[], &|| false, &mut query).unwrap();
    assert_close(*result.coverage_map.get("0").unwrap(), 0.5);
    assert_eq!(result.missing_games_map.get("0"), Some(&60.0));
    assert_close(*result.coverage_map.get("").unwrap(), 0.5);
    assert_eq!(result.missing_games_map.get(""), Some(&0.0));
}

#[test]
fn coverage_penalises_uncovered_opponent_reply_by_weight() {
    let child_e4 = node("after-e4", 1, Some("e4"), vec![]);
    let root = node("root", 0, None, vec![child_e4]);
    let mut query = |fen: &str| {
        Ok(if fen == "root" {
            vec![opening("*", 10.0), opening("e4", 30.0), opening("d4", 30.0)]
        } else {
            vec![opening("*", 100.0)]
        })
    };
    let result =
        compute_tree_coverage(&root, Color::Black, 10.0, &[], &|| false, &mut query).unwrap();
    assert_eq!(result.coverage_map.get(""), Some(&0.0));
    assert_eq!(result.missing_games_map.get(""), Some(&30.0));
    assert_eq!(result.coverage_map.get("0"), Some(&0.0));
    assert_eq!(result.missing_games_map.get("0"), Some(&100.0));
}

#[test]
fn coverage_falls_back_to_full_when_no_opponent_reply_clears_threshold() {
    let child_e4 = node("after-e4", 1, Some("e4"), vec![]);
    let root = node("root", 0, None, vec![child_e4]);
    let mut query = |fen: &str| {
        Ok(if fen == "root" {
            vec![opening("*", 40.0), opening("e4", 3.0)]
        } else {
            vec![opening("*", 5.0)]
        })
    };
    let result =
        compute_tree_coverage(&root, Color::Black, 10.0, &[], &|| false, &mut query).unwrap();
    assert_eq!(result.coverage_map.get(""), Some(&1.0));
    assert_eq!(result.missing_games_map.get(""), Some(&0.0));
}

#[test]
fn coverage_scores_partial_main_line_at_opponent_leaf() {
    let root = node("root", 0, None, vec![]);
    let mut query = |_: &str| Ok(vec![opening("*", 40.0), opening("e4", 60.0)]);
    let result =
        compute_tree_coverage(&root, Color::Black, 10.0, &[], &|| false, &mut query).unwrap();
    assert_close(*result.coverage_map.get("").unwrap(), 0.1);
    assert_eq!(result.missing_games_map.get(""), Some(&60.0));
}

#[test]
fn coverage_copies_main_line_at_user_node() {
    let leaf = node("leaf", 2, Some("e5"), vec![]);
    let child = node("child", 1, Some("e4"), vec![leaf]);
    let root = node("root", 0, None, vec![child]);
    let mut query = |fen: &str| {
        Ok(if fen == "root" {
            vec![opening("*", 12.0), opening("e4", 20.0)]
        } else if fen == "child" {
            vec![opening("*", 12.0), opening("e5", 20.0)]
        } else {
            vec![opening("*", 3.0)]
        })
    };
    let result =
        compute_tree_coverage(&root, Color::White, 10.0, &[], &|| false, &mut query).unwrap();
    assert_eq!(result.coverage_map.get("0"), Some(&1.0));
    assert_eq!(result.coverage_map.get(""), Some(&1.0));
    assert_eq!(result.coverage_map.get("0,0"), Some(&1.0));
    assert_eq!(result.games_map.get("0,0"), Some(&3.0));
}

#[test]
fn coverage_shares_transpositions_of_same_fen() {
    let leaf_a = node("leaf", 2, Some("e5"), vec![]);
    let child_a = node("transposed", 1, Some("e4"), vec![leaf_a]);
    let child_b = node("transposed", 1, Some("d4"), vec![]);
    let root = node("root", 0, None, vec![child_a, child_b]);
    let mut query = |fen: &str| {
        Ok(if fen == "root" {
            vec![opening("e4", 30.0), opening("d4", 30.0)]
        } else {
            vec![opening("*", 4.0)]
        })
    };
    let result =
        compute_tree_coverage(&root, Color::Black, 10.0, &[], &|| false, &mut query).unwrap();
    assert_eq!(result.coverage_map.get("0"), Some(&1.0));
    assert_eq!(result.coverage_map.get("1"), Some(&1.0));
    assert_eq!(result.games_map.get("1"), Some(&4.0));
    assert_eq!(result.missing_games_map.get("1"), Some(&0.0));
    assert_eq!(result.coverage_map.get(""), Some(&1.0));
}

#[test]
fn coverage_reuses_cached_coverage_across_same_fen_different_subtrees() {
    let leaf_a = node("Z", 2, Some("c5"), vec![]);
    let a1 = node("F", 2, Some("Nf3"), vec![leaf_a]);
    let a = node("FA", 1, Some("e4"), vec![a1]);
    let leaf_b = node("Z", 3, Some("c5"), vec![]);
    let d1 = node("F", 3, Some("e5"), vec![]);
    let b1 = node("F", 2, Some("Nf3"), vec![leaf_b, d1]);
    let b = node("FB", 1, Some("d4"), vec![b1]);
    let d2 = node("F", 1, Some("g4"), vec![]);
    let root = node("R", 0, None, vec![a, b, d2]);
    let mut query = |fen: &str| {
        Ok(if fen == "R" {
            vec![
                opening("*", 100.0),
                opening("e4", 50.0),
                opening("d4", 30.0),
                opening("g4", 20.0),
            ]
        } else if fen == "F" {
            vec![
                opening("*", 100.0),
                opening("c5", 50.0),
                opening("e5", 30.0),
                opening("a6", 20.0),
            ]
        } else {
            vec![opening("Nf3", 20.0)]
        })
    };
    let result =
        compute_tree_coverage(&root, Color::Black, 10.0, &[], &|| false, &mut query).unwrap();
    assert_close(*result.coverage_map.get("0,0").unwrap(), 0.25);
    assert_close(*result.coverage_map.get("1,0").unwrap(), 0.075);
    assert_close(*result.coverage_map.get("1,0,1").unwrap(), 0.25);
    assert_eq!(result.games_map.get("1,0,1"), Some(&200.0));
    assert_eq!(result.missing_games_map.get("1,0,1"), Some(&30.0));
    assert_close(*result.coverage_map.get("2").unwrap(), 0.25);
    assert_eq!(result.missing_games_map.get("2"), Some(&20.0));
    assert_eq!(result.games_map.get("0,0,0"), Some(&20.0));
    assert_close(*result.coverage_map.get("").unwrap(), 0.1975);
}

#[test]
fn coverage_resolves_leaf_repeating_ancestor_fen_without_hanging() {
    let start = "start-position 150 9999";
    let leaf_ng8 = node(start, 4, Some("Ng8"), vec![]);
    let ng1 = node("after-ng1", 3, Some("Ng1"), vec![leaf_ng8]);
    let nf6 = node("after-nf6", 2, Some("Nf6"), vec![ng1]);
    let nf3 = node("after-nf3", 1, Some("Nf3"), vec![nf6]);
    let root = node(start, 0, None, vec![nf3]);
    let mut query = |fen: &str| {
        Ok(if fen == start {
            vec![opening("*", 0.0), opening("Nf3", 40.0)]
        } else if fen == "after-nf3" {
            vec![opening("Nf6", 40.0)]
        } else if fen == "after-nf6" {
            vec![opening("Ng1", 40.0)]
        } else {
            vec![opening("Ng8", 40.0)]
        })
    };
    let result =
        compute_tree_coverage(&root, Color::White, 10.0, &[], &|| false, &mut query).unwrap();
    assert_eq!(result.coverage_map.get("0,0,0,0"), Some(&0.0));
    assert_eq!(result.games_map.get("0,0,0,0"), Some(&40.0));
    assert_eq!(result.missing_games_map.get("0,0,0,0"), Some(&40.0));
    assert_eq!(result.coverage_map.get(""), Some(&0.0));
    assert_eq!(result.missing_games_map.get(""), Some(&0.0));
}

#[test]
fn coverage_resolves_stale_start_path_and_keys_maps_with_real_path() {
    let leaf = node("leaf", 2, Some("e5"), vec![]);
    let a1 = node("a1", 1, Some("e4"), vec![leaf]);
    let root = node("root", 0, None, vec![a1, node("b1", 1, Some("d4"), vec![])]);
    let mut query = |fen: &str| {
        Ok(if fen == "root" {
            vec![opening("*", 50.0), opening("e4", 30.0), opening("d4", 30.0)]
        } else if fen == "a1" {
            vec![opening("*", 30.0), opening("e5", 30.0)]
        } else {
            vec![opening("*", 20.0)]
        })
    };
    let result =
        compute_tree_coverage(&root, Color::Black, 10.0, &[0, 7], &|| false, &mut query).unwrap();
    let mut expected_keys = vec!["0".to_string(), "0,0".to_string()];
    expected_keys.sort();
    let mut coverage_keys: Vec<_> = result.coverage_map.keys().cloned().collect();
    coverage_keys.sort();
    assert_eq!(coverage_keys, expected_keys);
    let mut games_keys: Vec<_> = result.games_map.keys().cloned().collect();
    games_keys.sort();
    assert_eq!(games_keys, expected_keys);
    let mut missing_keys: Vec<_> = result.missing_games_map.keys().cloned().collect();
    missing_keys.sort();
    assert_eq!(missing_keys, expected_keys);
    assert!(!result.coverage_map.contains_key("0,7"));

    assert_eq!(
        find_next_gap(
            &root,
            &[0, 7],
            Color::Black,
            &result.coverage_map,
            &result.games_map,
            10.0
        ),
        find_next_gap(
            &root,
            &[0],
            Color::Black,
            &result.coverage_map,
            &result.games_map,
            10.0
        )
    );
    assert_eq!(
        find_biggest_gap(
            &root,
            Color::Black,
            &result.coverage_map,
            &result.games_map,
            &result.missing_games_map,
            10.0,
            &[0, 7]
        ),
        find_biggest_gap(
            &root,
            Color::Black,
            &result.coverage_map,
            &result.games_map,
            &result.missing_games_map,
            10.0,
            &[0]
        )
    );
}

#[test]
fn coverage_can_start_from_non_root_path() {
    let child = node("child", 1, Some("e4"), vec![]);
    let root = node("root", 0, None, vec![child]);
    let mut query = |_: &str| Ok(vec![opening("*", 3.0)]);
    let result =
        compute_tree_coverage(&root, Color::White, 10.0, &[0], &|| false, &mut query).unwrap();
    let keys: Vec<_> = result.coverage_map.keys().cloned().collect();
    assert_eq!(keys, vec!["0".to_string()]);
}

#[test]
fn coverage_aborts_before_querying_database() {
    let root = node("root", 0, None, vec![]);
    let calls = Cell::new(0usize);
    let mut query = |_: &str| {
        calls.set(calls.get() + 1);
        Ok(vec![opening("*", 30.0)])
    };
    let result = compute_tree_coverage(&root, Color::White, 10.0, &[], &|| true, &mut query);
    assert_eq!(result, Err(CoverageError::Aborted));
    assert_eq!(calls.get(), 0);
}

#[test]
fn coverage_returns_empty_stats_when_query_fails() {
    let root = node("root", 0, None, vec![]);
    let mut query = |_: &str| Err(());
    let result =
        compute_tree_coverage(&root, Color::White, 10.0, &[], &|| false, &mut query).unwrap();
    assert_eq!(result.games_map.get(""), Some(&0.0));
    assert_eq!(result.coverage_map.get(""), Some(&1.0));
}

#[test]
fn coverage_drops_subthreshold_replies_and_tracks_biggest_missing() {
    let leaf_e5 = node("e5", 2, Some("e5"), vec![]);
    let black_reply = node("after-e4", 1, Some("e4"), vec![leaf_e5]);
    let root = node("root", 0, None, vec![black_reply]);
    let mut query = |fen: &str| {
        Ok(if fen == "root" {
            vec![opening("*", 50.0), opening("e4", 50.0)]
        } else if fen == "after-e4" {
            vec![
                opening("e5", 10.0),
                opening("a6", 4.0),
                opening("c5", 60.0),
                opening("d5", 30.0),
            ]
        } else {
            vec![opening("Nf3", 3.0)]
        })
    };
    let result =
        compute_tree_coverage(&root, Color::White, 10.0, &[], &|| false, &mut query).unwrap();
    assert_close(*result.coverage_map.get("0").unwrap(), 0.1);
    assert_eq!(result.missing_games_map.get("0"), Some(&60.0));
}

#[test]
fn coverage_opponent_leaf_all_subthreshold_has_no_missing_games() {
    let root = node("root", 0, None, vec![]);
    let mut query = |_: &str| {
        Ok(vec![
            opening("*", 50.0),
            opening("e4", 8.0),
            opening("a6", 6.0),
        ])
    };
    let result =
        compute_tree_coverage(&root, Color::Black, 10.0, &[], &|| false, &mut query).unwrap();
    assert_close(*result.coverage_map.get("").unwrap(), 10.0 / 64.0);
    assert_eq!(result.missing_games_map.get(""), Some(&0.0));
}

#[test]
fn coverage_at_exactly_threshold_is_computed() {
    let root = node("root", 0, None, vec![]);
    let mut query = |_: &str| Ok(vec![opening("*", 0.0), opening("e4", 10.0)]);
    let result =
        compute_tree_coverage(&root, Color::Black, 10.0, &[], &|| false, &mut query).unwrap();
    assert_eq!(result.coverage_map.get(""), Some(&1.0));
    assert_eq!(result.missing_games_map.get(""), Some(&10.0));
}

// ---------------------------------------------------------------------------
// findNextGap
// ---------------------------------------------------------------------------
fn gap_tree() -> RepertoireNode {
    let leaf_a = node("a", 2, Some("Nf3"), vec![]);
    let leaf_b = node("b", 2, Some("Nc3"), vec![]);
    let e4 = node("e4", 1, Some("e4"), vec![leaf_a]);
    let d4 = node("d4", 1, Some("d4"), vec![leaf_b]);
    node("root", 0, None, vec![e4, d4])
}

#[test]
fn next_gap_ignores_fully_covered_subtrees() {
    let coverage = maps(&[("", 0.5), ("0", 1.0), ("1", 0.25)]);
    let games = maps(&[("", 100.0), ("0", 100.0), ("1", 100.0)]);
    let tree = gap_tree();
    assert_eq!(
        find_next_gap(&tree, &[], Color::White, &coverage, &games, 10.0),
        Some(vec![1])
    );
}

#[test]
fn next_gap_returns_uncovered_user_move() {
    let sparse = maps(&[("", 0.5)]);
    let all = maps(&[("", 100.0), ("0", 100.0), ("0,0", 100.0)]);
    let tree = gap_tree();
    assert_eq!(
        find_next_gap(&tree, &[], Color::White, &sparse, &all, 10.0),
        Some(vec![0, 0])
    );
}

#[test]
fn next_gap_skips_positions_below_threshold() {
    let sparse = maps(&[("", 0.5)]);
    let few = maps(&[("", 4.0)]);
    let tree = gap_tree();
    assert_eq!(
        find_next_gap(&tree, &[], Color::White, &sparse, &few, 10.0),
        None
    );
}

#[test]
fn next_gap_reports_opponent_node_with_missing_replies() {
    let root = node("root", 0, None, vec![node("x", 1, None, vec![])]);
    let coverage = maps(&[("", 0.5)]);
    let games = maps(&[("", 100.0), ("0", 100.0)]);
    assert_eq!(
        find_next_gap(&root, &[], Color::White, &coverage, &games, 10.0),
        Some(vec![0])
    );
}

#[test]
fn next_gap_does_not_report_start_node_itself() {
    let root = node("root", 0, None, vec![]);
    let coverage = maps(&[("", 0.5)]);
    let games = maps(&[("", 100.0)]);
    assert_eq!(
        find_next_gap(&root, &[], Color::White, &coverage, &games, 10.0),
        None
    );
}

#[test]
fn next_gap_reports_opponent_move_above_covered_user_reply() {
    let leaf = node("leaf", 2, Some("Nf3"), vec![]);
    let e4 = node("e4", 1, Some("e4"), vec![leaf]);
    let root = node("root", 0, None, vec![e4]);
    let cov = maps(&[("", 0.5), ("0", 0.5), ("0,0", 1.0)]);
    let games = maps(&[("", 100.0), ("0", 100.0), ("0,0", 100.0)]);
    assert_eq!(
        find_next_gap(&root, &[], Color::White, &cov, &games, 10.0),
        Some(vec![0])
    );
}

#[test]
fn next_gap_reports_gap_at_game_threshold() {
    let x = node("x", 1, Some("e4"), vec![]);
    let root = node("root", 0, None, vec![x]);
    let cov = maps(&[("", 0.5), ("0", 0.25)]);
    let games = maps(&[("", 100.0), ("0", 10.0)]);
    assert_eq!(
        find_next_gap(&root, &[], Color::White, &cov, &games, 10.0),
        Some(vec![0])
    );
}

#[test]
fn next_gap_walks_past_user_node_whose_replies_are_covered() {
    let y = node("y", 3, Some("e5"), vec![]);
    let x = node("x", 2, Some("Nf3"), vec![y]);
    let e4 = node("e4", 1, Some("e4"), vec![x]);
    let root = node("root", 0, None, vec![e4]);
    let cov = maps(&[("", 0.5), ("0", 0.5), ("0,0", 0.5), ("0,0,0", 1.0)]);
    let games = maps(&[("", 100.0), ("0", 100.0), ("0,0", 100.0), ("0,0,0", 100.0)]);
    assert_eq!(
        find_next_gap(&root, &[], Color::White, &cov, &games, 10.0),
        Some(vec![0])
    );
}

#[test]
fn next_gap_flips_user_parity_for_black() {
    let y = node("y", 3, Some("e5"), vec![]);
    let x = node("x", 2, Some("Nf3"), vec![y]);
    let e4 = node("e4", 1, Some("e4"), vec![x]);
    let root = node("root", 0, None, vec![e4]);
    let cov = maps(&[("", 0.5), ("0", 0.5), ("0,0", 0.5), ("0,0,0", 1.0)]);
    let games = maps(&[("", 100.0), ("0", 100.0), ("0,0", 100.0), ("0,0,0", 100.0)]);
    assert_eq!(
        find_next_gap(&root, &[], Color::Black, &cov, &games, 10.0),
        Some(vec![0, 0])
    );
}

#[test]
fn next_gap_returns_null_above_computed_start_path() {
    let leaf_a = node("a", 2, Some("Nf3"), vec![]);
    let e4 = node("e4", 1, Some("e4"), vec![leaf_a]);
    let root = node("root", 0, None, vec![e4]);
    let cov = maps(&[("0", 0.5), ("0,0", 0.5)]);
    let games = maps(&[("0", 100.0), ("0,0", 100.0)]);
    assert_eq!(
        find_next_gap(&root, &[], Color::White, &cov, &games, 10.0),
        None
    );
}

// ---------------------------------------------------------------------------
// findBiggestGap
// ---------------------------------------------------------------------------
fn biggest_gap_tree() -> RepertoireNode {
    gap_tree()
}

fn biggest_gap_maps() -> (HashMap<String, f64>, HashMap<String, f64>) {
    (
        maps(&[
            ("", 0.5),
            ("0", 0.5),
            ("1", 0.5),
            ("0,0", 1.0),
            ("1,0", 1.0),
        ]),
        maps(&[
            ("", 100.0),
            ("0", 100.0),
            ("1", 100.0),
            ("0,0", 100.0),
            ("1,0", 100.0),
        ]),
    )
}

#[test]
fn biggest_gap_picks_gap_with_most_missing_games() {
    let (cov, games) = biggest_gap_maps();
    let missing = maps(&[("0", 10.0), ("1", 40.0)]);
    let tree = biggest_gap_tree();
    assert_eq!(
        find_biggest_gap(&tree, Color::White, &cov, &games, &missing, 10.0, &[]),
        Some(vec![1])
    );
}

#[test]
fn biggest_gap_prefers_shortest_path_on_ties() {
    let (mut cov, games) = biggest_gap_maps();
    cov.insert("0,0".into(), 0.0);
    let missing = maps(&[("0,0", 10.0), ("1", 10.0)]);
    let tree = biggest_gap_tree();
    assert_eq!(
        find_biggest_gap(&tree, Color::White, &cov, &games, &missing, 10.0, &[]),
        Some(vec![1])
    );
}

#[test]
fn biggest_gap_returns_null_when_nothing_uncovered() {
    let tree = biggest_gap_tree();
    let cov = maps(&[("", 1.0)]);
    let games = maps(&[("", 100.0), ("0", 100.0), ("1", 100.0)]);
    assert_eq!(
        find_biggest_gap(
            &tree,
            Color::White,
            &cov,
            &games,
            &HashMap::new(),
            10.0,
            &[]
        ),
        None
    );
    assert_eq!(
        find_biggest_gap(
            &tree,
            Color::White,
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::new(),
            10.0,
            &[]
        ),
        None
    );
}

#[test]
fn biggest_gap_blocks_parent_gap_when_child_has_one() {
    let leaf = node("leaf", 2, Some("Nf3"), vec![]);
    let e4 = node("e4", 1, Some("e4"), vec![leaf]);
    let root = node("root", 0, None, vec![e4]);
    let cov = maps(&[("", 0.5), ("0", 0.5), ("0,0", 0.5)]);
    let games = maps(&[("", 100.0), ("0", 100.0), ("0,0", 100.0)]);
    let missing = maps(&[("0,0", 50.0), ("0", 60.0)]);
    assert_eq!(
        find_biggest_gap(&root, Color::White, &cov, &games, &missing, 10.0, &[]),
        Some(vec![0, 0])
    );
}

#[test]
fn biggest_gap_keeps_deeper_gap_when_shallower_has_fewer_missing_games() {
    let leaf = node("leaf", 2, Some("Nf3"), vec![]);
    let e4 = node("e4", 1, Some("e4"), vec![leaf]);
    let d4 = node("d4", 1, Some("d4"), vec![]);
    let root = node("root", 0, None, vec![e4, d4]);
    let cov = maps(&[("", 0.5), ("0", 0.5), ("0,0", 0.5), ("1", 0.5)]);
    let games = maps(&[("", 100.0), ("0", 100.0), ("0,0", 100.0), ("1", 100.0)]);
    let missing = maps(&[("0,0", 50.0), ("1", 30.0)]);
    assert_eq!(
        find_biggest_gap(&root, Color::White, &cov, &games, &missing, 10.0, &[]),
        Some(vec![0, 0])
    );
}

#[test]
fn biggest_gap_prefers_first_equal_length_equal_missing_gap() {
    let tree = gap_tree();
    let mut cov = maps(&[
        ("", 0.5),
        ("0", 0.5),
        ("1", 0.5),
        ("0,0", 0.5),
        ("1,0", 0.5),
    ]);
    cov.insert("0,0".into(), 0.5);
    let games = maps(&[
        ("", 100.0),
        ("0", 100.0),
        ("1", 100.0),
        ("0,0", 100.0),
        ("1,0", 100.0),
    ]);
    let missing = maps(&[("0,0", 10.0), ("1,0", 10.0)]);
    assert_eq!(
        find_biggest_gap(&tree, Color::White, &cov, &games, &missing, 10.0, &[]),
        Some(vec![0, 0])
    );
}

#[test]
fn biggest_gap_records_gap_without_missing_entry() {
    let x = node("x", 1, Some("e4"), vec![]);
    let root = node("root", 0, None, vec![x]);
    let cov = maps(&[("", 0.5), ("0", 0.5)]);
    let games = maps(&[("", 100.0), ("0", 100.0)]);
    assert_eq!(
        find_biggest_gap(
            &root,
            Color::White,
            &cov,
            &games,
            &HashMap::new(),
            10.0,
            &[]
        ),
        Some(vec![0])
    );
}

#[test]
fn biggest_gap_excludes_start_node_even_when_it_looks_like_gap() {
    let x = node("x", 1, Some("e4"), vec![]);
    let root = node("root", 0, None, vec![x]);
    let cov = maps(&[("", 0.5), ("0", 1.0)]);
    let games = maps(&[("", 100.0), ("0", 100.0)]);
    let missing = maps(&[("", 42.0)]);
    assert_eq!(
        find_biggest_gap(&root, Color::Black, &cov, &games, &missing, 10.0, &[]),
        None
    );
}

#[test]
fn biggest_gap_reports_opponent_move_above_covered_user_reply() {
    let leaf = node("leaf", 2, Some("Nf3"), vec![]);
    let e4 = node("e4", 1, Some("e4"), vec![leaf]);
    let root = node("root", 0, None, vec![e4]);
    let cov = maps(&[("", 0.5), ("0", 0.5), ("0,0", 1.0)]);
    let games = maps(&[("", 100.0), ("0", 100.0), ("0,0", 100.0)]);
    let missing = maps(&[("0", 60.0)]);
    assert_eq!(
        find_biggest_gap(&root, Color::White, &cov, &games, &missing, 10.0, &[]),
        Some(vec![0])
    );
}

#[test]
fn biggest_gap_marks_user_node_with_covered_replies_as_no_gap() {
    let y = node("y", 3, Some("e5"), vec![]);
    let x = node("x", 2, Some("Nf3"), vec![y]);
    let e4 = node("e4", 1, Some("e4"), vec![x]);
    let root = node("root", 0, None, vec![e4]);
    let cov = maps(&[("", 0.5), ("0", 0.5), ("0,0", 0.5), ("0,0,0", 1.0)]);
    let games = maps(&[("", 100.0), ("0", 100.0), ("0,0", 100.0), ("0,0,0", 100.0)]);
    let missing = maps(&[("0,0", 50.0), ("0", 60.0)]);
    assert_eq!(
        find_biggest_gap(&root, Color::White, &cov, &games, &missing, 10.0, &[]),
        None
    );
}

#[test]
fn biggest_gap_reports_gap_at_game_threshold() {
    let x = node("x", 1, Some("e4"), vec![]);
    let root = node("root", 0, None, vec![x]);
    let cov = maps(&[("", 0.5), ("0", 0.25)]);
    let games = maps(&[("", 100.0), ("0", 10.0)]);
    let missing = maps(&[("0", 10.0)]);
    assert_eq!(
        find_biggest_gap(&root, Color::White, &cov, &games, &missing, 10.0, &[]),
        Some(vec![0])
    );
}

#[test]
fn biggest_gap_flips_user_parity_for_black() {
    let y = node("y", 3, Some("e5"), vec![]);
    let x = node("x", 2, Some("Nf3"), vec![y]);
    let e4 = node("e4", 1, Some("e4"), vec![x]);
    let root = node("root", 0, None, vec![e4]);
    let cov = maps(&[("", 0.5), ("0", 0.5), ("0,0", 0.5), ("0,0,0", 1.0)]);
    let games = maps(&[("", 100.0), ("0", 100.0), ("0,0", 100.0), ("0,0,0", 100.0)]);
    let missing = maps(&[("0,0", 50.0), ("0", 60.0)]);
    assert_eq!(
        find_biggest_gap(&root, Color::Black, &cov, &games, &missing, 10.0, &[]),
        Some(vec![0, 0])
    );
}

#[test]
fn biggest_gap_ignores_child_indices_past_last_child() {
    let leaf = node("leaf", 2, Some("Nf3"), vec![]);
    let e4 = node("e4", 1, Some("e4"), vec![leaf]);
    let root = node("root", 0, None, vec![e4]);
    let cov = maps(&[("", 0.5), ("0", 0.5), ("0,0", 0.5), ("0,1", 0.5)]);
    let games = maps(&[("", 100.0), ("0", 100.0), ("0,0", 100.0), ("0,1", 100.0)]);
    let missing = maps(&[("0,0", 10.0)]);
    assert_eq!(
        find_biggest_gap(&root, Color::White, &cov, &games, &missing, 10.0, &[]),
        Some(vec![0, 0])
    );
}

#[test]
fn tree_stats_counts_nodes_leaves_and_depth() {
    let leaf = node("leaf", 3, Some("Nf3"), vec![]);
    let mid = node("mid", 2, Some("e5"), vec![leaf]);
    let child = node("child", 1, Some("e4"), vec![mid]);
    let root = node(
        "root",
        0,
        None,
        vec![child, node("x", 1, Some("d4"), vec![])],
    );
    let stats = tree_stats(&root);
    assert_eq!(stats.total, 4);
    assert_eq!(stats.leafs, 2);
    assert_eq!(stats.depth, 3);

    // The same helper accepts an ec-domain Tree directly (white cards count etc).
    let parsed = ec_domain::Tree::parse("1. e4 e5 2. Nf3 Nc6").unwrap();
    let parsed_stats = tree_stats(&parsed);
    assert_eq!(parsed_stats.total, 4);
    assert_eq!(parsed_stats.depth, 4);
}

// ---------------------------------------------------------------------------
// movesHelpers
// ---------------------------------------------------------------------------
fn position_move(overrides: impl FnOnce(&mut PositionMove)) -> PositionMove {
    let mut pm = PositionMove {
        san: "e4".into(),
        games: 0.0,
        total_games: 0.0,
        frequency: 0.0,
        white: 0.0,
        draw: 0.0,
        black: 0.0,
        in_repertoire: true,
        coverage: 0.0,
        child_index: 0,
    };
    overrides(&mut pm);
    pm
}

#[test]
fn format_move_notation_renders_white_and_black_moves() {
    assert_eq!(format_move_notation(1, "e4"), "1. e4");
    assert_eq!(format_move_notation(2, "e5"), "1... e5");
    assert_eq!(format_move_notation(3, "Nf3"), "2. Nf3");
    assert_eq!(format_move_notation(4, "Nc6"), "2... Nc6");
}

#[test]
fn coverage_color_maps_to_bands() {
    assert_eq!(get_coverage_color(0.0), "gray");
    assert_eq!(get_coverage_color(-0.2), "gray");
    assert_eq!(get_coverage_color(0.32), "red");
    assert_eq!(get_coverage_color(0.33), "yellow");
    assert_eq!(get_coverage_color(0.66), "yellow");
    assert_eq!(get_coverage_color(0.67), "green");
    assert_eq!(get_coverage_color(1.0), "green");
}

#[test]
fn build_position_moves_marks_repertoire_children_and_coverage() {
    let children = vec![Some("e4".into()), Some("d4".into())];
    let coverage = maps(&[("0,0", 0.5)]);
    let moves = build_position_moves(
        &[
            Opening::new("e4", 10.0, 4.0, 1.0, 5.0),
            Opening::new("d4", 5.0, 2.0, 1.0, 2.0),
        ],
        &children,
        &[0],
        &coverage,
    );
    let e4 = moves.iter().find(|m| m.san == "e4").unwrap();
    assert_eq!(e4.games, 10.0);
    assert_eq!(e4.total_games, 15.0);
    assert_close(e4.frequency, 10.0 / 15.0);
    assert_close(e4.white, 0.4);
    assert_close(e4.draw, 0.1);
    assert_close(e4.black, 0.5);
    assert!(e4.in_repertoire);
    assert_eq!(e4.coverage, 0.5);
    assert_eq!(e4.child_index, 0);
    let d4 = moves.iter().find(|m| m.san == "d4").unwrap();
    assert!(d4.in_repertoire);
    assert_eq!(d4.coverage, 0.0);
    assert_eq!(d4.child_index, 1);
}

#[test]
fn build_position_moves_flags_missing_db_moves() {
    let moves = build_position_moves(
        &[Opening::new("e4", 10.0, 5.0, 0.0, 5.0)],
        &[],
        &[0],
        &HashMap::new(),
    );
    assert_eq!(moves.len(), 1);
    assert!(!moves[0].in_repertoire);
    assert_eq!(moves[0].child_index, -1);
    assert_eq!(moves[0].coverage, 0.0);
}

#[test]
fn build_position_moves_sorts_by_frequency_and_appends_tree_only_children() {
    let children = vec![Some("a1".into()), Some("g1".into()), Some("h1".into())];
    let coverage = maps(&[("0,1", 0.9)]);
    let moves = build_position_moves(
        &[
            Opening::new("b1", 2.0, 1.0, 0.0, 1.0),
            Opening::new("a1", 6.0, 3.0, 0.0, 3.0),
        ],
        &children,
        &[0],
        &coverage,
    );
    let sans: Vec<_> = moves.iter().map(|m| m.san.as_str()).collect();
    assert_eq!(sans, vec!["a1", "b1", "g1", "h1"]);
    let a1 = moves.iter().find(|m| m.san == "a1").unwrap();
    assert_eq!(a1.child_index, 0);
    let g1 = moves.iter().find(|m| m.san == "g1").unwrap();
    assert!(g1.in_repertoire);
    assert_eq!(g1.child_index, 1);
    assert_eq!(g1.coverage, 0.9);
    assert_eq!(g1.games, 0.0);
    let h1 = moves.iter().find(|m| m.san == "h1").unwrap();
    assert_eq!(h1.coverage, 0.0);
}

#[test]
fn build_responses_returns_rows_on_user_turn_with_db_stats() {
    let children = vec![
        ChildNodeInfo {
            san: Some("e4".into()),
            half_moves: 3,
        },
        ChildNodeInfo {
            san: Some("d4".into()),
            half_moves: 5,
        },
    ];
    let position_moves = vec![position_move(|pm| {
        pm.san = "e4".into();
        pm.games = 7.0;
        pm.frequency = 0.5;
        pm.white = 0.4;
        pm.draw = 0.1;
        pm.black = 0.5;
    })];
    let coverage = maps(&[("0,0", 0.7)]);
    let rows = build_responses(&children, &position_moves, &[0], &coverage, true, true);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].san, "e4");
    assert_eq!(rows[0].half_moves, 3);
    assert_eq!(rows[0].db_games, 7.0);
    assert_eq!(rows[0].db_frequency, 0.5);
    assert_eq!(rows[0].white, 0.4);
    assert_eq!(rows[0].draw, 0.1);
    assert_eq!(rows[0].black, 0.5);
    assert_eq!(rows[0].coverage, 0.7);
    assert_eq!(rows[0].child_path, vec![0, 0]);
}

#[test]
fn build_responses_falls_back_to_zero_stats_and_is_empty_off_turn() {
    let children = vec![ChildNodeInfo {
        san: Some("e4".into()),
        half_moves: 3,
    }];
    let rows = build_responses(&children, &[], &[0], &HashMap::new(), true, true);
    assert_eq!(rows[0].db_games, 0.0);
    assert_eq!(rows[0].db_frequency, 0.0);
    assert_eq!(rows[0].white, 0.0);
    assert_eq!(rows[0].coverage, 0.0);
    assert!(build_responses(&children, &[], &[0], &HashMap::new(), false, true).is_empty());
    assert!(build_responses(&children, &[], &[0], &HashMap::new(), true, false).is_empty());
}

#[test]
fn split_relevant_rare_keeps_threshold_in_relevant_bucket() {
    let moves = vec![
        position_move(|pm| {
            pm.san = "a".into();
            pm.games = 10.0;
        }),
        position_move(|pm| {
            pm.san = "b".into();
            pm.games = 5.0;
        }),
        position_move(|pm| {
            pm.san = "c".into();
            pm.games = 4.0;
        }),
    ];
    let (relevant, rare) = split_relevant_rare(&moves, 5.0, false);
    assert_eq!(
        relevant.iter().map(|m| m.san.as_str()).collect::<Vec<_>>(),
        vec!["a", "b"]
    );
    assert_eq!(
        rare.iter().map(|m| m.san.as_str()).collect::<Vec<_>>(),
        vec!["c"]
    );
    let (relevant, rare) = split_relevant_rare(&moves, 5.0, true);
    assert!(relevant.is_empty());
    assert!(rare.is_empty());
}

#[test]
fn gap_label_resolves_node_and_guards_missing_data() {
    let root = node(
        "root",
        0,
        None,
        vec![node(
            "fen-e4",
            1,
            Some("e4"),
            vec![node("fen-e5", 2, Some("e5"), vec![])],
        )],
    );
    assert_eq!(gap_label(&root, None), None);
    assert_eq!(gap_label(&root, Some(&[0])), Some("1. e4".into()));
    assert_eq!(gap_label(&root, Some(&[0, 0])), Some("1... e5".into()));
    assert_eq!(gap_label(&root, Some(&[99])), None);
}

#[test]
fn node_path_returns_child_index_path_of_current_node() {
    let mut tree = ec_domain::Tree::parse("1. e4 (1. d4 d5) e5 2. Nf3 *").unwrap();
    assert_eq!(ec_practice::node_path(&tree, 0), Vec::<usize>::new());
    let e4 = tree.nodes()[0].children[0];
    let e5 = tree.nodes()[e4].children[0];
    let nf3 = tree.nodes()[e5].children[0];
    assert_eq!(ec_practice::node_path(&tree, e4), vec![0]);
    assert_eq!(ec_practice::node_path(&tree, e5), vec![0, 0]);
    assert_eq!(ec_practice::node_path(&tree, nf3), vec![0, 0, 0]);
    tree.select(nf3);
    assert_eq!(ec_practice::node_path(&tree, tree.current()), vec![0, 0, 0]);
    // Variation "1. d4 d5" lives at child indices [1, 0].
    let d4 = tree.nodes()[0].children[1];
    assert_eq!(ec_practice::node_path(&tree, d4), vec![1]);
    let d5 = tree.nodes()[d4].children[0];
    assert_eq!(ec_practice::node_path(&tree, d5), vec![1, 0]);
    // Unknown node index falls back to the root path.
    assert_eq!(ec_practice::node_path(&tree, 999), Vec::<usize>::new());
    tree.select(0);
    assert_eq!(
        ec_practice::node_path(&tree, tree.current()),
        Vec::<usize>::new()
    );
}
