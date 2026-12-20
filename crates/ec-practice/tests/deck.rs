use ec_domain::Tree;
use ec_practice::persistence::{
    parse_tree_session_practice, PracticeAutoDifficulty, TreeSessionPractice,
    COVERAGE_MIN_GAMES_DEFAULT, COVERAGE_MIN_GAMES_STORAGE_KEY, PRACTICE_AUTO_DIFFICULTY_DEFAULT,
    PRACTICE_AUTO_DIFFICULTY_STORAGE_KEY, TREE_SESSION_VERSION,
};
use ec_practice::{
    build_deck, build_from_tree, deck_storage_key, format_review_interval, get_card_for_review,
    get_card_for_review_random, get_next_review_times, get_stats, sync_deck,
    update_card_performance, Color, Position, PracticeData, PracticeSession,
};
use ec_puzzles::{create_empty_card, Card, Grade, Rating, State};

const JAN_1_2024: i64 = 1_704_067_200_000;

fn tree_of(pgn: &str) -> Tree {
    Tree::parse(pgn).unwrap()
}

fn position(fen: &str, answer: &str, card: Card) -> Position {
    Position {
        fen: fen.to_string(),
        answer: answer.to_string(),
        card,
    }
}

fn empty_position(fen: &str, answer: &str) -> Position {
    position(fen, answer, create_empty_card(JAN_1_2024))
}

fn entry_fen(tree: &Tree, path: &[usize]) -> String {
    let mut node_id = 0usize;
    for &index in path {
        node_id = tree.nodes()[node_id].children[index];
    }
    tree.nodes()[node_id].fen.clone()
}

#[test]
fn build_from_tree_collects_white_positions() {
    let tree = tree_of("1. e4 e5 2. Nf3 Nc6");
    let cards = build_from_tree(&tree, Color::White, &[], JAN_1_2024);
    let answers: Vec<_> = cards.iter().map(|card| card.answer.as_str()).collect();
    assert_eq!(answers, ["Nf3"]);
    assert_eq!(cards[0].card.reps, 0);
}

#[test]
fn build_from_tree_collects_black_positions() {
    let tree = tree_of("1. e4 e5 2. Nf3 Nc6");
    let cards = build_from_tree(&tree, Color::Black, &[], JAN_1_2024);
    let answers: Vec<_> = cards.iter().map(|card| card.answer.as_str()).collect();
    assert_eq!(answers, ["e5", "Nc6"]);
}

#[test]
fn build_from_tree_skips_nodes_before_start_of_studied_line() {
    let tree = tree_of("1. e4 e5 2. Nf3 Nc6");
    assert!(build_from_tree(&tree, Color::White, &[0, 0, 0], JAN_1_2024).is_empty());
    assert_eq!(
        build_from_tree(&tree, Color::White, &[], JAN_1_2024).len(),
        1
    );
}

#[test]
fn build_from_tree_skips_leaf_nodes() {
    let tree = tree_of("1. e4 e5 2. Nf3 Nc6");
    let cards = build_from_tree(&tree, Color::White, &[], JAN_1_2024);
    let leaf_fen = entry_fen(&tree, &[0, 0, 0, 0]);
    assert!(!cards.iter().any(|card| card.fen == leaf_fen));
    assert_eq!(cards.len(), 1);
    assert_eq!(cards[0].answer, "Nf3");
}

#[test]
fn build_from_tree_keeps_a_fen_only_once() {
    // Both knight-shuffle lines reach the initial board at the same plies,
    // producing identical FENs at two different tree paths before 3. e4.
    let pgn = "1. Nf3 (1. Nh3 Nh6 2. Ng1 Ng8 3. e4) 1... Nf6 2. Ng1 Ng8 3. e4";
    let tree = tree_of(pgn);
    let cards = build_from_tree(&tree, Color::White, &[], JAN_1_2024);
    let fens: std::collections::HashSet<_> = cards.iter().map(|card| card.fen.clone()).collect();
    assert_eq!(fens.len(), cards.len());
    assert!(!cards.is_empty());
}

#[test]
fn get_stats_counts_unseen_due_and_practiced_cards() {
    let past = JAN_1_2024 - 60_000;
    let soon = JAN_1_2024 + 60_000;
    let later = JAN_1_2024 + 120_000;
    let card = |reps: u32, due: i64| Card {
        due,
        reps,
        ..create_empty_card(JAN_1_2024)
    };
    let stats = get_stats(
        &[
            position("a", "e4", create_empty_card(JAN_1_2024)),
            position("b", "e4", card(1, past)),
            position("c", "e4", card(2, later)),
            position("d", "e4", card(2, soon)),
        ],
        JAN_1_2024,
    );
    assert_eq!(stats.unseen, 1);
    assert_eq!(stats.due, 1);
    assert_eq!(stats.practiced, 2);
    assert_eq!(stats.total, 4);
    assert_eq!(stats.next_due, Some(soon));

    let empty = get_stats(&[], JAN_1_2024);
    assert_eq!(empty.unseen, 0);
    assert_eq!(empty.next_due, None);
    assert_eq!(empty.total, 0);
}

#[test]
fn get_card_for_review_returns_first_due_card() {
    let past = JAN_1_2024 - 60_000;
    let future = JAN_1_2024 + 60_000;
    let due = position(
        "a",
        "e4",
        Card {
            reps: 1,
            due: past,
            ..create_empty_card(JAN_1_2024)
        },
    );
    let future_card = position(
        "b",
        "d4",
        Card {
            reps: 1,
            due: future,
            ..create_empty_card(JAN_1_2024)
        },
    );
    let positions = [future_card.clone(), due.clone()];
    let selected = get_card_for_review(&positions, JAN_1_2024).unwrap();
    assert_eq!(selected, &due);
    assert!(get_card_for_review(&[future_card], JAN_1_2024).is_none());
}

#[test]
fn get_card_for_review_random_uses_random_fraction() {
    let positions = [empty_position("a", "e4"), empty_position("b", "d4")];
    let selected = get_card_for_review_random(&positions, 0.9).unwrap();
    assert_eq!(selected, &positions[1]);
    assert!(get_card_for_review_random(&[], 0.9).is_none());
}

#[test]
fn update_card_performance_reschedules_and_logs_review() {
    let card = create_empty_card(JAN_1_2024);
    let mut data = PracticeData {
        positions: vec![position("a", "e4", card)],
        logs: Vec::new(),
    };
    let log = update_card_performance(&mut data, 0, Grade::Easy, JAN_1_2024).unwrap();
    assert_eq!(data.positions[0].card.reps, 1);
    assert_eq!(data.positions[0].card.state, State::Review);
    assert_eq!(data.positions[0].card.last_review, Some(JAN_1_2024));
    assert_eq!(log.fen, "a");
    assert_eq!(log.rating, Rating::Easy);
    assert_eq!(data.logs, vec![log]);

    let err = update_card_performance(&mut data, 3, Grade::Good, JAN_1_2024).unwrap_err();
    assert!(err.to_string().contains("out of range"));
}

#[test]
fn sync_deck_keeps_scheduling_data_of_unchanged_positions() {
    let tree = tree_of("1. e4 e5");
    let e4_fen = entry_fen(&tree, &[0]);
    let existing = position(
        &e4_fen,
        "d5",
        Card {
            reps: 3,
            due: 1_893_456_000_000,
            ..create_empty_card(JAN_1_2024)
        },
    );
    let result = sync_deck(
        std::slice::from_ref(&existing),
        &tree,
        Color::Black,
        &[],
        JAN_1_2024,
    );
    assert_eq!(result.added, 0);
    assert_eq!(result.removed, 0);
    assert_eq!(result.positions[0].card.reps, 3);
    assert_eq!(result.positions[0].answer, "e5");
}

#[test]
fn sync_deck_counts_new_and_dropped_positions() {
    let tree = tree_of("1. e4 e5");
    let e4_fen = entry_fen(&tree, &[0]);
    let unknown = position(
        "gone",
        "d4",
        Card {
            reps: 1,
            ..create_empty_card(JAN_1_2024)
        },
    );
    let result = sync_deck(&[unknown], &tree, Color::Black, &[], JAN_1_2024);
    assert_eq!(result.added, 1);
    assert_eq!(result.removed, 1);
    let fens: Vec<_> = result.positions.iter().map(|p| p.fen.as_str()).collect();
    assert_eq!(fens, [e4_fen.as_str()]);
}

#[test]
fn get_next_review_times_returns_one_due_date_per_grade() {
    let card = create_empty_card(JAN_1_2024);
    let times = get_next_review_times(&card, JAN_1_2024);
    assert!(times.again <= times.easy);
    assert_eq!(times.get(Grade::Again), times.again);
    assert_eq!(times.get(Grade::Hard), times.hard);
    assert_eq!(times.get(Grade::Good), times.good);
    assert_eq!(times.get(Grade::Easy), times.easy);
    assert_eq!(times.again, JAN_1_2024 + 60_000);
    assert_eq!(times.hard, JAN_1_2024 + 5 * 60_000);
    assert_eq!(times.good, JAN_1_2024 + 10 * 60_000);
}

#[test]
fn format_review_interval_matches_shipping_cases() {
    let cases = [
        (10_000_i64, "< 1m"),
        (5 * 60_000, "5m"),
        (3 * 3_600_000, "3h"),
        (5 * 86_400_000, "5d"),
        (60 * 86_400_000, "2mo"),
    ];
    for (offset, expected) in cases {
        assert_eq!(
            format_review_interval(JAN_1_2024 + offset, JAN_1_2024),
            expected,
            "offset {offset}"
        );
    }
}

#[test]
fn deck_progress_percent_rounds_practiced_share() {
    let stats = ec_practice::DeckStats {
        unseen: 10,
        due: 20,
        practiced: 10,
        next_due: None,
        total: 40,
    };
    assert_eq!(stats.progress_percent(), 25);
    assert_eq!(stats.fraction_of_total(10), 0.25);
    let rounded = ec_practice::DeckStats {
        unseen: 1,
        due: 1,
        practiced: 1,
        next_due: None,
        total: 3,
    };
    assert_eq!(rounded.progress_percent(), 33);
}

#[test]
fn deck_storage_key_matches_atom_family_shape() {
    assert_eq!(deck_storage_key("f.pgn", 2), "deck-f.pgn-2");
    assert_eq!(COVERAGE_MIN_GAMES_STORAGE_KEY, "coverage-min-games");
    assert_eq!(COVERAGE_MIN_GAMES_DEFAULT, 50);
    assert_eq!(
        PRACTICE_AUTO_DIFFICULTY_STORAGE_KEY,
        "practice-auto-difficulty"
    );
    assert_eq!(PRACTICE_AUTO_DIFFICULTY_DEFAULT, "none");
}

#[test]
fn practice_data_default_and_storage_roundtrip_match_shipping_json() {
    let empty = PracticeData::default();
    assert_eq!(
        empty.to_storage_json().unwrap(),
        r#"{"positions":[],"logs":[]}"#
    );

    let mut data = PracticeData {
        positions: vec![empty_position("a", "e4")],
        logs: Vec::new(),
    };
    update_card_performance(&mut data, 0, Grade::Easy, JAN_1_2024).unwrap();
    let json = data.to_storage_json().unwrap();
    // Dates are JavaScript Date.toISOString() strings; last_review exists after
    // review; the log carries the position fen.
    assert!(json.contains(r#""due":"2024-01-01T00:00:00.000Z""#));
    assert!(json.contains(r#""last_review":"2024-01-01T00:00:00.000Z""#));
    assert!(json.contains(r#""fen":"a""#));
    assert!(json.contains(r#""rating":4"#));
    let parsed = PracticeData::from_storage_json(&json).unwrap();
    assert_eq!(parsed, data);

    // Empty cards omit last_review like JSON.stringify(undefined).
    let empty_json = PracticeData {
        positions: vec![empty_position("a", "e4")],
        logs: Vec::new(),
    }
    .to_storage_json()
    .unwrap();
    assert!(!empty_json.contains("last_review"));
    assert!(empty_json.contains(r#""state":0"#));
}

#[test]
fn deck_storage_resets_invalid_positions_or_logs() {
    let read = PracticeData::read_from_storage(Some(r#"{"positions":"nope"}"#));
    assert!(read.reset);
    assert_eq!(read.data, PracticeData::default());

    let read = PracticeData::read_from_storage(Some(r#"{"positions":[],"logs":[{"state":"x"}]}"#));
    assert!(read.reset);
    assert_eq!(read.data, PracticeData::default());

    let missing = PracticeData::read_from_storage(None);
    assert!(!missing.reset);
    assert_eq!(missing.data, PracticeData::default());
}

#[test]
fn practice_auto_difficulty_reads_and_writes_storage_values() {
    let cases = [
        ("none", PracticeAutoDifficulty::None, None),
        ("1", PracticeAutoDifficulty::Again, Some(Grade::Again)),
        ("2", PracticeAutoDifficulty::Hard, Some(Grade::Hard)),
        ("3", PracticeAutoDifficulty::Good, Some(Grade::Good)),
        ("4", PracticeAutoDifficulty::Easy, Some(Grade::Easy)),
    ];
    for (raw, parsed, grade) in cases {
        let value = PracticeAutoDifficulty::from_storage_value(raw).unwrap();
        assert_eq!(value, parsed);
        assert_eq!(value.as_storage_value(), raw);
        assert_eq!(value.grade(), grade);
        let json = serde_json::to_string(&value).unwrap();
        assert_eq!(json, format!("\"{raw}\""));
        assert_eq!(PracticeAutoDifficulty::parse_json(&json), Some(parsed));
    }
    assert!(PracticeAutoDifficulty::from_storage_value("5").is_none());
    assert_eq!(
        PracticeAutoDifficulty::default(),
        PracticeAutoDifficulty::None
    );
}

#[test]
fn tree_session_practice_path_restores_and_rejects_bad_sessions() {
    assert_eq!(TREE_SESSION_VERSION, 0);
    let raw = r#"{"version":0,"state":{"practicePath":[0,0,0],"position":[0,0]}}"#;
    let parsed = parse_tree_session_practice(raw).unwrap();
    assert_eq!(
        parsed,
        TreeSessionPractice {
            version: Some(0),
            practice_path: Some(vec![0, 0, 0]),
        }
    );
    let none = parse_tree_session_practice(r#"{"version":0,"state":{}}"#).unwrap();
    assert_eq!(none.practice_path, None);
    let null =
        parse_tree_session_practice(r#"{"version":0,"state":{"practicePath":null}}"#).unwrap();
    assert_eq!(null.practice_path, None);
    assert!(parse_tree_session_practice("not json").is_none());
    assert!(parse_tree_session_practice(r#"{"version":1,"state":{}}"#).is_none());

    // Restoring a session hydrates the deck and practicePath but resets
    // phase/session counters (those atoms are in-memory only).
    let deck = build_deck(
        &tree_of("1. e4 e5 2. Nf3 Nc6"),
        Color::White,
        &[],
        JAN_1_2024,
    );
    let session = PracticeSession::restore(deck.clone(), Some(raw));
    assert_eq!(session.deck, deck);
    assert_eq!(session.practice_path, Some(vec![0, 0, 0]));
    assert_eq!(session.stats, Default::default());
    assert_eq!(session.state.phase, ec_practice::PracticePhase::Idle);
}
