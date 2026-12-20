use ec_domain::Tree;
use ec_practice::{
    awaiting_move, build_deck, is_practice_locked, next_position, node_shapes, session_node_shapes,
    variation_arrows_shapes, AutoAdvanceOutcome, BoardShape, Color, MoveOutcome,
    PracticeAutoDifficulty, PracticeData, PracticePhase, PracticeSession, PracticeState,
    SessionMode, SyncEvent, AUTO_ADVANCE_DELAY_MS, INCORRECT_PAUSE_MS, SYNC_MESSAGE_TIMEOUT_MS,
};
use ec_puzzles::{create_empty_card as fsrs_empty_card, Grade, Rating, State};

const NOW: i64 = 1_768_478_400_000;

fn tree_of(pgn: &str) -> Tree {
    Tree::parse(pgn).unwrap()
}

fn two_card_tree() -> Tree {
    tree_of("1. e4 e5 2. Nf3 Nc6 3. Bb5 a6")
}

fn deck_and_tree() -> (PracticeData, Tree) {
    let tree = two_card_tree();
    let deck = build_deck(&tree, Color::White, &[], NOW);
    assert_eq!(deck.positions.len(), 2);
    (deck, tree)
}

fn selected_answer(session: &PracticeSession) -> String {
    let fen = session.state.current_fen.clone().expect("selected fen");
    session
        .deck
        .positions
        .iter()
        .find(|position| position.fen == fen)
        .map(|position| position.answer.clone())
        .expect("selected card in deck")
}

#[test]
fn session_stats_accuracy_and_streak_display_guard() {
    let mut stats = ec_practice::PracticeSessionStats {
        mode: SessionMode::Full,
        remaining_positions: vec![3],
        correct: 0,
        incorrect: 0,
        streak: 7,
        best_streak: 9,
    };
    assert!(!stats.answered());
    assert_eq!(stats.accuracy_percent(), None);
    stats.correct = 3;
    stats.incorrect = 1;
    stats.streak = 0;
    assert!(stats.answered());
    assert_eq!(stats.accuracy_percent(), Some(75));
    assert_eq!(stats.streak, 0);
}

#[test]
fn constants_match_shipping_timers() {
    assert_eq!(AUTO_ADVANCE_DELAY_MS, 300);
    assert_eq!(INCORRECT_PAUSE_MS, 500);
    assert_eq!(SYNC_MESSAGE_TIMEOUT_MS, 5000);
}

#[test]
fn start_practice_with_empty_deck_keeps_idle() {
    let mut tree = Tree::default();
    let mut session = PracticeSession::new(PracticeData::default());
    let result = session.start_practice(SessionMode::Anki, &mut tree, NOW);
    assert_eq!(result, None);
    assert_eq!(session.state, PracticeState::idle());
    assert_eq!(session.stats.mode, SessionMode::Anki);
    assert_eq!(session.stats.remaining_positions, Vec::<usize>::new());
    assert!(!session.display.invisible);
    assert!(session.display.show_comments);
    assert!(session.display.eval_open);
}

#[test]
fn start_anki_selects_due_card_and_hides_hints() {
    let (deck, mut tree) = deck_and_tree();
    let mut session = PracticeSession::new(deck);
    let selected = session
        .start_practice(SessionMode::Anki, &mut tree, NOW)
        .unwrap();
    assert_eq!(selected, 0);
    assert_eq!(session.state.phase, PracticePhase::Waiting);
    assert_eq!(
        session.state.current_fen.as_deref(),
        Some(session.deck.positions[0].fen.as_str())
    );
    assert_eq!(session.practice_path, Some(vec![0, 0]));
    assert_eq!(session.card_start_time, NOW);
    assert!(session.display.invisible);
    assert!(!session.display.show_comments);
    assert!(!session.display.eval_open);
    let e4 = tree.nodes()[0].children[0];
    let e5 = tree.nodes()[e4].children[0];
    assert_eq!(tree.current(), e5);
}

#[test]
fn starting_again_resets_session_counters_and_remaining_list() {
    let (deck, mut tree) = deck_and_tree();
    let mut session = PracticeSession::new(deck);
    session.start_practice(SessionMode::Full, &mut tree, NOW);
    assert_eq!(session.stats.remaining_positions, vec![0, 1]);
    let fen = session.state.current_fen.clone().unwrap();
    let answer = selected_answer(&session);
    session.record_move(&mut tree, &fen, &answer, NOW + 100);
    session
        .auto_advance_correct(&mut tree, PracticeAutoDifficulty::None, NOW + 400)
        .unwrap();
    assert_eq!(session.stats.correct, 1);
    assert_eq!(session.stats.remaining_positions, vec![1]);

    session.start_practice(SessionMode::Anki, &mut tree, NOW + 500);
    assert_eq!(session.stats.mode, SessionMode::Anki);
    assert_eq!(session.stats.remaining_positions, Vec::<usize>::new());
    assert_eq!(session.stats.correct, 0);
    assert_eq!(session.stats.streak, 0);
    assert_eq!(session.stats.best_streak, 0);
}

#[test]
fn correct_move_sets_correct_phase_then_rating_reschedules_and_advances() {
    let (deck, mut tree) = deck_and_tree();
    let mut session = PracticeSession::new(deck);
    session.start_practice(SessionMode::Anki, &mut tree, NOW);
    let fen = session.state.current_fen.clone().unwrap();
    let answer = selected_answer(&session);
    let outcome = session.record_move(&mut tree, &fen, &answer, NOW + 1_500);
    assert_eq!(
        outcome,
        MoveOutcome::Correct {
            position_index: 0,
            time_taken: 1_500,
        }
    );
    assert_eq!(session.state.phase, PracticePhase::Correct);
    assert_eq!(session.state.answer.as_deref(), Some(answer.as_str()));
    assert_eq!(session.state.position_index, Some(0));
    assert_eq!(session.state.time_taken, Some(1_500));
    assert_eq!(session.state.played_move, None);
    // The move is added/selected in the tree, but stats/card wait for rating.
    assert_eq!(tree.nodes()[tree.current()].san, answer);
    assert_eq!(session.stats.correct, 0);
    assert_eq!(session.deck.positions[0].card.reps, 0);
    assert!(session.deck.logs.is_empty());

    let acted = session
        .qualify_current(Grade::Good, &mut tree, NOW + 1_500)
        .unwrap();
    assert!(acted);
    assert_eq!(session.stats.correct, 1);
    assert_eq!(session.stats.incorrect, 0);
    assert_eq!(session.stats.streak, 1);
    assert_eq!(session.stats.best_streak, 1);
    assert_eq!(session.deck.positions[0].card.reps, 1);
    assert_eq!(
        session.deck.positions[0].card.last_review,
        Some(NOW + 1_500)
    );
    assert_eq!(session.deck.logs.len(), 1);
    assert_eq!(session.deck.logs[0].rating, Rating::Good);
    assert_eq!(session.deck.logs[0].fen, fen);
    // Second card is still due, so practice continues with it.
    assert_eq!(session.state.phase, PracticePhase::Waiting);
    assert_eq!(session.state.position_index, None);
    assert_eq!(
        session.state.current_fen.as_deref(),
        Some(session.deck.positions[1].fen.as_str())
    );
}

#[test]
fn rating_without_correct_phase_is_ignored() {
    let (deck, mut tree) = deck_and_tree();
    let mut session = PracticeSession::new(deck);
    session.start_practice(SessionMode::Anki, &mut tree, NOW);
    assert!(!session
        .qualify_current(Grade::Good, &mut tree, NOW)
        .unwrap());
    assert!(session.deck.logs.is_empty());
}

#[test]
fn wrong_move_reschedules_again_sets_incorrect_and_resets_streak() {
    let tree = Tree::default();
    let mut session = PracticeSession::new(PracticeData {
        positions: vec![ec_practice::Position {
            fen: tree.fen(),
            answer: "d4".to_string(),
            card: fsrs_empty_card(NOW),
        }],
        logs: Vec::new(),
    });
    let mut tree = tree;
    let fen = tree.fen();
    let outcome = session.record_move(&mut tree, &fen, "e4", NOW + 250);
    assert_eq!(
        outcome,
        MoveOutcome::Incorrect {
            position_index: 0,
            time_taken: NOW + 250,
        }
    );
    assert_eq!(session.state.phase, PracticePhase::Incorrect);
    assert_eq!(session.state.answer.as_deref(), Some("d4"));
    assert_eq!(session.state.played_move.as_deref(), Some("e4"));
    assert_eq!(session.state.position_index, Some(0));
    assert_eq!(session.stats.incorrect, 1);
    assert_eq!(session.stats.streak, 0);
    assert_eq!(session.deck.positions[0].card.reps, 1);
    assert_eq!(session.deck.positions[0].card.state, State::Learning);
    assert_eq!(session.deck.logs[0].rating, Rating::Again);
    // Wrong move is not added to the tree.
    assert!(tree.nodes()[0].children.is_empty());
}

#[test]
fn wrong_move_in_full_mode_does_not_update_card() {
    let (deck, mut tree) = deck_and_tree();
    let mut session = PracticeSession::new(deck);
    session.start_practice(SessionMode::Full, &mut tree, NOW);
    let fen = session.state.current_fen.clone().unwrap();
    let before = tree.clone();
    let outcome = session.record_move(&mut tree, &fen, "a3", NOW + 100);
    assert!(matches!(outcome, MoveOutcome::Incorrect { .. }));
    assert_eq!(session.stats.incorrect, 1);
    assert_eq!(session.stats.streak, 0);
    assert!(session.deck.logs.is_empty());
    assert_eq!(session.deck.positions[0].card.reps, 0);
    assert_eq!(tree, before);
}

#[test]
fn move_from_position_without_card_is_ignored() {
    let mut tree = tree_of("1. e4 e5");
    let mut session = PracticeSession::new(PracticeData::default());
    let fen = tree.fen();
    let before = tree.clone();
    let outcome = session.record_move(&mut tree, &fen, "e4", NOW);
    assert_eq!(outcome, MoveOutcome::Ignored);
    assert_eq!(session.state.phase, PracticePhase::Idle);
    assert_eq!(tree, before);
}

#[test]
fn full_mode_auto_advance_counts_answer_and_walks_remaining_positions() {
    let (deck, mut tree) = deck_and_tree();
    let mut session = PracticeSession::new(deck);
    session.start_practice(SessionMode::Full, &mut tree, NOW);
    assert_eq!(
        session.state.current_fen,
        Some(session.deck.positions[0].fen.clone())
    );
    assert_eq!(session.stats.remaining_positions, vec![0, 1]);

    let fen = session.state.current_fen.clone().unwrap();
    let answer = selected_answer(&session);
    session.record_move(&mut tree, &fen, &answer, NOW + 1_000);
    // Before the 300ms auto-advance effect, the correct answer is not counted.
    assert_eq!(session.stats.correct, 0);
    assert_eq!(
        session
            .auto_advance_correct(&mut tree, PracticeAutoDifficulty::None, NOW + 1_300)
            .unwrap(),
        AutoAdvanceOutcome::AdvancedFull
    );
    assert_eq!(session.stats.correct, 1);
    assert_eq!(session.stats.streak, 1);
    assert_eq!(session.stats.best_streak, 1);
    assert_eq!(session.stats.remaining_positions, vec![1]);
    assert_eq!(session.state.phase, PracticePhase::Waiting);
    assert_eq!(
        session.state.current_fen,
        Some(session.deck.positions[1].fen.clone())
    );
    assert_eq!(session.card_start_time, NOW + 1_300);
    // Full mode never touches FSRS cards.
    assert!(session.deck.logs.is_empty());
    assert_eq!(session.deck.positions[0].card.reps, 0);

    // Skipping drops the current remaining index and eventually idles.
    session.skip_card(&mut tree, NOW + 2_000);
    assert_eq!(session.stats.remaining_positions, Vec::<usize>::new());
    assert_eq!(session.state.phase, PracticePhase::Idle);
    assert_eq!(session.practice_path, None);
    assert!(!session.display.invisible);
    assert!(session.display.show_comments);
    assert!(session.display.eval_open);
}

#[test]
fn full_mode_auto_advance_from_last_card_goes_idle() {
    let (deck, mut tree) = deck_and_tree();
    let mut session = PracticeSession::new(deck);
    session.start_practice(SessionMode::Full, &mut tree, NOW);
    session.skip_card(&mut tree, NOW + 100); // now card 1
    let fen = session.state.current_fen.clone().unwrap();
    let answer = selected_answer(&session);
    session.record_move(&mut tree, &fen, &answer, NOW + 200);
    session
        .auto_advance_correct(&mut tree, PracticeAutoDifficulty::None, NOW + 500)
        .unwrap();
    assert_eq!(session.stats.remaining_positions, Vec::<usize>::new());
    assert_eq!(session.stats.correct, 1);
    assert_eq!(session.state.phase, PracticePhase::Idle);
    assert_eq!(session.state.current_fen, None);
    assert_eq!(session.practice_path, None);
}

#[test]
fn auto_advance_awaits_manual_rating_when_disabled_and_rates_when_enabled() {
    let (deck, mut tree) = deck_and_tree();
    let mut session = PracticeSession::new(deck);
    session.start_practice(SessionMode::Anki, &mut tree, NOW);
    let fen = session.state.current_fen.clone().unwrap();
    let answer = selected_answer(&session);
    session.record_move(&mut tree, &fen, &answer, NOW + 500);

    assert_eq!(
        session
            .auto_advance_correct(&mut tree, PracticeAutoDifficulty::None, NOW + 800)
            .unwrap(),
        AutoAdvanceOutcome::AwaitingRating
    );
    assert_eq!(session.state.phase, PracticePhase::Correct);
    assert!(session.deck.logs.is_empty());

    assert_eq!(
        session
            .auto_advance_correct(&mut tree, PracticeAutoDifficulty::Hard, NOW + 1_100)
            .unwrap(),
        AutoAdvanceOutcome::Rated(Grade::Hard)
    );
    assert_eq!(session.deck.logs.len(), 1);
    assert_eq!(session.deck.logs[0].rating, Rating::Hard);
    assert_eq!(session.stats.correct, 1);
    assert_eq!(session.stats.streak, 1);
    assert_eq!(session.state.phase, PracticePhase::Waiting);
    assert_eq!(
        session.state.current_fen.as_deref(),
        Some(session.deck.positions[1].fen.as_str())
    );

    // The effect is a no-op outside the correct phase.
    assert_eq!(
        session
            .auto_advance_correct(&mut tree, PracticeAutoDifficulty::Easy, NOW + 1_200)
            .unwrap(),
        AutoAdvanceOutcome::Ignored
    );
}

#[test]
fn skip_in_anki_reselects_the_first_due_card_without_rescheduling() {
    let (deck, mut tree) = deck_and_tree();
    let mut session = PracticeSession::new(deck);
    session.start_practice(SessionMode::Anki, &mut tree, NOW);
    let first_fen = session.deck.positions[0].fen.clone();
    session.skip_card(&mut tree, NOW + 50);
    assert_eq!(session.state.phase, PracticePhase::Waiting);
    assert_eq!(
        session.state.current_fen.as_deref(),
        Some(first_fen.as_str())
    );
    assert_eq!(session.stats.correct, 0);
    assert_eq!(session.stats.incorrect, 0);
    assert!(session.deck.logs.is_empty());
}

#[test]
fn all_practiced_anki_deck_ends_idle_and_displays() {
    let (deck, mut tree) = deck_and_tree();
    let mut session = PracticeSession::new(deck);
    session.start_practice(SessionMode::Anki, &mut tree, NOW);
    for expected_index in [0usize, 1usize] {
        let fen = session.state.current_fen.clone().unwrap();
        let answer = selected_answer(&session);
        session.record_move(&mut tree, &fen, &answer, NOW + 1_000);
        session
            .qualify_current(Grade::Good, &mut tree, NOW + 1_000)
            .unwrap();
        if expected_index == 0 {
            assert_eq!(
                session.state.current_fen.as_deref(),
                Some(session.deck.positions[1].fen.as_str())
            );
        }
    }
    assert_eq!(session.state.phase, PracticePhase::Idle);
    assert_eq!(session.practice_path, None);
    assert!(!session.display.invisible);
    assert!(session.display.show_comments);
    assert!(session.display.eval_open);
    assert_eq!(session.stats.correct, 2);
    assert_eq!(session.stats.streak, 2);
    assert_eq!(session.stats.best_streak, 2);
    assert_eq!(session.deck.logs.len(), 2);
}

#[test]
fn reset_to_idle_keeps_deck_and_wall_clock_but_clears_stats() {
    let (deck, mut tree) = deck_and_tree();
    let mut session = PracticeSession::new(deck.clone());
    session.start_practice(SessionMode::Anki, &mut tree, NOW);
    let fen = session.state.current_fen.clone().unwrap();
    let answer = selected_answer(&session);
    session.record_move(&mut tree, &fen, &answer, NOW + 100);
    session.stats.streak = 4;
    session.stats.best_streak = 7;
    let card_start = session.card_start_time;
    session.reset_to_idle();
    assert_eq!(session.state, PracticeState::idle());
    assert_eq!(session.practice_path, None);
    assert_eq!(session.stats, Default::default());
    assert_eq!(session.deck, deck);
    assert_eq!(session.card_start_time, card_start);
    assert!(!session.display.invisible);
}

#[test]
fn reset_deck_rebuilds_cards_and_clears_logs() {
    let (deck, mut tree) = deck_and_tree();
    let mut session = PracticeSession::new(deck);
    session.start_practice(SessionMode::Anki, &mut tree, NOW);
    let fen = session.state.current_fen.clone().unwrap();
    let answer = selected_answer(&session);
    session.record_move(&mut tree, &fen, &answer, NOW + 10);
    session
        .qualify_current(Grade::Good, &mut tree, NOW + 10)
        .unwrap();
    assert_eq!(session.deck.logs.len(), 1);

    session.reset_deck(&tree, Color::White, &[], NOW + 60_000);
    assert!(session.deck.logs.is_empty());
    assert!(session.deck.positions.iter().all(|p| p.card.reps == 0));
    assert_eq!(session.deck.positions.len(), 2);
    assert_eq!(session.state, PracticeState::idle());
    assert_eq!(session.practice_path, None);
    assert_eq!(session.stats, Default::default());
    assert!(session.display.show_comments);
}

#[test]
fn sync_with_tree_builds_empty_merges_and_reports_changes() {
    let tree = tree_of("1. e4 e5 2. Nf3 Nc6 3. Bb5");
    let mut session = PracticeSession::new(PracticeData::default());
    let event = session
        .sync_with_tree(&tree, Color::White, &[], NOW)
        .unwrap();
    assert_eq!(event, SyncEvent::Built { count: 2 });
    assert_eq!(session.deck.positions.len(), 2);
    // Re-syncing the same tree changes nothing.
    assert_eq!(session.sync_with_tree(&tree, Color::White, &[], NOW), None);

    // Preserve schedule data through an added variation card.
    session.deck.positions[0].card.reps = 4;
    session.deck.logs.push(ec_practice::PracticeLog {
        rating: Rating::Good,
        state: State::Review,
        due: NOW,
        stability: 1.0,
        difficulty: 5.0,
        elapsed_days: 1,
        last_elapsed_days: 1,
        scheduled_days: 1,
        review: NOW,
        fen: session.deck.positions[0].fen.clone(),
    });
    let extended = tree_of("1. e4 e5 2. Nf3 Nc6 3. Bb5 a6 (3... Nf6 4. O-O)");
    let event = session
        .sync_with_tree(&extended, Color::White, &[], NOW + 1000)
        .unwrap();
    match event {
        SyncEvent::Synced { added, removed } => {
            assert_eq!(added, 1);
            assert_eq!(removed, 0);
        }
        other => panic!("expected Synced, got {other:?}"),
    }
    assert_eq!(session.deck.positions[0].card.reps, 4);
    assert_eq!(session.deck.logs.len(), 1);

    // Removing positions updates the deck and reports the removal count.
    let shrunk = tree_of("1. e4 e5 2. Nf3");
    let event = session
        .sync_with_tree(&shrunk, Color::White, &[], NOW + 2000)
        .unwrap();
    match event {
        SyncEvent::Synced { added, removed } => {
            assert_eq!(added, 0);
            assert!(removed > 0);
        }
        other => panic!("expected Synced, got {other:?}"),
    }
}

#[test]
fn off_position_tracks_current_fen_drift() {
    let waiting = PracticeState {
        phase: PracticePhase::Waiting,
        current_fen: Some("F1".to_string()),
        ..PracticeState::idle()
    };
    assert!(!waiting.is_off_position("F1"));
    assert!(waiting.is_off_position("F2"));
    assert!(!PracticeState::idle().is_off_position("F2"));
}

#[test]
fn next_position_follows_mainline_and_reports_capture_check_sound() {
    let tree = tree_of("[FEN \"4r1k1/8/8/8/8/8/8/4R1K1 w - - 0 1\"]\n\n1. Rxe8+");
    let result = next_position(&tree, &[], None);
    assert_eq!(result.position, vec![0]);
    assert_eq!(
        result.sound,
        Some(ec_practice::SoundCue {
            capture: true,
            check: true
        })
    );
}

#[test]
fn next_position_follows_drill_branch_and_stops_at_boundary() {
    let tree = tree_of("1. e4 (1. d4)");
    let result = next_position(&tree, &[], Some(&[1]));
    assert_eq!(result.position, vec![1]);
    assert_eq!(
        result.sound,
        Some(ec_practice::SoundCue {
            capture: false,
            check: false
        })
    );
    let stopped = next_position(&tree, &[1], Some(&[1]));
    assert_eq!(stopped.position, vec![1]);
    assert_eq!(stopped.sound, None);
}

#[test]
fn next_position_does_not_advance_when_child_is_absent_or_stale() {
    let tree = tree_of("1. e4 (1. d4)");
    let missing_branch = next_position(&tree, &[], Some(&[5]));
    assert_eq!(missing_branch.position, Vec::<usize>::new());
    assert_eq!(missing_branch.sound, None);

    let single = tree_of("1. e4");
    let stale = next_position(&single, &[4], None);
    assert_eq!(stale.position, vec![4, 0]);
    assert_eq!(
        stale.sound,
        Some(ec_practice::SoundCue {
            capture: false,
            check: false
        })
    );
}

#[test]
fn practice_locks_positions_without_cards() {
    let (deck, _tree) = deck_and_tree();
    let root_fen = deck.positions[0].fen.clone();
    assert!(is_practice_locked(true, &deck.positions, "other-fen"));
    assert!(!is_practice_locked(true, &deck.positions, &root_fen));
    assert!(!is_practice_locked(false, &deck.positions, "other-fen"));
}

#[test]
fn waiting_for_answer_hides_node_shapes_and_practice_hides_variation_arrows() {
    let node_shapes_list = vec![BoardShape {
        orig: "e2".into(),
        dest: Some("e4".into()),
        brush: "green".into(),
    }];
    // While awaiting the answer the node's own hint shapes are hidden.
    assert!(node_shapes(true, &node_shapes_list, Vec::new()).is_empty());
    assert_eq!(
        node_shapes(false, &node_shapes_list, Vec::new()),
        node_shapes_list
    );
    assert!(awaiting_move(true, PracticePhase::Waiting));
    assert!(!awaiting_move(true, PracticePhase::Correct));

    let children = vec![
        Some(("e2".to_string(), "e4".to_string())),
        Some(("d2".to_string(), "d4".to_string())),
    ];
    let arrows = variation_arrows_shapes(&children, true, false, &[]);
    assert_eq!(arrows.len(), 2);
    assert!(arrows.iter().all(|shape| shape.brush == "variation"));
    // Practice hides variation arrows so they do not give the answer away.
    assert!(variation_arrows_shapes(&children, true, true, &[]).is_empty());
    assert!(variation_arrows_shapes(&children, false, false, &[]).is_empty());

    // Session wrapper uses the waiting phase.
    let (deck, mut tree) = deck_and_tree();
    let mut session = PracticeSession::new(deck);
    session.start_practice(SessionMode::Anki, &mut tree, NOW);
    assert!(session_node_shapes(true, &session, &node_shapes_list, Vec::new()).is_empty());
}

#[test]
fn variation_arrows_skip_duplicate_from_to_pairs() {
    let children = vec![
        Some(("e2".to_string(), "e4".to_string())),
        Some(("e2".to_string(), "e4".to_string())),
    ];
    let shapes = variation_arrows_shapes(&children, true, false, &[]);
    assert_eq!(shapes.len(), 1);
    let existing = vec![BoardShape {
        orig: "e2".into(),
        dest: Some("e4".into()),
        brush: "green".into(),
    }];
    let shapes = variation_arrows_shapes(&children, true, false, &existing);
    assert_eq!(shapes, existing);
}
