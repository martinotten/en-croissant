use std::collections::HashMap;

use ec_domain::Tree;
use ec_practice::{
    build_from_tree, format_review_interval, get_next_review_times, get_stats, next_position,
    sync_deck, Color, DeckStats, NextPositionResult, NextReviewTimes, PracticeData, PracticePhase,
    PracticeSession, PracticeSessionStats, PracticeState, SessionMode,
};
use ec_puzzles::Grade;
use serde::Deserialize;
use serde_json::Value;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Fixture {
    pgn: String,
    base: i64,
    build_cases: Vec<BuildCase>,
    sync_case: SyncCase,
    stats_case: StatsCase,
    review_times_case: ReviewTimesCase,
    interval_cases: Vec<IntervalCase>,
    anki_session: SessionFixture,
    full_session: SessionFixture,
    next_position_cases: Vec<NextPositionCase>,
}

#[derive(Debug, Deserialize)]
struct BuildCase {
    name: String,
    color: Color,
    start: Vec<usize>,
    positions: Value,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SyncCase {
    color: Color,
    start: Vec<usize>,
    at: i64,
    existing: Value,
    added: usize,
    removed: usize,
    positions: Value,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StatsCase {
    at: i64,
    positions: Value,
    expected: Value,
}

#[derive(Debug, Deserialize)]
struct ReviewTimesCase {
    at: i64,
    card: Value,
    expected: Value,
}

#[derive(Debug, Deserialize)]
struct IntervalCase {
    at: i64,
    due: i64,
    expected: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SessionFixture {
    initial_deck: Value,
    steps: Vec<SessionStep>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SessionStep {
    at: i64,
    action: String,
    #[serde(default)]
    grade: Option<u8>,
    #[serde(default)]
    auto_difficulty: Option<String>,
    #[serde(default)]
    played_move: Option<String>,
    expected: ExpectedStep,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExpectedStep {
    selected: Option<SelectedCard>,
    state: Value,
    stats: Value,
    practice_path: Option<Vec<usize>>,
    deck: Value,
}

#[derive(Debug, Deserialize)]
struct SelectedCard {
    fen: String,
    #[allow(dead_code)]
    answer: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NextPositionCase {
    name: String,
    position: Vec<usize>,
    practice_path: Option<Vec<usize>>,
    expected: Value,
}

fn replay_session(fixture: &Fixture, session_fixture: &SessionFixture, default_mode: SessionMode) {
    let initial_deck: PracticeData =
        serde_json::from_value(session_fixture.initial_deck.clone()).expect("initial deck JSON");
    let mut tree = Tree::parse(&fixture.pgn).expect("fixture PGN parses in ec-domain");
    let mut session = PracticeSession::new(initial_deck);
    let mut action_counts: HashMap<String, usize> = HashMap::new();

    for (step_index, step) in session_fixture.steps.iter().enumerate() {
        let context = format!("step {step_index} action {} at {}", step.action, step.at);
        match step.action.as_str() {
            "start" => {
                session.start_practice(default_mode, &mut tree, step.at);
            }
            "answer_correct" => {
                let fen = session
                    .state
                    .current_fen
                    .clone()
                    .unwrap_or_else(|| panic!("{context}: no selected card"));
                let answer = session
                    .deck
                    .positions
                    .iter()
                    .find(|position| position.fen == fen)
                    .map(|position| position.answer.clone())
                    .unwrap_or_else(|| panic!("{context}: card missing from deck"));
                let outcome = session.record_move(&mut tree, &fen, &answer, step.at);
                match outcome {
                    ec_practice::MoveOutcome::Correct { .. } => {}
                    other => panic!("{context}: expected Correct, got {other:?}"),
                }
            }
            "rate" => {
                let grade = Grade::from_u8(step.grade.expect("rate step grade")).unwrap();
                let acted = session
                    .qualify_current(grade, &mut tree, step.at)
                    .expect("qualify_current succeeds");
                assert!(acted, "{context}: rating guard rejected");
            }
            "auto_advance" => {
                let auto_difficulty = ec_practice::PracticeAutoDifficulty::from_storage_value(
                    step.auto_difficulty.as_deref().unwrap_or("none"),
                )
                .unwrap();
                let outcome = session
                    .auto_advance_correct(&mut tree, auto_difficulty, step.at)
                    .expect("auto_advance_correct succeeds");
                match outcome {
                    ec_practice::AutoAdvanceOutcome::AwaitingRating => {
                        assert_eq!(
                            auto_difficulty,
                            ec_practice::PracticeAutoDifficulty::None,
                            "{context}"
                        );
                    }
                    ec_practice::AutoAdvanceOutcome::AdvancedFull => {
                        assert_eq!(default_mode, SessionMode::Full, "{context}");
                    }
                    ec_practice::AutoAdvanceOutcome::Rated(grade) => {
                        assert_eq!(Some(grade), auto_difficulty.grade(), "{context}");
                    }
                    ec_practice::AutoAdvanceOutcome::Ignored => {
                        panic!("{context}: auto advance ignored unexpectedly")
                    }
                }
            }
            "answer_incorrect" => {
                let fen = session
                    .state
                    .current_fen
                    .clone()
                    .unwrap_or_else(|| panic!("{context}: no selected card"));
                let played = step.played_move.clone().unwrap_or_else(|| "wrong".into());
                let outcome = session.record_move(&mut tree, &fen, &played, step.at);
                match outcome {
                    ec_practice::MoveOutcome::Incorrect { .. } => {}
                    other => panic!("{context}: expected Incorrect, got {other:?}"),
                }
            }
            "skip" => {
                session.skip_card(&mut tree, step.at);
            }
            "reset_to_idle" => {
                session.reset_to_idle();
            }
            other => panic!("{context}: unknown action {other}"),
        }
        action_counts.insert(
            step.action.clone(),
            action_counts.get(&step.action).copied().unwrap_or(0) + 1,
        );

        let expected_state: PracticeState =
            serde_json::from_value(step.expected.state.clone()).expect("expected state JSON");
        assert_eq!(session.state, expected_state, "{context}: state");

        let expected_stats: PracticeSessionStats =
            serde_json::from_value(step.expected.stats.clone()).expect("expected stats JSON");
        assert_eq!(session.stats, expected_stats, "{context}: stats");

        assert_eq!(
            session.practice_path, step.expected.practice_path,
            "{context}: practicePath"
        );

        let expected_deck: PracticeData =
            serde_json::from_value(step.expected.deck.clone()).expect("expected deck JSON");
        assert_eq!(session.deck, expected_deck, "{context}: deck");

        match &step.expected.selected {
            Some(selected) => {
                assert_eq!(
                    session.state.current_fen.as_deref(),
                    Some(selected.fen.as_str()),
                    "{context}: selected fen"
                );
            }
            None => {
                assert_eq!(
                    session.state.phase,
                    PracticePhase::Idle,
                    "{context}: expected idle without selected card"
                );
                assert!(
                    session.state.current_fen.is_none(),
                    "{context}: selected fen"
                );
            }
        }
    }
    assert!(
        action_counts.get("start").copied().unwrap_or(0) >= 1,
        "session fixture exercised at least one start"
    );
}

#[test]
fn matches_committed_typescript_practice_fixture() {
    let fixture: Fixture =
        serde_json::from_str(include_str!("../fixtures/practice.json")).expect("fixture JSON");
    let tree = Tree::parse(&fixture.pgn).expect("fixture PGN parses in ec-domain");

    // buildFromTree cases
    for case in &fixture.build_cases {
        let actual = build_from_tree(&tree, case.color, &case.start, fixture.base);
        let expected: Vec<ec_practice::Position> =
            serde_json::from_value(case.positions.clone()).expect("expected positions JSON");
        assert_eq!(actual, expected, "build case {}", case.name);
    }

    // syncDeck case
    let existing: PracticeData =
        serde_json::from_value(fixture.sync_case.existing.clone()).expect("existing deck JSON");
    let result = sync_deck(
        &existing.positions,
        &tree,
        fixture.sync_case.color,
        &fixture.sync_case.start,
        fixture.sync_case.at,
    );
    assert_eq!(result.added, fixture.sync_case.added, "sync added");
    assert_eq!(result.removed, fixture.sync_case.removed, "sync removed");
    let expected_positions: Vec<ec_practice::Position> =
        serde_json::from_value(fixture.sync_case.positions.clone()).expect("sync positions JSON");
    assert_eq!(result.positions, expected_positions, "sync positions");

    // getStats case
    let stats_positions: Vec<ec_practice::Position> =
        serde_json::from_value(fixture.stats_case.positions.clone()).expect("stats positions");
    let actual_stats = get_stats(&stats_positions, fixture.stats_case.at);
    let expected_stats: DeckStats =
        serde_json::from_value(fixture.stats_case.expected.clone()).expect("stats JSON");
    assert_eq!(actual_stats, expected_stats);

    // getNextReviewTimes case
    let wrapper = serde_json::json!({
        "fen": "x",
        "answer": "x",
        "card": fixture.review_times_case.card,
    });
    let position: ec_practice::Position =
        serde_json::from_value(wrapper).expect("review-times card wrapper");
    let actual_times = get_next_review_times(&position.card, fixture.review_times_case.at);
    let expected_times: NextReviewTimes =
        serde_json::from_value(fixture.review_times_case.expected.clone()).expect("times JSON");
    assert_eq!(actual_times, expected_times);

    // formatReviewInterval cases
    for case in &fixture.interval_cases {
        assert_eq!(
            format_review_interval(case.due, case.at),
            case.expected,
            "interval {case:?}"
        );
    }

    // Session replays (fixed timestamps, answers and grades)
    replay_session(&fixture, &fixture.anki_session, SessionMode::Anki);
    replay_session(&fixture, &fixture.full_session, SessionMode::Full);

    // nextPosition cases
    for case in &fixture.next_position_cases {
        let actual = next_position(&tree, &case.position, case.practice_path.as_deref());
        let expected: NextPositionResult =
            serde_json::from_value(case.expected.clone()).expect("nextPosition JSON");
        assert_eq!(actual, expected, "nextPosition case {}", case.name);
    }
}
