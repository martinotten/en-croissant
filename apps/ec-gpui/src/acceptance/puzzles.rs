use super::*;
use duckdb::{Connection, params};
use ec_practice::{Position, PracticeData, PracticePhase, PracticeSession};
use ec_puzzles::{Card, Grade, PuzzleOutcome, PuzzleSession, State};
use gpui::TestAppContext;

const START_FEN: &str = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1";

fn create_puzzle_db(path: &Path) {
    let connection = Connection::open(path).expect("create puzzle db");
    connection
        .execute_batch(
            "CREATE TABLE puzzles (
                id INTEGER PRIMARY KEY,
                fen VARCHAR NOT NULL,
                moves VARCHAR NOT NULL,
                rating INTEGER NOT NULL,
                rating_deviation INTEGER NOT NULL,
                popularity INTEGER NOT NULL,
                nb_plays INTEGER NOT NULL
            );
            CREATE TABLE themes (
                id INTEGER PRIMARY KEY,
                name VARCHAR NOT NULL UNIQUE
            );
            CREATE TABLE puzzle_themes (
                puzzle_id INTEGER NOT NULL,
                theme_id INTEGER NOT NULL,
                PRIMARY KEY (puzzle_id, theme_id)
            );
            BEGIN TRANSACTION;",
        )
        .expect("create schema");
    for (index, name) in ["opening", "endgame", "mate"].iter().enumerate() {
        connection
            .execute(
                "INSERT INTO themes (id, name) VALUES (?, ?)",
                params![(index + 1) as i32, *name],
            )
            .unwrap();
    }
    for (id, moves, rating, theme_id) in [
        (1, "e2e4 e7e5", 1200, 1),
        (2, "d2d4 d7d5", 1600, 2),
        (3, "f2f3 e7e5 g2g4 d8h4", 1800, 3),
    ] {
        connection
            .execute(
                "INSERT INTO puzzles (id, fen, moves, rating, rating_deviation, popularity, nb_plays)
                 VALUES (?, ?, ?, ?, ?, ?, ?)",
                params![id, START_FEN, moves, rating, 60, 90, 100],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO puzzle_themes (puzzle_id, theme_id) VALUES (?, ?)",
                params![id, theme_id],
            )
            .unwrap();
    }
    connection.execute_batch("COMMIT;").unwrap();
}

fn session_file(profile: &Path) -> ec_puzzles::PuzzleSession {
    PuzzleSession::load(profile.join("puzzle-session.json")).expect("puzzle session")
}

#[gpui::test]
fn puzzle_database_filter_themes_solve_and_resume(cx: &mut TestAppContext) {
    cx.update(bind_keys);
    let db_dir = tempfile::tempdir().unwrap();
    let db_path = db_dir.path().join("puzzles.duckdb");
    create_puzzle_db(&db_path);
    let profile = tempfile::tempdir().unwrap();
    let profile_dir = profile.path().to_path_buf();
    let (workspace, cx) = cx.add_window_view(move |window, cx| {
        let mut view = Workspace::new_with_profile_dir(cx, profile_dir.clone());
        view.load_puzzle_state_from_dir(profile_dir.clone(), cx);
        view.focus.focus(window, cx);
        view
    });
    workspace.update(cx, |view, cx| {
        view.navigate_sidebar(crate::Page::Puzzles, cx);
        view.puzzle_add_database(db_path.clone(), cx);
    });
    wait_for_bounds(cx, "puzzles-page");
    wait_for_bounds(cx, "puzzles-settings-toggle");
    // Open settings and wait for the theme list loaded from DuckDB.
    click(cx, "puzzles-settings-toggle");
    wait_for_bounds(cx, "puzzles-theme-0");

    // Filter to the 1600-rated endgame puzzle via the UI fields and theme chip.
    click(cx, "puzzles-min");
    cx.simulate_keystrokes(shortcut!("a"));
    cx.simulate_input("1550");
    click(cx, "puzzles-max");
    cx.simulate_keystrokes(shortcut!("a"));
    cx.simulate_input("1650");
    click(cx, "puzzles-theme-0");
    scroll_into_view(cx, "puzzles-top-scroll", "puzzles-next");
    click(cx, "puzzles-next");
    wait_until(cx, &workspace, |_, _| {
        std::fs::read(profile.path().join("puzzle-session.json")).is_ok()
            && session_file(profile.path()).current().map(|p| p.id) == Some(2)
    });
    let session = session_file(profile.path());
    assert_eq!(session.filter.theme.as_deref(), Some("endgame"));
    assert_eq!(session.filter.min_rating, 1550);
    assert_eq!(session.filter.max_rating, 1650);

    // Solve by clicking the board: opponent auto-played d4, answer is d5.
    click(cx, "d7");
    click(cx, "d5");
    wait_until(cx, &workspace, |_, _| {
        session_file(profile.path()).outcome_for(2) == Some(PuzzleOutcome::Correct)
    });
    wait_for_bounds(cx, "puzzles-history-0");

    // Resume in a fresh window with the same profile: same puzzle, theme and
    // solved state are restored.
    let profile_dir = profile.path().to_path_buf();
    let (reopened, cx) = cx.add_window_view(move |window, cx| {
        let mut view = Workspace::new_with_profile_dir(cx, profile_dir.clone());
        view.load_puzzle_state_from_dir(profile_dir.clone(), cx);
        view.focus.focus(window, cx);
        view
    });
    reopened.update(cx, |view, cx| {
        view.navigate_sidebar(crate::Page::Puzzles, cx);
    });
    wait_for_bounds(cx, "puzzles-page");
    wait_for_bounds(cx, "puzzles-history-0");
    reopened.read_with(cx, |view, _| {
        assert_eq!(
            view.puzzles.settings_ref().theme.as_deref(),
            Some("endgame")
        );
    });
    let resumed = session_file(profile.path());
    assert_eq!(resumed.current().map(|p| p.id), Some(2));
    assert_eq!(resumed.outcome_for(2), Some(PuzzleOutcome::Correct));
    assert_eq!(resumed.filter.theme.as_deref(), Some("endgame"));
}

fn approx_eq(actual: f64, expected: f64, context: &str) {
    let difference = (actual - expected).abs();
    let scale = expected.abs().max(1.0);
    assert!(
        difference <= 1e-9 * scale,
        "{context}: expected {expected:?}, got {actual:?} (difference {difference:?})"
    );
}

#[test]
fn practice_review_schedule_matches_ts_fsrs_fixture() {
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../crates/ec-puzzles/fixtures/fsrs.json"
    ))
    .unwrap();
    let case = &fixture["cases"][0];
    let initial = &case["initial"];
    let card = Card {
        due: initial["due"].as_i64().unwrap(),
        stability: initial["stability"].as_f64().unwrap(),
        difficulty: initial["difficulty"].as_f64().unwrap(),
        elapsed_days: initial["elapsed_days"].as_i64().unwrap(),
        scheduled_days: initial["scheduled_days"].as_i64().unwrap(),
        reps: initial["reps"].as_u64().unwrap() as u32,
        lapses: initial["lapses"].as_u64().unwrap() as u32,
        state: State::from_u8(initial["state"].as_u64().unwrap() as u8).unwrap(),
        last_review: initial["last_review"].as_i64(),
    };
    let deck = PracticeData {
        positions: vec![Position {
            fen: START_FEN.into(),
            answer: "e4".into(),
            card,
        }],
        logs: Vec::new(),
    };
    let mut session = PracticeSession::new(deck);
    let mut tree = ec_domain::Tree::default();

    for (index, step) in case["steps"].as_array().unwrap().iter().enumerate() {
        let at = step["at"].as_i64().unwrap();
        let grade = Grade::parse(step["grade"].as_str().unwrap()).unwrap();
        session.state.phase = PracticePhase::Correct;
        session.state.position_index = Some(0);
        assert!(session.qualify_current(grade, &mut tree, at).unwrap());

        let card = &session.deck.positions[0].card;
        let expected = &step["result"];
        let context = format!("step {index} card");
        assert_eq!(card.due, expected["due"].as_i64().unwrap(), "{context} due");
        assert_eq!(
            card.elapsed_days,
            expected["elapsed_days"].as_i64().unwrap(),
            "{context} elapsed_days"
        );
        assert_eq!(
            card.scheduled_days,
            expected["scheduled_days"].as_i64().unwrap(),
            "{context} scheduled_days"
        );
        assert_eq!(
            card.reps,
            expected["reps"].as_u64().unwrap() as u32,
            "{context} reps"
        );
        assert_eq!(
            card.lapses,
            expected["lapses"].as_u64().unwrap() as u32,
            "{context} lapses"
        );
        assert_eq!(
            card.state as u8,
            expected["state"].as_u64().unwrap() as u8,
            "{context} state"
        );
        assert_eq!(
            card.last_review,
            expected["last_review"].as_i64(),
            "{context} last_review"
        );
        approx_eq(
            card.stability,
            expected["stability"].as_f64().unwrap(),
            &format!("{context} stability"),
        );
        approx_eq(
            card.difficulty,
            expected["difficulty"].as_f64().unwrap(),
            &format!("{context} difficulty"),
        );

        let log = session.deck.logs.last().expect("review log");
        let expected_log = &step["log"];
        assert_eq!(
            log.due,
            expected_log["due"].as_i64().unwrap(),
            "step {index} log due"
        );
        assert_eq!(
            log.review,
            expected_log["review"].as_i64().unwrap(),
            "step {index} log review"
        );
        assert_eq!(
            log.rating as u8,
            expected_log["rating"].as_u64().unwrap() as u8,
            "step {index} log rating"
        );
        assert_eq!(
            log.state as u8,
            expected_log["state"].as_u64().unwrap() as u8,
            "step {index} log state"
        );
        approx_eq(
            log.stability,
            expected_log["stability"].as_f64().unwrap(),
            &format!("step {index} log stability"),
        );
        approx_eq(
            log.difficulty,
            expected_log["difficulty"].as_f64().unwrap(),
            &format!("step {index} log difficulty"),
        );
    }
}
