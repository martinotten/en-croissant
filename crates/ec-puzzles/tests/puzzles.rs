use std::collections::HashSet;
use std::path::Path;

use duckdb::{params, Connection};
use ec_puzzles::{
    database_info, PuzzleDatabase, PuzzleError, PuzzleFilter, PuzzleOutcome, PuzzleService,
    PuzzleSession, PUZZLE_BATCH_SIZE,
};

const THEME_NAMES: [&str; 4] = ["tactics", "opening", "mate", "endgame"];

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

    for (index, name) in THEME_NAMES.iter().enumerate() {
        connection
            .execute(
                "INSERT INTO themes (id, name) VALUES (?, ?)",
                params![(index + 1) as i32, name],
            )
            .expect("insert theme");
    }

    for i in 0..30 {
        let id = i + 1;
        let rating = 1000 + i * 50;
        connection
            .execute(
                "INSERT INTO puzzles (id, fen, moves, rating, rating_deviation, popularity, nb_plays)
                 VALUES (?, ?, ?, ?, ?, ?, ?)",
                params![
                    id,
                    format!("fen-{id}"),
                    format!("moves-{id}"),
                    rating,
                    50 + i,
                    i * 2,
                    100 + i
                ],
            )
            .expect("insert puzzle");

        if i % 2 == 0 {
            insert_theme(&connection, id, 1); // tactics
        }
        if i % 3 == 0 {
            insert_theme(&connection, id, 2); // opening
        }
        if i % 4 == 0 {
            insert_theme(&connection, id, 3); // mate
        }
        if i % 5 == 0 {
            insert_theme(&connection, id, 4); // endgame
        }
    }
    connection.execute_batch("COMMIT;").expect("commit schema");
}

fn insert_theme(connection: &Connection, puzzle_id: i32, theme_id: i32) {
    connection
        .execute(
            "INSERT INTO puzzle_themes (puzzle_id, theme_id) VALUES (?, ?)",
            params![puzzle_id, theme_id],
        )
        .expect("insert puzzle theme");
}

#[test]
fn database_info_reports_metadata_and_missing_files() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("puzzles.db");
    create_puzzle_db(&path);

    let info = database_info(&path)
        .expect("info")
        .expect("database exists");
    assert_eq!(info.title, "puzzles.db");
    assert_eq!(info.description, "");
    assert_eq!(info.puzzle_count, 30);
    assert_eq!(info.storage_size, std::fs::metadata(&path).unwrap().len());
    assert_eq!(info.path, path.to_string_lossy());

    let missing = dir.path().join("missing.db");
    assert_eq!(database_info(&missing).unwrap(), None);
}

#[test]
fn rejects_legacy_sqlite_file_without_deleting_it() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("legacy.db3");
    let contents = b"SQLite format 3\0legacy puzzle data";
    std::fs::write(&path, contents).unwrap();

    assert_eq!(database_info(&path).unwrap(), None);
    assert_eq!(std::fs::read(&path).unwrap(), contents);
    assert!(matches!(
        PuzzleDatabase::open(&path),
        Err(PuzzleError::LegacyDatabase)
    ));
    assert_eq!(std::fs::read(&path).unwrap(), contents);
}

#[test]
fn rejects_non_duckdb_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("invalid.duckdb");
    std::fs::write(&path, b"not a duckdb database file, definitely not").unwrap();

    assert!(matches!(database_info(&path), Err(PuzzleError::DuckDb(_))));
    assert!(matches!(
        PuzzleDatabase::open(&path),
        Err(PuzzleError::DuckDb(_))
    ));
    // Opening read-only must not replace the invalid file.
    assert_eq!(
        std::fs::read(&path).unwrap(),
        b"not a duckdb database file, definitely not"
    );
}

#[test]
fn reads_sorted_themes_and_puzzle_themes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("puzzles.db");
    create_puzzle_db(&path);

    let db = PuzzleDatabase::open(&path).unwrap();
    assert_eq!(
        db.themes().unwrap(),
        vec!["endgame", "mate", "opening", "tactics"]
    );

    // Puzzle 1 (i = 0) has every theme; puzzle 2 (i = 1) has none.
    assert_eq!(
        db.themes_for_puzzle(1).unwrap(),
        vec!["endgame", "mate", "opening", "tactics"]
    );
    assert!(db.themes_for_puzzle(2).unwrap().is_empty());
    // Puzzle 7 (i = 6) has tactics and opening.
    assert_eq!(db.themes_for_puzzle(7).unwrap(), vec!["opening", "tactics"]);
}

#[test]
fn database_without_themes_table_still_serves_puzzle_queries() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("minimal.db");
    {
        let connection = Connection::open(&path).unwrap();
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
                INSERT INTO puzzles VALUES (1, 'fen', 'moves', 1500, 50, 10, 20);",
            )
            .unwrap();
    }

    let db = PuzzleDatabase::open(&path).unwrap();
    assert!(db.themes().is_err());
    let puzzles = db
        .fetch_puzzles(&PuzzleFilter::new(1000, 2000), 10)
        .unwrap();
    assert_eq!(puzzles.len(), 1);
    assert_eq!(puzzles[0].id, 1);
    assert_eq!(puzzles[0].rating, 1500);
}

#[test]
fn filters_by_rating_range_theme_and_limit() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("puzzles.db");
    create_puzzle_db(&path);
    let db = PuzzleDatabase::open(&path).unwrap();

    let mut range = db
        .fetch_puzzles(&PuzzleFilter::new(1200, 1400), 100)
        .unwrap();
    range.sort_by_key(|p| p.id);
    let ids: Vec<i32> = range.iter().map(|p| p.id).collect();
    assert_eq!(ids, vec![5, 6, 7, 8, 9]);
    assert!(range.iter().all(|p| (1200..=1400).contains(&p.rating)));

    let themed = db
        .fetch_puzzles(&PuzzleFilter::new(1200, 1400).with_theme("endgame"), 100)
        .unwrap();
    assert_eq!(themed.len(), 1);
    assert_eq!(themed[0].id, 6);
    assert_eq!(themed[0].fen, "fen-6");
    assert_eq!(themed[0].moves, "moves-6");
    assert_eq!(themed[0].rating_deviation, 55);
    assert_eq!(themed[0].popularity, 10);
    assert_eq!(themed[0].nb_plays, 105);

    assert!(db
        .fetch_puzzles(&PuzzleFilter::new(1200, 1400).with_theme("missing"), 100)
        .unwrap()
        .is_empty());
    assert!(db
        .fetch_puzzles(&PuzzleFilter::new(2000, 1000), 100)
        .unwrap()
        .is_empty());

    let limited = db.fetch_puzzles(&PuzzleFilter::new(1000, 2500), 3).unwrap();
    assert_eq!(limited.len(), 3);
    let unique: HashSet<i32> = limited.iter().map(|p| p.id).collect();
    assert_eq!(unique.len(), 3);
}

#[test]
fn service_returns_batches_and_handles_filters_and_deletion() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("puzzles.db");
    create_puzzle_db(&path);
    let service = PuzzleService::new();

    let filter = PuzzleFilter::new(1000, 2450);
    let mut seen = HashSet::new();
    for _ in 0..PUZZLE_BATCH_SIZE {
        let puzzle = service.next_puzzle(&path, &filter).unwrap();
        assert!((1000..=2450).contains(&puzzle.rating));
        assert!(
            seen.insert(puzzle.id),
            "cached batch must not repeat puzzles"
        );
    }
    assert_eq!(seen.len(), PUZZLE_BATCH_SIZE);

    let endgame = PuzzleFilter::new(1200, 1400).with_theme("endgame");
    let puzzle = service.next_puzzle(&path, &endgame).unwrap();
    assert_eq!(puzzle.id, 6);

    let impossible = PuzzleFilter::new(5000, 6000);
    assert!(matches!(
        service.next_puzzle(&path, &impossible),
        Err(PuzzleError::NoPuzzles)
    ));

    let batch = service
        .fetch_batch(&path, &PuzzleFilter::new(1000, 2500), 5)
        .unwrap();
    assert_eq!(batch.len(), 5);

    service.delete_database(&path).unwrap();
    assert!(!path.exists());
    // Deleting a missing file is still Ok.
    service.delete_database(&path).unwrap();
    assert!(matches!(
        service.next_puzzle(&path, &filter),
        Err(PuzzleError::Io(_))
    ));
}

#[test]
fn session_solves_saves_resumes_and_advances() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("puzzles.db");
    let session_path = dir.path().join("state").join("session.json");
    create_puzzle_db(&db_path);

    let service = PuzzleService::new();
    let filter = PuzzleFilter::new(1000, 2450);
    let mut session = PuzzleSession::new(&db_path, filter.clone());
    assert!(matches!(
        session.record_result(PuzzleOutcome::Correct, None),
        Err(PuzzleError::NoCurrentPuzzle)
    ));

    let first_id = {
        let first_rating = session.advance(&service).unwrap().rating;
        assert!((1000..=2450).contains(&first_rating));
        assert_eq!(session.current, 0);
        session.current().unwrap().id
    };
    assert_eq!(session.puzzles.len(), PUZZLE_BATCH_SIZE);
    assert_eq!(session.outcome_for(first_id), None);

    session
        .record_result(PuzzleOutcome::Correct, Some(1234))
        .unwrap();
    assert_eq!(session.outcome_for(first_id), Some(PuzzleOutcome::Correct));
    session.save(&session_path).unwrap();

    // Reopen: the solved puzzle and its record are still there.
    let mut resumed = PuzzleSession::open_or_new(&session_path, &db_path, filter.clone()).unwrap();
    assert_eq!(resumed, session);
    assert_eq!(resumed.current().unwrap().id, first_id);
    assert_eq!(resumed.outcome_for(first_id), Some(PuzzleOutcome::Correct));

    // Continue where the previous session left off.
    let second_id = resumed.advance(&service).unwrap().id;
    assert_ne!(second_id, first_id);
    assert_eq!(resumed.current, 1);
    resumed
        .record_result(PuzzleOutcome::Incorrect, Some(250))
        .unwrap();
    resumed.save(&session_path).unwrap();

    let mut resumed_again =
        PuzzleSession::open_or_new(&session_path, &db_path, filter.clone()).unwrap();
    assert_eq!(resumed_again.current, 1);
    assert_eq!(resumed_again.current().unwrap().id, second_id);
    assert_eq!(
        resumed_again.outcome_for(first_id),
        Some(PuzzleOutcome::Correct)
    );
    assert_eq!(
        resumed_again.outcome_for(second_id),
        Some(PuzzleOutcome::Incorrect)
    );

    // Advancing at the end of the persisted queue fetches another batch.
    for _ in 2..PUZZLE_BATCH_SIZE {
        resumed_again.advance(&service).unwrap();
    }
    assert_eq!(resumed_again.current, PUZZLE_BATCH_SIZE - 1);
    resumed_again.advance(&service).unwrap();
    assert_eq!(resumed_again.current, PUZZLE_BATCH_SIZE);
    assert_eq!(resumed_again.puzzles.len(), PUZZLE_BATCH_SIZE * 2);
}

#[test]
fn session_respects_theme_filter_and_validates_records() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("puzzles.db");
    create_puzzle_db(&db_path);
    let service = PuzzleService::new();
    let filter = PuzzleFilter::new(1000, 2500).with_theme("endgame");
    let mut session = PuzzleSession::new(&db_path, filter);

    let puzzle = session.advance(&service).unwrap().clone();
    assert!(matches!(
        session.record_result_for(9999, PuzzleOutcome::Correct, None),
        Err(PuzzleError::UnknownPuzzle(9999))
    ));
    session
        .record_result_for(puzzle.id, PuzzleOutcome::Correct, Some(42))
        .unwrap();
    assert_eq!(session.outcome_for(puzzle.id), Some(PuzzleOutcome::Correct));

    let db = PuzzleDatabase::open(&db_path).unwrap();
    assert!(db
        .themes_for_puzzle(puzzle.id)
        .unwrap()
        .iter()
        .any(|theme| theme == "endgame"));

    let mut exhausted = PuzzleSession::new(&db_path, PuzzleFilter::new(9000, 9500));
    assert!(matches!(
        exhausted.advance(&service),
        Err(PuzzleError::NoPuzzles)
    ));
}

#[test]
fn session_rejects_corrupt_state_index() {
    let dir = tempfile::tempdir().unwrap();
    let session_path = dir.path().join("session.json");
    std::fs::write(
        &session_path,
        r#"{
          "database_path": "/tmp/none.db",
          "filter": {"min_rating": 1000, "max_rating": 1200, "theme": null},
          "puzzles": [],
          "current": 3,
          "records": []
        }"#,
    )
    .unwrap();
    assert!(matches!(
        PuzzleSession::load(&session_path),
        Err(PuzzleError::Session(_))
    ));
}
