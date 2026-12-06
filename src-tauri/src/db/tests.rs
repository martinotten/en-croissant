//! Cross-module round-trip tests: import → store → edit → export paths that
//! span several `db` modules and must agree with each other.

use aix_chess_compression::CompressionLevel as AixCompressionLevel;
use duckdb::{Connection, DuckdbConnectionManager};
use r2d2::Pool;

use crate::db::export::export_game;
use crate::db::info::read_database_info;
use crate::db::models::Outcome;
use crate::db::pool::get_or_create_database_pool;
use crate::db::schema::{game_appender, parse_normalized_game, INIT_SCHEMA_SQL};
use crate::db::{annotations, games::update_game, maintenance::compact_db, parse};
use crate::error::Error;
use crate::AppState;

const ANNOTATED_PGN: &str = r#"[Event "Annotation test"]
[Site "Lisboa"]
[Date "2026.??.??"]
[Round "1"]
[White "Original"]
[Black "Opponent"]
[Result "*"]
[WhiteElo "2100"]
[WhiteTitle "IM"]
[BlackTitle "GM"]
[TimeControl "300+3"]
[ECO "C20"]
[Annotator "Ana \"Quoted\" \\ Name"]

{Root comentário} 1. e4 $1 $255 {First} {Second [%eval 0.25,18] [%clk 0:04:59.125] [%emt 0:00:00.875] [%cal Ge2e4] [%csl Re4] [%custom keep]}
( {Variation introduction} 1. d4 $2 {Sibling} d5 (1... Nf6 {Nested [%eval #-3,22]}) 2. c4 )
(1. c4 {Other sibling}) 1... e5 2. Nf3 *"#;

const READ_TEST_GAME: &str = "SELECT id, event, site, round, fen,
    white, black, white_rating, black_rating, white_title, black_title, result, time_control, ply_count,
    strftime(utc_timestamp, '%Y.%m.%d') AS date,
    strftime(utc_timestamp, '%H:%M:%S') AS time,
    movedata, annotations FROM games WHERE id = 0";

#[test]
fn game_ids_survive_checkpoints_reopening_and_compaction() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("stable-ids.duckdb");
    {
        let db = Connection::open(&path).unwrap();
        db.execute_batch(INIT_SCHEMA_SQL).unwrap();
        db.execute_batch(
            "INSERT INTO games (white) SELECT 'Game ' || i FROM range(1000000) AS t(i);
             CHECKPOINT;
             DELETE FROM games WHERE (id < 500000 AND id % 2 = 0) OR id = 999999;
             CHECKPOINT;",
        )
        .unwrap();
    }
    {
        let db = Connection::open(&path).unwrap();
        assert_eq!(
            db.query_row("SELECT white FROM games WHERE id = 300001", [], |row| {
                row.get::<_, String>(0)
            })
            .unwrap(),
            "Game 300001"
        );
        update_game(&db, 300001, "[White \"Edited\"]\n\n1. e4 *").unwrap();
    }
    compact_db(&path).unwrap();
    let db = Connection::open(&path).unwrap();
    assert_eq!(
        db.query_row("SELECT white FROM games WHERE id = 300001", [], |row| {
            row.get::<_, String>(0)
        })
        .unwrap(),
        "Edited"
    );
    assert_eq!(
        db.query_row("SELECT white FROM games WHERE id = 354243", [], |row| {
            row.get::<_, String>(0)
        })
        .unwrap(),
        "Game 354243"
    );
    let id: i32 = db
        .query_row(
            "INSERT INTO games (white) VALUES ('New') RETURNING id",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(
        id >= 1_000_000,
        "Compaction must retain the sequence's high-water mark"
    );
}

#[test]
fn metadata_reuses_an_open_database_without_reopening_its_file() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("open.duckdb");
    let state = AppState::default();
    let pool = get_or_create_database_pool(&state, &path, || {
        Ok(Pool::builder()
            .max_size(1)
            .build(DuckdbConnectionManager::file(&path)?)?)
    })
    .unwrap()
    .unwrap();
    pool.get().unwrap().execute_batch(INIT_SCHEMA_SQL).unwrap();

    // Keep the real file-backed DuckDB pool alive across repeated refreshes.
    // On Windows a separate File::open can conflict with this handle.
    for _ in 0..3 {
        let info = read_database_info(&path, &state).unwrap();
        assert!(!info.needs_conversion);
        assert_eq!(info.game_count, 0);
        assert_eq!(info.filename, "open.duckdb");
    }
    get_or_create_database_pool(&state, &path, || panic!("Must reuse the open pool"))
        .unwrap()
        .unwrap();
}

#[test]
fn supported_headers_export_from_columns_and_utc_timestamp() {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch(INIT_SCHEMA_SQL).unwrap();
    let input = "[Event \"Test\"]\n[Site \"Lisboa\"]\n[Round \"1\"]\n[White \"White\"]\n[Black \"Black\"]\n[Date \"2020.??.??\"]\n[Time \"01:02:03\"]\n[UTCDate \"2026.10.15\"]\n[UTCTime \"12:34:56\"]\n[WhiteElo \"02300\"]\n[BlackElo \"invalid\"]\n[UnknownTag \"discard\"]\n\n1. e4 *";
    let game = parse::parse_single_game(input).unwrap();
    {
        let mut appender = game_appender(&db).unwrap();
        appender
            .append_row(duckdb::appender_params_from_iter(game.database_values()))
            .unwrap();
        appender.flush().unwrap();
    }
    let exported = db.query_row(READ_TEST_GAME, [], export_game).unwrap();
    assert!(exported.contains("[Date \"2026.10.15\"]"));
    assert!(exported.contains("[UTCTime \"12:34:56\"]"));
    assert!(exported.contains("[WhiteElo \"2300\"]"));
    assert!(exported.contains("[BlackElo \"-\"]"));
    assert!(!exported.contains("[UnknownTag "));
    let original = parse::parse_single_game(input).unwrap().database_values();
    let restored = parse::parse_single_game(&exported)
        .unwrap()
        .database_values();
    assert_eq!(original, restored);
}

#[test]
fn unrated_ratings_export_as_dash() {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch(INIT_SCHEMA_SQL).unwrap();
    let input = "[WhiteElo \"?\"]\n[BlackElo \"-\"]\n\n1. e4 *";
    let game = parse::parse_single_game(input).unwrap();
    {
        let mut appender = game_appender(&db).unwrap();
        appender
            .append_row(duckdb::appender_params_from_iter(game.database_values()))
            .unwrap();
        appender.flush().unwrap();
    }
    let exported = db.query_row(READ_TEST_GAME, [], export_game).unwrap();
    assert!(exported.contains("[WhiteElo \"-\"]"));
    assert!(exported.contains("[BlackElo \"-\"]"));
    let restored = parse::parse_single_game(&exported)
        .unwrap()
        .database_values();
    assert_eq!(restored[6], duckdb::types::Value::SmallInt(0));
    assert_eq!(restored[7], duckdb::types::Value::SmallInt(0));
}

#[test]
fn ratings_round_trip_canonically_through_import_and_export() {
    let mut pgn = "[Event \"Test\"]\n[Site \"Lisboa\"]\n[Round \"1\"]\n[White \"White\"]\n[Black \"Black\"]\n[Date \"2026.10.15\"]\n[UTCDate \"2026.10.15\"]\n[UTCTime \"12:34:56\"]\n[WhiteElo \"02300\"]\n[BlackElo \"?\"]\n\n1. e4 e5 2. Nf3 Nc6 1/2-1/2".to_owned();
    let mut previous_export: Option<String> = None;
    for generation in 0..2 {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(INIT_SCHEMA_SQL).unwrap();
        let game = parse::parse_single_game(&pgn).unwrap();
        let values = game.database_values();
        if generation == 0 {
            assert_eq!(values[6], duckdb::types::Value::SmallInt(2300));
            assert_eq!(values[7], duckdb::types::Value::SmallInt(0));
        }
        {
            let mut appender = game_appender(&db).unwrap();
            appender
                .append_row(duckdb::appender_params_from_iter(values))
                .unwrap();
            appender.flush().unwrap();
        }
        let exported = db.query_row(READ_TEST_GAME, [], export_game).unwrap();
        if generation == 0 {
            assert!(exported.contains("[WhiteElo \"2300\"]"), "{exported}");
            assert!(exported.contains("[BlackElo \"-\"]"), "{exported}");
        } else {
            assert_eq!(Some(&exported), previous_export.as_ref());
        }
        previous_export = Some(exported.clone());
        pgn = exported;
    }
}

#[test]
fn missing_ratings_omit_rating_tags_on_export() {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch(INIT_SCHEMA_SQL).unwrap();
    let input = "[White \"White\"]\n[Black \"Black\"]\n\n1. e4 *";
    let game = parse::parse_single_game(input).unwrap();
    {
        let mut appender = game_appender(&db).unwrap();
        appender
            .append_row(duckdb::appender_params_from_iter(game.database_values()))
            .unwrap();
        appender.flush().unwrap();
    }
    let exported = db.query_row(READ_TEST_GAME, [], export_game).unwrap();
    assert!(!exported.contains("[WhiteElo "));
    assert!(!exported.contains("[BlackElo "));
}

#[test]
fn annotations_survive_import_reopen_edit_and_export() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("annotations.duckdb");
    {
        let db = Connection::open(&path).unwrap();
        db.execute_batch(INIT_SCHEMA_SQL).unwrap();
        let appender = game_appender(&db).unwrap();
        let mut processor =
            parse::PgnProcessor::new(appender, AixCompressionLevel::Low, false, None);
        pgn_reader::Reader::new(ANNOTATED_PGN.as_bytes())
            .read_game(&mut processor)
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(processor.count(), 1);
        processor.flush().unwrap();
    }
    let db = Connection::open(&path).unwrap();
    let game = db
        .query_row(READ_TEST_GAME, [], parse_normalized_game)
        .unwrap();
    assert_eq!(game.date.as_deref(), Some("2026.01.01"));
    assert_eq!(game.time_control.as_deref(), Some("300+3"));
    let other = game.other.as_ref().unwrap();
    assert_eq!(other["WhiteTitle"], "IM");
    assert_eq!(other["BlackTitle"], "GM");
    assert!(!other.contains_key("ECO"));
    assert!(!other.contains_key("Annotator"));
    assert_eq!(game.ply_count, Some(3));
    for text in [
        "Root comentário",
        "$1",
        "$255",
        "First",
        "Second",
        "Variation introduction",
        "Sibling",
        "Nested [%eval #-3,22]",
        "Other sibling",
        "[%clk 0:04:59.125]",
        "[%cal Ge2e4]",
        "[%csl Re4]",
        "[%custom keep]",
    ] {
        assert!(game.moves.contains(text), "Missing {text}: {}", game.moves);
    }
    let exported = db.query_row(READ_TEST_GAME, [], export_game).unwrap();
    let first = parse::parse_single_game(ANNOTATED_PGN).unwrap();
    let restored = parse::parse_single_game(&exported).unwrap();
    assert_eq!(first.movedata, restored.movedata);
    assert_eq!(first.annotations, restored.annotations);
    assert_eq!(first.database_values(), restored.database_values());
    assert!(!exported.contains("[ECO "));
    assert!(!exported.contains("[Annotator "));

    let edited = exported
        .replace("Original", "Edited")
        .replace("Root comentário", "Edited root")
        .replace("2. Nf3", "2. Bc4")
        .replace("2026.01.01", "2026.10.15")
        .replace("2100", "2300")
        .replace("300+3", "600+5")
        .replace("*", "1-0");
    update_game(&db, 0, &edited).unwrap();
    let saved = db
        .query_row(READ_TEST_GAME, [], parse_normalized_game)
        .unwrap();
    assert_eq!(saved.white, "Edited");
    assert_eq!(saved.date.as_deref(), Some("2026.10.15"));
    assert_eq!(saved.white_elo, Some(2300));
    assert_eq!(saved.time_control.as_deref(), Some("600+5"));
    let dated: i32 = db
        .query_row(
            "SELECT COUNT(*) FROM games WHERE utc_timestamp = TIMESTAMP '2026-10-15 00:00:00'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(dated, 1);
    assert!(matches!(saved.result, Outcome::WhiteWin));
    assert!(saved.moves.contains("Edited root"));
    assert!(saved.moves.contains("Bc4"));
    assert!(!saved.moves.contains("Nf3"));
    let before: Vec<u8> = db
        .query_row("SELECT movedata FROM games", [], |row| row.get(0))
        .unwrap();
    assert!(update_game(&db, 0, "1. e4 e5 2. Qh8 *").is_err());
    assert_eq!(
        before,
        db.query_row::<Vec<u8>, _, _>("SELECT movedata FROM games", [], |row| row.get(0))
            .unwrap()
    );
    assert!(matches!(
        update_game(&db, 999, "1. e4 *"),
        Err(Error::GameNotFound(_))
    ));
}

#[test]
fn annotation_only_games_and_custom_fen_are_preserved() {
    for input in [
        "[White \"Study\"]\n\n{Empty study [%custom root]} *",
        "[SetUp \"1\"]\n[FEN \"8/8/8/8/8/8/4K3/7k b - - 0 40\"]\n\n{Initial} 40... Kg2 $255 {[%eval #-2] [%clk 0:00:00]} *",
    ] {
        let game = parse::parse_single_game(input).unwrap();
        let values = parse::parse_single_game(input).unwrap().database_values();
        let fen = match &values[3] {
            duckdb::types::Value::Text(fen) => Some(fen.as_str()),
            _ => None,
        };
        let bare = annotations::decode_movetext(&game.movedata, fen).unwrap();
        if fen.is_some() {
            assert!(bare.starts_with("40... Kg2"));
        }
        let restored = annotations::restore_movetext(&bare, game.annotations.as_deref()).unwrap();
        assert!(restored.contains(if fen.is_some() {
            "[%eval #-2]"
        } else {
            "Empty study"
        }));
    }
}

#[test]
fn long_comments_and_clearing_annotations_survive_saves() {
    let comment = "é".repeat(20_000);
    let game = parse::parse_single_game(&format!("1. e4 {{{comment}}} *")).unwrap();
    let restored = annotations::restore_movetext("1. e4", game.annotations.as_deref()).unwrap();
    assert_eq!(restored, format!("1. e4 {{{comment}}}"));
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch(INIT_SCHEMA_SQL).unwrap();
    game_appender(&db)
        .unwrap()
        .append_row(duckdb::appender_params_from_iter(game.database_values()))
        .unwrap();
    let stored: Vec<u8> = db
        .query_row("SELECT annotations FROM games", [], |row| row.get(0))
        .unwrap();
    assert!(stored.len() < comment.len() / 10);
    let exported = db.query_row(READ_TEST_GAME, [], export_game).unwrap();
    assert!(exported.contains(&format!("{{{comment}}}")));
    update_game(&db, 0, "[PlyCount \"99\"]\n\n1. d4 d5 *").unwrap();
    let (annotations, count): (Option<Vec<u8>>, u16) = db
        .query_row("SELECT annotations, ply_count FROM games", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .unwrap();
    assert!(annotations.is_none());
    assert_eq!(count, 2);
    let exported = db.query_row(READ_TEST_GAME, [], export_game).unwrap();
    assert!(exported.contains("[PlyCount \"2\"]"));
}
