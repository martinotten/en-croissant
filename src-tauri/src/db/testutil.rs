//! Shared fixtures for the `db` module's tests.

use duckdb::Connection;

use super::models::GameQuery;
use super::schema::{game_appender, INIT_SCHEMA_SQL};

/// A default [`GameQuery`], shared by the query and clause tests.
pub(super) fn game_query() -> GameQuery {
    GameQuery::default()
}

/// A `games` table with three known rating rows for player-catalog tests.
pub(super) fn catalog_fixture() -> Connection {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch(
        "CREATE TABLE games (white VARCHAR, black VARCHAR, white_rating INTEGER, black_rating INTEGER);
         INSERT INTO games VALUES
             ('Carlsen', 'Kasparov', 2800, 2851),
             ('Kasparov', 'Carlsen', 2800, 2882),
             ('Unknown', 'O''Brien', NULL, 2200);",
    )
    .unwrap();
    db
}

/// A file-based reference database containing one game (`1. e4 e5 1/2-1/2`),
/// built through the connection pool so tests outside `db` (the chess
/// novelty annotation) can query it via [`super::search::is_position_in_db`].
/// Sets the aixchess extension path on `state` and leaves the pool cached
/// there; keep the `TempDir` of `path`'s directory alive for the call.
pub(crate) fn reference_db(state: &crate::AppState, path: &std::path::Path) {
    let extension = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("aixchess.duckdb_extension");
    *state.aixchess_extension_path.lock().unwrap() = Some(extension);
    let pool = super::pool::get_duckdb_pool(state, path).unwrap();
    let db = pool.get().unwrap();
    db.execute_batch(include_str!("init-database.sql")).unwrap();
    let game = super::parse::parse_single_game(
        "[Event \"Test\"]\n[White \"Alice\"]\n[Black \"Bob\"]\n[Result \"1/2-1/2\"]\n\n1. e4 e5 1/2-1/2",
    )
    .unwrap();
    let mut appender = super::schema::game_appender(&db).unwrap();
    appender
        .append_row(duckdb::appender_params_from_iter(game.database_values()))
        .unwrap();
    appender.flush().unwrap();
}

/// An in-memory database with three canonical games, appended through the
/// PGN pipeline.
pub(super) fn games_fixture() -> Connection {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch(INIT_SCHEMA_SQL).unwrap();
    let inputs = [
        "[Event \"Alpha\"]\n[White \"Carlsen\"]\n[Black \"Kasparov\"]\n[Date \"2026.01.10\"]\n[UTCDate \"2026.01.10\"]\n[WhiteElo \"2800\"]\n[BlackElo \"2851\"]\n\n1. e4 e5 1-0",
        "[Event \"Alpha\"]\n[White \"Nakamura\"]\n[Black \"Carlsen\"]\n[Date \"2026.02.10\"]\n[UTCDate \"2026.02.10\"]\n[WhiteElo \"3100\"]\n[BlackElo \"2800\"]\n\n1. e4 e5 0-1",
        "[Event \"Beta\"]\n[White \"Carlsen\"]\n[Black \"Caruana\"]\n[Date \"2026.03.10\"]\n[UTCDate \"2026.03.10\"]\n[WhiteElo \"2800\"]\n[BlackElo \"2750\"]\n\n1. e4 e5 1/2-1/2",
    ];
    {
        let mut appender = game_appender(&db).unwrap();
        for input in inputs {
            let game = super::parse::parse_single_game(input).unwrap();
            appender
                .append_row(duckdb::appender_params_from_iter(game.database_values()))
                .unwrap();
        }
        appender.flush().unwrap();
    }
    db
}
