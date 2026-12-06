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
