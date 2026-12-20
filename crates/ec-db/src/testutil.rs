//! Shared fixtures for the `db` module's tests.

use std::{
    path::{Path, PathBuf},
    sync::Mutex,
};

use duckdb::{Config, Connection};

use crate::events::{DbProgressEvent, DbProgressSink};
use crate::models::GameQuery;
use crate::schema::{game_appender, INIT_SCHEMA_SQL};
use crate::service::DbService;

/// A default [`GameQuery`], shared by the query and clause tests.
pub(super) fn game_query() -> GameQuery {
    GameQuery::default()
}

/// Records every progress payload emitted by a database operation.
#[derive(Default)]
pub(crate) struct RecordingProgressSink {
    events: Mutex<Vec<DbProgressEvent>>,
}

impl RecordingProgressSink {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn events(&self) -> Vec<DbProgressEvent> {
        self.events.lock().unwrap().clone()
    }
}

impl DbProgressSink for RecordingProgressSink {
    fn emit(&self, event: DbProgressEvent) {
        self.events.lock().unwrap().push(event);
    }
}

/// Returns the repo-root AIX extension path only if DuckDB can actually load
/// it on this target. Tests that need `matches_fen`/`next_move_at_fen` call this and
/// return early with a clear SKIP message when the host has an incompatible
/// build (for example the osx_arm64 extension on Linux arm64 musl).
pub(crate) fn loadable_aixchess_extension(test_name: &str) -> Option<PathBuf> {
    let extension = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .map(|root| root.join("aixchess.duckdb_extension"))
        .unwrap_or_else(|| PathBuf::from("aixchess.duckdb_extension"));
    if !extension.is_file() {
        eprintln!(
            "SKIP {test_name}: AIX extension not found at {}",
            extension.display()
        );
        return None;
    }
    let probe = (|| -> Result<(), String> {
        let config = Config::default()
            .allow_unsigned_extensions()
            .map_err(|error| error.to_string())?;
        let connection =
            Connection::open_in_memory_with_flags(config).map_err(|error| error.to_string())?;
        connection
            .execute_batch(&format!(
                "LOAD {};",
                crate::filters::sql_literal(&extension.to_string_lossy())
            ))
            .map_err(|error| error.to_string())
    })();
    match probe {
        Ok(()) => Some(extension),
        Err(error) => {
            eprintln!(
                "SKIP {test_name}: AIX extension at {} cannot be loaded on this target ({error})",
                extension.display()
            );
            None
        }
    }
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
/// Sets the aixchess extension path on the service and leaves the pool cached
/// there; keep the `TempDir` of `path`'s directory alive for the call.
pub(crate) fn reference_db(service: &DbService, path: &Path) {
    let extension = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .map(|root| root.join("aixchess.duckdb_extension"));
    if let Some(extension) = extension {
        service.set_aixchess_extension_path(extension);
    }
    let pool = crate::pool::get_duckdb_pool(service.inner(), path).unwrap();
    let db = pool.get().unwrap();
    db.execute_batch(include_str!("init-database.sql")).unwrap();
    let game = crate::parse::parse_single_game(
        "[Event \"Test\"]\n[White \"Alice\"]\n[Black \"Bob\"]\n[Result \"1/2-1/2\"]\n\n1. e4 e5 1/2-1/2",
    )
    .unwrap();
    let mut appender = crate::schema::game_appender(&db).unwrap();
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
            let game = crate::parse::parse_single_game(input).unwrap();
            appender
                .append_row(duckdb::appender_params_from_iter(game.database_values()))
                .unwrap();
        }
        appender.flush().unwrap();
    }
    db
}
