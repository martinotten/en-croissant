//! Shared fixtures for the `db` module's tests.

use duckdb::Connection;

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
