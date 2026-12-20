use thiserror::Error;

/// Errors returned by puzzle database access and session persistence.
#[derive(Debug, Error)]
pub enum PuzzleError {
    #[error(transparent)]
    Io(#[from] std::io::Error),

    #[error(transparent)]
    DuckDb(#[from] duckdb::Error),

    #[error(transparent)]
    Json(#[from] serde_json::Error),

    #[error(
        "This puzzle database uses the old SQLite format. Download the latest DuckDB puzzle \
         database."
    )]
    LegacyDatabase,

    #[error("No puzzles")]
    NoPuzzles,

    #[error("No current puzzle")]
    NoCurrentPuzzle,

    #[error("Puzzle {0} is not in the current session")]
    UnknownPuzzle(i32),

    #[error("Invalid puzzle session: {0}")]
    Session(String),
}
