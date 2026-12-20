//! UI-framework-free puzzle database access and FSRS practice scheduling for
//! En Croissant.
//!
//! - [`puzzle`] ports the puzzle database commands from `src-tauri/src/puzzle.rs`
//!   (using DuckDB and the shipping puzzle SQL schema) and adds a resumable
//!   session.
//! - [`fsrs`] is a direct port of the `ts-fsrs` 3.5.1 scheduling algorithm used
//!   by the shipping practice UI, including deterministic interval fuzzing.

#[cfg(feature = "database")]
pub mod error;
pub mod fsrs;
#[cfg(feature = "database")]
pub mod puzzle;
mod seedrandom;

#[cfg(feature = "database")]
pub use error::PuzzleError;
pub use fsrs::{
    create_empty_card, date_diff_days, date_scheduler, get_fuzz_range, Card, ForgetResult, Fsrs,
    FsrsError, FsrsParameters, Grade, Rating, RecordLog, RecordLogItem, ReviewLog, State,
    DEFAULT_ENABLE_FUZZ, DEFAULT_MAXIMUM_INTERVAL, DEFAULT_REQUEST_RETENTION, DEFAULT_W,
};
#[cfg(feature = "database")]
pub use puzzle::{
    database_info, Puzzle, PuzzleDatabase, PuzzleDatabaseInfo, PuzzleFilter, PuzzleOutcome,
    PuzzleRecord, PuzzleService, PuzzleSession, PUZZLE_BATCH_SIZE,
};
