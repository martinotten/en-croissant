//! Database persistence layer: DuckDB game storage, PGN import and export,
//! legacy SQLite conversion, catalog queries, position search and selected-
//! game collections.
//!
//! Module map:
//! - [`models`]: Tauri boundary DTOs (queries, results, events)
//! - [`pool`]: connection pools and per-database caches
//! - [`schema`]: `games` table layout, appenders and row mapping
//! - [`filters`]: SQL clause builders for the query commands
//! - [`games`], [`players`], [`tournaments`], [`stats`], [`info`]: database
//!   reads and writes per resource
//! - [`import`], [`export`], [`maintenance`]: file-level operations
//! - [`search`]: position search with its stats cache
//! - [`legacy`], [`legacy_encoding`]: the released SQLite format
//! - [`collection`]: selected-game collections
//! - [`annotations`], [`parse`]: move-text encoding and PGN parsing

mod annotations;
pub mod collection;
mod export;
mod filters;
mod games;
mod import;
mod info;
mod legacy;
mod legacy_encoding;
mod maintenance;
mod models;
mod parse;
mod players;
mod pool;
mod schema;
mod search;
mod stats;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod testutil;
mod tournaments;

pub(crate) use pool::set_aixchess_extension_path;

pub use export::export_to_pgn;
pub use games::{delete_db_game, get_games, merge_players, write_db_game};
pub use import::convert_pgn;
pub use info::{edit_db_info, get_db_info};
pub use legacy::convert_legacy_database;
pub use maintenance::{
    compact_database, delete_database, delete_duplicated_games, delete_empty_games,
};
pub use models::{DatabaseProgress, GameQuery, PositionQueryJs, Puzzle};
pub use players::get_players;
pub use search::{is_position_in_db, search_position};
pub use stats::get_players_game_info;
pub use tournaments::get_tournaments;

pub(crate) use search::PositionCache;

// Test fixture reused by the chess module's novelty annotation test.
#[cfg(test)]
pub(crate) use testutil::reference_db;
