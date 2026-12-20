//! UI-framework-free DuckDB database service for En Croissant.
//!
//! This crate ports the shipping Tauri database layer (`src-tauri/src/db/`)
//! without `tauri`, `specta` or UI dependencies. It keeps the existing DuckDB
//! schema and SQL so existing user databases open unchanged.
//!
//! - [`DbService`] owns per-database connection pools and caches and exposes
//!   request/response methods mirroring every Tauri database command.
//! - [`DbProgressSink`] replaces Tauri events with a typed sink and
//!   [`CancelToken`] provides cooperative cancellation for imports, legacy
//!   conversion and position searches.
//! - The AIX extension path is configured through [`DbConfig`] by the shell;
//!   position searches require that extension to be loadable.
//! - [`PgnService`], [`opening`] and [`progress`] port the PGN file, opening
//!   lookup and progress helpers the database workflows rely on.

mod annotations;
mod cancel;
mod collection;
mod error;
mod events;
mod export;
mod filters;
mod games;
mod import;
mod info;
mod legacy;
mod legacy_encoding;
mod maintenance;
mod models;
pub mod opening;
mod parse;
mod pgn;
pub mod pgn_format;
mod players;
mod pool;
pub mod progress;
mod schema;
pub mod scoutfish;
mod search;
mod service;
#[cfg(test)]
mod service_tests;
mod stats;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod testutil;
mod tournaments;

pub use cancel::CancelToken;
pub use error::DbError;
pub use events::{channel_sink, DbProgressEvent, DbProgressSink, NoopProgressSink};
pub use models::*;
pub use opening::{
    get_opening_from_fen, get_opening_from_fens, get_opening_from_name, search_opening_name,
    OutOpening,
};
pub use pgn::PgnService;
pub use progress::{
    clear_progress, get_progress, update_progress, ProgressEvent, ProgressItem, ProgressStore,
};
pub use service::{DbConfig, DbService};
