//! Engine analysis for the board and practice tabs.
//!
//! Module map:
//!
//! - [`types`] — the Tauri-boundary DTOs (`BestMoves`, `BestMovesPayload`,
//!   `EngineOptions`, `MoveAnalysis`, `AnalysisOptions`, `EngineConfig`).
//! - [`eval`] — the naive static evaluator (material + quiescence search)
//!   that flags candidate sacrifices during analysis.
//! - [`uci`] — UCI info-line parsing (`parse_uci_attrs`) and score inversion.
//! - [`process`] — the `EngineProcess` wrapper around a spawned UCI engine.
//! - [`registry`] — the `EngineRegistry` that owns the running sessions and
//!   the analysis cancellation flags.
//! - [`analysis`] — `analyze_game`/`cancel_analysis` and the fen-expansion
//!   helper that turns a move list into the positions to analyse.
//! - [`commands`] — the engine-session Tauri commands (`get_best_moves`,
//!   `kill_engines`, …), colocated with the process registry they drive.
//! - [`testutil`] — shared `#[cfg(test)]` fixtures.
//!
//! The `pub use` re-exports below keep `main.rs`'s import paths
//! (`collect_commands!`, `collect_events!`, `AppState`) and the generated
//! TypeScript bindings unchanged, mirroring the `game/` and `db/` module
//! pattern. (`main.rs` registers `get_best_moves`/`analyze_game` with a
//! `::<tauri::Wry>` turbofish only because those commands are generic over
//! the tauri Runtime for the mock-runtime tests.)
//!
//! Dependency graph (acyclic): `types ◄── eval/uci/process ◄── registry
//! ◄── analysis/commands`.

mod analysis;
mod commands;
mod eval;
mod process;
mod registry;
#[cfg(test)]
mod testutil;
mod types;
mod uci;

pub use analysis::{analyze_game, cancel_analysis};
pub use commands::{
    get_best_moves, get_engine_config, get_engine_logs, kill_engine, kill_engines, stop_engine,
};
pub use registry::EngineRegistry;
pub use types::BestMovesPayload;
