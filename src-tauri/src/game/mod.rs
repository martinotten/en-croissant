mod book;
mod commands;
mod controller;
mod engine;
mod manager;
#[cfg(test)]
mod testutil;
mod types;

pub use commands::{
    abort_game, get_game_engine_logs, get_game_state, make_game_move, resign_game, start_game,
    take_back_game_move,
};
pub use manager::GameManager;
pub use types::*;

// Test fixtures reused by the chess module's tests (the engine-script and
// AppState helpers are generic, game-specific ones are not).
#[cfg(test)]
pub(crate) use testutil::{engine_log, engine_log_containing, game_manager_app_state};
