//! Shared, UI-framework-free live game service for En Croissant.
//!
//! The [`GameManager`] is authoritative for chess legality, clocks, premoves,
//! engine replies and opening books. Shells observe it through a typed
//! [`GameEventSink`] whose events carry the game id and position generation.

mod book;
mod clock;
mod controller;
mod engine;
mod error;
mod events;
mod manager;
#[cfg(test)]
mod testutil;
mod types;
mod uci;

pub use clock::{GameClock, ManualClock, SystemClock};
pub use engine::EngineLog;
pub use error::GameError;
pub use events::{channel_sink, GameEvent, GameEventKind, GameEventSink, NoopEventSink};
pub use manager::GameManager;
pub use types::*;
