//! Typed event delivery for live games.
//!
//! Every event carries the game id and the controller generation so a shell
//! can ignore stale events from a previous game or an earlier position.

use std::sync::Arc;

use tokio::sync::mpsc;

use crate::types::{ClockUpdateEvent, GameId, GameMoveEvent, GameOverEvent};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GameEventKind {
    Move(GameMoveEvent),
    Clock(ClockUpdateEvent),
    GameOver(GameOverEvent),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GameEvent {
    pub game_id: GameId,
    pub generation: u64,
    pub kind: GameEventKind,
}

pub trait GameEventSink: Send + Sync + 'static {
    fn emit(&self, event: GameEvent);
}

#[derive(Clone, Copy, Debug, Default)]
pub struct NoopEventSink;

impl GameEventSink for NoopEventSink {
    fn emit(&self, _event: GameEvent) {}
}

/// A bounded channel sink. Events are low frequency (moves plus 10 Hz clock
/// ticks); if the consumer falls far behind, overflow is logged and dropped
/// rather than blocking the game loop or holding locks.
impl GameEventSink for mpsc::Sender<GameEvent> {
    fn emit(&self, event: GameEvent) {
        if let Err(error) = self.try_send(event) {
            match error {
                mpsc::error::TrySendError::Full(event) => {
                    log::warn!(
                        "game event channel full; dropping {:?} for {}",
                        event.kind,
                        event.game_id
                    );
                }
                mpsc::error::TrySendError::Closed(_) => {}
            }
        }
    }
}

/// Create a bounded event channel and a sink that feeds it.
pub fn channel_sink(capacity: usize) -> (mpsc::Receiver<GameEvent>, Arc<dyn GameEventSink>) {
    let (tx, rx) = mpsc::channel(capacity);
    (rx, Arc::new(tx))
}
