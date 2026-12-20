//! Typed progress delivery for database operations.
//!
//! This replaces the Tauri `AppHandle` event emitter with a sink, following
//! the same pattern as `ec-game`'s `GameEventSink`. Shells implement the trait
//! (for example mapping events onto Tauri events or forwarding them into a
//! GPUI channel); headless callers can use [`NoopProgressSink`] or
//! [`channel_sink`].

use std::sync::Arc;

use tokio::sync::mpsc;

use crate::models::DatabaseProgress;
use crate::progress::ProgressEvent;

/// Progress payloads emitted by database jobs.
#[derive(Clone, Debug, PartialEq)]
pub enum DbProgressEvent {
    /// `database-progress` event emitted while computing player game info.
    Database(DatabaseProgress),
    /// Generic `progress-event` payload (`id`, `progress`, `finished`).
    Progress(ProgressEvent),
    /// `convert_progress` tuple payload `(games, elapsed_ms, file_name)` emitted
    /// by PGN imports and legacy database conversion.
    Convert {
        games: u32,
        elapsed: u32,
        name: Option<String>,
    },
}

impl From<DatabaseProgress> for DbProgressEvent {
    fn from(value: DatabaseProgress) -> Self {
        Self::Database(value)
    }
}

impl From<ProgressEvent> for DbProgressEvent {
    fn from(value: ProgressEvent) -> Self {
        Self::Progress(value)
    }
}

pub trait DbProgressSink: Send + Sync + 'static {
    fn emit(&self, event: DbProgressEvent);
}

#[derive(Clone, Copy, Debug, Default)]
pub struct NoopProgressSink;

impl DbProgressSink for NoopProgressSink {
    fn emit(&self, _event: DbProgressEvent) {}
}

/// Bounded channel sink mirroring `ec_game::channel_sink`. If the consumer
/// falls behind, overflow is logged and dropped instead of blocking a
/// database worker or holding a lock.
impl DbProgressSink for mpsc::Sender<DbProgressEvent> {
    fn emit(&self, event: DbProgressEvent) {
        if let Err(error) = self.try_send(event) {
            match error {
                mpsc::error::TrySendError::Full(event) => {
                    log::warn!("database progress channel full; dropping {event:?}");
                }
                mpsc::error::TrySendError::Closed(_) => {}
            }
        }
    }
}

/// Creates a bounded progress channel and a sink that feeds it.
pub fn channel_sink(capacity: usize) -> (mpsc::Receiver<DbProgressEvent>, Arc<dyn DbProgressSink>) {
    let (tx, rx) = mpsc::channel(capacity);
    (rx, Arc::new(tx))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_sink_delivers_events_in_order() {
        let (mut rx, sink) = channel_sink(4);
        sink.emit(DbProgressEvent::Convert {
            games: 10,
            elapsed: 5,
            name: Some("a.pgn".into()),
        });
        sink.emit(DbProgressEvent::Database(DatabaseProgress {
            id: "Alice".into(),
            progress: 50.0,
        }));
        assert_eq!(
            rx.try_recv().unwrap(),
            DbProgressEvent::Convert {
                games: 10,
                elapsed: 5,
                name: Some("a.pgn".into()),
            }
        );
        assert_eq!(
            rx.try_recv().unwrap(),
            DbProgressEvent::Database(DatabaseProgress {
                id: "Alice".into(),
                progress: 50.0,
            })
        );
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn noop_sink_accepts_events() {
        NoopProgressSink.emit(DbProgressEvent::Progress(ProgressEvent {
            id: "x".into(),
            progress: 1.0,
            finished: true,
        }));
    }
}
