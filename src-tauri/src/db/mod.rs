//! Thin Tauri wrappers over `ec-db`: DuckDB game database, PGN import/export,
//! legacy conversion, collections, position search and progress events.

pub mod collection;
mod commands;
mod models;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod testutil;

use tauri::{AppHandle, Runtime};
use tauri_specta::Event as SpectaEvent;

pub use commands::*;
pub use models::{DatabaseProgress, GameQuery, PositionQueryJs, Puzzle};

use crate::progress::ProgressEvent;

/// Bridges `ec-db` progress payloads onto the existing Tauri events.
pub(crate) struct TauriProgressSink<R: Runtime> {
    app: AppHandle<R>,
}

impl<R: Runtime> TauriProgressSink<R> {
    pub(crate) fn new(app: AppHandle<R>) -> Self {
        Self { app }
    }
}

impl<R: Runtime> ec_db::DbProgressSink for TauriProgressSink<R> {
    fn emit(&self, event: ec_db::DbProgressEvent) {
        match event {
            ec_db::DbProgressEvent::Database(progress) => {
                let payload: DatabaseProgress = progress.into();
                if let Err(error) = payload.emit(&self.app) {
                    log::warn!("Failed to emit database progress event: {error}");
                }
            }
            ec_db::DbProgressEvent::Progress(progress) => {
                let payload = ProgressEvent {
                    id: progress.id,
                    progress: progress.progress,
                    finished: progress.finished,
                };
                if let Err(error) = payload.emit(&self.app) {
                    log::warn!("Failed to emit progress event: {error}");
                }
            }
            ec_db::DbProgressEvent::Convert {
                games,
                elapsed,
                name,
            } => {
                if let Err(error) =
                    tauri::Emitter::emit(&self.app, "convert_progress", (games, elapsed, name))
                {
                    log::warn!("Failed to emit convert progress event: {error}");
                }
            }
        }
    }
}

#[cfg(test)]
pub(crate) use testutil::reference_db;
