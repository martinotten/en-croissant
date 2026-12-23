//! Ports/sinks replacing the TypeScript application ports and Tauri adapters.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use crate::error::AccountsError;
use crate::secret::AccessToken;

/// Logging sink replacing `tauriAccountLog` / `tauriNetworkLog`.
pub trait LogSink: Send + Sync {
    fn info(&self, _message: &str) {}

    fn error(&self, message: &str);
}

#[derive(Clone, Copy, Debug, Default)]
pub struct NoopLogSink;

impl LogSink for NoopLogSink {
    fn error(&self, _message: &str) {}
}

/// Payload of the existing `progress-event` Tauri event.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ProgressEvent {
    pub id: String,
    pub progress: f64,
    pub finished: bool,
}

/// Typed progress sink. Shells can forward events to the existing Tauri
/// `progress-event` emitter or a GPUI channel.
pub trait ProgressSink: Send + Sync {
    fn emit(&self, event: ProgressEvent);
}

#[derive(Clone, Copy, Debug, Default)]
pub struct NoopProgressSink;

impl ProgressSink for NoopProgressSink {
    fn emit(&self, _event: ProgressEvent) {}
}

impl ProgressSink for mpsc::Sender<ProgressEvent> {
    fn emit(&self, event: ProgressEvent) {
        if let Err(mpsc::error::TrySendError::Full(event)) = self.try_send(event) {
            log::warn!("progress channel full; dropping {}", event.id);
        }
    }
}

/// Creates a bounded progress channel and a sink that feeds it.
pub fn channel_sink(capacity: usize) -> (mpsc::Receiver<ProgressEvent>, Arc<dyn ProgressSink>) {
    let (tx, rx) = mpsc::channel(capacity);
    (rx, Arc::new(tx))
}

/// File port replacing the Tauri `writeTextFile`-backed `tauriAccountFiles`.
#[async_trait]
pub trait AccountDownloadFilePort: Send + Sync {
    async fn path_for(&self, filename: &str) -> Result<String, AccountsError>;
    async fn clear(&self, path: &str) -> Result<(), AccountsError>;
    async fn append(&self, path: &str, text: &str) -> Result<(), AccountsError>;
}

/// Filesystem implementation writing inside the databases directory.
#[derive(Clone, Debug)]
pub struct LocalAccountFiles {
    databases_dir: PathBuf,
}

impl LocalAccountFiles {
    pub fn new(databases_dir: impl Into<PathBuf>) -> Self {
        Self {
            databases_dir: databases_dir.into(),
        }
    }

    pub fn databases_dir(&self) -> &Path {
        &self.databases_dir
    }

    /// Synchronous path helper for shells that need the output path.
    pub fn path_for_sync(&self, filename: &str) -> String {
        self.databases_dir
            .join(filename)
            .to_string_lossy()
            .into_owned()
    }
}

#[async_trait]
impl AccountDownloadFilePort for LocalAccountFiles {
    async fn path_for(&self, filename: &str) -> Result<String, AccountsError> {
        Ok(self.path_for_sync(filename))
    }

    async fn clear(&self, path: &str) -> Result<(), AccountsError> {
        tokio::fs::write(path, b"").await?;
        Ok(())
    }

    async fn append(&self, path: &str, text: &str) -> Result<(), AccountsError> {
        use tokio::io::AsyncWriteExt;
        let mut file = tokio::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .await?;
        file.write_all(text.as_bytes()).await?;
        file.flush().await?;
        Ok(())
    }
}

/// Arguments passed to a Lichess download port (matches the TS
/// `LichessDownloadPort.download` input).
#[derive(Clone, Debug, PartialEq)]
pub struct LichessDownloadRequest {
    pub username: String,
    pub url: String,
    pub token: Option<AccessToken>,
    pub total_size: Option<u64>,
}

#[async_trait]
pub trait LichessDownloadPort: Send + Sync {
    async fn download(
        &self,
        input: LichessDownloadRequest,
        cancel: &crate::CancelToken,
    ) -> Result<(), AccountsError>;
}

/// Resolves a filename inside the databases directory without touching disk.
pub fn resolve_account_path(databases_dir: &Path, filename: &str) -> String {
    databases_dir.join(filename).to_string_lossy().into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn progress_event_serializes_to_the_tauri_shape() {
        let event = ProgressEvent {
            id: "lichess_alice".into(),
            progress: 50.0,
            finished: false,
        };
        assert_eq!(
            serde_json::to_value(&event).unwrap(),
            serde_json::json!({ "id": "lichess_alice", "progress": 50.0, "finished": false })
        );
    }

    #[test]
    fn resolve_account_path_joins_databases_dir() {
        assert_eq!(
            resolve_account_path(Path::new("/databases"), "lichess.pgn"),
            format!("/databases{}lichess.pgn", std::path::MAIN_SEPARATOR)
        );
    }
}
