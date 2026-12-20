//! Plain error enums for the accounts, OAuth and network-import services.
//!
//! Like `ec_db::DbError` and `ec_game::GameError`, [`AccountsError`] serializes
//! as its display string so Tauri wrappers can return it without changing the
//! React error shape.

use serde::Serialize;

/// Failure from an [`crate::HttpClient`] request.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HttpError {
    #[error("{0}")]
    Transport(String),

    #[error("HTTP request timed out")]
    Timeout,

    #[error("HTTP request cancelled")]
    Cancelled,

    #[error("HTTP status {status}: {url}")]
    Status { status: u16, url: String },
}

/// Error returned by the account, import, download and OAuth services.
#[derive(Debug, thiserror::Error)]
pub enum AccountsError {
    #[error(transparent)]
    Io(#[from] std::io::Error),

    #[error(transparent)]
    Json(#[from] serde_json::Error),

    #[error(transparent)]
    Zip(#[from] zip::result::ZipError),

    #[error(transparent)]
    Http(HttpError),

    #[error("Operation cancelled")]
    Cancelled,

    #[error("invalid URL: {0}")]
    InvalidUrl(String),

    #[error("OAuth error: {0}")]
    OAuth(String),

    #[error("credential store error: {0}")]
    Credential(String),

    #[error("invalid response: {0}")]
    InvalidResponse(String),

    #[error("invalid TCN move: {0}")]
    InvalidTcn(String),

    #[error("Failed to load game from unsupported URL: {0}")]
    UnsupportedUrl(String),

    #[error("Failed to load Chess.com game")]
    ChessComGameFailed,

    #[error("Failed to load lichess game: invalid URL")]
    LichessGameInvalidUrl,

    #[error("Failed to load lichess game {game_id} - {status_text}")]
    LichessGameFetch {
        game_id: String,
        status_text: String,
    },

    #[error("Failed to fetch Lichess games: {status} {status_text}")]
    LichessExplorer { status: u16, status_text: String },

    #[error("Failed to fetch master games: {status} {status_text}")]
    MasterExplorer { status: u16, status_text: String },

    #[error("Failed to load tablebase info for {0}.")]
    Tablebase(String),

    #[error("Player not found")]
    PlayerNotFound,
}

impl From<HttpError> for AccountsError {
    fn from(value: HttpError) -> Self {
        match value {
            HttpError::Cancelled => Self::Cancelled,
            HttpError::Transport(_) => Self::Http(HttpError::Transport(value.to_string())),
            HttpError::Timeout => Self::Http(HttpError::Timeout),
            HttpError::Status { status, url } => Self::Http(HttpError::Status { status, url }),
        }
    }
}

impl Serialize for AccountsError {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::ser::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_serializes_as_display_string() {
        let error = AccountsError::UnsupportedUrl("https://example.test".to_string());
        assert_eq!(
            serde_json::to_value(&error).unwrap(),
            serde_json::json!("Failed to load game from unsupported URL: https://example.test")
        );
        assert_eq!(
            serde_json::to_value(AccountsError::Cancelled).unwrap(),
            serde_json::json!("Operation cancelled")
        );
    }

    #[test]
    fn http_cancelled_maps_to_accounts_cancelled() {
        let error: AccountsError = HttpError::Cancelled.into();
        assert!(matches!(error, AccountsError::Cancelled));
    }

    #[test]
    fn io_errors_keep_their_message() {
        let error: AccountsError = std::io::Error::other("disk full").into();
        assert_eq!(error.to_string(), "disk full");
    }
}
