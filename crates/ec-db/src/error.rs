//! Error type for the database service.
//!
//! Unlike the Tauri shell's shared `Error`, this enum only models failures the
//! database, PGN import, opening lookup and legacy-conversion paths can
//! produce. It serializes as its display string so Tauri command wrappers can
//! return it directly without changing the React error shape.

use shakmaty::Chess;

#[derive(Debug, thiserror::Error)]
pub enum DbError {
    #[error(transparent)]
    Io(#[from] std::io::Error),

    #[error(transparent)]
    DuckDb(#[from] Box<duckdb::Error>),

    #[error(transparent)]
    R2d2(#[from] Box<r2d2::Error>),

    #[error(transparent)]
    Fen(#[from] Box<shakmaty::fen::ParseFenError>),

    #[error(transparent)]
    ChessPosition(#[from] Box<shakmaty::PositionError<Chess>>),

    #[error("No opening found")]
    NoOpeningFound,

    #[error("Players have already played against each other")]
    NotDistinctPlayers,

    #[error("Game not found: {0}")]
    GameNotFound(String),

    #[error("Operation cancelled")]
    Cancelled,
}

impl From<duckdb::Error> for DbError {
    fn from(value: duckdb::Error) -> Self {
        Self::DuckDb(Box::new(value))
    }
}

impl From<r2d2::Error> for DbError {
    fn from(value: r2d2::Error) -> Self {
        Self::R2d2(Box::new(value))
    }
}

impl From<shakmaty::fen::ParseFenError> for DbError {
    fn from(value: shakmaty::fen::ParseFenError) -> Self {
        Self::Fen(Box::new(value))
    }
}

impl From<shakmaty::PositionError<Chess>> for DbError {
    fn from(value: shakmaty::PositionError<Chess>) -> Self {
        Self::ChessPosition(Box::new(value))
    }
}

impl serde::Serialize for DbError {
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
        let error = DbError::GameNotFound("42".to_string());
        assert_eq!(
            serde_json::to_value(&error).unwrap(),
            serde_json::json!("Game not found: 42")
        );
        assert_eq!(
            serde_json::to_value(DbError::Cancelled).unwrap(),
            serde_json::json!("Operation cancelled")
        );
    }

    #[test]
    fn io_errors_convert_through_from() {
        let error: DbError = std::io::Error::new(std::io::ErrorKind::InvalidData, "bad pgn").into();
        assert!(error.to_string().contains("bad pgn"));
    }
}
