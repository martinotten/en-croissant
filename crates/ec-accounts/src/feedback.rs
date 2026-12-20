//! Typed feedback messages ported from `src/application/feedback/feedback.ts`.
//!
//! The serde shapes match the TypeScript feedback payloads (`key` / `params`
//! and `tone` / `icon`) so a shell sink can forward them straight to the UI.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedbackText {
    pub key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub params: Option<BTreeMap<String, String>>,
}

impl FeedbackText {
    pub fn key(key: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            params: None,
        }
    }

    pub fn with_params<I, K, V>(key: impl Into<String>, params: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        let params = params
            .into_iter()
            .map(|(k, v)| (k.into(), v.into()))
            .collect();
        Self {
            key: key.into(),
            params: Some(params),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FeedbackTone {
    Info,
    Success,
    Error,
    Loading,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FeedbackIcon {
    Error,
    Success,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedbackMessage {
    pub title: FeedbackText,
    pub message: FeedbackText,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tone: Option<FeedbackTone>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icon: Option<FeedbackIcon>,
}

impl FeedbackMessage {
    fn error(title: FeedbackText, message: FeedbackText) -> Self {
        Self {
            title,
            message,
            tone: Some(FeedbackTone::Error),
            icon: Some(FeedbackIcon::Error),
        }
    }
}

/// Sink replacing the Tauri feedback/toast port.
pub trait FeedbackSink: Send + Sync {
    fn show(&self, _id: Option<&str>, _message: FeedbackMessage) {}

    fn update(&self, _id: &str, _message: FeedbackMessage) {}

    fn fail(&self, id: Option<&str>, message: FeedbackMessage);
}

#[derive(Clone, Copy, Debug, Default)]
pub struct NoopFeedbackSink;

impl FeedbackSink for NoopFeedbackSink {
    fn fail(&self, _id: Option<&str>, _message: FeedbackMessage) {}
}

pub fn chess_com_event_url_not_supported() -> FeedbackMessage {
    FeedbackMessage::error(
        FeedbackText::key("Feedback.ChessComEventUrlNotSupported"),
        FeedbackText::key("Feedback.ChessComEventUrlNotSupportedMessage"),
    )
}

pub fn chess_com_unsupported_url() -> FeedbackMessage {
    FeedbackMessage::error(
        FeedbackText::key("Feedback.ChessComUnsupportedUrl"),
        FeedbackText::key("Feedback.ChessComUnsupportedUrlMessage"),
    )
}

pub fn chess_com_fetch_failed(url: &str) -> FeedbackMessage {
    FeedbackMessage::error(
        FeedbackText::key("Feedback.ChessComFetchFailed"),
        FeedbackText::with_params("Feedback.ChessComGameNotFound", [("url", url)]),
    )
}

pub fn chess_com_invalid_response(url: &str) -> FeedbackMessage {
    FeedbackMessage::error(
        FeedbackText::key("Feedback.ChessComFetchFailed"),
        FeedbackText::with_params("Feedback.ChessComInvalidResponse", [("url", url)]),
    )
}

pub fn chess_com_account_not_found(username: &str) -> FeedbackMessage {
    FeedbackMessage::error(
        FeedbackText::key("Feedback.ChessComAccountFetchFailed"),
        FeedbackText::with_params("Feedback.ChessComAccountNotFound", [("username", username)]),
    )
}

pub fn chess_com_account_invalid_response(username: &str) -> FeedbackMessage {
    FeedbackMessage::error(
        FeedbackText::key("Feedback.ChessComAccountFetchFailed"),
        FeedbackText::with_params(
            "Feedback.ChessComAccountInvalidResponse",
            [("username", username)],
        ),
    )
}

pub fn lichess_account_not_found(username: &str) -> FeedbackMessage {
    FeedbackMessage::error(
        FeedbackText::key("Feedback.LichessAccountFetchFailed"),
        FeedbackText::with_params("Feedback.LichessAccountNotFound", [("username", username)]),
    )
}

pub fn chess_com_games_not_found(username: &str, archive: &str) -> FeedbackMessage {
    FeedbackMessage::error(
        FeedbackText::key("Feedback.ChessComGamesFetchFailed"),
        FeedbackText::with_params(
            "Feedback.ChessComGamesNotFound",
            [("username", username), ("archive", archive)],
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn feedback_messages_serialize_to_the_ts_wire_shape() {
        let message = chess_com_games_not_found("Player", "https://archive");
        let json = serde_json::to_value(&message).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "title": { "key": "Feedback.ChessComGamesFetchFailed" },
                "message": {
                    "key": "Feedback.ChessComGamesNotFound",
                    "params": { "username": "Player", "archive": "https://archive" }
                },
                "tone": "error",
                "icon": "error"
            })
        );
    }

    #[test]
    fn noop_feedback_accepts_messages() {
        NoopFeedbackSink.fail(None, chess_com_unsupported_url());
    }
}
