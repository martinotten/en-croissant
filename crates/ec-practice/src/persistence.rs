//! Storage contracts for persisted practice/repertoire data.
//!
//! The React app persists practice decks in `localStorage` under
//! `deck-${file}-${game}` using `createZodStorage` around `JSON.stringify`.
//! Dates in ts-fsrs `Card`/`ReviewLog` values are JavaScript `Date` objects, so
//! `JSON.stringify` stores them as JavaScript ISO-8601 UTC strings with
//! milliseconds (`2026-01-15T12:00:00.000Z`). The `serde` implementations on
//! [`crate::Position`] and [`crate::PracticeLog`] read and write exactly that
//! shape, including omitting `last_review` when it is unset.

use ec_puzzles::Grade;
use serde::de::{self, Deserializer};
use serde::ser::Serializer;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::deck::PracticeData;

/// Prefix of the localStorage key for a practice deck.
pub const DECK_STORAGE_KEY_PREFIX: &str = "deck-";
/// Practice preference: minimum reference-database games for coverage/gaps.
pub const COVERAGE_MIN_GAMES_STORAGE_KEY: &str = "coverage-min-games";
/// Default value of `coverage-min-games`.
pub const COVERAGE_MIN_GAMES_DEFAULT: i64 = 50;
/// Practice preference: automatic grade after a correct answer (`"none"` or
/// `"1"`..`"4"`).
pub const PRACTICE_AUTO_DIFFICULTY_STORAGE_KEY: &str = "practice-auto-difficulty";
/// Default value of `practice-auto-difficulty`.
pub const PRACTICE_AUTO_DIFFICULTY_DEFAULT: &str = "none";
/// Version written by `newTreeSessionValue`/zustand persist for tab trees.
pub const TREE_SESSION_VERSION: u32 = 0;

/// Key used by `deckAtomFamily({ file, game })`.
pub fn deck_storage_key(file: &str, game: i64) -> String {
    format!("{DECK_STORAGE_KEY_PREFIX}{file}-{game}")
}

/// Parses a dynamic practice deck key `deck-<file>-<game>` into its file and
/// game number (the inverse of [`deck_storage_key`]).
pub fn parse_deck_storage_key(key: &str) -> Option<(String, i64)> {
    let rest = key.strip_prefix(DECK_STORAGE_KEY_PREFIX)?;
    let (file, game) = rest.rsplit_once('-')?;
    let game: i64 = game.parse().ok()?;
    if game < 0 {
        return None;
    }
    if deck_storage_key(file, game) != key {
        return None;
    }
    Some((file.to_string(), game))
}

/// Outcome of reading a deck out of storage with the shipping app's
/// reset-on-invalid behaviour.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct DeckStorageRead {
    pub data: PracticeData,
    /// True when the stored value was missing/invalid/top-level malformed and
    /// `createZodStorage` would write the empty deck back.
    pub reset: bool,
}

impl PracticeData {
    /// Parses the JSON stored under a `deck-...` key.
    ///
    /// Unknown fields are ignored (the zod schema strips unknown top-level and
    /// position keys), while malformed dates/states/cards/logs are rejected.
    pub fn from_storage_json(raw: &str) -> Result<Self, crate::PracticeError> {
        Ok(serde_json::from_str::<PracticeData>(raw)?)
    }

    /// Serializes the deck in the exact compact `JSON.stringify` shape used by
    /// the shipping app.
    pub fn to_storage_json(&self) -> Result<String, crate::PracticeError> {
        Ok(serde_json::to_string(self)?)
    }

    /// Reads a deck, returning an empty deck when absent.
    pub fn load_from_storage(raw: Option<&str>) -> Self {
        raw.and_then(|value| Self::from_storage_json(value).ok())
            .unwrap_or_default()
    }

    /// Mimics `createZodStorage.getItem` for the practice deck schema:
    /// missing storage yields the initial empty deck without a rewrite;
    /// invalid JSON or schema violations yield the empty deck with
    /// `reset = true` so the caller can persist the reset value.
    pub fn read_from_storage(raw: Option<&str>) -> DeckStorageRead {
        match raw {
            None => DeckStorageRead {
                data: PracticeData::default(),
                reset: false,
            },
            Some(value) => match Self::from_storage_json(value) {
                Ok(data) => DeckStorageRead { data, reset: false },
                Err(_) => DeckStorageRead {
                    data: PracticeData::default(),
                    reset: true,
                },
            },
        }
    }
}

/// Automatic difficulty rating after a correct answer
/// (`"none" | "1" | "2" | "3" | "4"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PracticeAutoDifficulty {
    #[default]
    None,
    Again,
    Hard,
    Good,
    Easy,
}

impl PracticeAutoDifficulty {
    pub fn from_storage_value(value: &str) -> Option<Self> {
        match value {
            "none" => Some(Self::None),
            "1" => Some(Self::Again),
            "2" => Some(Self::Hard),
            "3" => Some(Self::Good),
            "4" => Some(Self::Easy),
            _ => None,
        }
    }

    pub fn as_storage_value(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Again => "1",
            Self::Hard => "2",
            Self::Good => "3",
            Self::Easy => "4",
        }
    }

    pub fn grade(self) -> Option<Grade> {
        match self {
            Self::None => None,
            Self::Again => Some(Grade::Again),
            Self::Hard => Some(Grade::Hard),
            Self::Good => Some(Grade::Good),
            Self::Easy => Some(Grade::Easy),
        }
    }

    pub fn parse_json(raw: &str) -> Option<Self> {
        let value: Value = serde_json::from_str(raw).ok()?;
        value.as_str().and_then(Self::from_storage_value)
    }
}

impl Serialize for PracticeAutoDifficulty {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_storage_value())
    }
}

impl<'de> Deserialize<'de> for PracticeAutoDifficulty {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::from_storage_value(&value)
            .ok_or_else(|| de::Error::custom(format!("invalid practice auto difficulty: {value}")))
    }
}

/// Practice fields read from a persisted tab tree session
/// (`sessionStorage[tabId]` shape `{ version, state: { practicePath?, ... } }`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeSessionPractice {
    pub version: Option<u32>,
    /// `state.practicePath`: absent/null is `None`, a saved drill branch is
    /// `Some(path)`.
    pub practice_path: Option<Vec<usize>>,
}

/// Extracts the persisted practice branch from a `treeSessionStorage` value.
///
/// Mirrors `treeSessionStorage.getItem`/zustand persist: truncated or invalid
/// JSON yields `None`; a numeric version different from
/// [`TREE_SESSION_VERSION`] is rejected as a stale hydration. A state without
/// `practicePath` (or `practicePath: null`) is valid and yields
/// `practice_path: None`.
pub fn parse_tree_session_practice(raw: &str) -> Option<TreeSessionPractice> {
    let value: Value = serde_json::from_str(raw).ok()?;
    let object = value.as_object()?;
    let version = match object.get("version") {
        None => None,
        Some(Value::Number(number)) => {
            let value = number.as_u64()?;
            let version = u32::try_from(value).ok()?;
            if version != TREE_SESSION_VERSION {
                return None;
            }
            Some(version)
        }
        Some(_) => return None,
    };
    let state = object.get("state")?.as_object()?;
    let practice_path = match state.get("practicePath") {
        None | Some(Value::Null) => None,
        Some(Value::Array(items)) => {
            let mut path = Vec::with_capacity(items.len());
            for item in items {
                let index = item.as_u64()?;
                path.push(usize::try_from(index).ok()?);
            }
            Some(path)
        }
        Some(_) => return None,
    };
    Some(TreeSessionPractice {
        version,
        practice_path,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_canonical_deck_storage_keys() {
        assert_eq!(
            parse_deck_storage_key("deck-/games/repertoire.pgn-0"),
            Some(("/games/repertoire.pgn".to_string(), 0))
        );
        assert_eq!(parse_deck_storage_key("deck--0"), Some((String::new(), 0)));
        assert_eq!(parse_deck_storage_key("deck-no-game"), None);
        assert_eq!(
            parse_deck_storage_key("deck-a-7"),
            Some(("a".to_string(), 7))
        );
        assert_eq!(parse_deck_storage_key("other-a-1"), None);
        assert_eq!(parse_deck_storage_key("deck-a-x"), None);
    }
}
