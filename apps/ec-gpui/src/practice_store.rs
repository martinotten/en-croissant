//! Native practice profile persistence under `<profile>/practice/`.
//!
//! `settings.json` stores the native practice settings; `decks.json` stores
//! the canonical `deck-<file>-<game>` storage keys mapped to the exact compact
//! `PracticeData::to_storage_json()` strings written by earlier preview
//! profiles. Both shapes remain byte-compatible.

use crate::profile_files::{atomic_write, json_bytes, read_optional_json};
use ec_practice::PracticeData;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

const PRACTICE_DIR: &str = "practice";
const PRACTICE_DECKS_FILE: &str = "decks.json";
const PRACTICE_SETTINGS_FILE: &str = "settings.json";
const DECKS_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PracticeSettingsStore {
    #[serde(default = "default_coverage_min_games")]
    pub(crate) coverage_min_games: i64,
    #[serde(default = "default_auto_difficulty")]
    pub(crate) auto_difficulty: String,
}

fn default_coverage_min_games() -> i64 {
    ec_practice::COVERAGE_MIN_GAMES_DEFAULT
}

fn default_auto_difficulty() -> String {
    ec_practice::PRACTICE_AUTO_DIFFICULTY_DEFAULT.to_string()
}

impl Default for PracticeSettingsStore {
    fn default() -> Self {
        Self {
            coverage_min_games: default_coverage_min_games(),
            auto_difficulty: default_auto_difficulty(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct PracticeDecksStore {
    #[serde(default = "default_decks_version")]
    pub(crate) version: u32,
    /// Canonical `deck-<file>-<game>` storage key -> `PracticeData` storage
    /// JSON string (the exact compact `ec-practice` localStorage format).
    #[serde(default)]
    pub(crate) decks: BTreeMap<String, String>,
}

fn default_decks_version() -> u32 {
    DECKS_SCHEMA_VERSION
}

impl Default for PracticeDecksStore {
    fn default() -> Self {
        Self {
            version: DECKS_SCHEMA_VERSION,
            decks: BTreeMap::new(),
        }
    }
}

#[allow(dead_code)]
#[derive(Debug, Clone, Default)]
pub(crate) struct PracticeStateLoaded {
    pub(crate) settings: PracticeSettingsStore,
    pub(crate) decks: BTreeMap<String, PracticeData>,
}

/// Reads only `practice/settings.json` (defaults when absent).
pub(crate) fn read_practice_settings(dir: &Path) -> Result<PracticeSettingsStore, String> {
    read_optional_json(&dir.join(PRACTICE_DIR).join(PRACTICE_SETTINGS_FILE))
}

/// Loads the practice settings and decks from `<profile>/practice/`.
pub(crate) fn read_practice_state(dir: &Path) -> Result<PracticeStateLoaded, String> {
    let practice_dir = dir.join(PRACTICE_DIR);
    let settings: PracticeSettingsStore = read_practice_settings(dir)?;
    let decks_store: PracticeDecksStore =
        read_optional_json(&practice_dir.join(PRACTICE_DECKS_FILE))?;
    let mut decks = BTreeMap::new();
    for (key, raw) in &decks_store.decks {
        if ec_practice::parse_deck_storage_key(key).is_none() {
            return Err(format!("invalid practice deck key `{key}`"));
        }
        let data = PracticeData::from_storage_json(raw)
            .map_err(|error| format!("invalid practice deck `{key}`: {error}"))?;
        decks.insert(key.clone(), data);
    }
    Ok(PracticeStateLoaded { settings, decks })
}

pub(crate) fn read_practice_decks(dir: &Path) -> Result<BTreeMap<String, PracticeData>, String> {
    Ok(read_practice_state(dir)?.decks)
}

/// Persists one deck into `<profile>/practice/decks.json` in the exact
/// storage format (`deck-<file>-<game>` -> compact
/// `PracticeData::to_storage_json()`), preserving other decks/settings.
pub(crate) fn save_practice_deck(dir: &Path, key: &str, data: &PracticeData) -> Result<(), String> {
    let practice_dir = dir.join(PRACTICE_DIR);
    let decks_path = practice_dir.join(PRACTICE_DECKS_FILE);
    let mut decks: PracticeDecksStore = read_optional_json(&decks_path)?;
    if decks.version != DECKS_SCHEMA_VERSION {
        return Err(format!(
            "unsupported practice decks file version {}",
            decks.version
        ));
    }
    let raw = data
        .to_storage_json()
        .map_err(|error| format!("invalid practice deck: {error}"))?;
    decks.decks.insert(key.to_string(), raw);
    atomic_write(dir, &decks_path, &json_bytes(&decks)?)
}

/// Persists practice settings to `<profile>/practice/settings.json`.
pub(crate) fn save_practice_settings(
    dir: &Path,
    settings: &PracticeSettingsStore,
) -> Result<(), String> {
    let path = dir.join(PRACTICE_DIR).join(PRACTICE_SETTINGS_FILE);
    atomic_write(dir, &path, &json_bytes(settings)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn existing_preview_practice_json_loads() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path();
        std::fs::create_dir_all(dir.join("practice")).unwrap();
        std::fs::write(
            dir.join("practice/settings.json"),
            r#"{"coverage_min_games": 25, "auto_difficulty": "3"}"#,
        )
        .unwrap();
        let settings = read_practice_settings(dir).unwrap();
        assert_eq!(settings.coverage_min_games, 25);
        assert_eq!(settings.auto_difficulty, "3");

        let data = PracticeData::default();
        let raw = data.to_storage_json().unwrap();
        let decks = serde_json::json!({
            "version": 1,
            "decks": {"deck-/games/repertoire.pgn-0": raw}
        });
        std::fs::write(
            dir.join("practice/decks.json"),
            serde_json::to_vec_pretty(&decks).unwrap(),
        )
        .unwrap();
        let state = read_practice_state(dir).unwrap();
        assert_eq!(state.settings.coverage_min_games, 25);
        assert!(state.decks.contains_key("deck-/games/repertoire.pgn-0"));

        let updated = PracticeSettingsStore {
            coverage_min_games: 30,
            auto_difficulty: "2".into(),
        };
        save_practice_settings(dir, &updated).unwrap();
        save_practice_deck(dir, "deck-a.pgn-2", &data).unwrap();
        assert_eq!(read_practice_settings(dir).unwrap().coverage_min_games, 30);
        assert!(
            read_practice_decks(dir)
                .unwrap()
                .contains_key("deck-a.pgn-2")
        );
    }
}
