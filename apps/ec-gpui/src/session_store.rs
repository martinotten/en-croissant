//! Persisted tab/session store (`<profile>/tabs.json`).
//!
//! `SavedTabs` and `SavedTab` keep the existing versioned JSON shape
//! byte-compatible with preview profiles: version 1 and 2 files load, Mosaic
//! layouts (`windowsState` / `compactWindowsState`) are repaired leniently,
//! and `document_from_saved` restores files/new-tab/play snapshots.

use crate::document::{DatabaseOrigin, Document};
use crate::i18n::text as t;
use crate::layout_state::LayoutState;
use crate::profile_files::{atomic_write, json_bytes, read_optional_json};
use ec_domain::Tree;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Path, PathBuf};

const TABS_FILE: &str = "tabs.json";
pub(crate) const TABS_SCHEMA_VERSION: u32 = 2;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct SavedTab {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub origin: String,
    #[serde(default)]
    pub pgn: Option<String>,
    #[serde(default)]
    pub dirty: bool,
    #[serde(default)]
    pub position: Vec<usize>,
    #[serde(default)]
    pub practice_path: Option<Vec<usize>>,
    /// Origin file path/game number for `gameOrigin.kind == "file"` tabs
    /// (used to find migrated practice decks).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_path: Option<String>,
    #[serde(default)]
    pub game: i64,
    /// Board orientation for this tab.
    #[serde(default)]
    pub flipped: bool,
    /// Save fingerprint (mtime/length/content hash) captured at open or the
    /// last successful in-place save. Optional for compatibility with old
    /// `tabs.json` files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<crate::save::FileFingerprint>,
    /// Database game this tab was opened from, so saving and auto-save keep
    /// writing there after a restart. Absent in older files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database: Option<DatabaseOrigin>,
    /// GPUI play-tab snapshot (settings, clocks, moves and result) used to
    /// restore Play tabs from `tabs.json` without restarting engines.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub play: Option<crate::pages::play::PlaySnapshot>,
}

fn default_tabs_version() -> u32 {
    TABS_SCHEMA_VERSION
}

fn tabs_version_supported(version: u32) -> bool {
    (1..=TABS_SCHEMA_VERSION).contains(&version)
}

/// Restores Mosaic layouts leniently: unknown/duplicate panes are dropped and
/// percentages clamped instead of quarantining the whole session file.
fn deserialize_layout_state<'de, D>(deserializer: D) -> Result<Option<LayoutState>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<Value>::deserialize(deserializer)?;
    Ok(value.and_then(|value| LayoutState::repair_from_value(&value)))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct SavedTabs {
    #[serde(default = "default_tabs_version")]
    pub version: u32,
    #[serde(default)]
    pub tabs: Vec<SavedTab>,
    #[serde(default)]
    pub active: Option<String>,
    /// Active side-panel tab (`analysis`, `annotate`, `info`, `practice`,
    /// `database`). Absent in older files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub panel: Option<String>,
    /// Wide Mosaic layout (`left`/`topRight`/`bottomRight`). Absent in
    /// version-1 files.
    #[serde(
        default,
        rename = "windowsState",
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_layout_state"
    )]
    pub windows_state: Option<LayoutState>,
    /// Compact (<850px) Mosaic layout, persisted separately like React's
    /// `compactWindowsState` atom.
    #[serde(
        default,
        rename = "compactWindowsState",
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_layout_state"
    )]
    pub compact_windows_state: Option<LayoutState>,
}

impl Default for SavedTabs {
    fn default() -> Self {
        Self {
            version: TABS_SCHEMA_VERSION,
            tabs: Vec::new(),
            active: None,
            panel: None,
            windows_state: None,
            compact_windows_state: None,
        }
    }
}

pub(crate) fn read_saved_tabs(dir: &Path) -> Result<SavedTabs, String> {
    let tabs: SavedTabs = read_optional_json(&dir.join(TABS_FILE))?;
    if !tabs_version_supported(tabs.version) {
        return Err(format!("unsupported tabs file version {}", tabs.version));
    }
    Ok(tabs)
}

/// Atomically persists `tabs.json` in the GPUI profile directory.
pub(crate) fn write_saved_tabs(dir: &Path, tabs: &SavedTabs) -> Result<(), String> {
    if !tabs_version_supported(tabs.version) {
        return Err(format!("unsupported tabs file version {}", tabs.version));
    }
    let bytes = json_bytes(tabs)?;
    atomic_write(dir, &dir.join(TABS_FILE), &bytes)
}

pub(crate) fn tabs_file_path(dir: &Path) -> PathBuf {
    dir.join(TABS_FILE)
}

fn select_tree_path(tree: &mut Tree, path: &[usize]) {
    let mut node = 0;
    for &index in path {
        let Some(&child) = tree.nodes()[node].children.get(index) else {
            break;
        };
        node = child;
    }
    tree.select(node);
}

pub(crate) fn document_from_saved(tab: &SavedTab) -> Option<Document> {
    if tab.kind == "new" {
        let mut document = Document::new_tab_home();
        if !tab.name.trim().is_empty() {
            document.custom_title = Some(tab.name.clone());
        }
        document.saved_tab_id = Some(tab.id.clone());
        return Some(document);
    }
    let pgn = tab.pgn.as_ref()?;
    let mut tree = Tree::parse(pgn).ok()?;
    select_tree_path(&mut tree, &tab.position);
    let stored_path = tab
        .origin_path
        .as_deref()
        .filter(|path| !path.is_empty())
        .map(PathBuf::from);
    let game_index = tab.game.max(0) as usize;
    let stored_fingerprint = tab.fingerprint.clone();
    let mut missing_origin = false;
    let mut collection = None;
    let mut resolved_path = None;
    let mut fingerprint = None;
    if let Some(path) = stored_path {
        match crate::collection::Collection::open(path) {
            Ok(opened) if game_index < opened.len() => {
                resolved_path = opened.path().map(Path::to_path_buf);
                match stored_fingerprint {
                    Some(saved) => {
                        // Restore the exact baseline captured when the file was
                        // opened/last saved so external changes made while the
                        // app was closed are detected on the next save.
                        fingerprint = Some(saved);
                    }
                    None if tab.dirty => {
                        // Old tabs.json with a dirty tab but no baseline:
                        // leave the fingerprint unknown so the first save
                        // shows the conflict dialog (safe default).
                        fingerprint = None;
                    }
                    None => {
                        // Old clean tab: take a fresh baseline and reload the
                        // tree from the file if it differs from the stored
                        // snapshot.
                        fingerprint = opened.fingerprint().cloned();
                        if let Ok(mut file_tree) = opened.parse(game_index)
                            && file_tree.to_pgn() != tree.to_pgn()
                        {
                            select_tree_path(&mut file_tree, &tab.position);
                            tree = file_tree;
                        }
                    }
                }
                collection = Some(opened.into_arc());
            }
            _ => {
                // Keep the restored tree, but surface it as an unsaved
                // document when its origin file disappeared or no longer has
                // this game.
                missing_origin = true;
            }
        }
    }
    // A database that disappeared leaves an unsaved document, like a missing
    // PGN file, instead of an origin every save would fail on.
    let database = tab.database.clone().filter(|origin| origin.path.is_file());
    missing_origin |= tab.database.is_some() && database.is_none();
    let mut document = Document::new(
        tree,
        collection,
        if resolved_path.is_some() {
            game_index
        } else {
            0
        },
        resolved_path,
    );
    document.file_state = fingerprint;
    document.database = database;
    document.practice_path = tab.practice_path.clone();
    document.custom_title = Some(if tab.name.trim().is_empty() {
        t("New game").to_string()
    } else {
        tab.name.clone()
    });
    document.saved_tab_id = Some(tab.id.clone());
    document.restore_session_state(tab.dirty || missing_origin, tab.flipped);
    Some(document)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn existing_preview_tabs_and_layout_json_load() {
        let root = tempfile::tempdir().unwrap();
        let json = r#"{
            "version": 1,
            "tabs": [{
                "id": "legacy-tab",
                "name": "Legacy",
                "kind": "new",
                "origin": "new",
                "pgn": null,
                "dirty": false,
                "position": [],
                "game": 0,
                "flipped": false
            }],
            "active": "legacy-tab",
            "windowsState": {"currentNode": {"direction": "row", "first": "left", "second": "topRight", "splitPercentage": 55}},
            "compactWindowsState": {"currentNode": {"direction": "column", "first": "left", "second": "topRight"}}
        }"#;
        std::fs::write(tabs_file_path(root.path()), json).unwrap();
        let tabs = read_saved_tabs(root.path()).unwrap();
        assert_eq!(tabs.version, 1);
        assert_eq!(tabs.tabs.len(), 1);
        assert_eq!(tabs.active.as_deref(), Some("legacy-tab"));
        assert_eq!(
            tabs.windows_state
                .as_ref()
                .unwrap()
                .current_node
                .as_ref()
                .unwrap()
                .split_at(""),
            Some((crate::layout_state::LayoutDirection::Row, 55.0))
        );
        assert!(tabs.compact_windows_state.is_some());
        let duplicated = tabs.tabs[0].clone();
        let doc = document_from_saved(&duplicated).unwrap();
        assert!(doc.new_tab);
        assert_eq!(doc.saved_tab_id.as_deref(), Some("legacy-tab"));

        // Damaged/duplicate panes repair instead of rejecting the file.
        std::fs::write(
            tabs_file_path(root.path()),
            r#"{"version": 2, "tabs": [], "windowsState": {"currentNode": {"direction": "row", "first": "left", "second": "left"}}}"#,
        )
        .unwrap();
        let repaired = read_saved_tabs(root.path()).unwrap();
        assert_eq!(
            repaired
                .windows_state
                .unwrap()
                .current_node
                .unwrap()
                .leaves(),
            vec![crate::layout_state::PaneId::Left]
        );
    }
}
