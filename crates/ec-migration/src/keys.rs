//! Exporter allowlist and per-key disposition for the GPUI target.
//!
//! These constants mirror `src/application/migration/exportMigration.ts`.

use serde_json::Value;

pub const SNAPSHOT_FORMAT: &str = "encroissant-migration";
pub const SNAPSHOT_VERSION: u32 = 1;

/// Dynamic localStorage key prefixes exported by v1 (`deck-<file>-<game>`).
pub const LOCAL_STORAGE_ALLOWLIST_PREFIXES: &[&str] = &[ec_practice::DECK_STORAGE_KEY_PREFIX];

/// Keys safe to move to the native app. Keep this explicit and sorted in the
/// same grouped order as the TypeScript exporter.
pub const LOCAL_STORAGE_ALLOWLIST: &[&str] = &[
    // App and board preferences.
    "mantine-color-scheme",
    "mantine-primary-color",
    "native-bar",
    "show-sidebar",
    "show-tabbar",
    "telemetry-enabled",
    "auto-save",
    "default-panel-tab",
    "move-method",
    "piece-animation",
    "move-input",
    "show-dests",
    "move-highlight",
    "snap-dests",
    "show-arrows",
    "show-consecutive-arrows",
    "show-variation-arrows",
    "erase-drawables-on-click",
    "auto-promote",
    "board-scroll",
    "material-display",
    "forced-ep",
    "show-coordinates-v2",
    "piece-set",
    "board-image",
    "is-3d",
    "preview-board-on-hover",
    "flip-board-after-move",
    // Notation and sound.
    "table-view",
    "font-size",
    "move-notation",
    "spell-check",
    "sound-collection",
    "sound-volume",
    // Game defaults.
    "game-input-color",
    "game-player1-settings",
    "game-player2-settings",
    "game-same-time-control",
    "game-opening-book-path",
    "game-opening-book-enabled",
    "game-opening-book-max-ply",
    // Practice and puzzle preferences.
    "coverage-min-games",
    "practice-auto-difficulty",
    "puzzle-db",
    "hide-puzzle-rating",
    "progressive-puzzles",
    "puzzle-jump-immediately",
    "track-puzzle-time",
    "puzzle-ratings",
    "puzzle-theme",
    // Panel and layout preferences.
    "reference-database",
    "lichess-all-options",
    "lichess-master-options",
    "detached-engine",
    "report-settings",
    "windowsState",
    "compactWindowsState",
    // Keybindings, recent files and custom directories.
    "keybinds",
    "recent-files",
    "document-dir",
    "databases-dir",
    "engines-dir",
    "puzzles-dir",
    // Interface language.
    "i18nextLng",
];

pub const SESSION_STORAGE_ALLOWLIST: &[&str] = &["tabs", "activeTab"];

/// Credential-bearing keys that must never be read into an export.
pub const EXCLUDED_CREDENTIAL_KEYS: &[&str] = &["sessions"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyDisposition {
    Mapped,
    NotYetSupported,
    Obsolete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyMetadata {
    pub disposition: KeyDisposition,
    pub reason: &'static str,
}

const fn mapped(reason: &'static str) -> KeyMetadata {
    KeyMetadata {
        disposition: KeyDisposition::Mapped,
        reason,
    }
}

const fn not_yet(reason: &'static str) -> KeyMetadata {
    KeyMetadata {
        disposition: KeyDisposition::NotYetSupported,
        reason,
    }
}

const fn obsolete(reason: &'static str) -> KeyMetadata {
    KeyMetadata {
        disposition: KeyDisposition::Obsolete,
        reason,
    }
}

/// Disposition of an allowlisted localStorage key in the GPUI import plan.
pub fn local_key_metadata(key: &str) -> Option<KeyMetadata> {
    Some(match key {
        "show-dests" => mapped("GPUI preferences.show_dests"),
        "move-highlight" => mapped("GPUI preferences.move_highlight"),
        "piece-set" => mapped("GPUI preferences.piece_set (staunty, cburnett)"),
        "board-image" => mapped("GPUI preferences.theme board colors"),
        "move-notation" => mapped("GPUI preferences.notation (letters, symbols)"),
        "coverage-min-games" => mapped("GPUI practice coverage_min_games"),
        "practice-auto-difficulty" => mapped("GPUI practice auto_difficulty"),
        "puzzle-db" => mapped("GPUI puzzles.json selected database"),
        "hide-puzzle-rating" => mapped("GPUI puzzles.json hide_rating"),
        "progressive-puzzles" => mapped("GPUI puzzles.json progressive"),
        "puzzle-jump-immediately" => mapped("GPUI puzzles.json jump_immediately"),
        "track-puzzle-time" => mapped("GPUI puzzles.json track_time"),
        "puzzle-ratings" => mapped("GPUI puzzles.json min_rating/max_rating"),
        "puzzle-theme" => mapped("GPUI puzzles.json theme"),
        "reference-database" => mapped("GPUI databases.json reference"),
        "i18nextLng" => mapped("GPUI preferences.locale (en, de, fr)"),
        "keybinds" => mapped("GPUI preferences.shortcuts"),
        "recent-files" => mapped("GPUI preferences.recent"),
        "sound-collection" => mapped("GPUI preferences.sound_collection"),
        "sound-volume" => mapped("GPUI preferences.sound_volume"),
        "document-dir" => mapped("GPUI custom document directory"),
        "databases-dir" => mapped("GPUI custom databases directory"),
        "engines-dir" => mapped("GPUI custom engines directory"),
        "puzzles-dir" => mapped("GPUI custom puzzles directory"),

        "native-bar" => obsolete("Tauri window chrome only; GPUI draws its own chrome"),
        "mantine-color-scheme" => {
            not_yet("GPUI has fixed dark chrome; light/dark selection is not persisted")
        }
        "mantine-primary-color" => not_yet("GPUI uses a fixed blue accent"),
        "show-sidebar" => not_yet("GPUI sidebar visibility is not configurable"),
        "show-tabbar" => not_yet("GPUI tab bar visibility is not configurable"),
        "telemetry-enabled" => not_yet("GPUI has no telemetry setting"),
        "auto-save" => not_yet("GPUI save/auto-save options are not persisted yet"),
        "default-panel-tab" => not_yet("GPUI panel selection is fixed per tab"),
        "move-method" => not_yet("GPUI board input method preference is not persisted yet"),
        "piece-animation" => not_yet("GPUI piece animation settings are not implemented"),
        "move-input" => not_yet("GPUI typing move input is not implemented"),
        "snap-dests" => not_yet("GPUI arrow snapping preference is not implemented"),
        "show-arrows" => not_yet("GPUI arrow display preferences are not implemented"),
        "show-consecutive-arrows" => {
            not_yet("GPUI consecutive arrow preferences are not implemented")
        }
        "show-variation-arrows" => not_yet("GPUI variation arrow preferences are not implemented"),
        "erase-drawables-on-click" => not_yet("GPUI drawable erasing behavior is not configurable"),
        "auto-promote" => not_yet("GPUI auto-promote preference is not persisted"),
        "board-scroll" => not_yet("GPUI board scroll preference is not persisted"),
        "material-display" => not_yet("GPUI material display preference is not implemented"),
        "forced-ep" => not_yet("GPUI forced en-passant preference is not implemented"),
        "show-coordinates-v2" => not_yet("GPUI coordinate display preference is not persisted"),
        "is-3d" => not_yet("GPUI renders the 2D board only"),
        "preview-board-on-hover" => not_yet("GPUI hover preview preference is not implemented"),
        "flip-board-after-move" => not_yet("GPUI flip-after-move preference is not implemented"),
        "table-view" => not_yet("GPUI notation table view is not implemented"),
        "font-size" => not_yet("GPUI font size is not configurable yet"),
        "spell-check" => not_yet("GPUI comment spell checking is not implemented"),
        "game-input-color" => not_yet("GPUI play setup preferences are not persisted yet"),
        "game-player1-settings" => not_yet("GPUI play setup player settings are not persisted yet"),
        "game-player2-settings" => not_yet("GPUI play setup player settings are not persisted yet"),
        "game-same-time-control" => not_yet("GPUI play time controls are not persisted yet"),
        "game-opening-book-path" => not_yet("GPUI opening book in play is not implemented"),
        "game-opening-book-enabled" => not_yet("GPUI opening book in play is not implemented"),
        "game-opening-book-max-ply" => not_yet("GPUI opening book in play is not implemented"),
        "lichess-all-options" => not_yet("GPUI database panel options are not persisted yet"),
        "lichess-master-options" => not_yet("GPUI database panel options are not persisted yet"),
        "detached-engine" => not_yet("GPUI detached analysis engine is not implemented"),
        "report-settings" => mapped(
            "GPUI preferences.report (novelty, reversed, variations, go_mode, go_value, engine)",
        ),
        "windowsState" => not_yet("GPUI does not persist Tauri Mosaic layout state"),
        "compactWindowsState" => not_yet("GPUI does not persist Tauri Mosaic compact layout state"),
        _ => return None,
    })
}

/// True when a JSON object key looks like a credential or secret. Values are
/// never inspected, only key names, so user comments are never mistaken for
/// tokens.
pub fn is_credential_key(key: &str) -> bool {
    let normalized: String = key
        .chars()
        .filter(|character| character.is_ascii_alphanumeric())
        .map(|character| character.to_ascii_lowercase())
        .collect();
    if EXCLUDED_CREDENTIAL_KEYS
        .iter()
        .any(|excluded| normalized == *excluded)
    {
        return true;
    }
    normalized == "session"
        || normalized.contains("token")
        || normalized.contains("secret")
        || normalized.contains("password")
        || normalized.contains("credential")
        || normalized.contains("authorization")
        || normalized.contains("apikey")
        || normalized.contains("privatekey")
}

/// Finds the first credential-looking object key in a JSON value. Returns a
/// path like `$.localStorage.sessions[0].lichess.accessToken` (key names only,
/// never values) so callers can report a rejection without echoing secrets.
pub fn find_credential_path(value: &Value, path: &str) -> Option<String> {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                let child_path = format!("{path}.{key}");
                if is_credential_key(key) {
                    return Some(child_path);
                }
                if let Some(found) = find_credential_path(child, &child_path) {
                    return Some(found);
                }
            }
            None
        }
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                if let Some(found) = find_credential_path(item, &format!("{path}[{index}]")) {
                    return Some(found);
                }
            }
            None
        }
        _ => None,
    }
}

/// Scans a JSON-encoded storage string for credential-looking keys. Raw
/// non-JSON values (for example Mantine's color scheme string) return `None`.
pub fn find_credential_in_raw(raw: &str, path: &str) -> Option<String> {
    let trimmed = raw.trim_start();
    if !(trimmed.starts_with('{') || trimmed.starts_with('[')) {
        return None;
    }
    let value: Value = serde_json::from_str(raw).ok()?;
    find_credential_path(&value, path)
}
