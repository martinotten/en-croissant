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
    "letters",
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
        "piece-set" => mapped("GPUI preferences.piece_set (25 licensed 2D sets)"),
        "board-image" => mapped("GPUI preferences.board_image and board colors theme"),
        "letters" => mapped("GPUI preferences.notation (letters, symbols, lan)"),
        "move-notation" => mapped("GPUI preferences.notation (legacy key; letters, symbols, lan)"),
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
        "mantine-color-scheme" => mapped("GPUI preferences.app_theme (light, dark, auto)"),
        "mantine-primary-color" => mapped("GPUI preferences.accent_color"),
        "show-sidebar" => mapped("GPUI preferences.show_sidebar"),
        "show-tabbar" => mapped("GPUI preferences.show_tab_bar"),
        "telemetry-enabled" => mapped("GPUI preferences.telemetry_enabled"),
        "auto-save" => mapped("GPUI preferences.auto_save"),
        "default-panel-tab" => mapped("GPUI preferences.default_panel_tab"),
        "move-method" => mapped("GPUI preferences.move_method"),
        "piece-animation" => mapped("GPUI preferences.piece_animation"),
        "move-input" => mapped("GPUI preferences.move_input"),
        "snap-dests" => mapped("GPUI preferences.snap_arrows"),
        "show-arrows" => mapped("GPUI preferences.show_arrows"),
        "show-consecutive-arrows" => mapped("GPUI preferences.show_consecutive_arrows"),
        "show-variation-arrows" => mapped("GPUI preferences.show_variation_arrows"),
        "erase-drawables-on-click" => mapped("GPUI preferences.erase_drawables_on_click"),
        "auto-promote" => mapped("GPUI preferences.auto_promote"),
        "board-scroll" => mapped("GPUI preferences.board_scroll"),
        "material-display" => mapped("GPUI preferences.material_display"),
        "forced-ep" => mapped("GPUI preferences.forced_en_passant"),
        "show-coordinates-v2" => mapped("GPUI preferences.show_coordinates"),
        "is-3d" => mapped("GPUI preferences.is_3d"),
        "preview-board-on-hover" => mapped("GPUI preferences.preview_board_on_hover"),
        "flip-board-after-move" => mapped("GPUI preferences.flip_board_after_move"),
        "table-view" => {
            not_yet("GPUI notation table view is per-tab and not persisted in preferences")
        }
        "font-size" => mapped("GPUI preferences.font_size"),
        "spell-check" => mapped("GPUI preferences.spell_check"),
        "game-input-color" => not_yet("GPUI play setup preferences are not persisted yet"),
        "game-player1-settings" => not_yet("GPUI play setup player settings are not persisted yet"),
        "game-player2-settings" => not_yet("GPUI play setup player settings are not persisted yet"),
        "game-same-time-control" => not_yet("GPUI play time controls are not persisted yet"),
        "game-opening-book-path" => not_yet("GPUI opening book in play is not implemented"),
        "game-opening-book-enabled" => not_yet("GPUI opening book in play is not implemented"),
        "game-opening-book-max-ply" => not_yet("GPUI opening book in play is not implemented"),
        "lichess-all-options" => {
            not_yet("GPUI database panel options live in database-panel.json, not preferences")
        }
        "lichess-master-options" => {
            not_yet("GPUI database panel options live in database-panel.json, not preferences")
        }
        "detached-engine" => mapped("GPUI preferences.detached_engine"),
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
