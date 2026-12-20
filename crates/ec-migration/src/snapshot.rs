//! Version 1 migration snapshot parsing and planning.
//!
//! The snapshot shape is the explicit allowlist from
//! `src/application/migration/exportMigration.ts`:
//!
//! - `localStorage: Record<string, string>`
//! - optional `sessionStorage: Record<string, string>`
//! - optional `trees: Record<string, { version?: 0, state }>`
//! - optional `missingTrees: string[]`
//!
//! Every exported value is validated on its own so one bad value only skips
//! that value. Unknown versions/formats are rejected as a whole.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use ec_practice::PracticeAutoDifficulty;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::MigrationError;
use crate::keybinds::plan_keybinds;
use crate::keys::{
    find_credential_in_raw, find_credential_path, is_credential_key, local_key_metadata,
    KeyDisposition, LOCAL_STORAGE_ALLOWLIST, SESSION_STORAGE_ALLOWLIST, SNAPSHOT_FORMAT,
    SNAPSHOT_VERSION,
};
use crate::layout::LayoutState;
use crate::plan::ImportPlan;
use crate::preferences::{
    map_imported_locale, parse_deck_storage_key, path_from_str, DirectoryKey, GameInputColor,
    ImportedFileMetadata, ImportedFileType, ImportedGameOrigin, ImportedTab, PlayOpponentSettings,
    RecentFile, RecentFileKind, ReportSettings, TabKind, DEFAULT_BOARD_IMAGE, DEFAULT_NOTATION,
    DEFAULT_PIECE_SET, DEFAULT_THEME, MAX_DEPTH, MAX_LINES, MIN_DEPTH, MIN_LINES,
};
use crate::report::{ImportReport, SkipReason, UnsupportedKind};
use crate::tree::{plan_tree_session, StoredTree, TREE_SESSION_VERSION};

/// Serde type for the version 1 exporter snapshot (all optional session
/// shapes included). Parsing for import goes through [`plan_import_value`] so
/// unknown keys and credentials can be reported individually instead of
/// failing the whole document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MigrationExportV1 {
    pub format: String,
    pub version: u32,
    pub exported_at: String,
    pub local_storage: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_storage: Option<BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trees: Option<BTreeMap<String, StoredTree>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub missing_trees: Option<Vec<String>>,
}

const TAURI_PIECE_SETS: &[&str] = &[
    "alpha",
    "anarcandy",
    "california",
    "cardinal",
    "cburnett",
    "chess7",
    "chessnut",
    "companion",
    "disguised",
    "dubrovny",
    "fantasy",
    "fresca",
    "gioco",
    "governor",
    "horsey",
    "icpieces",
    "kiwen-suwi",
    "kosal",
    "leipzig",
    "letter",
    "libra",
    "maestro",
    "merida",
    "pirouetti",
    "pixel",
    "reillycraig",
    "riohacha",
    "shapes",
    "spatial",
    "staunty",
    "tatiana",
];

/// 3D piece set names removed from the app for licensing. Stale exports
/// resolve to the default licensed 2D set instead of being carried forward.
const REMOVED_3D_PIECE_SETS: &[&str] = &[
    "Basic",
    "CubesAndPi",
    "Experimental",
    "Glass",
    "Metal",
    "ModernJade",
    "ModernWood",
    "RedVBlue",
    "Staunton",
    "Trimmed",
    "Wood",
];

const TAURI_BOARD_IMAGES_2D: &[&str] = &[
    "blue.png",
    "blue2.jpg",
    "blue3.jpg",
    "blue4.svg",
    "blue-marble.jpg",
    "canvas2.jpg",
    "wood.jpg",
    "wood2.jpg",
    "wood3.jpg",
    "wood4.jpg",
    "maple.jpg",
    "maple2.jpg",
    "leather.jpg",
    "green.png",
    "brown.png",
    "pink-pyramid.png",
    "marble.jpg",
    "green-plastic.png",
    "grey.jpg",
    "metal.jpg",
    "olive.jpg",
    "newspaper.svg",
    "purple.png",
    "purple-diag.png",
    "ic.png",
    "horsey.jpg",
    "gray.svg",
];

/// 3D board image names removed from the app for licensing. Stale exports
/// resolve to the default licensed 2D board instead of being carried forward.
const REMOVED_3D_BOARD_IMAGES: &[&str] = &[
    "Black-White-Aluminium.png",
    "Brushed-Aluminium.png",
    "China-Blue.png",
    "China-Green.png",
    "China-Grey.png",
    "China-Scarlet.png",
    "China-Yellow.png",
    "Classic-Blue.png",
    "Glass.png",
    "Gold-Silver.png",
    "Green-Glass.png",
    "Jade.png",
    "Light-Wood.png",
    "Marble.png",
    "Power-Coated.png",
    "Purple-Black.png",
    "Rosewood.png",
    "Wax.png",
    "Wood-Glass.png",
    "Woodi.png",
];

const BOOLEAN_KEYS: &[&str] = &[
    "native-bar",
    "show-sidebar",
    "show-tabbar",
    "telemetry-enabled",
    "auto-save",
    "move-input",
    "snap-dests",
    "show-arrows",
    "show-consecutive-arrows",
    "show-variation-arrows",
    "erase-drawables-on-click",
    "auto-promote",
    "board-scroll",
    "forced-ep",
    "is-3d",
    "preview-board-on-hover",
    "flip-board-after-move",
    "table-view",
    "spell-check",
    "game-same-time-control",
    "game-opening-book-enabled",
];

fn parse_json(raw: &str) -> Result<Value, String> {
    serde_json::from_str(raw).map_err(|error| format!("invalid JSON: {error}"))
}

fn parse_json_string(raw: &str) -> Result<String, String> {
    match parse_json(raw)? {
        Value::String(text) => Ok(text),
        _ => Err("expected a JSON string".into()),
    }
}

fn parse_raw_or_json_string(raw: &str) -> Result<String, String> {
    if let Ok(value) = parse_json(raw) {
        return match value {
            Value::String(text) => Ok(text),
            _ => Err("expected a string".into()),
        };
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        Err("expected a non-empty string".into())
    } else {
        Ok(trimmed.to_string())
    }
}

fn parse_bool(raw: &str) -> Result<bool, String> {
    match parse_json(raw)? {
        Value::Bool(value) => Ok(value),
        _ => Err("expected a boolean".into()),
    }
}

fn parse_f64(raw: &str) -> Result<f64, String> {
    match parse_json(raw)? {
        Value::Number(number) => number
            .as_f64()
            .filter(|value| value.is_finite())
            .ok_or_else(|| "expected a finite number".into()),
        _ => Err("expected a number".into()),
    }
}

fn parse_i64(raw: &str) -> Result<i64, String> {
    match parse_json(raw)? {
        Value::Number(number) => number.as_i64().ok_or_else(|| "expected an integer".into()),
        _ => Err("expected an integer".into()),
    }
}

fn parse_optional_string(raw: &str) -> Result<Option<String>, String> {
    match parse_json(raw)? {
        Value::Null => Ok(None),
        Value::String(text) => Ok(Some(text)),
        _ => Err("expected a string or null".into()),
    }
}

fn parse_object(raw: &str) -> Result<Map<String, Value>, String> {
    match parse_json(raw)? {
        Value::Object(map) => Ok(map),
        _ => Err("expected a JSON object".into()),
    }
}

fn parse_optional_path(raw: &str) -> Result<Option<PathBuf>, String> {
    match parse_optional_string(raw)? {
        None => Ok(None),
        Some(text) => {
            if text.trim().is_empty() {
                return Err("path must not be empty".into());
            }
            path_from_str(&text).map(Some)
        }
    }
}

enum MappedOutcome {
    Imported(String),
    Skipped(SkipReason),
    Unsupported(String),
}

fn invalid(reason: impl Into<String>) -> MappedOutcome {
    MappedOutcome::Skipped(SkipReason::InvalidValue(reason.into()))
}

fn unsupported(reason: impl Into<String>) -> MappedOutcome {
    MappedOutcome::Unsupported(reason.into())
}

fn plan_bool(raw: &str, slot: &mut Option<bool>, field: &str) -> MappedOutcome {
    match parse_bool(raw) {
        Ok(value) => {
            *slot = Some(value);
            MappedOutcome::Imported(format!("preferences.{field} = {value}"))
        }
        Err(error) => invalid(error),
    }
}

fn plan_mapped_local_key(
    key: &str,
    raw: &str,
    plan: &mut ImportPlan,
    report: &mut ImportReport,
    base: &str,
) -> MappedOutcome {
    match key {
        "show-dests" => match parse_bool(raw) {
            Ok(value) => {
                plan.preferences.show_dests = Some(value);
                MappedOutcome::Imported(format!("preferences.show_dests = {value}"))
            }
            Err(error) => invalid(error),
        },
        "move-highlight" => match parse_bool(raw) {
            Ok(value) => {
                plan.preferences.move_highlight = Some(value);
                MappedOutcome::Imported(format!("preferences.move_highlight = {value}"))
            }
            Err(error) => invalid(error),
        },
        "piece-set" => match parse_json_string(raw) {
            Ok(value) if value.trim().is_empty() => invalid("piece set must not be empty"),
            Ok(value) if crate::preferences::SUPPORTED_PIECE_SETS.contains(&value.as_str()) => {
                plan.preferences.piece_set = Some(value.clone());
                MappedOutcome::Imported(format!("preferences.piece_set = {value}"))
            }
            Ok(value) if REMOVED_3D_PIECE_SETS.contains(&value.as_str()) => {
                plan.preferences.piece_set = Some(DEFAULT_PIECE_SET.to_string());
                unsupported(format!(
                    "3D piece set `{value}` was removed for licensing; mapped to default 2D piece set `{DEFAULT_PIECE_SET}`"
                ))
            }
            Ok(value) if TAURI_PIECE_SETS.contains(&value.as_str()) => unsupported(format!(
                "piece set `{value}` has non-free or unclear licence and is not bundled"
            )),
            Ok(value) => invalid(format!("unknown piece set `{value}`")),
            Err(error) => invalid(error),
        },
        "board-image" => match parse_json_string(raw) {
            Ok(value) if REMOVED_3D_BOARD_IMAGES.contains(&value.as_str()) => {
                plan.preferences.board_image = Some(DEFAULT_BOARD_IMAGE.to_string());
                plan.preferences.theme = Some("gray".to_string());
                unsupported(format!(
                    "3D board image `{value}` was removed for licensing; mapped to default 2D board `{DEFAULT_BOARD_IMAGE}`"
                ))
            }
            Ok(value) => {
                if !TAURI_BOARD_IMAGES_2D.contains(&value.as_str()) {
                    return invalid(format!("unknown board image `{value}`"));
                }
                plan.preferences.board_image = Some(value.clone());
                let mate = match value.as_str() {
                    "gray.svg" => Some("gray"),
                    "blue.png" | "blue2.jpg" | "blue3.jpg" | "blue4.svg" | "blue-marble.jpg" => {
                        Some("blue")
                    }
                    "wood.jpg" | "wood2.jpg" | "wood3.jpg" | "wood4.jpg" | "maple.jpg"
                    | "maple2.jpg" | "leather.jpg" | "brown.png" | "olive.jpg" => Some("walnut"),
                    "green.png" | "green-plastic.png" => Some("sage"),
                    _ => None,
                };
                match mate {
                    Some(theme) => {
                        plan.preferences.theme = Some(theme.to_string());
                        MappedOutcome::Imported(format!(
                            "preferences.board_image = {value}, preferences.theme = {theme}"
                        ))
                    }
                    None => MappedOutcome::Imported(format!(
                        "preferences.board_image = {value} (GPUI keeps the closest board palette)"
                    )),
                }
            }
            Err(error) => invalid(error),
        },
        "letters" | "move-notation" => match parse_json_string(raw) {
            Ok(value) if matches!(value.as_str(), "letters" | "symbols" | "lan") => {
                if key == "move-notation" && plan.preferences.notation.is_some() {
                    // The real React atom key is `letters`; the legacy
                    // `move-notation` alias must not override it.
                    MappedOutcome::Imported(String::new())
                } else {
                    plan.preferences.notation = Some(value.clone());
                    MappedOutcome::Imported(format!("preferences.notation = {value}"))
                }
            }
            Ok(value) => invalid(format!("unknown move notation `{value}`")),
            Err(error) => invalid(error),
        },
        "keybinds" => {
            if let Some(shortcuts) = plan_keybinds(raw, report, base) {
                plan.preferences.shortcuts = Some(shortcuts);
            }
            // Per-action entries were already reported inside plan_keybinds.
            MappedOutcome::Imported(String::new())
        }
        "recent-files" => {
            plan_recent_files(raw, base, plan, report);
            MappedOutcome::Imported(String::new())
        }
        "document-dir" => plan_custom_directory(raw, DirectoryKey::Document, plan),
        "databases-dir" => plan_custom_directory(raw, DirectoryKey::Databases, plan),
        "engines-dir" => plan_custom_directory(raw, DirectoryKey::Engines, plan),
        "puzzles-dir" => plan_custom_directory(raw, DirectoryKey::Puzzles, plan),
        "coverage-min-games" => match parse_i64(raw) {
            Ok(value) if (0..=1_000_000).contains(&value) => {
                plan.practice.coverage_min_games = Some(value);
                MappedOutcome::Imported(format!("practice.coverage_min_games = {value}"))
            }
            Ok(value) => invalid(format!("coverage-min-games out of range: {value}")),
            Err(error) => invalid(error),
        },
        "practice-auto-difficulty" => match PracticeAutoDifficulty::parse_json(raw) {
            Some(value) => {
                plan.practice.auto_difficulty = Some(value);
                MappedOutcome::Imported(format!(
                    "practice.auto_difficulty = {}",
                    value.as_storage_value()
                ))
            }
            None => invalid("practice-auto-difficulty must be none or 1..4"),
        },
        "puzzle-db" => match parse_optional_path(raw) {
            Ok(selected) => {
                let detail = selected
                    .as_ref()
                    .map(|path| format!("puzzles.selected = {}", path.display()))
                    .unwrap_or_else(|| "puzzles.selected = none".to_string());
                plan.puzzles.selected = Some(selected);
                MappedOutcome::Imported(detail)
            }
            Err(error) => invalid(error),
        },
        "hide-puzzle-rating" => match parse_bool(raw) {
            Ok(value) => {
                plan.puzzles.hide_rating = Some(value);
                MappedOutcome::Imported(format!("puzzles.hide_rating = {value}"))
            }
            Err(error) => invalid(error),
        },
        "progressive-puzzles" => match parse_bool(raw) {
            Ok(value) => {
                plan.puzzles.progressive = Some(value);
                MappedOutcome::Imported(format!("puzzles.progressive = {value}"))
            }
            Err(error) => invalid(error),
        },
        "puzzle-jump-immediately" => match parse_bool(raw) {
            Ok(value) => {
                plan.puzzles.jump_immediately = Some(value);
                MappedOutcome::Imported(format!("puzzles.jump_immediately = {value}"))
            }
            Err(error) => invalid(error),
        },
        "track-puzzle-time" => match parse_bool(raw) {
            Ok(value) => {
                plan.puzzles.track_time = Some(value);
                MappedOutcome::Imported(format!("puzzles.track_time = {value}"))
            }
            Err(error) => invalid(error),
        },
        "puzzle-ratings" => match parse_json(raw) {
            Ok(Value::Array(items)) if items.len() == 2 => {
                let first = items[0].as_u64();
                let second = items[1].as_u64();
                match (first, second) {
                    (Some(min), Some(max))
                        if min <= u16::MAX as u64 && max <= u16::MAX as u64 && min <= max =>
                    {
                        plan.puzzles.min_rating = Some(min as u16);
                        plan.puzzles.max_rating = Some(max as u16);
                        MappedOutcome::Imported(format!("puzzles rating range = {min}..{max}"))
                    }
                    _ => invalid("puzzle-ratings must be two ascending u16 integers"),
                }
            }
            Ok(_) => invalid("puzzle-ratings must be a two-element array"),
            Err(error) => invalid(error),
        },
        "puzzle-theme" => match parse_optional_string(raw) {
            Ok(None) => {
                plan.puzzles.theme = Some(None);
                MappedOutcome::Imported("puzzles.theme = none".to_string())
            }
            Ok(Some(text)) if text.trim().is_empty() => invalid("puzzle theme must not be empty"),
            Ok(Some(text)) => {
                plan.puzzles.theme = Some(Some(text.clone()));
                MappedOutcome::Imported(format!("puzzles.theme = {text}"))
            }
            Err(error) => invalid(error),
        },
        "reference-database" => match parse_optional_path(raw) {
            Ok(reference) => {
                let detail = reference
                    .as_ref()
                    .map(|path| format!("databases.reference = {}", path.display()))
                    .unwrap_or_else(|| "databases.reference = none".to_string());
                plan.databases.reference = Some(reference);
                MappedOutcome::Imported(detail)
            }
            Err(error) => invalid(error),
        },
        "lichess-all-options" => match crate::database_panel::LichessPanelOptions::from_react_json(raw) {
            Ok(options) => {
                plan.database_panel.lichess = Some(options);
                MappedOutcome::Imported("database-panel.lichess = imported".to_string())
            }
            Err(error) => invalid(error),
        },
        "lichess-master-options" => {
            match crate::database_panel::MastersPanelOptions::from_react_json(raw) {
                Ok(options) => {
                    plan.database_panel.masters = Some(options);
                    MappedOutcome::Imported("database-panel.masters = imported".to_string())
                }
                Err(error) => invalid(error),
            }
        }
        "sound-collection" => match parse_json_string(raw) {
            Ok(value) if value.trim().is_empty() => {
                invalid("sound collection must not be empty")
            }
            Ok(value)
                if ec_sound::collections()
                    .iter()
                    .any(|collection| collection.id == value) =>
            {
                plan.preferences.sound_collection = Some(value.clone());
                MappedOutcome::Imported(format!(
                    "preferences.sound_collection = {value}"
                ))
            }
            Ok(value) => invalid(format!("unknown sound collection `{value}`")),
            Err(error) => invalid(error),
        },
        "sound-volume" => match parse_f64(raw) {
            Ok(value) if (0.0..=1.0).contains(&value) => {
                let volume = value as f32;
                plan.preferences.sound_volume = Some(volume);
                MappedOutcome::Imported(format!("preferences.sound_volume = {volume}"))
            }
            Ok(value) => invalid(format!("sound volume out of range: {value}")),
            Err(error) => invalid(error),
        },
        "report-settings" => match ReportSettings::from_react_json(raw) {
            Ok(settings) => {
                let detail = format!(
                    "preferences.report = {} {}, novelty = {}, reversed = {}, variations = {}",
                    settings.go_mode.as_str(),
                    settings.go_value,
                    settings.novelty,
                    settings.reversed,
                    settings.variations
                );
                plan.preferences.report = Some(settings);
                MappedOutcome::Imported(detail)
            }
            Err(error) => invalid(error),
        },
        "windowsState" => match LayoutState::from_react_json(raw) {
            Ok(state) => {
                let detail = layout_detail("wide", &state);
                plan.layout.windows_state = Some(state);
                MappedOutcome::Imported(detail)
            }
            Err(error) => invalid(error),
        },
        "compactWindowsState" => match LayoutState::from_react_json(raw) {
            Ok(state) => {
                let detail = layout_detail("compact", &state);
                plan.layout.compact_windows_state = Some(state);
                MappedOutcome::Imported(detail)
            }
            Err(error) => invalid(error),
        },
        "mantine-color-scheme" => match parse_raw_or_json_string(raw) {
            Ok(value) if matches!(value.as_str(), "auto" | "light" | "dark") => {
                plan.preferences.app_theme = Some(value.clone());
                MappedOutcome::Imported(format!("preferences.app_theme = {value}"))
            }
            Ok(value) => invalid(format!("unknown app theme `{value}`")),
            Err(error) => invalid(error),
        },
        "mantine-primary-color" => match parse_raw_or_json_string(raw) {
            Ok(value)
                if crate::preferences::SUPPORTED_ACCENT_COLORS.contains(&value.as_str()) =>
            {
                plan.preferences.accent_color = Some(value.clone());
                MappedOutcome::Imported(format!("preferences.accent_color = {value}"))
            }
            Ok(value) => invalid(format!("unknown accent color `{value}`")),
            Err(error) => invalid(error),
        },
        "show-sidebar" => plan_bool(raw, &mut plan.preferences.show_sidebar, "show_sidebar"),
        "show-tabbar" => plan_bool(raw, &mut plan.preferences.show_tab_bar, "show_tab_bar"),
        "detached-engine" => match parse_optional_string(raw) {
            Ok(None) => {
                plan.preferences.detached_engine = Some(String::new());
                MappedOutcome::Imported("preferences.detached_engine = none".to_string())
            }
            Ok(Some(text)) if text.trim().is_empty() => {
                invalid("detached engine id must not be empty")
            }
            Ok(Some(text))
                if text.len() <= crate::preferences::MAX_DETACHED_ENGINE_BYTES
                    && !text
                        .chars()
                        .any(|character| character == '\0' || character.is_control()) =>
            {
                plan.preferences.detached_engine = Some(text.clone());
                MappedOutcome::Imported(format!("preferences.detached_engine = {text}"))
            }
            Ok(Some(_)) => invalid("detached engine id is invalid"),
            Err(error) => invalid(error),
        },
        "auto-save" => plan_bool(raw, &mut plan.preferences.auto_save, "auto_save"),
        "move-input" => plan_bool(raw, &mut plan.preferences.move_input, "move_input"),
        "snap-dests" => plan_bool(raw, &mut plan.preferences.snap_arrows, "snap_arrows"),
        "show-arrows" => plan_bool(raw, &mut plan.preferences.show_arrows, "show_arrows"),
        "show-consecutive-arrows" => plan_bool(
            raw,
            &mut plan.preferences.show_consecutive_arrows,
            "show_consecutive_arrows",
        ),
        "show-variation-arrows" => plan_bool(
            raw,
            &mut plan.preferences.show_variation_arrows,
            "show_variation_arrows",
        ),
        "erase-drawables-on-click" => plan_bool(
            raw,
            &mut plan.preferences.erase_drawables_on_click,
            "erase_drawables_on_click",
        ),
        "auto-promote" => plan_bool(raw, &mut plan.preferences.auto_promote, "auto_promote"),
        "board-scroll" => plan_bool(raw, &mut plan.preferences.board_scroll, "board_scroll"),
        "forced-ep" => plan_bool(
            raw,
            &mut plan.preferences.forced_en_passant,
            "forced_en_passant",
        ),
        "is-3d" => plan_bool(raw, &mut plan.preferences.is_3d, "is_3d"),
        "preview-board-on-hover" => plan_bool(
            raw,
            &mut plan.preferences.preview_board_on_hover,
            "preview_board_on_hover",
        ),
        "flip-board-after-move" => plan_bool(
            raw,
            &mut plan.preferences.flip_board_after_move,
            "flip_board_after_move",
        ),
        "spell-check" => plan_bool(raw, &mut plan.preferences.spell_check, "spell_check"),
        "telemetry-enabled" => plan_bool(
            raw,
            &mut plan.preferences.telemetry_enabled,
            "telemetry_enabled",
        ),
        "default-panel-tab" => match parse_json_string(raw) {
            Ok(value)
                if crate::preferences::SUPPORTED_PANEL_TABS.contains(&value.as_str()) =>
            {
                plan.preferences.default_panel_tab = Some(value.clone());
                MappedOutcome::Imported(format!("preferences.default_panel_tab = {value}"))
            }
            Ok(value) => invalid(format!("unknown default panel tab `{value}`")),
            Err(error) => invalid(error),
        },
        "move-method" => match parse_json_string(raw) {
            Ok(value)
                if crate::preferences::SUPPORTED_MOVE_METHODS.contains(&value.as_str()) =>
            {
                plan.preferences.move_method = Some(value.clone());
                MappedOutcome::Imported(format!("preferences.move_method = {value}"))
            }
            Ok(value) => invalid(format!("unknown move method `{value}`")),
            Err(error) => invalid(error),
        },
        "piece-animation" => match parse_json_string(raw) {
            Ok(value)
                if crate::preferences::SUPPORTED_PIECE_ANIMATIONS.contains(&value.as_str()) =>
            {
                plan.preferences.piece_animation = Some(value.clone());
                MappedOutcome::Imported(format!("preferences.piece_animation = {value}"))
            }
            Ok(value) => invalid(format!("unknown piece animation `{value}`")),
            Err(error) => invalid(error),
        },
        "material-display" => match parse_json_string(raw) {
            Ok(value)
                if crate::preferences::SUPPORTED_MATERIAL_DISPLAY.contains(&value.as_str()) =>
            {
                plan.preferences.material_display = Some(value.clone());
                MappedOutcome::Imported(format!("preferences.material_display = {value}"))
            }
            Ok(value) => invalid(format!("unknown material display `{value}`")),
            Err(error) => invalid(error),
        },
        "show-coordinates-v2" => match parse_json_string(raw) {
            Ok(value)
                if crate::preferences::SUPPORTED_COORDINATES.contains(&value.as_str()) =>
            {
                plan.preferences.show_coordinates = Some(value.clone());
                MappedOutcome::Imported(format!("preferences.show_coordinates = {value}"))
            }
            Ok(value) => invalid(format!("unknown coordinates display `{value}`")),
            Err(error) => invalid(error),
        },
        "table-view" => plan_bool(raw, &mut plan.preferences.table_view, "table_view"),
        "game-input-color" => match parse_json_string(raw) {
            Ok(value) => match value.as_str() {
                "white" => {
                    plan.preferences.game_input_color = Some(GameInputColor::White);
                    MappedOutcome::Imported("preferences.game_input_color = white".to_string())
                }
                "random" => {
                    plan.preferences.game_input_color = Some(GameInputColor::Random);
                    MappedOutcome::Imported("preferences.game_input_color = random".to_string())
                }
                "black" => {
                    plan.preferences.game_input_color = Some(GameInputColor::Black);
                    MappedOutcome::Imported("preferences.game_input_color = black".to_string())
                }
                other => invalid(format!("unknown input color `{other}`")),
            },
            Err(error) => invalid(error),
        },
        "game-player1-settings" | "game-player2-settings" => {
            let field = if key == "game-player1-settings" {
                "game_player1_settings"
            } else {
                "game_player2_settings"
            };
            match serde_json::from_str::<PlayOpponentSettings>(raw) {
                Ok(settings) => match settings.validate() {
                    Ok(()) => {
                        if key == "game-player1-settings" {
                            plan.preferences.game_player1_settings = Some(settings);
                        } else {
                            plan.preferences.game_player2_settings = Some(settings);
                        }
                        MappedOutcome::Imported(format!("preferences.{field} = imported"))
                    }
                    Err(error) => invalid(format!("invalid opponent settings: {error}")),
                },
                Err(error) => invalid(format!("invalid opponent settings: {error}")),
            }
        }
        "game-same-time-control" => plan_bool(
            raw,
            &mut plan.preferences.game_same_time_control,
            "game_same_time_control",
        ),
        "game-opening-book-path" => match parse_optional_string(raw) {
            Ok(None) => {
                plan.preferences.game_opening_book_path = Some(None);
                MappedOutcome::Imported("preferences.game_opening_book_path = none".to_string())
            }
            Ok(Some(path)) if path.trim().is_empty() => {
                invalid("opening book path must not be empty")
            }
            Ok(Some(path)) => match crate::preferences::validate_path(Path::new(&path)) {
                Ok(()) => {
                    plan.preferences.game_opening_book_path = Some(Some(path.clone()));
                    MappedOutcome::Imported(format!(
                        "preferences.game_opening_book_path = {path}"
                    ))
                }
                Err(error) => invalid(format!("opening book path is invalid: {error}")),
            },
            Err(error) => invalid(error),
        },
        "game-opening-book-enabled" => plan_bool(
            raw,
            &mut plan.preferences.game_opening_book_enabled,
            "game_opening_book_enabled",
        ),
        "game-opening-book-max-ply" => match parse_i64(raw) {
            Ok(value) if (1..=i64::from(u32::MAX)).contains(&value) => {
                plan.preferences.game_opening_book_max_ply = Some(value as u32);
                MappedOutcome::Imported(format!(
                    "preferences.game_opening_book_max_ply = {value}"
                ))
            }
            Ok(value) => invalid(format!("opening book max ply out of range: {value}")),
            Err(error) => invalid(error),
        },
        "font-size" => match parse_f64(raw) {
            Ok(value)
                if value.fract() == 0.0
                    && value >= crate::preferences::MIN_FONT_SIZE as f64
                    && value <= crate::preferences::MAX_FONT_SIZE as f64 =>
            {
                let size = value as u32;
                plan.preferences.font_size = Some(size);
                MappedOutcome::Imported(format!("preferences.font_size = {size}"))
            }
            Ok(value) => invalid(format!("font size out of range: {value}")),
            Err(error) => invalid(error),
        },
        "i18nextLng" => match parse_raw_or_json_string(raw) {
            Ok(value) => match map_imported_locale(&value) {
                Ok(Some(locale)) => {
                    plan.preferences.locale = Some(locale.to_string());
                    MappedOutcome::Imported(format!(
                        "language `{value}` -> preferences.locale = {locale}"
                    ))
                }
                Ok(None) => unsupported(format!(
                    "interface language `{value}` is not supported by GPUI (en, de, fr); default locale kept"
                )),
                Err(error) => invalid(error),
            },
            Err(error) => invalid(error),
        },
        _ => invalid("unhandled mapped key"),
    }
}

fn plan_custom_directory(raw: &str, key: DirectoryKey, plan: &mut ImportPlan) -> MappedOutcome {
    let text = match parse_json_string(raw) {
        Ok(text) => text,
        Err(error) => return invalid(error),
    };
    if text.trim().is_empty() {
        return MappedOutcome::Skipped(SkipReason::EmptyValue);
    }
    let path = match path_from_str(&text) {
        Ok(path) => path,
        Err(error) => return invalid(error),
    };
    let exists = path.is_dir();
    plan.custom_directories
        .push(crate::preferences::CustomDirectory {
            key,
            path: path.clone(),
            exists,
        });
    if exists {
        MappedOutcome::Imported(format!("custom directory {} = {}", key, path.display()))
    } else {
        MappedOutcome::Skipped(SkipReason::MissingDirectory(path))
    }
}

fn plan_deck_entry(
    key: &str,
    value: &Value,
    base: &str,
    plan: &mut ImportPlan,
    report: &mut ImportReport,
) {
    let Some((file, game)) = parse_deck_storage_key(key) else {
        report.push_skipped(
            base,
            SkipReason::InvalidValue(
                "practice deck key must have the form `deck-<file>-<game>`".into(),
            ),
        );
        return;
    };
    let Some(raw) = value.as_str() else {
        report.push_skipped(
            base,
            SkipReason::InvalidValue("localStorage values must be strings".into()),
        );
        return;
    };
    if find_credential_in_raw(raw, "$").is_some() {
        report.push_skipped(base, SkipReason::CredentialRejected);
        return;
    }
    match ec_practice::PracticeData::from_storage_json(raw) {
        Ok(data) => {
            let positions = data.positions.len();
            let logs = data.logs.len();
            plan.practice.decks.insert((file.clone(), game), data);
            report.push_imported(
                base,
                format!("practice.deck[{file}, {game}] = {positions} positions, {logs} logs"),
            );
        }
        Err(error) => report.push_skipped(
            base,
            SkipReason::InvalidValue(format!("invalid practice deck: {error}")),
        ),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StoredRecentFile {
    name: String,
    path: String,
    #[serde(rename = "type")]
    kind: RecentFileKind,
    last_opened: i64,
}

fn plan_recent_files(raw: &str, base: &str, plan: &mut ImportPlan, report: &mut ImportReport) {
    let value = match parse_json(raw) {
        Ok(value) => value,
        Err(error) => {
            report.push_skipped(base, SkipReason::InvalidValue(error));
            return;
        }
    };
    let Value::Array(items) = value else {
        report.push_skipped(
            base,
            SkipReason::InvalidValue("recent-files must be a JSON array".into()),
        );
        return;
    };
    let mut seen: BTreeSet<PathBuf> = plan
        .recent_files
        .iter()
        .map(|entry| entry.path.clone())
        .collect();
    for (index, item) in items.into_iter().enumerate() {
        let key = format!("{base}[{index}]");
        if find_credential_path(&item, "$").is_some() {
            report.push_skipped(key, SkipReason::CredentialRejected);
            continue;
        }
        let parsed: StoredRecentFile = match serde_json::from_value(item) {
            Ok(parsed) => parsed,
            Err(error) => {
                report.push_skipped(
                    key,
                    SkipReason::InvalidValue(format!("invalid recent file: {error}")),
                );
                continue;
            }
        };
        let path = match path_from_str(&parsed.path) {
            Ok(path) => path,
            Err(error) => {
                report.push_skipped(key, SkipReason::InvalidValue(error));
                continue;
            }
        };
        if !seen.insert(path.clone()) {
            report.push_skipped(key, SkipReason::Duplicate);
            continue;
        }
        let exists = path.is_file();
        plan.recent_files.push(RecentFile {
            name: parsed.name,
            path: path.clone(),
            kind: parsed.kind,
            last_opened: parsed.last_opened,
            exists,
        });
        if exists {
            report.push_imported(key, format!("preferences.recent += {}", path.display()));
        } else {
            report.push_skipped(key, SkipReason::MissingPath(path));
        }
    }
}

fn layout_detail(kind: &str, state: &LayoutState) -> String {
    match &state.current_node {
        Some(node) => {
            let panes: Vec<&str> = node
                .leaves()
                .into_iter()
                .map(|pane| pane.as_str())
                .collect();
            format!("tabs.json {kind} layout = [{}]", panes.join(", "))
        }
        None => format!("tabs.json {kind} layout = default"),
    }
}

fn validate_unsupported_value(key: &str, raw: &str) -> Result<(), String> {
    if BOOLEAN_KEYS.contains(&key) {
        parse_bool(raw).map(|_| ())?;
        return Ok(());
    }
    match key {
        "mantine-color-scheme" => {
            let value = parse_raw_or_json_string(raw)?;
            if matches!(value.as_str(), "auto" | "light" | "dark") {
                Ok(())
            } else {
                Err(format!("unknown color scheme `{value}`"))
            }
        }
        "mantine-primary-color" => {
            let value = parse_raw_or_json_string(raw)?;
            if value.trim().is_empty()
                || !value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
            {
                Err("invalid primary color".into())
            } else {
                Ok(())
            }
        }
        "default-panel-tab" => {
            let value = parse_json_string(raw)?;
            if matches!(
                value.as_str(),
                "analysis" | "database" | "annotate" | "info"
            ) {
                Ok(())
            } else {
                Err(format!("unknown default panel tab `{value}`"))
            }
        }
        "move-method" => {
            let value = parse_json_string(raw)?;
            if matches!(value.as_str(), "drag" | "select" | "both") {
                Ok(())
            } else {
                Err(format!("unknown move method `{value}`"))
            }
        }
        "piece-animation" => {
            let value = parse_json_string(raw)?;
            if matches!(value.as_str(), "none" | "fast" | "normal" | "slow") {
                Ok(())
            } else {
                Err(format!("unknown piece animation `{value}`"))
            }
        }
        "material-display" => {
            let value = parse_json_string(raw)?;
            if matches!(value.as_str(), "diff" | "all" | "none") {
                Ok(())
            } else {
                Err(format!("unknown material display `{value}`"))
            }
        }
        "show-coordinates-v2" => {
            let value = parse_json_string(raw)?;
            if matches!(value.as_str(), "no" | "edge" | "all") {
                Ok(())
            } else {
                Err(format!("unknown coordinate display `{value}`"))
            }
        }
        "sound-collection" => {
            let value = parse_json_string(raw)?;
            if value.trim().is_empty() {
                Err("sound collection must not be empty".into())
            } else {
                Ok(())
            }
        }
        "font-size" => {
            let value = parse_f64(raw)?;
            if value > 0.0 && value <= 1000.0 {
                Ok(())
            } else {
                Err("font size out of range".into())
            }
        }
        "sound-volume" => {
            let value = parse_f64(raw)?;
            if (0.0..=1.0).contains(&value) {
                Ok(())
            } else {
                Err("sound volume must be in 0..=1".into())
            }
        }
        "game-input-color" => {
            let value = parse_json_string(raw)?;
            if matches!(value.as_str(), "white" | "random" | "black") {
                Ok(())
            } else {
                Err(format!("unknown input color `{value}`"))
            }
        }
        "game-player1-settings" | "game-player2-settings" => {
            let object = parse_object(raw)?;
            match object.get("type").and_then(Value::as_str) {
                Some("human") | Some("engine") => Ok(()),
                Some(other) => Err(format!("unknown opponent type `{other}`")),
                None => Err("opponent settings are missing `type`".into()),
            }
        }
        "game-opening-book-path" => match parse_optional_string(raw)? {
            None => Ok(()),
            Some(text) if text.trim().is_empty() => {
                Err("opening book path must not be empty".into())
            }
            Some(_) => Ok(()),
        },
        "game-opening-book-max-ply" => {
            let value = parse_i64(raw)?;
            if (1..=1000).contains(&value) {
                Ok(())
            } else {
                Err("opening book max ply out of range".into())
            }
        }
        "detached-engine" => match parse_optional_string(raw)? {
            None => Ok(()),
            Some(text) if text.trim().is_empty() => {
                Err("detached engine path must not be empty".into())
            }
            Some(_) => Ok(()),
        },
        "windowsState" | "compactWindowsState" => {
            let object = parse_object(raw)?;
            if !object.contains_key("currentNode") {
                return Err(format!("{key} is missing `currentNode`"));
            }
            Ok(())
        }
        _ => Err("unsupported key has no validator".into()),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StoredFileInfo {
    #[serde(rename = "type")]
    kind: ImportedFileType,
    tags: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StoredFileMetadata {
    #[serde(rename = "type")]
    kind: String,
    name: String,
    path: String,
    num_games: i64,
    metadata: StoredFileInfo,
    last_modified: i64,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum StoredGameOrigin {
    None,
    File {
        file: StoredFileMetadata,
        #[serde(rename = "gameNumber")]
        game_number: i64,
    },
    TempFile {
        file: StoredFileMetadata,
        #[serde(rename = "gameNumber")]
        game_number: i64,
    },
    Database {
        database: String,
        #[serde(rename = "gameId")]
        game_id: i64,
    },
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StoredTab {
    name: String,
    value: String,
    #[serde(rename = "type")]
    kind: TabKind,
    game_origin: StoredGameOrigin,
}

fn convert_file_metadata(file: StoredFileMetadata) -> Result<ImportedFileMetadata, String> {
    if file.kind != "file" {
        return Err(format!(
            "file metadata type must be `file`, got `{}`",
            file.kind
        ));
    }
    let path = path_from_str(&file.path)?;
    Ok(ImportedFileMetadata {
        name: file.name,
        path,
        num_games: file.num_games,
        file_type: file.metadata.kind,
        tags: file.metadata.tags,
        last_modified: file.last_modified,
    })
}

fn convert_tab(tab: StoredTab) -> Result<ImportedTab, String> {
    if tab.value.is_empty() {
        return Err("tab id must not be empty".into());
    }
    let origin = match tab.game_origin {
        StoredGameOrigin::None => ImportedGameOrigin::None,
        StoredGameOrigin::File { file, game_number } => ImportedGameOrigin::File {
            temp: false,
            file: convert_file_metadata(file)?,
            game_number,
        },
        StoredGameOrigin::TempFile { file, game_number } => ImportedGameOrigin::File {
            temp: true,
            file: convert_file_metadata(file)?,
            game_number,
        },
        StoredGameOrigin::Database { database, game_id } => ImportedGameOrigin::Database {
            database: path_from_str(&database)?,
            game_id,
        },
    };
    Ok(ImportedTab {
        id: tab.value,
        name: tab.name,
        kind: tab.kind,
        origin,
        tree: None,
    })
}

fn is_valid_exported_at(text: &str) -> bool {
    // ISO-8601 UTC with milliseconds, e.g. 2026-12-19T12:34:56.000Z.
    let bytes = text.as_bytes();
    if bytes.len() < 20 || bytes.len() > 35 || !text.ends_with('Z') {
        return false;
    }
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return false;
    }
    for (index, byte) in bytes.iter().enumerate() {
        if matches!(index, 4 | 7 | 10 | 13 | 16) || index + 1 == bytes.len() {
            continue;
        }
        if !byte.is_ascii_digit() && *byte != b'.' {
            return false;
        }
    }
    true
}

fn plan_session_storage(value: &Value, plan: &mut ImportPlan, report: &mut ImportReport) {
    let Some(object) = value.as_object() else {
        report.push_skipped(
            "sessionStorage",
            SkipReason::InvalidValue("sessionStorage must be an object".into()),
        );
        return;
    };
    let mut active_candidate: Option<Option<String>> = None;
    for (key, raw_value) in object {
        let base = format!("sessionStorage.{key}");
        if !SESSION_STORAGE_ALLOWLIST.contains(&key.as_str()) {
            if is_credential_key(key) {
                report.push_skipped(base, SkipReason::CredentialRejected);
            } else {
                report.push_skipped(base, SkipReason::UnknownKey);
            }
            continue;
        }
        let Some(raw) = raw_value.as_str() else {
            report.push_skipped(
                base,
                SkipReason::InvalidValue("sessionStorage values must be strings".into()),
            );
            continue;
        };
        if key != "tabs" && find_credential_in_raw(raw, "$").is_some() {
            report.push_skipped(base, SkipReason::CredentialRejected);
            continue;
        }
        match key.as_str() {
            "tabs" => match parse_json(raw) {
                Ok(Value::Array(items)) => {
                    let mut seen_tabs: BTreeSet<String> = BTreeSet::new();
                    for (index, item) in items.into_iter().enumerate() {
                        let item_key = format!("{base}[{index}]");
                        if find_credential_path(&item, "$").is_some() {
                            report.push_skipped(item_key, SkipReason::CredentialRejected);
                            continue;
                        }
                        match serde_json::from_value::<StoredTab>(item)
                            .map_err(|error| format!("invalid tab: {error}"))
                            .and_then(convert_tab)
                        {
                            Ok(tab) => {
                                if !seen_tabs.insert(tab.id.clone()) {
                                    report.push_skipped(item_key, SkipReason::Duplicate);
                                    continue;
                                }
                                report.push_imported(
                                    item_key,
                                    format!("tab `{}` ({})", tab.name, tab.kind.as_str()),
                                );
                                plan.tabs.tabs.push(tab);
                            }
                            Err(error) => {
                                report.push_skipped(item_key, SkipReason::InvalidValue(error))
                            }
                        }
                    }
                }
                Ok(_) => report.push_skipped(
                    base,
                    SkipReason::InvalidValue("tabs must be a JSON array".into()),
                ),
                Err(error) => report.push_skipped(base, SkipReason::InvalidValue(error)),
            },
            "activeTab" => match parse_json(raw) {
                Ok(Value::Null) => active_candidate = Some(None),
                Ok(Value::String(text)) if !text.is_empty() => {
                    active_candidate = Some(Some(text));
                }
                Ok(Value::String(_)) => {
                    report.push_skipped(base, SkipReason::EmptyValue);
                }
                Ok(_) => report.push_skipped(
                    base,
                    SkipReason::InvalidValue("activeTab must be a string or null".into()),
                ),
                Err(error) => report.push_skipped(base, SkipReason::InvalidValue(error)),
            },
            _ => {}
        }
    }
    if let Some(Some(id)) = active_candidate {
        if plan.tabs.tabs.iter().any(|tab| tab.id == id) {
            plan.tabs.active = Some(id.clone());
            report.push_imported("sessionStorage.activeTab", format!("selected tab = {id}"));
        } else {
            report.push_skipped(
                "sessionStorage.activeTab",
                SkipReason::ActiveTabNotFound(id),
            );
        }
    }
}

fn plan_trees(value: &Value, plan: &mut ImportPlan, report: &mut ImportReport) {
    let Some(object) = value.as_object() else {
        report.push_skipped(
            "trees",
            SkipReason::InvalidValue("trees must be an object".into()),
        );
        return;
    };
    for (tab_id, tree_value) in object {
        let base = format!("trees.{tab_id}");
        if find_credential_path(tree_value, "$").is_some() {
            report.push_skipped(base, SkipReason::CredentialRejected);
            continue;
        }
        if !plan.tabs.tabs.iter().any(|tab| &tab.id == tab_id) {
            report.push_skipped(base, SkipReason::UnknownTab(tab_id.clone()));
            continue;
        }
        // Give per-tree unsupported version errors priority over structural
        // errors so the report explains newer session versions clearly.
        if let Some(version) = tree_value.get("version") {
            if !version.is_null() && version.as_u64() != Some(TREE_SESSION_VERSION as u64) {
                match version.as_u64() {
                    Some(version) => report.push_skipped(
                        base,
                        SkipReason::UnsupportedTreeVersion(
                            u32::try_from(version).unwrap_or(u32::MAX),
                        ),
                    ),
                    None => report.push_skipped(
                        base,
                        SkipReason::InvalidValue("tree session version must be an integer".into()),
                    ),
                }
                continue;
            }
        }
        match plan_tree_session(tree_value, &base, report) {
            Ok(imported) => {
                if let Some(tab) = plan.tabs.tabs.iter_mut().find(|tab| tab.id == *tab_id) {
                    tab.tree = Some(imported);
                }
            }
            Err(reason) => report.push_skipped(base, reason),
        }
    }
}

fn plan_missing_trees(value: &Value, report: &mut ImportReport) {
    let Value::Array(items) = value else {
        report.push_skipped(
            "missingTrees",
            SkipReason::InvalidValue("missingTrees must be an array".into()),
        );
        return;
    };
    for (index, item) in items.iter().enumerate() {
        match item.as_str() {
            Some(id) if !id.is_empty() => {
                report.push_skipped(
                    format!("trees.{id}"),
                    SkipReason::MissingTree(id.to_string()),
                );
            }
            _ => report.push_skipped(
                format!("missingTrees[{index}]"),
                SkipReason::InvalidValue("missingTrees entries must be non-empty strings".into()),
            ),
        }
    }
}

/// Parses and plans a migration snapshot JSON string.
///
/// Unknown format/version and malformed JSON return [`MigrationError`]; every
/// individual invalid value is skipped and reported in [`ImportPlan::report`].
pub fn plan_import_json(json: &str) -> Result<ImportPlan, MigrationError> {
    let value: Value = serde_json::from_str(json)
        .map_err(|error| MigrationError::InvalidJson(error.to_string()))?;
    plan_import_value(&value)
}

/// Parses and plans a migration snapshot JSON value.
pub fn plan_import_value(root: &Value) -> Result<ImportPlan, MigrationError> {
    let Some(object) = root.as_object() else {
        return Err(MigrationError::MalformedSnapshot(
            "snapshot root must be a JSON object".into(),
        ));
    };
    let Some(format) = object.get("format").and_then(Value::as_str) else {
        return Err(MigrationError::MalformedSnapshot(
            "snapshot is missing string `format`".into(),
        ));
    };
    if format != SNAPSHOT_FORMAT {
        return Err(MigrationError::InvalidFormat {
            found: format.to_string(),
        });
    }
    let Some(version_value) = object.get("version") else {
        return Err(MigrationError::MalformedSnapshot(
            "snapshot is missing `version`".into(),
        ));
    };
    let Some(version) = version_value.as_u64() else {
        return Err(MigrationError::MalformedSnapshot(
            "snapshot `version` must be a non-negative integer".into(),
        ));
    };
    if version != SNAPSHOT_VERSION as u64 {
        return Err(MigrationError::UnsupportedVersion {
            found: version,
            supported: SNAPSHOT_VERSION,
        });
    }
    let Some(local_value) = object.get("localStorage") else {
        return Err(MigrationError::MalformedSnapshot(
            "snapshot is missing `localStorage`".into(),
        ));
    };
    let Some(local_object) = local_value.as_object() else {
        return Err(MigrationError::MalformedSnapshot(
            "snapshot `localStorage` must be an object".into(),
        ));
    };

    let mut plan = ImportPlan::default();
    let mut report = ImportReport::default();

    // Top-level fields outside the v1 shape are allowlist violations.
    for key in object.keys() {
        if matches!(
            key.as_str(),
            "format"
                | "version"
                | "exportedAt"
                | "localStorage"
                | "sessionStorage"
                | "trees"
                | "missingTrees"
        ) {
            continue;
        }
        if is_credential_key(key) {
            report.push_skipped(format!("topLevel.{key}"), SkipReason::CredentialRejected);
        } else {
            report.push_skipped(format!("topLevel.{key}"), SkipReason::UnknownKey);
        }
    }

    match object.get("exportedAt") {
        Some(Value::String(text)) if is_valid_exported_at(text) => {
            plan.exported_at = Some(text.clone());
        }
        Some(Value::String(text)) => report.push_skipped(
            "exportedAt",
            SkipReason::InvalidValue(format!("not an ISO-8601 UTC timestamp: {text}")),
        ),
        Some(_) => report.push_skipped(
            "exportedAt",
            SkipReason::InvalidValue("exportedAt must be a string".into()),
        ),
        None => report.push_skipped(
            "exportedAt",
            SkipReason::InvalidValue("exportedAt is missing".into()),
        ),
    }

    for (key, value) in local_object {
        let base = format!("localStorage.{key}");
        if key.starts_with(ec_practice::DECK_STORAGE_KEY_PREFIX) {
            plan_deck_entry(key, value, &base, &mut plan, &mut report);
            continue;
        }
        let Some(metadata) = local_key_metadata(key) else {
            let has_credential = is_credential_key(key)
                || value
                    .as_str()
                    .is_some_and(|raw| find_credential_in_raw(raw, "$").is_some());
            if has_credential {
                report.push_skipped(base, SkipReason::CredentialRejected);
            } else {
                report.push_skipped(base, SkipReason::UnknownKey);
            }
            continue;
        };
        let Some(raw) = value.as_str() else {
            report.push_skipped(
                base,
                SkipReason::InvalidValue("localStorage values must be strings".into()),
            );
            continue;
        };
        if !matches!(key.as_str(), "keybinds" | "recent-files")
            && find_credential_in_raw(raw, "$").is_some()
        {
            report.push_skipped(base, SkipReason::CredentialRejected);
            continue;
        }
        match metadata.disposition {
            KeyDisposition::Mapped => {
                let outcome = plan_mapped_local_key(key, raw, &mut plan, &mut report, &base);
                match outcome {
                    MappedOutcome::Imported(detail) => {
                        if !detail.is_empty() {
                            report.push_imported(base, detail);
                        }
                    }
                    MappedOutcome::Skipped(reason) => report.push_skipped(base, reason),
                    MappedOutcome::Unsupported(reason) => {
                        report.push_unsupported(base, UnsupportedKind::NotYetSupported, reason);
                    }
                }
            }
            KeyDisposition::NotYetSupported | KeyDisposition::Obsolete => {
                match validate_unsupported_value(key, raw) {
                    Ok(()) => {
                        let kind = if metadata.disposition == KeyDisposition::Obsolete {
                            UnsupportedKind::Obsolete
                        } else {
                            UnsupportedKind::NotYetSupported
                        };
                        report.push_unsupported(base, kind, metadata.reason);
                    }
                    Err(error) => {
                        report.push_skipped(base, SkipReason::InvalidValue(error));
                    }
                }
            }
        }
    }

    if let Some(session) = object.get("sessionStorage") {
        plan_session_storage(session, &mut plan, &mut report);
    }
    if let Some(trees) = object.get("trees") {
        plan_trees(trees, &mut plan, &mut report);
    }
    if let Some(missing) = object.get("missingTrees") {
        plan_missing_trees(missing, &mut report);
    }

    // React's layout atoms are global workspace state, but the GPUI session
    // store only carries them alongside migrated open tabs. Without a session
    // snapshot there is no migrated tab to attach the layout to, so skip the
    // keys with an explicit reason instead of writing an orphan layout.
    if !plan.layout.is_empty() {
        let tab_ids: Vec<String> = plan.tabs.tabs.iter().map(|tab| tab.id.clone()).collect();
        let mut keys = Vec::new();
        if plan.layout.windows_state.is_some() {
            keys.push(("localStorage.windowsState", "wide"));
        }
        if plan.layout.compact_windows_state.is_some() {
            keys.push(("localStorage.compactWindowsState", "compact"));
        }
        if tab_ids.is_empty() {
            plan.layout = Default::default();
            for (key, _) in keys {
                report.imported.retain(|item| item.key != key);
                report.push_skipped(key, SkipReason::NoSessionTabs);
            }
        } else {
            let attached = tab_ids.join(", ");
            for (key, _) in keys {
                if let Some(item) = report.imported.iter_mut().find(|item| item.key == key) {
                    item.detail = format!("{}; applies to migrated tabs: {attached}", item.detail);
                }
            }
        }
    }

    // Every allowlisted key must be covered by metadata (tests pin this).
    debug_assert!(LOCAL_STORAGE_ALLOWLIST
        .iter()
        .all(|key| local_key_metadata(key).is_some()));
    debug_assert!(crate::keys::LOCAL_STORAGE_ALLOWLIST_PREFIXES
        .iter()
        .any(|prefix| prefix == &ec_practice::DECK_STORAGE_KEY_PREFIX));

    plan.report = report;
    Ok(plan)
}

/// Exposes the default preference constants used by the importer for README
/// and test checks.
pub fn preference_defaults() -> (
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    u16,
    u8,
) {
    (
        DEFAULT_THEME,
        DEFAULT_PIECE_SET,
        DEFAULT_NOTATION,
        crate::preferences::DEFAULT_LOCALE,
        MIN_LINES.min(MAX_LINES),
        MIN_DEPTH.min(MAX_DEPTH),
    )
}
