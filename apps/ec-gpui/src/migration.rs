//! Import wizard and GPUI [`ProfileWriter`] for Tauri migration exports.
//!
//! Everything written here lives in the GPUI profile directory
//! (`ec-gpui-preview`). The Tauri profile is only read when the user picks an
//! exporter JSON file or a Tauri app-data folder. Files are written with a
//! same-directory temporary file, `sync_all`, rename and directory fsync.

use crate::Workspace;
use crate::document::Document;
use crate::i18n::text as t;
use crate::pages::databases::{PANEL_OPTIONS_FILE, PANEL_OPTIONS_VERSION, StoredPanelOptions};
use crate::pages::engines::{EngineProfile, EngineSetting, GoMode};
use crate::preferences::{self, Preferences, ReportGoMode, ReportSettings};
use crate::sound;
use crate::text_input::TextField;
use crate::theme;
use crate::ui::{activate_with_key, button, icon, primary_button};
use ec_accounts::{
    LichessExplorerOptions, LichessGameSpeed, LichessRating, LichessVariant,
    MastersExplorerOptions, PlayerColor,
};
use ec_domain::Tree;
use ec_migration::layout::LayoutState;
use ec_migration::preferences::GpuiPreferences;
use ec_migration::{
    ImportPlan, ImportReport, MigrationError, ProfileWriter, SkipReason, UnsupportedKind,
    plan_import_json, plan_tauri_app_data_dir,
};
use ec_practice::PracticeData;
use gpui::{
    Context, Div, Entity, PathPromptOptions, Role, SharedString, Stateful, Window, div, prelude::*,
    px,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

const TABS_FILE: &str = "tabs.json";
const PRACTICE_DIR: &str = "practice";
const PRACTICE_DECKS_FILE: &str = "decks.json";
const PRACTICE_SETTINGS_FILE: &str = "settings.json";
const DIRECTORIES_FILE: &str = "directories.json";
pub(crate) const TABS_SCHEMA_VERSION: u32 = 2;
const DECKS_SCHEMA_VERSION: u32 = 1;
const ENGINES_FILE: &str = "engines.json";
const ENGINES_SCHEMA_VERSION: u32 = 1;
const PUZZLES_FILE: &str = "puzzles.json";
const DATABASES_FILE: &str = "databases.json";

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
    /// migration-written `tabs.json` files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<crate::save::FileFingerprint>,
    /// GPUI play-tab snapshot (settings, clocks, moves and result) used to
    /// restore Play tabs from `tabs.json` without restarting engines.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub play: Option<crate::pages::play::PlaySnapshot>,
}

fn default_tabs_version() -> u32 {
    TABS_SCHEMA_VERSION
}

fn default_decks_version() -> u32 {
    DECKS_SCHEMA_VERSION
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
    /// `database`). Absent in older migration-written files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub panel: Option<String>,
    /// Wide Mosaic layout (`left`/`topRight`/`bottomRight`). Absent in
    /// version-1 files and migration files without a session snapshot.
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PracticeSettingsStore {
    #[serde(default = "default_coverage_min_games")]
    pub coverage_min_games: i64,
    #[serde(default = "default_auto_difficulty")]
    pub auto_difficulty: String,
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
    pub version: u32,
    /// Canonical `deck-<file>-<game>` storage key -> `PracticeData` storage
    /// JSON string (the exact compact `ec-practice` localStorage format).
    #[serde(default)]
    pub decks: BTreeMap<String, String>,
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
    pub settings: PracticeSettingsStore,
    pub decks: BTreeMap<String, PracticeData>,
}

#[derive(Serialize)]
struct EnginesFile<'a> {
    version: u32,
    engines: &'a [EngineProfile],
}

#[derive(Deserialize, Default)]
struct LoadedEnginesFile {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    engines: Vec<EngineProfile>,
}

fn to_import_preferences(preferences: &Preferences) -> GpuiPreferences {
    GpuiPreferences {
        engines: preferences.engines.clone(),
        recent: preferences.recent.clone(),
        theme: preferences.theme.clone(),
        locale: preferences.locale.clone(),
        shortcuts: preferences.shortcuts.clone(),
        lines: preferences.lines,
        depth: preferences.depth,
        piece_set: preferences.piece_set.clone(),
        notation: preferences.notation.clone(),
        move_highlight: preferences.move_highlight,
        show_dests: preferences.show_dests,
        show_sidebar: preferences.show_sidebar,
        show_tab_bar: preferences.show_tab_bar,
        sound_collection: preferences.sound_collection.clone(),
        sound_volume: preferences.sound_volume,
        report: to_import_report(&preferences.report),
        show_coordinates: preferences.show_coordinates.clone(),
        show_arrows: preferences.show_arrows,
        show_variation_arrows: preferences.show_variation_arrows,
        show_consecutive_arrows: preferences.show_consecutive_arrows,
        snap_arrows: preferences.snap_arrows,
        move_method: preferences.move_method.clone(),
        piece_animation: preferences.piece_animation.clone(),
        auto_promote: preferences.auto_promote,
        auto_save: preferences.auto_save,
        preview_board_on_hover: preferences.preview_board_on_hover,
        flip_board_after_move: preferences.flip_board_after_move,
        board_scroll: preferences.board_scroll,
        material_display: preferences.material_display.clone(),
        default_panel_tab: preferences.default_panel_tab.clone(),
        detached_engine: preferences.detached_engine.clone(),
        game_input_color: preferences.game_input_color,
        game_player1_settings: preferences.game_player1_settings.clone(),
        game_player2_settings: preferences.game_player2_settings.clone(),
        game_same_time_control: preferences.game_same_time_control,
        game_opening_book_path: preferences.game_opening_book_path.clone(),
        game_opening_book_enabled: preferences.game_opening_book_enabled,
        game_opening_book_max_ply: preferences.game_opening_book_max_ply,
        table_view: preferences.table_view,
        erase_drawables_on_click: preferences.erase_drawables_on_click,
        spell_check: preferences.spell_check,
        move_input: preferences.move_input,
        forced_en_passant: preferences.forced_en_passant,
        app_theme: preferences.app_theme.clone(),
        accent_color: preferences.accent_color.clone(),
        font_size: preferences.font_size,
        board_image: preferences.board_image.clone(),
        is_3d: preferences.is_3d,
        telemetry_enabled: preferences.telemetry_enabled,
    }
}

fn to_import_report(report: &ReportSettings) -> ec_migration::ReportSettings {
    ec_migration::ReportSettings {
        novelty: report.novelty,
        reversed: report.reversed,
        variations: report.variations,
        go_mode: match report.go_mode {
            ReportGoMode::Depth => ec_migration::ReportGoMode::Depth,
            ReportGoMode::Time => ec_migration::ReportGoMode::Time,
            ReportGoMode::Nodes => ec_migration::ReportGoMode::Nodes,
        },
        go_value: report.go_value,
        engine: report.engine.clone(),
    }
}

fn from_import_report(report: &ec_migration::ReportSettings) -> ReportSettings {
    ReportSettings {
        novelty: report.novelty,
        reversed: report.reversed,
        variations: report.variations,
        go_mode: match report.go_mode {
            ec_migration::ReportGoMode::Depth => ReportGoMode::Depth,
            ec_migration::ReportGoMode::Time => ReportGoMode::Time,
            ec_migration::ReportGoMode::Nodes => ReportGoMode::Nodes,
        },
        go_value: report.go_value,
        engine: report.engine.clone(),
    }
}

fn from_import_preferences(preferences: &GpuiPreferences) -> Preferences {
    Preferences {
        engines: preferences.engines.clone(),
        recent: preferences.recent.clone(),
        theme: preferences.theme.clone(),
        locale: preferences.locale.clone(),
        shortcuts: preferences.shortcuts.clone(),
        lines: preferences.lines,
        depth: preferences.depth,
        piece_set: preferences.piece_set.clone(),
        notation: preferences.notation.clone(),
        move_highlight: preferences.move_highlight,
        show_dests: preferences.show_dests,
        show_sidebar: preferences.show_sidebar,
        show_tab_bar: preferences.show_tab_bar,
        sound_collection: preferences.sound_collection.clone(),
        sound_volume: preferences.sound_volume,
        report: from_import_report(&preferences.report),
        network_enabled: true,
        show_coordinates: preferences.show_coordinates.clone(),
        show_arrows: preferences.show_arrows,
        show_variation_arrows: preferences.show_variation_arrows,
        show_consecutive_arrows: preferences.show_consecutive_arrows,
        snap_arrows: preferences.snap_arrows,
        move_method: preferences.move_method.clone(),
        piece_animation: preferences.piece_animation.clone(),
        auto_promote: preferences.auto_promote,
        auto_save: preferences.auto_save,
        preview_board_on_hover: preferences.preview_board_on_hover,
        flip_board_after_move: preferences.flip_board_after_move,
        board_scroll: preferences.board_scroll,
        material_display: preferences.material_display.clone(),
        default_panel_tab: preferences.default_panel_tab.clone(),
        detached_engine: preferences.detached_engine.clone(),
        game_input_color: preferences.game_input_color,
        game_player1_settings: preferences.game_player1_settings.clone(),
        game_player2_settings: preferences.game_player2_settings.clone(),
        game_same_time_control: preferences.game_same_time_control,
        game_opening_book_path: preferences.game_opening_book_path.clone(),
        game_opening_book_enabled: preferences.game_opening_book_enabled,
        game_opening_book_max_ply: preferences.game_opening_book_max_ply,
        table_view: preferences.table_view,
        erase_drawables_on_click: preferences.erase_drawables_on_click,
        spell_check: preferences.spell_check,
        move_input: preferences.move_input,
        forced_en_passant: preferences.forced_en_passant,
        app_theme: preferences.app_theme.clone(),
        accent_color: preferences.accent_color.clone(),
        font_size: preferences.font_size,
        board_image: preferences.board_image.clone(),
        board_split_ratio: preferences::DEFAULT_BOARD_SPLIT_RATIO,
        is_3d: preferences.is_3d,
        telemetry_enabled: preferences.telemetry_enabled,
    }
}

fn profile_error(message: impl Into<String>) -> MigrationError {
    MigrationError::Profile(message.into())
}

fn check_target(path: &Path) -> Result<(), MigrationError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                return Err(profile_error(format!(
                    "refusing to replace {}: symbolic link",
                    path.display()
                )));
            }
            if !metadata.file_type().is_file() {
                return Err(profile_error(format!(
                    "refusing to replace {}: not a regular file",
                    path.display()
                )));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(MigrationError::Io(error)),
    }
    Ok(())
}

fn atomic_write(dir: &Path, path: &Path, bytes: &[u8]) -> Result<(), MigrationError> {
    let parent = path.parent().unwrap_or(dir);
    fs::create_dir_all(parent)?;
    check_target(path)?;
    let mut temporary = tempfile::Builder::new()
        .prefix(".ec-gpui-migration-")
        .suffix(".tmp")
        .tempfile_in(parent)?;
    temporary.write_all(bytes)?;
    temporary.as_file().sync_all()?;
    temporary.persist(path).map_err(|error| {
        profile_error(format!(
            "failed to atomically replace {}: {}",
            path.display(),
            error.error
        ))
    })?;
    #[cfg(unix)]
    if let Ok(directory) = fs::File::open(parent) {
        let _ = directory.sync_all();
    }
    Ok(())
}

fn convert_lichess_panel_options(
    options: &ec_migration::LichessPanelOptions,
) -> Result<LichessExplorerOptions, MigrationError> {
    let variant = match options.variant.as_deref() {
        None => None,
        Some("standard") => Some(LichessVariant::Standard),
        Some("chess960") => Some(LichessVariant::Chess960),
        Some("crazyhouse") => Some(LichessVariant::Crazyhouse),
        Some("antichess") => Some(LichessVariant::Antichess),
        Some("atomic") => Some(LichessVariant::Atomic),
        Some("horde") => Some(LichessVariant::Horde),
        Some("kingOfTheHill") => Some(LichessVariant::KingOfTheHill),
        Some("racingKings") => Some(LichessVariant::RacingKings),
        Some("threeCheck") => Some(LichessVariant::ThreeCheck),
        Some("fromPosition") => Some(LichessVariant::FromPosition),
        Some(other) => {
            return Err(profile_error(format!("unknown lichess variant `{other}`")));
        }
    };
    let speeds = options
        .speeds
        .as_ref()
        .map(|speeds| {
            speeds
                .iter()
                .map(|speed| match speed.as_str() {
                    "ultraBullet" => Ok(LichessGameSpeed::UltraBullet),
                    "bullet" => Ok(LichessGameSpeed::Bullet),
                    "blitz" => Ok(LichessGameSpeed::Blitz),
                    "rapid" => Ok(LichessGameSpeed::Rapid),
                    "classical" => Ok(LichessGameSpeed::Classical),
                    "correspondence" => Ok(LichessGameSpeed::Correspondence),
                    other => Err(profile_error(format!("unknown lichess speed `{other}`"))),
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()?;
    let ratings = options
        .ratings
        .as_ref()
        .map(|ratings| {
            ratings
                .iter()
                .map(|rating| {
                    LichessRating::from_u32(*rating)
                        .ok_or_else(|| profile_error(format!("unknown lichess rating `{rating}`")))
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()?;
    let color = match options.color.as_deref() {
        Some("white") => Some(PlayerColor::White),
        Some("black") => Some(PlayerColor::Black),
        Some(other) => {
            return Err(profile_error(format!("unknown lichess color `{other}`")));
        }
        None => None,
    };
    let converted = LichessExplorerOptions {
        variant,
        speeds,
        ratings,
        since: options.since,
        until: options.until,
        moves: options.moves,
        top_games: options.top_games,
        recent_games: options.recent_games,
        player: options.player.clone(),
        color,
    };
    converted
        .validate()
        .map_err(|error| profile_error(format!("invalid lichess explorer options: {error}")))?;
    Ok(converted)
}

fn convert_masters_panel_options(
    options: &ec_migration::MastersPanelOptions,
) -> Result<MastersExplorerOptions, MigrationError> {
    let converted = MastersExplorerOptions {
        since: options.since,
        until: options.until,
        moves: options.moves,
        top_games: options.top_games,
    };
    converted
        .validate()
        .map_err(|error| profile_error(format!("invalid masters explorer options: {error}")))?;
    Ok(converted)
}

fn json_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, MigrationError> {
    let mut bytes =
        serde_json::to_vec_pretty(value).map_err(|error| profile_error(error.to_string()))?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn read_optional_json<T: DeserializeOwned + Default>(path: &Path) -> Result<T, MigrationError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                return Err(profile_error(format!(
                    "refusing to read {}: symbolic link",
                    path.display()
                )));
            }
            if !metadata.file_type().is_file() {
                return Err(profile_error(format!(
                    "refusing to read {}: not a regular file",
                    path.display()
                )));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(T::default()),
        Err(error) => return Err(MigrationError::Io(error)),
    }
    let bytes = fs::read(path)?;
    serde_json::from_slice(&bytes)
        .map_err(|error| profile_error(format!("failed to parse {}: {error}", path.display())))
}

fn path_storage_key(path: &Path) -> String {
    path.display().to_string()
}

fn merge_paths_front(
    incoming: impl IntoIterator<Item = PathBuf>,
    existing: Vec<PathBuf>,
    limit: usize,
) -> Vec<PathBuf> {
    let mut result = Vec::new();
    let mut seen = BTreeSet::new();
    for path in incoming.into_iter().chain(existing) {
        if seen.insert(path.clone()) {
            result.push(path);
        }
    }
    result.truncate(limit);
    result
}

/// Writes a plan into the native GPUI profile stores:
/// `preferences.json`, `engines.json`, `puzzles.json`, `databases.json`,
/// `tabs.json`, `practice/settings.json` + `practice/decks.json`, and
/// `directories.json` for custom directory paths.
pub(crate) struct GpuiProfileWriter {
    dir: PathBuf,
}

impl GpuiProfileWriter {
    pub(crate) fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    fn apply_inner(&mut self, plan: &ImportPlan) -> Result<(), MigrationError> {
        let dir = self.dir.clone();
        fs::create_dir_all(&dir)?;
        if fs::symlink_metadata(&dir).is_ok_and(|metadata| metadata.file_type().is_symlink()) {
            return Err(profile_error("profile directory is a symbolic link"));
        }

        // preferences.json (locale, theme, board, sound, shortcuts, recent,
        // engine paths).
        let existing_preferences =
            preferences::load_from_dir(&dir).map_err(MigrationError::Profile)?;
        let mut imported = to_import_preferences(&existing_preferences);
        plan.preferences.apply_to(&mut imported);
        for engine in plan.engines.iter().filter(|engine| engine.is_local()) {
            if engine.exists && !imported.engines.contains(&engine.path) {
                imported.engines.push(engine.path.clone());
            }
        }
        imported
            .engines
            .truncate(ec_migration::preferences::MAX_ENGINES);
        let incoming_recent = plan
            .recent_files
            .iter()
            .filter(|entry| entry.exists)
            .map(|entry| entry.path.clone());
        imported.recent = merge_paths_front(
            incoming_recent,
            imported.recent,
            ec_migration::preferences::MAX_RECENT,
        );
        imported
            .validate()
            .map_err(|error| profile_error(format!("invalid merged preferences: {error}")))?;
        let mut merged_preferences = from_import_preferences(&imported);
        merged_preferences.network_enabled = existing_preferences.network_enabled;
        preferences::save_to_dir(&dir, &merged_preferences).map_err(MigrationError::Profile)?;

        // engines.json
        if !plan.engines.is_empty() {
            let existing_path = dir.join(ENGINES_FILE);
            let mut engines = if existing_path.exists() {
                let loaded: LoadedEnginesFile = read_optional_json(&existing_path)?;
                if loaded.version != 0 && loaded.version != ENGINES_SCHEMA_VERSION {
                    return Err(profile_error(format!(
                        "unsupported engines file version {}",
                        loaded.version
                    )));
                }
                loaded.engines
            } else {
                Vec::new()
            };
            let mut known: BTreeSet<PathBuf> = engines
                .iter()
                .filter(|engine| engine.is_local())
                .map(|engine| engine.path.clone())
                .collect();
            let mut known_remote_ids: BTreeSet<String> = engines
                .iter()
                .filter(|engine| engine.is_remote())
                .map(|engine| engine.id.clone())
                .collect();
            for entry in &plan.engines {
                if !entry.exists {
                    continue;
                }
                if entry.is_remote() {
                    if !matches!(entry.kind.as_str(), "chessdb" | "lichess") {
                        continue;
                    }
                    let id = if entry.id.trim().is_empty() {
                        let key = format!("{}:{}", entry.kind, entry.url);
                        format!("imported-{:x}", stable_hash(Path::new(&key)))
                    } else {
                        entry.id.clone()
                    };
                    if !known_remote_ids.insert(id.clone()) {
                        continue;
                    }
                    let name = if entry.name.trim().is_empty() {
                        entry.kind.clone()
                    } else {
                        entry.name.clone()
                    };
                    let mut settings: Vec<EngineSetting> = entry
                        .settings
                        .as_ref()
                        .and_then(|value| serde_json::from_value(value.clone()).ok())
                        .unwrap_or_default();
                    if settings.is_empty() {
                        settings.push(EngineSetting {
                            name: "MultiPV".into(),
                            value: serde_json::json!("1"),
                        });
                    }
                    let go: Option<GoMode> = entry
                        .go
                        .as_ref()
                        .and_then(|value| serde_json::from_value(value.clone()).ok());
                    engines.push(EngineProfile {
                        kind: entry.kind.clone(),
                        id,
                        name,
                        version: String::new(),
                        path: PathBuf::new(),
                        url: entry.url.clone(),
                        image: entry.image.clone(),
                        elo: None,
                        go,
                        settings,
                        loaded: entry.loaded.unwrap_or(true),
                        config: None,
                    });
                    continue;
                }
                if !known.insert(entry.path.clone()) {
                    continue;
                }
                let name = if entry.name.trim().is_empty() {
                    entry
                        .path
                        .file_name()
                        .map(|name| name.to_string_lossy().into_owned())
                        .unwrap_or_else(|| entry.path.display().to_string())
                } else {
                    entry.name.clone()
                };
                let id = if entry.id.trim().is_empty() {
                    format!("imported-{:x}", stable_hash(&entry.path))
                } else {
                    entry.id.clone()
                };
                engines.push(EngineProfile {
                    kind: "local".into(),
                    id,
                    name,
                    version: String::new(),
                    path: entry.path.clone(),
                    url: String::new(),
                    image: None,
                    elo: None,
                    go: None,
                    settings: Vec::new(),
                    loaded: true,
                    config: None,
                });
            }
            engines.truncate(ec_migration::preferences::MAX_ENGINES);
            let bytes = json_bytes(&EnginesFile {
                version: ENGINES_SCHEMA_VERSION,
                engines: &engines,
            })?;
            atomic_write(&dir, &existing_path, &bytes)?;
        }

        // puzzles.json
        let puzzles_path = dir.join(PUZZLES_FILE);
        let mut puzzles: ec_migration::preferences::PuzzleSettings =
            read_optional_json(&puzzles_path)?;
        let puzzles_before = puzzles.clone();
        plan.puzzles
            .apply_to(&mut puzzles)
            .map_err(MigrationError::Profile)?;
        if puzzles != puzzles_before || puzzles_path.exists() {
            atomic_write(&dir, &puzzles_path, &json_bytes(&puzzles)?)?;
        }

        // databases.json
        let databases_path = dir.join(DATABASES_FILE);
        let mut databases: ec_migration::preferences::DatabasesProfile =
            read_optional_json(&databases_path)?;
        let databases_before = databases.clone();
        plan.databases.apply_to(&mut databases);
        if databases != databases_before || databases_path.exists() {
            atomic_write(&dir, &databases_path, &json_bytes(&databases)?)?;
        }

        // database-panel.json (Lichess/Masters explorer options)
        if !plan.database_panel.is_empty() {
            let panel_path = dir.join(PANEL_OPTIONS_FILE);
            let mut panel: StoredPanelOptions = read_optional_json(&panel_path)?;
            if let Some(lichess) = &plan.database_panel.lichess {
                panel.lichess = convert_lichess_panel_options(lichess)?;
            }
            if let Some(masters) = &plan.database_panel.masters {
                panel.masters = convert_masters_panel_options(masters)?;
            }
            panel.version = PANEL_OPTIONS_VERSION;
            atomic_write(&dir, &panel_path, &json_bytes(&panel)?)?;
        }

        // tabs.json
        let tabs_path = dir.join(TABS_FILE);
        let existing_tabs = tabs_path.exists();
        let mut tabs: SavedTabs = read_optional_json(&tabs_path)?;
        if !tabs_version_supported(tabs.version) {
            return Err(profile_error(format!(
                "unsupported tabs file version {}",
                tabs.version
            )));
        }
        let mut changed_tabs = false;
        for tab in &plan.tabs.tabs {
            let Some(tree) = &tab.tree else {
                continue;
            };
            let (origin_path, game) = match &tab.origin {
                ec_migration::ImportedGameOrigin::File {
                    file, game_number, ..
                } => (Some(file.path.to_string_lossy().into_owned()), *game_number),
                _ => (None, 0),
            };
            let stored = SavedTab {
                id: tab.id.clone(),
                name: tab.name.clone(),
                kind: tab.kind.as_str().to_string(),
                origin: tab.origin.prefix().to_string(),
                pgn: Some(tree.tree.to_pgn()),
                dirty: tree.dirty,
                position: tree.position.clone(),
                practice_path: tree.practice_path.clone(),
                origin_path,
                game,
                flipped: false,
                fingerprint: None,
                play: None,
            };
            if let Some(existing) = tabs.tabs.iter_mut().find(|item| item.id == stored.id) {
                *existing = stored;
            } else {
                tabs.tabs.push(stored);
            }
            changed_tabs = true;
        }
        if let Some(active) = &plan.tabs.active
            && tabs.tabs.iter().any(|tab| &tab.id == active)
        {
            tabs.active = Some(active.clone());
            changed_tabs = true;
        }
        if let Some(layout) = &plan.layout.windows_state {
            tabs.windows_state = Some(layout.clone());
            changed_tabs = true;
        }
        if let Some(layout) = &plan.layout.compact_windows_state {
            tabs.compact_windows_state = Some(layout.clone());
            changed_tabs = true;
        }
        if changed_tabs || existing_tabs {
            tabs.version = TABS_SCHEMA_VERSION;
            atomic_write(&dir, &tabs_path, &json_bytes(&tabs)?)?;
        }

        // practice/settings.json and practice/decks.json
        let practice_dir = dir.join(PRACTICE_DIR);
        let settings_path = practice_dir.join(PRACTICE_SETTINGS_FILE);
        let decks_path = practice_dir.join(PRACTICE_DECKS_FILE);
        let mut practice_settings: PracticeSettingsStore = read_optional_json(&settings_path)?;
        let settings_before = practice_settings.clone();
        if let Some(coverage) = plan.practice.coverage_min_games {
            practice_settings.coverage_min_games = coverage;
        }
        if let Some(difficulty) = plan.practice.auto_difficulty {
            practice_settings.auto_difficulty = difficulty.as_storage_value().to_string();
        }
        if practice_settings != settings_before || settings_path.exists() {
            atomic_write(&dir, &settings_path, &json_bytes(&practice_settings)?)?;
        }
        let existing_decks = decks_path.exists();
        let mut decks: PracticeDecksStore = read_optional_json(&decks_path)?;
        if decks.version != DECKS_SCHEMA_VERSION {
            return Err(profile_error(format!(
                "unsupported practice decks file version {}",
                decks.version
            )));
        }
        for ((file, game), data) in &plan.practice.decks {
            let key = ec_practice::deck_storage_key(file, *game);
            let raw = data
                .to_storage_json()
                .map_err(|error| profile_error(format!("invalid practice deck: {error}")))?;
            decks.decks.insert(key, raw);
        }
        if existing_decks || !decks.decks.is_empty() {
            atomic_write(&dir, &decks_path, &json_bytes(&decks)?)?;
        }

        // Custom directory preferences currently have no UI in GPUI; keep
        // them in their own profile file instead of dropping them.
        if !plan.custom_directories.is_empty() {
            let directories_path = dir.join(DIRECTORIES_FILE);
            let mut directories: BTreeMap<String, PathBuf> = read_optional_json(&directories_path)?;
            for directory in &plan.custom_directories {
                if directory.exists {
                    directories.insert(
                        directory.key.storage_key().to_string(),
                        directory.path.clone(),
                    );
                }
            }
            atomic_write(&dir, &directories_path, &json_bytes(&directories)?)?;
        }
        Ok(())
    }
}

impl ProfileWriter for GpuiProfileWriter {
    fn apply(&mut self, plan: &ImportPlan) -> Result<(), MigrationError> {
        self.apply_inner(plan)
    }
}

fn stable_hash(path: &Path) -> u64 {
    let mut hash = 0xcbf29ce484222325u64;
    for byte in path_storage_key(path).as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

/// Reads only `practice/settings.json` (defaults when absent).
pub(crate) fn read_practice_settings(dir: &Path) -> Result<PracticeSettingsStore, String> {
    read_optional_json(&dir.join(PRACTICE_DIR).join(PRACTICE_SETTINGS_FILE))
        .map_err(|error| error.to_string())
}

/// Loads the practice settings and decks from `<profile>/practice/`.
pub(crate) fn read_practice_state(dir: &Path) -> Result<PracticeStateLoaded, String> {
    let practice_dir = dir.join(PRACTICE_DIR);
    let settings: PracticeSettingsStore = read_practice_settings(dir)?;
    let decks_store: PracticeDecksStore =
        read_optional_json(&practice_dir.join(PRACTICE_DECKS_FILE))
            .map_err(|error| error.to_string())?;
    let mut decks = BTreeMap::new();
    for (key, raw) in &decks_store.decks {
        if ec_migration::parse_deck_storage_key(key).is_none() {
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
/// storage format written by migration (`deck-<file>-<game>` -> compact
/// `PracticeData::to_storage_json()`), preserving other decks/settings.
pub(crate) fn save_practice_deck(dir: &Path, key: &str, data: &PracticeData) -> Result<(), String> {
    let practice_dir = dir.join(PRACTICE_DIR);
    let decks_path = practice_dir.join(PRACTICE_DECKS_FILE);
    let mut decks: PracticeDecksStore =
        read_optional_json(&decks_path).map_err(|error| error.to_string())?;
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
    atomic_write(
        dir,
        &decks_path,
        &json_bytes(&decks).map_err(|e| e.to_string())?,
    )
    .map_err(|error| error.to_string())
}

/// Persists practice settings to `<profile>/practice/settings.json`.
pub(crate) fn save_practice_settings(
    dir: &Path,
    settings: &PracticeSettingsStore,
) -> Result<(), String> {
    let path = dir.join(PRACTICE_DIR).join(PRACTICE_SETTINGS_FILE);
    atomic_write(
        dir,
        &path,
        &json_bytes(settings).map_err(|e| e.to_string())?,
    )
    .map_err(|error| error.to_string())
}

pub(crate) fn read_saved_tabs(dir: &Path) -> Result<SavedTabs, String> {
    let tabs: SavedTabs =
        read_optional_json(&dir.join(TABS_FILE)).map_err(|error| error.to_string())?;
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
    let bytes = json_bytes(tabs).map_err(|error| error.to_string())?;
    atomic_write(dir, &dir.join(TABS_FILE), &bytes).map_err(|error| error.to_string())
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

impl Workspace {
    /// Loads `tabs.json` imported by the migration wizard. A pristine single
    /// blank tab is replaced; otherwise imported tabs are appended, skipping
    /// ids already open.
    pub(crate) fn load_saved_tabs_from_dir(&mut self, dir: &Path, cx: &mut Context<Self>) {
        let Ok(store) = read_saved_tabs(dir) else {
            return;
        };
        if store.tabs.is_empty() {
            return;
        }
        let documents: Vec<(String, Document)> = store
            .tabs
            .iter()
            .filter_map(|tab| document_from_saved(tab).map(|doc| (tab.id.clone(), doc)))
            .collect();
        if documents.is_empty() {
            return;
        }
        let pristine_blank = self.documents.len() == 1
            && {
                let doc = self.documents[0].read(cx);
                doc.saved_tab_id.is_none()
                    && doc.custom_title.is_none()
                    && !doc.dirty()
                    && doc.source.is_none()
                    && doc.database.is_none()
                    && doc.play.is_none()
            }
            && !self.dirty(0, cx);
        if pristine_blank {
            self.documents.clear();
        }
        let mut first_added = None;
        let mut active_index = None;
        for (id, document) in documents {
            if self
                .documents
                .iter()
                .any(|doc| doc.read(cx).saved_tab_id.as_deref() == Some(id.as_str()))
            {
                continue;
            }
            let index = self.documents.len();
            let entity = cx.new(|_| document);
            self.observe_document(&entity, cx);
            self.documents.push(entity);
            if first_added.is_none() {
                first_added = Some(index);
            }
            if store.active.as_deref() == Some(id.as_str()) {
                active_index = Some(index);
            }
        }
        if self.documents.is_empty() {
            let blank = cx.new(|_| Document::new(Tree::default(), None, 0, None));
            self.observe_document(&blank, cx);
            self.documents.push(blank);
        }
        if pristine_blank {
            if let Some(index) = active_index.or(first_added) {
                self.game = index;
            } else {
                self.game = 0;
            }
        } else if let Some(index) = active_index {
            self.game = index;
        }
        if self.game >= self.documents.len() {
            self.game = self.documents.len() - 1;
        }
        self.refresh(true, cx);
    }

    fn reload_after_migration(&mut self, dir: &Path, cx: &mut Context<Self>) -> Result<(), String> {
        let loaded = preferences::load_from_dir(dir)?;
        self.preferences = loaded;
        crate::i18n::activate(&self.preferences.locale);
        theme::apply_appearance(
            &self.preferences.app_theme,
            &self.preferences.accent_color,
            self.preferences.font_size,
        );
        self.theme = theme::BoardTheme::from_key(&self.preferences.theme);
        self.recent = self.preferences.recent.clone();
        sound::apply_preferences(&self.sound, &self.preferences);
        self.load_engine_state_from_dir(dir.to_path_buf(), cx);
        self.load_puzzle_state_from_dir(dir.to_path_buf(), cx);
        self.load_database_state_from_dir(dir.to_path_buf(), cx);
        self.practice_settings = read_practice_settings(dir).unwrap_or_default();
        for document in &self.documents {
            document.update(cx, |doc, _| doc.practice = None);
        }
        self.load_saved_tabs_from_dir(dir, cx);
        self.files_refresh(cx);
        self.refresh(true, cx);
        Ok(())
    }

    pub(crate) fn apply_migration_plan(
        &mut self,
        plan: &ImportPlan,
        cx: &mut Context<Self>,
    ) -> Result<(), String> {
        let dir = self
            .profile_dir
            .clone()
            .ok_or_else(|| t("Profile directory unavailable").to_string())?;
        let was_welcome = self.welcome.open;
        let page = self.page;
        let settings_section = self.settings_section;
        if was_welcome && !preferences::preferences_file_exists(&dir) {
            // Preserve the language/theme picked on the welcome screen before
            // the writer merges the imported preferences on top.
            preferences::save_to_dir(&dir, &self.preferences)
                .map_err(|error| format!("{}: {error}", t("Migration failed")))?;
        }
        let mut writer = GpuiProfileWriter::new(dir.clone());
        writer
            .apply(plan)
            .map_err(|error| format!("{}: {error}", t("Migration failed")))?;
        self.reload_after_migration(&dir, cx)?;
        preferences::mark_first_run_done(&dir)
            .map_err(|error| format!("{}: {error}", t("Migration failed")))?;
        if was_welcome {
            self.welcome_complete_import(cx);
        } else {
            // Keep the wizard visible so the final report is shown.
            self.page = page;
            self.settings_section = settings_section;
        }
        self.migration.applied = Some(plan.report.clone());
        self.migration.error = None;
        self.toast_success(t("Import applied"), cx);
        if !plan.report.skipped.is_empty() {
            self.toast_warning(
                format!("{} {}", plan.report.skipped.len(), t("items skipped")),
                cx,
            );
        }
        cx.notify();
        Ok(())
    }

    pub(crate) fn migration_reset_for_welcome(&mut self, cx: &mut Context<Self>) {
        self.migration.source = None;
        self.migration.plan = None;
        self.migration.applied = None;
        self.migration.error = None;
        self.migration.expanded_imported = false;
        self.migration.expanded_skipped = true;
        self.migration.expanded_unsupported = true;
        self.migration.path.update(cx, |field, cx| {
            field.set_text(String::new(), cx);
        });
        cx.notify();
    }

    pub(crate) fn menu_import_from_tauri(
        &mut self,
        _: &crate::ImportFromTauri,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.welcome.open {
            self.welcome_open_import(window, cx);
        } else {
            self.page = crate::Page::Settings;
            self.settings_section = crate::SettingsSection::Import;
            self.migration
                .path
                .update(cx, |field, cx| field.focus(window, cx));
            cx.notify();
        }
    }

    pub(crate) fn migration_load_path(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        let source = if path.is_dir() {
            MigrationSource::Folder(path)
        } else {
            MigrationSource::File(path)
        };
        self.migration.path.update(cx, |field, cx| {
            field.set_text(source.path().display().to_string(), cx)
        });
        self.migration_load_source(source, cx);
    }

    fn migration_load_source(&mut self, source: MigrationSource, cx: &mut Context<Self>) {
        let result = match &source {
            MigrationSource::File(path) => fs::read_to_string(path)
                .map_err(|error| format!("{}: {error}", t("Could not read migration source")))
                .and_then(|raw| {
                    plan_import_json(&raw)
                        .map_err(|error| format!("{}: {error}", t("Import failed")))
                }),
            MigrationSource::Folder(path) => plan_tauri_app_data_dir(path)
                .map_err(|error| format!("{}: {error}", t("Import failed"))),
        };
        match result {
            Ok(plan) => {
                self.migration.source = Some(source);
                self.migration.plan = Some(plan);
                self.migration.applied = None;
                self.migration.error = None;
                self.migration.expanded_imported = false;
                self.migration.expanded_skipped = true;
                self.migration.expanded_unsupported = true;
            }
            Err(error) => {
                self.migration.source = Some(source);
                self.migration.plan = None;
                self.migration.applied = None;
                self.migration.error = Some(error);
            }
        }
        cx.notify();
    }

    pub(crate) fn migration_load_typed_path(&mut self, cx: &mut Context<Self>) {
        let text = self.migration.path.read(cx).text();
        let trimmed = text.trim();
        if trimmed.is_empty() {
            self.migration.error = Some(t("Enter a path to an export file or Tauri folder").into());
            cx.notify();
            return;
        }
        self.migration_load_path(PathBuf::from(trimmed), cx);
    }

    pub(crate) fn migration_pick(&mut self, folder: bool, cx: &mut Context<Self>) {
        let prompt: SharedString = t(if folder {
            "Choose Tauri app-data folder"
        } else {
            "Choose export JSON"
        })
        .into();
        let paths = cx.prompt_for_paths(PathPromptOptions {
            files: !folder,
            directories: folder,
            multiple: false,
            prompt: Some(prompt),
        });
        cx.spawn(async move |this, cx| {
            let result = paths.await;
            if let Ok(Ok(Some(mut paths))) = result
                && let Some(path) = paths.pop()
            {
                this.update(cx, |view, cx| view.migration_load_path(path, cx))
                    .ok();
            }
        })
        .detach();
    }

    pub(crate) fn migration_apply(&mut self, cx: &mut Context<Self>) {
        let Some(plan) = self.migration.plan.clone() else {
            return;
        };
        match self.apply_migration_plan(&plan, cx) {
            Ok(()) => {
                self.migration.applied = Some(plan.report.clone());
                self.migration.error = None;
            }
            Err(error) => {
                self.migration.error = Some(error);
                self.migration.applied = None;
            }
        }
        cx.notify();
    }

    pub(crate) fn migration_retry_skipped(&mut self, cx: &mut Context<Self>) {
        let Some(source) = self.migration.source.clone() else {
            return;
        };
        self.migration_load_source(source, cx);
        if self.migration.plan.is_some() {
            self.migration_apply(cx);
        }
    }

    fn migration_toggle(&mut self, kind: ReportKind, cx: &mut Context<Self>) {
        match kind {
            ReportKind::Imported => {
                self.migration.expanded_imported = !self.migration.expanded_imported
            }
            ReportKind::Skipped => {
                self.migration.expanded_skipped = !self.migration.expanded_skipped
            }
            ReportKind::Unsupported => {
                self.migration.expanded_unsupported = !self.migration.expanded_unsupported
            }
        }
        cx.notify();
    }

    fn migration_toggle_button(
        &self,
        kind: ReportKind,
        label: &'static str,
        count: usize,
        expanded: bool,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let id = match kind {
            ReportKind::Imported => "migration-toggle-imported",
            ReportKind::Skipped => "migration-toggle-skipped",
            ReportKind::Unsupported => "migration-toggle-unsupported",
        };
        let button = div()
            .id(id)
            .debug_selector(move || id.into())
            .role(Role::Button)
            .aria_label(format!("{} ({count})", t(label)))
            .aria_expanded(expanded)
            .aria_selected(expanded)
            .tab_index(0)
            .focus(|s| s.border_1().border_color(theme::focus_ring()))
            .flex()
            .items_center()
            .gap(px(6.))
            .h(px(30.))
            .px(px(8.))
            .rounded(px(theme::RADIUS_SM))
            .cursor_pointer()
            .hover(|s| s.bg(theme::surface_hover()))
            .child(icon(
                if expanded {
                    "chevron-down"
                } else {
                    "chevron-right"
                },
                14.,
                theme::dimmed(),
            ))
            .child(
                div()
                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                    .font_weight(theme::WEIGHT_MEDIUM)
                    .text_color(theme::text())
                    .child(format!("{} ({count})", t(label))),
            )
            .on_click(cx.listener(move |view, _, _, cx| view.migration_toggle(kind, cx)));
        activate_with_key(button, cx, move |view, _, cx| {
            view.migration_toggle(kind, cx)
        })
    }

    fn migration_list(
        &self,
        title: &'static str,
        kind: ReportKind,
        expanded: bool,
        rows: Vec<(String, String)>,
        cx: &mut Context<Self>,
    ) -> Div {
        let mut column = div()
            .flex()
            .flex_col()
            .gap(px(2.))
            .min_w_0()
            .child(self.migration_toggle_button(kind, title, rows.len(), expanded, cx));
        if expanded {
            let mut list = div()
                .id(("migration-list", kind as usize))
                .flex()
                .flex_col()
                .gap(px(2.))
                .mt(px(4.))
                .max_h(px(220.))
                .overflow_y_scroll()
                .rounded(px(theme::RADIUS_SM))
                .border_1()
                .border_color(theme::border())
                .bg(theme::background())
                .p(px(6.));
            if rows.is_empty() {
                list = list.child(
                    div()
                        .px(px(4.))
                        .py(px(2.))
                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                        .text_color(theme::dimmed())
                        .child(t("Nothing listed")),
                );
            }
            for (key, detail) in rows {
                list = list.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(1.))
                        .px(px(4.))
                        .py(px(3.))
                        .child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                .font_weight(theme::WEIGHT_MEDIUM)
                                .text_color(theme::text())
                                .child(key),
                        )
                        .child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                .text_color(theme::dimmed())
                                .child(detail),
                        ),
                );
            }
            column = column.child(list);
        }
        column
    }

    pub(crate) fn migration_panel(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        let mut panel = div()
            .id("migration-panel")
            .debug_selector(|| "migration-panel".into())
            .flex()
            .flex_col()
            .gap(px(theme::SPACE_MD))
            .w_full()
            .min_w_0()
            .max_w(px(820.))
            .child(
                div()
                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                    .text_color(theme::dimmed())
                    .child(t("Import preferences, tabs, engines and practice decks from an En Croissant (Tauri) export. The Tauri profile is only read, never modified.")),
            );

        let input_row = div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap(px(theme::SPACE_XS))
            .child(
                div()
                    .w(px(theme::scaled_font(360.)))
                    .max_w_full()
                    .flex_none()
                    .child(self.migration.path.clone()),
            )
            .child({
                let button = button("Load path")
                    .debug_selector(|| "migration-load-path".into())
                    .on_click(cx.listener(|view, _, window, cx| {
                        view.focus.focus(window, cx);
                        view.migration_load_typed_path(cx);
                    }));
                activate_with_key(button, cx, |view, window, cx| {
                    view.focus.focus(window, cx);
                    view.migration_load_typed_path(cx);
                })
            })
            .child({
                let button = button("Choose export file…")
                    .debug_selector(|| "migration-pick-file".into())
                    .on_click(cx.listener(|view, _, window, cx| {
                        view.focus.focus(window, cx);
                        view.migration_pick(false, cx);
                    }));
                activate_with_key(button, cx, |view, window, cx| {
                    view.focus.focus(window, cx);
                    view.migration_pick(false, cx);
                })
            })
            .child({
                let button = button("Choose Tauri folder…")
                    .debug_selector(|| "migration-pick-folder".into())
                    .on_click(cx.listener(|view, _, window, cx| {
                        view.focus.focus(window, cx);
                        view.migration_pick(true, cx);
                    }));
                activate_with_key(button, cx, |view, window, cx| {
                    view.focus.focus(window, cx);
                    view.migration_pick(true, cx);
                })
            });
        panel = panel.child(input_row);

        if let Some(error) = self.migration.error.clone() {
            panel = panel.child(
                div()
                    .rounded(px(theme::RADIUS_SM))
                    .border_1()
                    .border_color(theme::danger().opacity(0.6))
                    .bg(theme::danger().opacity(0.12))
                    .px(px(10.))
                    .py(px(8.))
                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                    .text_color(theme::danger())
                    .child(error),
            );
        }

        if let Some(plan) = &self.migration.plan {
            let summary = plan.report.summary();
            let mut stat_row = div().flex().flex_wrap().gap(px(theme::SPACE_SM));
            for (label, count, color) in [
                ("Imported", summary.imported, theme::success()),
                ("Skipped", summary.skipped, theme::danger()),
                ("Unsupported", summary.unsupported, theme::warning()),
            ] {
                stat_row = stat_row.child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.))
                        .px(px(12.))
                        .py(px(6.))
                        .rounded(px(theme::RADIUS_SM))
                        .border_1()
                        .border_color(theme::border())
                        .bg(theme::surface())
                        .child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                .text_color(theme::dimmed())
                                .child(t(label)),
                        )
                        .child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_MD)))
                                .font_weight(theme::WEIGHT_SEMIBOLD)
                                .text_color(color)
                                .child(count.to_string()),
                        ),
                );
            }
            panel = panel.child(stat_row);

            // Resolved preview summary.
            let resolved = plan.resolve_preferences(&to_import_preferences(&self.preferences));
            let preview_rows = [
                ("Language", resolved.locale.clone()),
                (
                    "Sound",
                    format!(
                        "{} · {}%",
                        resolved.sound_collection,
                        (resolved.sound_volume.clamp(0.0, 1.0) * 100.0).round() as i32
                    ),
                ),
                ("Board colors", resolved.theme.clone()),
                ("Piece set", resolved.piece_set.clone()),
                ("Notation", resolved.notation.clone()),
                ("Shortcuts", resolved.shortcuts.len().to_string()),
                (
                    "Recent files",
                    plan.recent_files
                        .iter()
                        .filter(|file| file.exists)
                        .count()
                        .to_string(),
                ),
                (
                    "Engines",
                    plan.engines
                        .iter()
                        .filter(|engine| engine.exists)
                        .count()
                        .to_string(),
                ),
                ("Tabs", plan.tabs_with_trees().to_string()),
                ("Practice decks", plan.practice.decks.len().to_string()),
            ];
            let mut preview_grid = div().flex().flex_wrap().gap(px(theme::SPACE_SM));
            for (label, value) in preview_rows {
                preview_grid = preview_grid.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(1.))
                        .min_w(px(112.))
                        .px(px(8.))
                        .py(px(6.))
                        .rounded(px(theme::RADIUS_SM))
                        .border_1()
                        .border_color(theme::border())
                        .bg(theme::background())
                        .child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                .text_color(theme::dimmed())
                                .child(t(label)),
                        )
                        .child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                .text_color(theme::text_bright())
                                .child(value),
                        ),
                );
            }
            panel = panel.child(preview_grid);

            let imported_rows: Vec<(String, String)> = plan
                .report
                .imported
                .iter()
                .map(|item| (item.key.clone(), item.detail.clone()))
                .collect();
            let skipped_rows: Vec<(String, String)> = plan
                .report
                .skipped
                .iter()
                .map(|item| (item.key.clone(), reason_text(&item.reason)))
                .collect();
            let unsupported_rows: Vec<(String, String)> = plan
                .report
                .unsupported
                .iter()
                .map(|item| {
                    let kind = match item.kind {
                        UnsupportedKind::NotYetSupported => t("Not yet supported"),
                        UnsupportedKind::Obsolete => t("Obsolete"),
                    };
                    (item.key.clone(), format!("{kind}: {}", item.reason))
                })
                .collect();
            panel = panel
                .child(self.migration_list(
                    "Imported",
                    ReportKind::Imported,
                    self.migration.expanded_imported,
                    imported_rows,
                    cx,
                ))
                .child(self.migration_list(
                    "Skipped",
                    ReportKind::Skipped,
                    self.migration.expanded_skipped,
                    skipped_rows,
                    cx,
                ))
                .child(self.migration_list(
                    "Unsupported",
                    ReportKind::Unsupported,
                    self.migration.expanded_unsupported,
                    unsupported_rows,
                    cx,
                ));
            let apply = primary_button("migration-apply", "Apply import", "Apply import")
                .debug_selector(|| "migration-apply".into())
                .on_click(cx.listener(|view, _, window, cx| {
                    view.focus.focus(window, cx);
                    view.migration_apply(cx);
                }));
            panel = panel.child(activate_with_key(apply, cx, |view, window, cx| {
                view.focus.focus(window, cx);
                view.migration_apply(cx);
            }));
        } else {
            panel = panel.child(
                div()
                    .flex()
                    .flex_col()
                    .items_center()
                    .justify_center()
                    .gap(px(6.))
                    .py(px(24.))
                    .rounded(px(theme::RADIUS_SM))
                    .border_1()
                    .border_color(theme::border())
                    .bg(theme::background())
                    .child(icon("file-import", 36., theme::dimmed()))
                    .child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_SM)))
                            .text_color(theme::text())
                            .child(t("No import preview yet")),
                    )
                    .child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .text_color(theme::dimmed())
                            .child(t("Choose an export file or Tauri folder above to preview the import.")),
                    ),
            );
        }

        if let Some(applied) = &self.migration.applied {
            let summary = applied.summary();
            let mut report_box = div()
                .flex()
                .flex_col()
                .gap(px(6.))
                .rounded(px(theme::RADIUS_SM))
                .border_1()
                .border_color(theme::success().opacity(0.5))
                .bg(theme::success().opacity(0.1))
                .p(px(theme::SPACE_SM))
                .child(
                    div()
                        .text_size(px(theme::scaled_font(theme::FONT_SM)))
                        .font_weight(theme::WEIGHT_SEMIBOLD)
                        .text_color(theme::success())
                        .child(t("Import complete")),
                )
                .child(
                    div()
                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                        .text_color(theme::text())
                        .child(format!(
                            "{}: {} · {}: {} · {}: {}",
                            t("Imported"),
                            summary.imported,
                            t("Skipped"),
                            summary.skipped,
                            t("Unsupported"),
                            summary.unsupported
                        )),
                );
            if summary.skipped > 0 {
                report_box = report_box.child(
                    div()
                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                        .text_color(theme::dimmed())
                        .child(t("Retry skipped re-reads the same source after fixing missing paths or directories.")),
                );
                let retry = button("Retry skipped")
                    .debug_selector(|| "migration-retry".into())
                    .on_click(cx.listener(|view, _, window, cx| {
                        view.focus.focus(window, cx);
                        view.migration_retry_skipped(cx);
                    }));
                report_box = report_box.child(activate_with_key(retry, cx, |view, window, cx| {
                    view.focus.focus(window, cx);
                    view.migration_retry_skipped(cx);
                }));
            }
            panel = panel.child(report_box);
        }
        panel
    }
}

fn reason_text(reason: &SkipReason) -> String {
    reason.to_string()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReportKind {
    Imported,
    Skipped,
    Unsupported,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum MigrationSource {
    File(PathBuf),
    Folder(PathBuf),
}

impl MigrationSource {
    fn path(&self) -> &Path {
        match self {
            Self::File(path) | Self::Folder(path) => path,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ExportStatus {
    Success {
        path: String,
        local_entries: usize,
        tree_count: usize,
        missing_tree_count: usize,
    },
    Error(String),
}

pub(crate) struct MigrationState {
    pub(crate) path: Entity<TextField>,
    source: Option<MigrationSource>,
    pub(crate) plan: Option<ImportPlan>,
    pub(crate) applied: Option<ImportReport>,
    pub(crate) error: Option<String>,
    expanded_imported: bool,
    expanded_skipped: bool,
    expanded_unsupported: bool,
    pub(crate) export_include_snapshot: bool,
    export_status: Option<ExportStatus>,
}

impl MigrationState {
    pub(crate) fn new(cx: &mut Context<Workspace>) -> Self {
        let path = cx.new(|cx| {
            TextField::new(cx, t("Snapshot JSON or Tauri folder path"))
                .with_identity("migration-path", "Migration source path")
                .without_icon()
        });
        Self {
            path,
            source: None,
            plan: None,
            applied: None,
            error: None,
            expanded_imported: false,
            expanded_skipped: true,
            expanded_unsupported: true,
            export_include_snapshot: false,
            export_status: None,
        }
    }
}

fn json_storage_value<T: Serialize>(value: &T) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "null".to_string())
}

fn read_info_metadata(path: &Path) -> crate::files::FileInfoMetadata {
    fs::read(path.with_extension("info"))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<crate::files::FileInfoMetadata>(&bytes).ok())
        .unwrap_or_default()
}

fn file_modified_secs(path: &Path) -> i64 {
    fs::metadata(path)
        .ok()
        .and_then(|metadata| metadata.modified().ok())
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

fn file_type_key(kind: crate::files::FileType) -> &'static str {
    kind.as_str()
}

/// Converts a GPUI tree into the loosely-typed Tauri tree session state
/// accepted by `ec_migration::plan_tree_session`.
fn tree_to_tauri_state(
    tree: &Tree,
    dirty: bool,
    position: Vec<usize>,
    practice_path: Option<Vec<usize>>,
) -> Value {
    fn annotations_and_unknown(nags: &[u8]) -> (Vec<Value>, Vec<Value>) {
        let mut annotations = Vec::new();
        let mut unknown = Vec::new();
        for &nag in nags {
            let annotation = match nag {
                1 => Some("!"),
                2 => Some("?"),
                3 => Some("!!"),
                4 => Some("??"),
                5 => Some("!?"),
                6 => Some("?!"),
                7 => Some("□"),
                9 => Some("⊗"),
                10 => Some("="),
                13 => Some("∞"),
                14 => Some("⩲"),
                15 => Some("⩱"),
                16 => Some("±"),
                17 => Some("∓"),
                18 => Some("+-"),
                19 => Some("-+"),
                22 => Some("⨀"),
                32 => Some("↑↑"),
                36 => Some("↑"),
                40 => Some("→"),
                44 => Some("=∞"),
                132 => Some("⇆"),
                138 => Some("⊕"),
                140 => Some("∆"),
                146 => Some("N"),
                _ => None,
            };
            match annotation {
                Some(text) => annotations.push(Value::String(text.to_string())),
                None => unknown.push(json!(nag)),
            }
        }
        (annotations, unknown)
    }

    fn node_json(tree: &Tree, index: usize) -> Value {
        let node = &tree.nodes()[index];
        let (annotations, unknown) = annotations_and_unknown(&node.nags);
        let mut object = Map::new();
        object.insert("fen".into(), Value::String(node.fen.clone()));
        object.insert(
            "san".into(),
            if index == 0 {
                Value::Null
            } else {
                Value::String(node.san.clone())
            },
        );
        object.insert(
            "children".into(),
            Value::Array(
                node.children
                    .iter()
                    .map(|&child| node_json(tree, child))
                    .collect(),
            ),
        );
        object.insert("annotations".into(), Value::Array(annotations));
        if !unknown.is_empty() {
            object.insert("unknownNags".into(), Value::Array(unknown));
        }
        object.insert("comment".into(), Value::String(node.comments.join(" ")));
        if !node.starting_comments.is_empty() {
            object.insert(
                "startingComments".into(),
                Value::Array(
                    node.starting_comments
                        .iter()
                        .map(|comment| Value::String(comment.clone()))
                        .collect(),
                ),
            );
        }
        Value::Object(object)
    }

    let tags = tree.tags();
    let tag = |name: &str| {
        tags.iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.clone())
    };
    let mut headers = Map::new();
    headers.insert(
        "event".into(),
        Value::String(tag("Event").unwrap_or_default()),
    );
    headers.insert(
        "site".into(),
        Value::String(tag("Site").unwrap_or_default()),
    );
    headers.insert(
        "white".into(),
        Value::String(tag("White").unwrap_or_default()),
    );
    headers.insert(
        "black".into(),
        Value::String(tag("Black").unwrap_or_default()),
    );
    headers.insert("result".into(), Value::String(tree.result().to_string()));
    for (field, name) in [
        ("date", "Date"),
        ("round", "Round"),
        ("time_control", "TimeControl"),
        ("white_time_control", "WhiteTimeControl"),
        ("black_time_control", "BlackTimeControl"),
        ("eco", "ECO"),
        ("variant", "Variant"),
    ] {
        if let Some(value) = tag(name)
            && !value.is_empty()
        {
            headers.insert(field.into(), Value::String(value));
        }
    }
    for (field, name) in [("white_elo", "WhiteElo"), ("black_elo", "BlackElo")] {
        if let Some(value) = tag(name).and_then(|value| value.parse::<i64>().ok()) {
            headers.insert(field.into(), json!(value));
        }
    }
    let known = [
        "Event",
        "Site",
        "White",
        "Black",
        "Result",
        "Date",
        "Round",
        "TimeControl",
        "WhiteTimeControl",
        "BlackTimeControl",
        "ECO",
        "Variant",
        "WhiteElo",
        "BlackElo",
        "SetUp",
        "FEN",
    ];
    let mut other = Map::new();
    for (name, value) in tags {
        if !known.iter().any(|known| known.eq_ignore_ascii_case(name)) {
            other.insert(name.clone(), Value::String(value.clone()));
        }
    }
    headers.insert("other".into(), Value::Object(other));

    let mut state = Map::new();
    state.insert("dirty".into(), json!(dirty));
    state.insert("position".into(), json!(position));
    state.insert("root".into(), node_json(tree, 0));
    state.insert("headers".into(), Value::Object(headers));
    if let Some(path) = practice_path {
        state.insert("practicePath".into(), json!(path));
    }
    json!({"version": 0, "state": Value::Object(state)})
}

/// Builds a React-compatible `encroissant-migration` v1 snapshot string.
fn build_migration_export(
    workspace: &Workspace,
    include_snapshot: bool,
    cx: &mut Context<Workspace>,
) -> Result<(String, ExportStatus), String> {
    let profile = workspace.profile_dir.as_deref();
    let prefs = &workspace.preferences;
    let mut local = BTreeMap::<String, String>::new();
    macro_rules! put {
        ($key:expr, $value:expr $(,)?) => {
            local.insert($key.to_string(), $value);
        };
    }
    put!("mantine-color-scheme", json_storage_value(&prefs.app_theme));
    put!(
        "mantine-primary-color",
        json_storage_value(&prefs.accent_color)
    );
    // Preferences with a React localStorage equivalent use React's storage
    // key/shape so exports remain consumable by the Tauri app.
    put!("show-sidebar", json_storage_value(&prefs.show_sidebar));
    put!("show-tabbar", json_storage_value(&prefs.show_tab_bar));
    // GPUI-only preferences are deliberately not emitted: React has no
    // equivalent storage key for the analysis splitter ratio
    // (`board_split_ratio`) or offline mode (`network_enabled`). Inventing
    // keys here would leak GPUI internals into the React allowlist and still
    // not round-trip; these values stay in GPUI's own `preferences.json`.
    put!(
        "telemetry-enabled",
        json_storage_value(&prefs.telemetry_enabled)
    );
    put!("auto-save", json_storage_value(&prefs.auto_save));
    put!(
        "default-panel-tab",
        json_storage_value(&prefs.default_panel_tab)
    );
    put!("move-method", json_storage_value(&prefs.move_method));
    put!(
        "piece-animation",
        json_storage_value(&prefs.piece_animation)
    );
    put!("move-input", json_storage_value(&prefs.move_input));
    put!("show-dests", json_storage_value(&prefs.show_dests));
    put!("move-highlight", json_storage_value(&prefs.move_highlight));
    put!("snap-dests", json_storage_value(&prefs.snap_arrows));
    put!("show-arrows", json_storage_value(&prefs.show_arrows));
    put!(
        "show-consecutive-arrows",
        json_storage_value(&prefs.show_consecutive_arrows),
    );
    put!(
        "show-variation-arrows",
        json_storage_value(&prefs.show_variation_arrows),
    );
    put!(
        "erase-drawables-on-click",
        json_storage_value(&prefs.erase_drawables_on_click),
    );
    put!("auto-promote", json_storage_value(&prefs.auto_promote));
    put!("board-scroll", json_storage_value(&prefs.board_scroll));
    put!(
        "material-display",
        json_storage_value(&prefs.material_display)
    );
    put!("forced-ep", json_storage_value(&prefs.forced_en_passant));
    put!(
        "show-coordinates-v2",
        json_storage_value(&prefs.show_coordinates),
    );
    put!("piece-set", json_storage_value(&prefs.piece_set));
    put!("board-image", json_storage_value(&prefs.board_image));
    put!("is-3d", json_storage_value(&prefs.is_3d));
    put!(
        "preview-board-on-hover",
        json_storage_value(&prefs.preview_board_on_hover),
    );
    put!(
        "flip-board-after-move",
        json_storage_value(&prefs.flip_board_after_move),
    );
    put!("font-size", prefs.font_size.to_string());
    put!("letters", json_storage_value(&prefs.notation));
    put!("move-notation", json_storage_value(&prefs.notation));
    put!("spell-check", json_storage_value(&prefs.spell_check));
    put!(
        "sound-collection",
        json_storage_value(&prefs.sound_collection)
    );
    put!("sound-volume", prefs.sound_volume.to_string());
    put!(
        "detached-engine",
        if prefs.detached_engine.is_empty() {
            "null".to_string()
        } else {
            json_storage_value(&prefs.detached_engine)
        }
    );
    put!(
        "game-input-color",
        json_storage_value(&prefs.game_input_color)
    );
    put!(
        "game-player1-settings",
        serde_json::to_string(&prefs.game_player1_settings)
            .map_err(|error| format!("failed to serialize player 1 settings: {error}"))?
    );
    put!(
        "game-player2-settings",
        serde_json::to_string(&prefs.game_player2_settings)
            .map_err(|error| format!("failed to serialize player 2 settings: {error}"))?
    );
    put!(
        "game-same-time-control",
        json_storage_value(&prefs.game_same_time_control)
    );
    put!(
        "game-opening-book-path",
        json_storage_value(&prefs.game_opening_book_path)
    );
    put!(
        "game-opening-book-enabled",
        json_storage_value(&prefs.game_opening_book_enabled)
    );
    put!(
        "game-opening-book-max-ply",
        prefs.game_opening_book_max_ply.to_string()
    );
    put!("table-view", json_storage_value(&prefs.table_view));
    put!("i18nextLng", prefs.locale.clone());

    // Report settings use React's `goMode: {t, c}` shape.
    let go_t = match prefs.report.go_mode {
        ReportGoMode::Depth => "Depth",
        ReportGoMode::Time => "Time",
        ReportGoMode::Nodes => "Nodes",
    };
    put!(
        "report-settings",
        json_storage_value(&json!({
            "novelty": prefs.report.novelty,
            "reversed": prefs.report.reversed,
            "variations": prefs.report.variations,
            "goMode": {"t": go_t, "c": prefs.report.go_value},
            "engine": prefs.report.engine,
        })),
    );
    put!(
        "windowsState",
        serde_json::to_string(&workspace.wide_layout)
            .map_err(|error| format!("failed to serialize wide layout: {error}"))?
    );
    put!(
        "compactWindowsState",
        serde_json::to_string(&workspace.compact_layout)
            .map_err(|error| format!("failed to serialize compact layout: {error}"))?
    );

    // Only user overrides need to be exported; defaults stay defaults.
    let mut keybinds = Map::new();
    for (action, binding) in &prefs.shortcuts {
        let Some(tauri_action) = crate::shortcuts::tauri_alias(action) else {
            continue;
        };
        let Some(tauri_binding) = crate::shortcuts::to_tauri_binding(binding) else {
            continue;
        };
        keybinds.insert(tauri_action.to_string(), json!({"keys": tauri_binding}));
    }
    put!("keybinds", Value::Object(keybinds).to_string());

    put!(
        "coverage-min-games",
        workspace.practice_settings.coverage_min_games.to_string(),
    );
    put!(
        "practice-auto-difficulty",
        json_storage_value(&workspace.practice_settings.auto_difficulty),
    );

    // Practice decks live in `<profile>/practice/decks.json`.
    if let Some(dir) = profile
        && let Ok(decks) = read_practice_state(dir)
    {
        for (key, data) in decks.decks {
            if let Ok(raw) = data.to_storage_json() {
                put!(key, raw);
            }
        }
    }

    // Recent files (name/path/type/lastOpened array).
    let recent: Vec<Value> = workspace
        .recent
        .iter()
        .map(|path| {
            let kind = read_info_metadata(path).kind;
            json!({
                "name": path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default(),
                "path": path.display().to_string(),
                "type": file_type_key(kind),
                "lastOpened": file_modified_secs(path).saturating_mul(1000),
            })
        })
        .collect();
    put!("recent-files", Value::Array(recent).to_string());

    // Custom directories.
    for (key, path) in crate::files::read_directories(profile) {
        if matches!(
            key.as_str(),
            crate::files::DOCUMENT_DIR_KEY
                | crate::files::DATABASES_DIR_KEY
                | crate::files::ENGINES_DIR_KEY
                | crate::files::PUZZLES_DIR_KEY
        ) && !path.as_os_str().is_empty()
        {
            put!(&key, json_storage_value(&path.display().to_string()));
        }
    }

    // Puzzle settings and database reference.
    if let Some(dir) = profile {
        if let Ok(puzzles) =
            read_optional_json::<ec_migration::preferences::PuzzleSettings>(&dir.join(PUZZLES_FILE))
        {
            put!("puzzle-db", json_storage_value(&puzzles.selected));
            put!(
                "puzzle-ratings",
                json!([puzzles.min_rating, puzzles.max_rating]).to_string(),
            );
            put!("puzzle-theme", json_storage_value(&puzzles.theme));
            put!(
                "hide-puzzle-rating",
                json_storage_value(&puzzles.hide_rating),
            );
            put!(
                "progressive-puzzles",
                json_storage_value(&puzzles.progressive)
            );
            put!(
                "puzzle-jump-immediately",
                json_storage_value(&puzzles.jump_immediately),
            );
            put!("track-puzzle-time", json_storage_value(&puzzles.track_time));
        }
        if let Ok(databases) = read_optional_json::<ec_migration::preferences::DatabasesProfile>(
            &dir.join(DATABASES_FILE),
        ) {
            put!(
                "reference-database",
                json_storage_value(&databases.reference)
            );
        }
        if let Ok(panel) = read_optional_json::<Value>(&dir.join("database-panel.json")) {
            if let Some(lichess) = panel.get("lichess") {
                put!("lichess-all-options", lichess.to_string());
            }
            if let Some(masters) = panel.get("masters") {
                put!("lichess-master-options", masters.to_string());
            }
        }
    }

    let exported_at = chrono::Utc::now()
        .format("%Y-%m-%dT%H:%M:%S%.3fZ")
        .to_string();
    let mut root = Map::new();
    root.insert(
        "format".into(),
        Value::String("encroissant-migration".into()),
    );
    root.insert("version".into(), json!(1));
    root.insert("exportedAt".into(), Value::String(exported_at));
    root.insert("localStorage".into(), json!(local));

    let local_entries = local.len();
    let mut tree_count = 0usize;
    let missing_tree_count = 0usize;

    if include_snapshot {
        let mut tabs = Vec::new();
        let mut trees = Map::new();
        let mut used_ids = BTreeSet::new();
        let active_index = workspace.game;
        let mut active_id: Option<String> = None;
        for (index, entity) in workspace.documents.iter().enumerate() {
            let entity = entity.clone();
            let document = entity.read(cx);
            if document.new_tab {
                continue;
            }
            let id = document
                .saved_tab_id
                .clone()
                .filter(|id| !id.is_empty() && used_ids.insert(id.clone()))
                .unwrap_or_else(|| {
                    let mut n = index + 1;
                    loop {
                        let candidate = format!("gpui-tab-{n}");
                        if used_ids.insert(candidate.clone()) {
                            break candidate;
                        }
                        n += 1;
                    }
                });
            if index == active_index {
                active_id = Some(id.clone());
            }
            let (tree, kind, origin, flipped) = if document.is_play() {
                let Some((tree, flipped)) = document
                    .play
                    .as_ref()
                    .and_then(|play| play.read(cx).analysis_tree(cx))
                else {
                    continue;
                };
                (tree, "analysis", json!({"kind": "none"}), flipped)
            } else {
                let origin = if let Some(path) = &document.path {
                    let info = read_info_metadata(path);
                    let count = document
                        .source
                        .as_ref()
                        .map(|source| source.len())
                        .unwrap_or(1);
                    json!({
                        "kind": "file",
                        "file": {
                            "type": "file",
                            "name": path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default(),
                            "path": path.display().to_string(),
                            "numGames": count,
                            "metadata": {"type": file_type_key(info.kind), "tags": info.tags},
                            "lastModified": file_modified_secs(path),
                        },
                        "gameNumber": document.index,
                    })
                } else if let Some(database) = &document.database {
                    json!({
                        "kind": "database",
                        "database": database.path.display().to_string(),
                        "gameId": database.game_id,
                    })
                } else {
                    json!({"kind": "none"})
                };
                (document.tree.clone(), "analysis", origin, document.flipped)
            };
            let name = document.title(cx);
            let position = crate::navigation::path_of(&tree, tree.current());
            let dirty = document.dirty();
            tabs.push(json!({
                "name": name,
                "value": id,
                "type": kind,
                "gameOrigin": origin,
            }));
            let state = tree_to_tauri_state(&tree, dirty, position, document.practice_path.clone());
            trees.insert(id.clone(), state);
            tree_count += 1;
            let _ = flipped;
        }
        let tabs_value = Value::Array(tabs);
        let mut session_storage = BTreeMap::new();
        session_storage.insert("tabs".to_string(), tabs_value.to_string());
        session_storage.insert("activeTab".to_string(), json_storage_value(&active_id));
        root.insert("sessionStorage".into(), json!(session_storage));
        root.insert("trees".into(), Value::Object(trees));
        root.insert("missingTrees".into(), Value::Array(Vec::new()));
    }

    let json_bytes = serde_json::to_vec_pretty(&Value::Object(root))
        .map_err(|error| format!("failed to serialize export: {error}"))?;
    let mut contents =
        String::from_utf8(json_bytes).map_err(|error| format!("export is not UTF-8: {error}"))?;
    contents.push('\n');
    Ok((
        contents,
        ExportStatus::Success {
            path: String::new(),
            local_entries,
            tree_count,
            missing_tree_count,
        },
    ))
}

fn write_export_no_clobber(path: &Path, contents: &str) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Err(t("Path is required").to_string());
    }
    match fs::symlink_metadata(path) {
        Ok(_) => return Err(t("File already exists").to_string()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.to_string()),
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    let mut temporary = tempfile::Builder::new()
        .prefix(".ec-gpui-export-")
        .suffix(".tmp")
        .tempfile_in(parent)
        .map_err(|error| error.to_string())?;
    temporary
        .write_all(contents.as_bytes())
        .map_err(|error| error.to_string())?;
    temporary
        .as_file()
        .sync_all()
        .map_err(|error| error.to_string())?;
    temporary
        .persist_noclobber(path)
        .map_err(|error| error.error.to_string())?;
    #[cfg(unix)]
    if let Ok(directory) = fs::File::open(parent) {
        let _ = directory.sync_all();
    }
    Ok(())
}

impl Workspace {
    pub(crate) fn migration_export_control(&self, cx: &mut Context<Self>) -> Div {
        let checked = self.migration.export_include_snapshot;
        let checkbox = crate::ui::checkbox(
            "migration-export-snapshot",
            "Include open tabs and unsaved trees",
            checked,
        )
        .debug_selector(|| "migration-export-snapshot".into())
        .on_click(cx.listener(|view, _, _, cx| {
            view.migration.export_include_snapshot = !view.migration.export_include_snapshot;
            cx.notify();
        }));
        let checkbox = activate_with_key(checkbox, cx, |view, _, cx| {
            view.migration.export_include_snapshot = !view.migration.export_include_snapshot;
            cx.notify();
        });
        let export = primary_button(
            "migration-export-button",
            "Export migration data",
            "Export migration data",
        )
        .debug_selector(|| "migration-export-button".into())
        .h(px(theme::scaled_font(32.)))
        .on_click(cx.listener(|view, _, _, cx| {
            view.migration_request_export(cx);
        }));
        let mut column = div()
            .flex()
            .flex_col()
            .items_end()
            .gap(px(6.))
            .max_w(px(360.))
            .child(export)
            .child(
                div()
                    .flex()
                    .items_start()
                    .gap(px(6.))
                    .max_w(px(360.))
                    .child(checkbox)
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(1.))
                            .min_w_0()
                            .child(
                                div()
                                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                    .text_color(theme::text())
                                    .child(t("Include open tabs and unsaved trees")),
                            )
                            .child(
                                div()
                                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                    .text_color(theme::dimmed())
                                    .child(t("Optional snapshot of the current tabs and trees, including pending writes. Take it before closing tabs; sessions that were already discarded cannot be recovered.")),
                            ),
                    ),
            );
        if let Some(status) = &self.migration.export_status {
            match status {
                ExportStatus::Success {
                    path,
                    local_entries,
                    tree_count,
                    missing_tree_count,
                } => {
                    column = column.child(
                        div()
                            .debug_selector(|| "migration-export-status".into())
                            .text_right()
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .text_color(theme::success())
                            .child(
                                t("Exported {localCount} setting(s) and {treeCount} tree(s) to {path}")
                                    .replace("{localCount}", &local_entries.to_string())
                                    .replace("{treeCount}", &tree_count.to_string())
                                    .replace("{path}", path),
                            ),
                    );
                    if *missing_tree_count > 0 {
                        column = column.child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                .text_color(theme::warning())
                                .child(
                                    t("{count} open tab session(s) had no recoverable tree and were skipped.")
                                        .replace("{count}", &missing_tree_count.to_string()),
                                ),
                        );
                    }
                }
                ExportStatus::Error(error) => {
                    column = column.child(
                        div()
                            .debug_selector(|| "migration-export-error".into())
                            .text_right()
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .text_color(theme::danger())
                            .child(t("Export failed: {error}").replace("{error}", error)),
                    );
                }
            }
        }
        column
    }

    pub(crate) fn migration_request_export(&mut self, cx: &mut Context<Self>) {
        let include = self.migration.export_include_snapshot;
        let built = match build_migration_export(self, include, cx) {
            Ok(built) => built,
            Err(error) => {
                self.migration.export_status = Some(ExportStatus::Error(error.clone()));
                self.toast_error(error, cx);
                cx.notify();
                return;
            }
        };
        let (contents, status) = built;
        let folder = self
            .profile_dir
            .clone()
            .or_else(std::env::home_dir)
            .unwrap_or_else(|| PathBuf::from("."));
        let suggested = format!(
            "en-croissant-migration-{}.json",
            chrono::Utc::now().format("%Y-%m-%d")
        );
        let prompt = cx.prompt_for_new_path(&folder, Some(&suggested));
        self.migration.export_status = None;
        cx.notify();
        cx.spawn(async move |this, cx| {
            let result = prompt.await;
            this.update(cx, |view, cx| match result {
                Ok(Ok(Some(path))) => match write_export_no_clobber(&path, &contents) {
                    Ok(()) => {
                        let status = match status {
                            ExportStatus::Success {
                                local_entries,
                                tree_count,
                                missing_tree_count,
                                ..
                            } => ExportStatus::Success {
                                path: path.display().to_string(),
                                local_entries,
                                tree_count,
                                missing_tree_count,
                            },
                            other => other,
                        };
                        view.migration.export_status = Some(status);
                        view.toast_success(
                            format!("{}: {}", t("Export complete"), path.display()),
                            cx,
                        );
                    }
                    Err(error) => {
                        view.migration.export_status = Some(ExportStatus::Error(error.clone()));
                        view.toast_error(error, cx);
                    }
                },
                Ok(Err(error)) => {
                    let error = error.to_string();
                    view.migration.export_status = Some(ExportStatus::Error(error.clone()));
                    view.toast_error(error, cx);
                }
                _ => {}
            })
            .ok();
        })
        .detach();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Page;
    use crate::preferences::{
        GameInputColor, PlayEngine, PlayGoMode, PlayOpponentSettings, PlayTimeControl, PlayTimeUnit,
    };
    use gpui::TestAppContext;

    const FULL: &str = include_str!("../../../crates/ec-migration/fixtures/snapshot-v1-full.json");
    const LAYOUT: &str =
        include_str!("../../../crates/ec-migration/fixtures/snapshot-v1-layout.json");
    const SESSION: &str =
        include_str!("../../../crates/ec-migration/fixtures/snapshot-v1-session.json");

    fn write_file(path: &Path, contents: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    }

    fn apply_fixture(dir: &Path) -> PathBuf {
        // Recent file lives outside the profile and must exist to be imported.
        let recent_path = dir.parent().unwrap().join("recent-game.pgn");
        write_file(&recent_path, "[Event \"Recent\"]\n\n1. e4 *\n");

        let mut snapshot: serde_json::Value = serde_json::from_str(FULL).unwrap();
        snapshot["localStorage"]["recent-files"] = serde_json::Value::String(
            serde_json::to_string(&serde_json::json!([{
                "name": "recent-game",
                "path": recent_path.to_str().unwrap(),
                "type": "game",
                "lastOpened": 1766147696000i64,
            }]))
            .unwrap(),
        );
        let raw = serde_json::to_string(&snapshot).unwrap();
        let full_plan = plan_import_json(&raw).unwrap();
        let session_plan = plan_import_json(SESSION).unwrap();

        let mut writer = GpuiProfileWriter::new(dir);
        writer.apply(&full_plan).unwrap();
        // Repeat apply is idempotent.
        writer.apply(&full_plan).unwrap();
        writer.apply(&session_plan).unwrap();
        writer.apply(&session_plan).unwrap();

        // Tauri app-data folder contributes engines.
        let app_data = tempfile::tempdir().unwrap();
        let engine_bin = dir.parent().unwrap().join("stockfish-test");
        write_file(&engine_bin, "#!/bin/sh\n");
        write_file(
            &app_data.path().join("engines/engines.json"),
            &serde_json::to_string(&serde_json::json!([
                {
                    "type": "local",
                    "name": "Stockfish",
                    "version": "16",
                    "path": engine_bin.to_str().unwrap()
                },
                {
                    "type": "lichess",
                    "id": "react-lichess",
                    "name": "Lichess Cloud",
                    "url": "https://lichess.org",
                    "loaded": true,
                    "settings": [{"name": "MultiPV", "value": "2"}]
                },
                {
                    "type": "chessdb",
                    "id": "react-chessdb",
                    "name": "ChessDB",
                    "url": "https://chessdb.cn",
                    "enabled": false
                }
            ]))
            .unwrap(),
        );
        let folder_plan = plan_tauri_app_data_dir(app_data.path()).unwrap();
        writer.apply(&folder_plan).unwrap();
        recent_path
    }

    #[test]
    fn fixture_apply_writes_all_gpui_profile_stores() {
        let root = tempfile::tempdir().unwrap();
        let profile = root.path().join("ec-gpui-preview");
        let recent = apply_fixture(&profile);

        let prefs = preferences::load_from_dir(&profile).unwrap();
        assert_eq!(prefs.locale, "de");
        assert_eq!(prefs.theme, "walnut");
        // The session fixture contains its own piece-set preference.
        assert_eq!(prefs.piece_set, "staunty");
        assert_eq!(prefs.notation, "letters");
        assert_eq!(prefs.sound_collection, "standard");
        assert_eq!(prefs.sound_volume, 0.5);
        assert_eq!(prefs.show_coordinates, "edge");
        assert_eq!(prefs.move_method, "drag");
        assert_eq!(prefs.piece_animation, "fast");
        assert_eq!(prefs.material_display, "all");
        assert_eq!(prefs.default_panel_tab, "analysis");
        assert_eq!(prefs.board_image, "wood.jpg");
        assert_eq!(prefs.app_theme, "dark");
        assert_eq!(prefs.accent_color, "violet");
        assert_eq!(prefs.font_size, 110);
        assert!(!prefs.auto_promote);
        assert!(prefs.auto_save);
        assert!(prefs.forced_en_passant);
        assert!(prefs.spell_check);
        assert!(prefs.move_input);
        assert!(prefs.erase_drawables_on_click);
        assert!(!prefs.telemetry_enabled);
        assert_eq!(
            prefs.shortcuts.get("new").map(String::as_str),
            Some("secondary-t")
        );
        assert_eq!(prefs.recent, vec![recent]);
        assert_eq!(prefs.engines.len(), 1);

        let engines: serde_json::Value =
            serde_json::from_slice(&fs::read(profile.join("engines.json")).unwrap()).unwrap();
        assert_eq!(engines["version"], 1);
        assert_eq!(engines["engines"].as_array().unwrap().len(), 3);
        assert_eq!(engines["engines"][0]["name"], "Stockfish");
        let lichess = &engines["engines"][1];
        assert_eq!(lichess["type"], "lichess");
        assert_eq!(lichess["id"], "react-lichess");
        assert_eq!(lichess["name"], "Lichess Cloud");
        assert_eq!(lichess["url"], "https://lichess.org");
        assert_eq!(lichess["loaded"], true);
        assert_eq!(lichess["settings"][0]["name"], "MultiPV");
        assert!(lichess.get("path").is_none());
        let chessdb = &engines["engines"][2];
        assert_eq!(chessdb["type"], "chessdb");
        assert_eq!(chessdb["id"], "react-chessdb");
        assert_eq!(chessdb["url"], "https://chessdb.cn");
        assert_eq!(chessdb["settings"][0]["name"], "MultiPV");
        assert_eq!(chessdb["settings"][0]["value"], "1");
        assert!(chessdb.get("path").is_none());

        let puzzles: ec_migration::preferences::PuzzleSettings =
            serde_json::from_slice(&fs::read(profile.join("puzzles.json")).unwrap()).unwrap();
        assert_eq!(
            puzzles.selected,
            Some(PathBuf::from("/puzzles/standard.duckdb"))
        );
        assert_eq!(puzzles.min_rating, 1200);
        assert_eq!(puzzles.max_rating, 1800);
        assert_eq!(puzzles.theme.as_deref(), Some("fork"));

        let databases: ec_migration::preferences::DatabasesProfile =
            serde_json::from_slice(&fs::read(profile.join("databases.json")).unwrap()).unwrap();
        assert_eq!(
            databases.reference,
            Some(PathBuf::from("/databases/ref.duckdb"))
        );

        let panel: Value =
            serde_json::from_slice(&fs::read(profile.join("database-panel.json")).unwrap())
                .unwrap();
        assert_eq!(panel["version"], 1);
        assert_eq!(panel["lichess"]["ratings"], json!(["1600", "1800"]));
        assert_eq!(panel["lichess"]["speeds"], json!(["blitz"]));
        assert_eq!(panel["lichess"]["since"], "2020-01-01");
        assert_eq!(panel["lichess"]["color"], "white");
        assert_eq!(panel["masters"]["since"], "2019-01-01");
        assert_eq!(panel["masters"]["moves"], 12);

        let tabs = read_saved_tabs(&profile).unwrap();
        assert_eq!(tabs.tabs.len(), 2);
        assert_eq!(tabs.active.as_deref(), Some("tab-1"));
        assert!(tabs.tabs[0].pgn.as_ref().unwrap().contains("1. e4"));
        assert_eq!(tabs.tabs[1].practice_path, Some(vec![0]));
        assert!(tabs.tabs.iter().all(|tab| tab.id != "tab-2"));

        let practice = read_practice_state(&profile).unwrap();
        assert_eq!(practice.settings.coverage_min_games, 25);
        assert_eq!(practice.settings.auto_difficulty, "3");
        assert_eq!(practice.decks.len(), 3);
        let deck = practice
            .decks
            .get("deck-/games/repertoire.pgn-0")
            .expect("fixture deck stored in ec-practice format");
        assert_eq!(deck.positions.len(), 1);
        assert_eq!(deck.positions[0].answer, "Nf3");

        // Raw storage value is exactly ec-practice's compact storage JSON.
        let store: PracticeDecksStore =
            serde_json::from_slice(&fs::read(profile.join("practice/decks.json")).unwrap())
                .unwrap();
        let raw = store.decks.get("deck-/games/repertoire.pgn-0").unwrap();
        assert_eq!(PracticeData::from_storage_json(raw).unwrap(), *deck);
    }

    #[test]
    fn auto_save_false_is_preserved_from_snapshot() {
        let root = tempfile::tempdir().unwrap();
        let profile = root.path().join("ec-gpui-preview");
        let snapshot = FULL.replace("\"auto-save\": \"true\"", "\"auto-save\": \"false\"");
        let plan = plan_import_json(&snapshot).unwrap();
        assert_eq!(plan.preferences.auto_save, Some(false));
        let mut writer = GpuiProfileWriter::new(&profile);
        writer.apply(&plan).unwrap();
        let prefs = preferences::load_from_dir(&profile).unwrap();
        assert!(!prefs.auto_save);
    }

    #[gpui::test]
    fn layout_fixture_applies_to_tabs_json_and_restores_workspace(cx: &mut TestAppContext) {
        let root = tempfile::tempdir().unwrap();
        let profile = root.path().join("ec-gpui-preview");
        // Existing version-1 session file is upgraded when layout is applied.
        fs::create_dir_all(&profile).unwrap();
        fs::write(
            profile.join("tabs.json"),
            r#"{"version":1,"tabs":[],"active":null}"#,
        )
        .unwrap();
        let plan = plan_import_json(LAYOUT).unwrap();
        let mut writer = GpuiProfileWriter::new(&profile);
        writer.apply(&plan).unwrap();
        let stored = read_saved_tabs(&profile).unwrap();
        assert_eq!(stored.version, TABS_SCHEMA_VERSION);
        assert_eq!(stored.windows_state, plan.layout.windows_state);
        assert_eq!(
            stored.compact_windows_state,
            plan.layout.compact_windows_state
        );
        assert_eq!(stored.tabs.len(), 2);

        let profile_dir = profile.clone();
        let (workspace, cx) = cx.add_window_view(move |window, cx| {
            let view = Workspace::new_with_profile_dir(cx, profile_dir.clone());
            view.focus.focus(window, cx);
            view
        });
        cx.run_until_parked();
        workspace.read_with(cx, |view, _| {
            assert_eq!(
                view.current_layout_node(false)
                    .split_at("")
                    .map(|(_, pct)| pct),
                Some(42.0)
            );
            assert_eq!(
                view.current_layout_node(false)
                    .split_at("second")
                    .map(|(_, pct)| pct),
                Some(65.0)
            );
            assert_eq!(
                view.current_layout_node(true)
                    .split_at("")
                    .map(|(_, pct)| pct),
                Some(55.0)
            );
        });
    }

    #[gpui::test]
    fn reload_workspace_state_from_migrated_profile(cx: &mut TestAppContext) {
        let root = tempfile::tempdir().unwrap();
        let profile = root.path().join("ec-gpui-preview");
        let recent = apply_fixture(&profile);
        let db_file = fs::read_to_string(profile.join("databases.json")).unwrap();
        assert!(db_file.contains("/databases/ref.duckdb"), "{db_file}");

        let (workspace, cx) = cx.add_window_view(|window, cx| {
            let view = Workspace::new_with_profile_dir(cx, profile.clone());
            view.focus.focus(window, cx);
            view
        });
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert_eq!(view.preferences.locale, "de");
            assert_eq!(view.preferences.theme, "walnut");
            assert_eq!(view.preferences.sound_collection, "standard");
            assert_eq!(view.preferences.sound_volume, 0.5);
            assert_eq!(
                view.preferences.shortcuts.get("new").map(String::as_str),
                Some("secondary-t")
            );
            assert_eq!(view.recent, vec![recent]);
            assert_eq!(view.engines.len(), 3);
            assert_eq!(view.engines[0].name, "Stockfish");
            assert_eq!(view.engines[1].kind, "lichess");
            assert_eq!(view.engines[1].name, "Lichess Cloud");
            assert_eq!(view.engines[1].multi_pv(), 2);
            assert_eq!(view.engines[2].kind, "chessdb");
            assert_eq!(view.engines[2].name, "ChessDB");
            assert_eq!(view.theme.key(), "walnut");
            assert_eq!(view.sound.collection(), "standard");
            assert_eq!(view.sound.volume(), 0.5);
            assert_eq!(view.documents.len(), 2);
            assert_eq!(view.game, 0);
            assert_eq!(view.tree(cx).nodes()[1].san, "e4");
            assert_eq!(
                view.documents[0].read(cx).custom_title.as_deref(),
                Some("Game")
            );
            assert_eq!(
                view.documents[1].read(cx).custom_title.as_deref(),
                Some("Practice")
            );
            assert!(view.documents[1].read(cx).dirty());
            assert_eq!(
                view.puzzles.settings_ref().selected.as_deref(),
                Some(Path::new("/puzzles/standard.duckdb"))
            );
            // The missing fixture reference path is cleaned up by the
            // database list refresh, but the raw store kept it (checked below).
            assert_eq!(view.databases.state_ref().reference, None);
        });

        let practice = read_practice_state(&profile).unwrap();
        assert_eq!(practice.decks.len(), 3);
        assert_eq!(
            practice.decks["deck-/games/repertoire.pgn-0"].positions[0].answer,
            "Nf3"
        );
    }

    #[gpui::test]
    fn wizard_previews_and_applies_plan_from_typed_path(cx: &mut TestAppContext) {
        let root = tempfile::tempdir().unwrap();
        let profile = root.path().join("ec-gpui-preview");
        let source_path = root.path().join("snapshot.json");
        write_file(&source_path, FULL);
        let (workspace, cx) = cx.add_window_view(|window, cx| {
            let view = Workspace::new_with_profile_dir(cx, profile.clone());
            view.focus.focus(window, cx);
            view
        });
        workspace.update(cx, |view, cx| {
            view.page = Page::Settings;
            view.settings_section = crate::SettingsSection::Import;
            view.migration.path.update(cx, |field, cx| {
                field.set_text(source_path.display().to_string(), cx)
            });
            view.migration_load_typed_path(cx);
            let plan = view.migration.plan.as_ref().expect("preview plan");
            assert!(plan.report.summary().imported > 0);
            assert!(plan.practice.decks.len() == 3);
            assert!(view.migration.applied.is_none());
            view.migration_apply(cx);
            assert!(view.migration.error.is_none(), "{:?}", view.migration.error);
            assert!(view.migration.applied.is_some());
            assert_eq!(view.preferences.locale, "de");
            assert_eq!(view.preferences.sound_volume, 0.5);
            assert_eq!(view.sound.collection(), "standard");
        });
        cx.run_until_parked();
        assert!(profile.join("preferences.json").is_file());
        assert!(profile.join("puzzles.json").is_file());
        assert!(profile.join("databases.json").is_file());
        assert!(profile.join("practice/decks.json").is_file());
        assert!(cx.debug_bounds("migration-panel").is_some());
        assert!(cx.debug_bounds("migration-apply").is_some());
    }

    #[test]
    fn existing_preferences_and_unsupported_values_are_preserved_or_skipped() {
        let root = tempfile::tempdir().unwrap();
        let profile = root.path().join("profile");
        fs::create_dir_all(&profile).unwrap();
        let existing = Preferences {
            theme: "blue".into(),
            sound_collection: "piano".into(),
            ..Default::default()
        };
        preferences::save_to_dir(&profile, &existing).unwrap();

        let minimal = r#"{"format":"encroissant-migration","version":1,"exportedAt":"2026-12-19T12:34:56.000Z","localStorage":{}}"#;
        let plan = plan_import_json(minimal).unwrap();
        let mut writer = GpuiProfileWriter::new(&profile);
        writer.apply(&plan).unwrap();
        let reloaded = preferences::load_from_dir(&profile).unwrap();
        assert_eq!(reloaded.theme, "blue");
        assert_eq!(reloaded.sound_collection, "piano");

        let invalid =
            include_str!("../../../crates/ec-migration/fixtures/snapshot-v1-invalid.json");
        let plan = plan_import_json(invalid).unwrap();
        writer.apply(&plan).unwrap();
        let reloaded = preferences::load_from_dir(&profile).unwrap();
        // Invalid sound-volume in the fixture is skipped, keeping existing.
        assert_eq!(reloaded.sound_volume, 0.8);
        // Valid language mapping still applies.
        assert_eq!(reloaded.locale, "fr");
    }

    #[test]
    fn report_settings_are_imported_and_kept_when_absent() {
        let root = tempfile::tempdir().unwrap();
        let profile = root.path().join("profile");
        fs::create_dir_all(&profile).unwrap();
        let existing = Preferences {
            report: ReportSettings {
                engine: "existing".into(),
                ..Default::default()
            },
            ..Default::default()
        };
        preferences::save_to_dir(&profile, &existing).unwrap();
        let mut writer = GpuiProfileWriter::new(&profile);

        // A snapshot without report-settings keeps the existing settings.
        let minimal = r#"{"format":"encroissant-migration","version":1,"exportedAt":"2026-12-19T12:34:56.000Z","localStorage":{}}"#;
        writer.apply(&plan_import_json(minimal).unwrap()).unwrap();
        let reloaded = preferences::load_from_dir(&profile).unwrap();
        assert_eq!(reloaded.report.engine, "existing");

        let report = serde_json::json!({
            "novelty": false,
            "reversed": true,
            "variations": false,
            "goMode": { "t": "Depth", "c": 18 },
            "engine": "stockfish"
        })
        .to_string();
        let snapshot = serde_json::json!({
            "format": "encroissant-migration",
            "version": 1,
            "exportedAt": "2026-12-19T12:34:56.000Z",
            "localStorage": { "report-settings": report }
        })
        .to_string();
        writer.apply(&plan_import_json(&snapshot).unwrap()).unwrap();
        let reloaded = preferences::load_from_dir(&profile).unwrap();
        assert_eq!(
            reloaded.report,
            ReportSettings {
                novelty: false,
                reversed: true,
                variations: false,
                go_mode: ReportGoMode::Depth,
                go_value: 18,
                engine: "stockfish".into(),
            }
        );
    }
    #[gpui::test]
    fn export_snapshot_roundtrips_and_never_overwrites(cx: &mut TestAppContext) {
        let root = tempfile::tempdir().unwrap();
        let profile = root.path().join("profile");
        let docs = tempfile::tempdir().unwrap();
        fs::create_dir_all(&profile).unwrap();
        crate::files::set_document_dir(&profile, docs.path()).unwrap();
        let pgn = docs.path().join("game.pgn");
        write_file(
            &pgn,
            "[Event \"Export Test\"]\n[White \"Alice\"]\n[Black \"Bob\"]\n[Result \"1-0\"]\n\n1. e4 e5 2. Nf3! 1-0\n",
        );
        write_file(
            &docs.path().join("game.info"),
            "{\"type\":\"game\",\"tags\":[\"t\"]}",
        );
        let mut prefs = Preferences {
            locale: "de".into(),
            theme: "walnut".into(),
            board_image: "wood.jpg".into(),
            piece_set: "fantasy".into(),
            app_theme: "light".into(),
            accent_color: "violet".into(),
            font_size: 130,
            sound_collection: "piano".into(),
            sound_volume: 0.4,
            show_coordinates: "edge".into(),
            move_method: "drag".into(),
            auto_promote: false,
            show_dests: false,
            show_sidebar: false,
            show_tab_bar: false,
            network_enabled: false,
            board_split_ratio: 0.62,
            detached_engine: "acceptance-engine".into(),
            game_input_color: GameInputColor::Black,
            game_player1_settings: PlayOpponentSettings::Human {
                name: Some("Alice".into()),
                time_control: Some(PlayTimeControl {
                    milliseconds: 180_000,
                    increment: Some(2_000),
                    moves: None,
                }),
                time_unit: Some(PlayTimeUnit::M),
                increment_unit: Some(PlayTimeUnit::S),
            },
            game_player2_settings: PlayOpponentSettings::Engine {
                time_control: None,
                time_unit: None,
                increment_unit: None,
                engine: Some(PlayEngine::from_path(
                    "/engines/stockfish-17",
                    "Stockfish 17",
                )),
                go: PlayGoMode::Time { c: 500 },
                engine_settings: Some(Vec::new()),
            },
            game_same_time_control: false,
            game_opening_book_path: Some("/books/main.bin".into()),
            game_opening_book_enabled: true,
            game_opening_book_max_ply: 30,
            table_view: true,
            telemetry_enabled: false,
            report: ReportSettings {
                go_mode: ReportGoMode::Depth,
                go_value: 18,
                novelty: false,
                engine: "engine-1".into(),
                ..Default::default()
            },
            ..Default::default()
        };
        prefs
            .shortcuts
            .insert("toggle-sidebar".into(), "ctrl-alt-b".into());
        preferences::save_to_dir(&profile, &prefs).unwrap();
        save_practice_settings(
            &profile,
            &PracticeSettingsStore {
                coverage_min_games: 25,
                auto_difficulty: "3".into(),
            },
        )
        .unwrap();
        let deck = PracticeData::default();
        save_practice_deck(
            &profile,
            &ec_practice::deck_storage_key(pgn.to_str().unwrap(), 0),
            &deck,
        )
        .unwrap();
        write_file(
            &profile.join("puzzles.json"),
            &serde_json::to_string(&json!({
                "databases": [profile.join("puzzles/a.duckdb")],
                "selected": profile.join("puzzles/a.duckdb"),
                "min_rating": 1200,
                "max_rating": 1800,
                "theme": "fork",
                "hide_rating": true,
                "progressive": true,
                "jump_immediately": false,
                "track_time": false
            }))
            .unwrap(),
        );
        write_file(
            &profile.join("databases.json"),
            &serde_json::to_string(&json!({
                "opened": [profile.join("databases/ref.duckdb")],
                "reference": profile.join("databases/ref.duckdb")
            }))
            .unwrap(),
        );
        write_file(
            &profile.join("database-panel.json"),
            &serde_json::to_string(&json!({
                "version": 1,
                "lichess": {"ratings": [1200, 1400], "speeds": ["blitz"], "color": "white"},
                "masters": {"moves": 12}
            }))
            .unwrap(),
        );
        cx.update(crate::bind_keys);
        let profile_dir = profile.clone();
        let file = pgn.clone();
        let (workspace, cx) = cx.add_window_view(move |window, cx| {
            let mut view = Workspace::new_with_profile_dir(cx, profile_dir.clone());
            view.focus.focus(window, cx);
            view.load_game(Some(file.clone()), 0, cx);
            view
        });
        cx.run_until_parked();
        // Write the puzzle/database stores after startup so the database
        // refresh (which clears a non-existent reference) does not reset them.
        write_file(
            &profile.join("puzzles.json"),
            &serde_json::to_string(&json!({
                "databases": [profile.join("puzzles/a.duckdb")],
                "selected": profile.join("puzzles/a.duckdb"),
                "min_rating": 1200,
                "max_rating": 1800,
                "theme": "fork",
                "hide_rating": true,
                "progressive": true,
                "jump_immediately": false,
                "track_time": false
            }))
            .unwrap(),
        );
        write_file(
            &profile.join("databases.json"),
            &serde_json::to_string(&json!({
                "opened": [profile.join("databases/ref.duckdb")],
                "reference": profile.join("databases/ref.duckdb")
            }))
            .unwrap(),
        );
        write_file(
            &profile.join("database-panel.json"),
            &serde_json::to_string(&json!({
                "version": 1,
                "lichess": {"ratings": [1200, 1400], "speeds": ["blitz"], "color": "white"},
                "masters": {"moves": 12}
            }))
            .unwrap(),
        );

        let (contents, status) = workspace.update(cx, |view, cx| {
            let built = build_migration_export(view, true, cx).unwrap();
            // Without the snapshot checkbox the session keys are absent.
            let (without_snapshot, _) = build_migration_export(view, false, cx).unwrap();
            assert!(!without_snapshot.contains("sessionStorage"));
            assert!(!without_snapshot.contains("\"trees\""));
            built
        });
        assert!(matches!(
            status,
            ExportStatus::Success {
                tree_count: 1,
                missing_tree_count: 0,
                ..
            }
        ));
        let parsed: Value = serde_json::from_str(&contents).unwrap();
        assert_eq!(parsed["format"], "encroissant-migration");
        assert_eq!(parsed["version"], 1);
        let local = parsed["localStorage"].as_object().unwrap();
        assert_eq!(local["piece-set"], "\"fantasy\"");
        assert_eq!(local["board-image"], "\"wood.jpg\"");
        assert_eq!(local["mantine-color-scheme"], "\"light\"");
        assert_eq!(local["mantine-primary-color"], "\"violet\"");
        assert_eq!(local["font-size"], "130");
        assert_eq!(local["show-coordinates-v2"], "\"edge\"");
        assert_eq!(local["letters"], "\"symbols\"");
        assert_eq!(local["show-sidebar"], "false");
        assert_eq!(local["show-tabbar"], "false");
        assert_eq!(local["table-view"], "true");
        assert_eq!(local["detached-engine"], "\"acceptance-engine\"");
        assert_eq!(local["game-input-color"], "\"black\"");
        let p1: Value =
            serde_json::from_str(local["game-player1-settings"].as_str().unwrap()).unwrap();
        assert_eq!(p1["type"], "human");
        assert_eq!(p1["name"], "Alice");
        assert_eq!(p1["timeControl"]["milliseconds"], 180000);
        assert_eq!(p1["timeControl"]["increment"], 2000);
        let p2: Value =
            serde_json::from_str(local["game-player2-settings"].as_str().unwrap()).unwrap();
        assert_eq!(p2["type"], "engine");
        assert_eq!(p2["engine"]["type"], "local");
        assert_eq!(p2["engine"]["path"], "/engines/stockfish-17");
        assert_eq!(p2["go"]["t"], "Time");
        assert_eq!(p2["go"]["c"], 500);
        assert_eq!(local["game-same-time-control"], "false");
        assert_eq!(local["game-opening-book-path"], "\"/books/main.bin\"");
        assert_eq!(local["game-opening-book-enabled"], "true");
        assert_eq!(local["game-opening-book-max-ply"], "30");
        assert_eq!(local["auto-promote"], "false");
        assert!(!local.contains_key("board-split-ratio"));
        assert!(!local.contains_key("board_split_ratio"));
        assert!(!local.contains_key("network-enabled"));
        assert!(!local.contains_key("network_enabled"));
        assert_eq!(local["telemetry-enabled"], "false");
        assert_eq!(local["i18nextLng"], "de");
        assert_eq!(local["sound-collection"], "\"piano\"");
        assert_eq!(local["sound-volume"], "0.4");
        let exported_wide: Value =
            serde_json::from_str(local["windowsState"].as_str().unwrap()).unwrap();
        assert!(exported_wide.get("currentNode").is_some());
        let exported_compact: Value =
            serde_json::from_str(local["compactWindowsState"].as_str().unwrap()).unwrap();
        assert!(exported_compact.get("currentNode").is_some());
        assert_eq!(local["coverage-min-games"], "25");
        assert_eq!(local["practice-auto-difficulty"], "\"3\"");
        assert_eq!(local["puzzle-ratings"], "[1200,1800]");
        assert_eq!(local["hide-puzzle-rating"], "true");
        assert_eq!(
            local["reference-database"],
            json!(profile.join("databases/ref.duckdb").display().to_string()).to_string()
        );
        assert!(local.contains_key(&ec_practice::deck_storage_key(pgn.to_str().unwrap(), 0)));
        assert_eq!(
            local["keybinds"],
            "{\"TOGGLE_SIDEBAR\":{\"keys\":\"ctrl+alt+b\"}}"
        );
        let report: Value =
            serde_json::from_str(local["report-settings"].as_str().unwrap()).unwrap();
        assert_eq!(report["goMode"]["t"], "Depth");
        assert_eq!(report["goMode"]["c"], 18);
        assert_eq!(report["novelty"], false);
        let recent: Value = serde_json::from_str(local["recent-files"].as_str().unwrap()).unwrap();
        assert_eq!(recent[0]["path"], pgn.display().to_string());

        let plan = plan_import_json(&contents).unwrap();
        assert_eq!(plan.preferences.locale.as_deref(), Some("de"));
        assert_eq!(plan.preferences.theme.as_deref(), Some("walnut"));
        assert_eq!(plan.preferences.board_image.as_deref(), Some("wood.jpg"));
        assert_eq!(plan.preferences.piece_set.as_deref(), Some("fantasy"));
        assert_eq!(plan.preferences.app_theme.as_deref(), Some("light"));
        assert_eq!(plan.preferences.accent_color.as_deref(), Some("violet"));
        assert_eq!(plan.preferences.font_size, Some(130));
        assert_eq!(plan.preferences.show_sidebar, Some(false));
        assert_eq!(plan.preferences.show_tab_bar, Some(false));
        assert_eq!(
            plan.preferences.detached_engine.as_deref(),
            Some("acceptance-engine")
        );
        assert_eq!(plan.preferences.table_view, Some(true));
        assert_eq!(
            plan.preferences.game_input_color,
            Some(GameInputColor::Black)
        );
        assert_eq!(
            plan.preferences.game_player1_settings,
            Some(PlayOpponentSettings::Human {
                name: Some("Alice".into()),
                time_control: Some(PlayTimeControl {
                    milliseconds: 180_000,
                    increment: Some(2_000),
                    moves: None,
                }),
                time_unit: Some(PlayTimeUnit::M),
                increment_unit: Some(PlayTimeUnit::S),
            })
        );
        assert_eq!(
            plan.preferences.game_player2_settings,
            Some(PlayOpponentSettings::Engine {
                time_control: None,
                time_unit: None,
                increment_unit: None,
                engine: Some(PlayEngine::from_path(
                    "/engines/stockfish-17",
                    "Stockfish 17",
                )),
                go: PlayGoMode::Time { c: 500 },
                engine_settings: Some(Vec::new()),
            })
        );
        assert_eq!(plan.preferences.game_same_time_control, Some(false));
        assert_eq!(
            plan.preferences.game_opening_book_path,
            Some(Some("/books/main.bin".into()))
        );
        assert_eq!(plan.preferences.game_opening_book_enabled, Some(true));
        assert_eq!(plan.preferences.game_opening_book_max_ply, Some(30));
        assert_eq!(plan.preferences.auto_promote, Some(false));
        assert_eq!(plan.preferences.telemetry_enabled, Some(false));
        assert_eq!(plan.preferences.report.as_ref().unwrap().go_value, 18);
        assert_eq!(
            plan.preferences
                .shortcuts
                .as_ref()
                .unwrap()
                .get("toggle-sidebar")
                .map(String::as_str),
            Some("ctrl-alt-b")
        );
        assert_eq!(plan.practice.coverage_min_games, Some(25));
        assert_eq!(plan.practice.decks.len(), 1);
        assert_eq!(plan.tabs.tabs.len(), 1);
        assert!(plan.layout.windows_state.is_some());
        assert!(plan.layout.compact_windows_state.is_some());
        let imported = plan.tabs.tabs[0].tree.as_ref().expect("tree imported");
        assert_eq!(imported.tree.nodes()[1].san, "e4");
        assert_eq!(imported.tree.nodes()[2].san, "e5");
        assert_eq!(imported.tree.result(), "1-0");
        assert_eq!(
            imported
                .tree
                .tags()
                .iter()
                .find(|(k, _)| k == "Event")
                .map(|(_, v)| v.as_str()),
            Some("Export Test")
        );
        assert!(plan.tabs.active.is_some());

        // No-clobber writer: creates a new file, then refuses existing/symlink.
        let dest = root.path().join("out.json");
        write_export_no_clobber(&dest, &contents).unwrap();
        assert_eq!(fs::read_to_string(&dest).unwrap(), contents);
        let error = write_export_no_clobber(&dest, "changed").unwrap_err();
        assert!(!error.is_empty(), "expected no-clobber error");
        assert_eq!(fs::read_to_string(&dest).unwrap(), contents);
        #[cfg(unix)]
        {
            let link = root.path().join("link.json");
            std::os::unix::fs::symlink(&dest, &link).unwrap();
            assert!(write_export_no_clobber(&link, "x").is_err());
            assert_eq!(fs::read_to_string(&dest).unwrap(), contents);
        }

        // Applying the exported plan to a fresh profile keeps the settings.
        let fresh = root.path().join("fresh");
        fs::create_dir_all(&fresh).unwrap();
        let mut writer = GpuiProfileWriter::new(&fresh);
        writer.apply(&plan).unwrap();
        let reloaded = preferences::load_from_dir(&fresh).unwrap();
        assert_eq!(reloaded.piece_set, "fantasy");
        assert_eq!(reloaded.board_image, "wood.jpg");
        assert_eq!(reloaded.app_theme, "light");
        assert_eq!(reloaded.font_size, 130);
        assert!(!reloaded.show_sidebar);
        assert!(!reloaded.show_tab_bar);
        assert_eq!(reloaded.detached_engine, "acceptance-engine");
        assert_eq!(reloaded.game_input_color, GameInputColor::Black);
        assert_eq!(
            reloaded.game_player1_settings,
            prefs.game_player1_settings.clone()
        );
        assert_eq!(
            reloaded.game_player2_settings,
            prefs.game_player2_settings.clone()
        );
        assert!(!reloaded.game_same_time_control);
        assert_eq!(
            reloaded.game_opening_book_path.as_deref(),
            Some("/books/main.bin")
        );
        assert!(reloaded.game_opening_book_enabled);
        assert_eq!(reloaded.game_opening_book_max_ply, 30);
        assert!(reloaded.table_view);
        assert_eq!(read_saved_tabs(&fresh).unwrap().tabs.len(), 1);
        assert_eq!(
            read_practice_settings(&fresh).unwrap().coverage_min_games,
            25
        );

        // Data export UI prompts for a new path, never overwrites an existing
        // file, and reports success/error status.
        let ui_dest = root.path().join("ui-export.json");
        workspace.update(cx, |view, cx| {
            view.migration.export_include_snapshot = true;
            view.migration_request_export(cx);
        });
        cx.simulate_new_path_selection(|_| Some(ui_dest.clone()));
        cx.run_until_parked();
        assert!(ui_dest.is_file());
        let exported = fs::read_to_string(&ui_dest).unwrap();
        assert!(exported.contains("\"format\": \"encroissant-migration\""));
        assert!(exported.contains("\"sessionStorage\""));
        workspace.read_with(cx, |view, _| {
            assert!(matches!(
                &view.migration.export_status,
                Some(ExportStatus::Success {
                    local_entries,
                    tree_count,
                    missing_tree_count: 0,
                    ..
                }) if *local_entries > 10 && *tree_count == 1
            ));
        });
        workspace.update(cx, |view, cx| view.migration_request_export(cx));
        cx.simulate_new_path_selection(|_| Some(ui_dest.clone()));
        cx.run_until_parked();
        assert!(matches!(
            workspace.read_with(cx, |view, _| view.migration.export_status.clone()),
            Some(ExportStatus::Error(_))
        ));
        assert_eq!(fs::read_to_string(&ui_dest).unwrap(), exported);
    }
}
