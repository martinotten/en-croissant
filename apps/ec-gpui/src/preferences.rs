//! Native preferences for the GPUI preview, stored separately from Tauri.
//!
//! Preferences live in `preferences.json` inside the per-OS
//! channel-specific configuration directory (`brand::PROFILE_DIR_NAME`: preview
//! `kingfisher-chess-preview`; stable Kingfisher `kingfisher-chess`):
//!
//! - Windows: `%APPDATA%\<profile-dir>` (or `%LOCALAPPDATA%` as fallback)
//! - macOS: `~/Library/Application Support/<profile-dir>`
//! - other Unix: `$XDG_CONFIG_HOME/<profile-dir>`, falling back to
//!   `~/.config/<profile-dir>`
//!
//! `EC_GPUI_PROFILE` overrides the directory itself. Saves are validated,
//! serialized as versioned JSON, written to a temporary file in the same
//! directory, flushed, and atomically renamed into place. Loading a missing
//! file returns defaults; a malformed or unsupported file is reported instead
//! of being silently overwritten. Paths are only stored, never executed.
//!
//! Under `cfg(test)` the public `load`/`save` entry points are disabled so
//! tests cannot accidentally read or write a real user profile. Unit tests
//! exercise the isolated file helpers with temporary directories.

pub(crate) use crate::play_preferences::{
    GameInputColor, PlayEngine, PlayGoMode, PlayOpponentSettings, PlayTimeControl, PlayTimeUnit,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};

const APP_DIR: &str = crate::brand::PROFILE_DIR_NAME;
const FILE_NAME: &str = "preferences.json";
pub(crate) const FIRST_RUN_MARKER: &str = "first_run_done";
const PROFILE_ENV: &str = "EC_GPUI_PROFILE";
const SCHEMA_VERSION: u32 = 1;

const DEFAULT_THEME: &str = "gray";
const DEFAULT_LOCALE: &str = "en";
const DEFAULT_LINES: u16 = 1;
const DEFAULT_DEPTH: u8 = 10;
const DEFAULT_PIECE_SET: &str = "cburnett";
const DEFAULT_NOTATION: &str = "symbols";
const DEFAULT_MOVE_HIGHLIGHT: bool = true;
const DEFAULT_SHOW_DESTS: bool = true;
const DEFAULT_SHOW_SIDEBAR: bool = true;
const DEFAULT_SHOW_TAB_BAR: bool = true;
const DEFAULT_SOUND_COLLECTION: &str = ec_sound::DEFAULT_COLLECTION;
const DEFAULT_SOUND_VOLUME: f32 = ec_sound::DEFAULT_VOLUME;
const DEFAULT_REPORT_ENGINE: &str = "";
const DEFAULT_REPORT_GO_VALUE: u32 = 500;
const MAX_REPORT_ENGINE_BYTES: usize = 512;
const MAX_DETACHED_ENGINE_BYTES: usize = 512;

const DEFAULT_APP_THEME: &str = "dark";
const DEFAULT_ACCENT_COLOR: &str = "blue";
const DEFAULT_FONT_SIZE: u32 = 100;
const DEFAULT_BOARD_IMAGE: &str = "gray.svg";
pub(crate) const DEFAULT_BOARD_SPLIT_RATIO: f32 = 0.46;
pub(crate) const MIN_BOARD_SPLIT_RATIO: f32 = 0.1;
pub(crate) const MAX_BOARD_SPLIT_RATIO: f32 = 0.9;
const DEFAULT_SHOW_COORDINATES: &str = "no";
const DEFAULT_SHOW_ARROWS: bool = true;
const DEFAULT_SHOW_VARIATION_ARROWS: bool = false;
const DEFAULT_SHOW_CONSECUTIVE_ARROWS: bool = false;
const DEFAULT_SNAP_ARROWS: bool = true;
const DEFAULT_MOVE_METHOD: &str = "both";
const DEFAULT_PIECE_ANIMATION: &str = "normal";
const DEFAULT_AUTO_PROMOTE: bool = true;
const DEFAULT_AUTO_SAVE: bool = true;
const DEFAULT_PREVIEW_BOARD_ON_HOVER: bool = true;
const DEFAULT_FLIP_BOARD_AFTER_MOVE: bool = true;
const DEFAULT_BOARD_SCROLL: bool = true;
const DEFAULT_MATERIAL_DISPLAY: &str = "diff";
const DEFAULT_DEFAULT_PANEL_TAB: &str = "info";
const DEFAULT_ERASE_DRAWABLES_ON_CLICK: bool = false;
const DEFAULT_SPELL_CHECK: bool = false;
const DEFAULT_MOVE_INPUT: bool = false;
const DEFAULT_FORCED_EN_PASSANT: bool = false;
const DEFAULT_IS_3D: bool = false;
const DEFAULT_TELEMETRY_ENABLED: bool = true;
const DEFAULT_GAME_OPENING_BOOK_MAX_PLY: u32 = 40;

pub(crate) const SUPPORTED_THEMES: &[&str] =
    &["gray", "sage", "walnut", "blue", "light", "dark", "system"];
pub(crate) const SUPPORTED_LANGUAGES: &[&str] = ec_i18n::SUPPORTED_LANGUAGE_BASES;
pub(crate) const SUPPORTED_PIECE_SETS: &[&str] = crate::pieces::SUPPORTED_PIECE_SETS;
pub(crate) const SUPPORTED_NOTATION: &[&str] = &["symbols", "letters", "lan"];
pub(crate) const SUPPORTED_COORDINATES: &[&str] = &["no", "edge", "all"];
pub(crate) const SUPPORTED_MOVE_METHODS: &[&str] = &["drag", "select", "both"];
pub(crate) const SUPPORTED_PIECE_ANIMATIONS: &[&str] = &["none", "fast", "normal", "slow"];
pub(crate) const SUPPORTED_MATERIAL_DISPLAY: &[&str] = &["diff", "all", "none"];
pub(crate) const SUPPORTED_PANEL_TABS: &[&str] = &["analysis", "database", "annotate", "info"];
pub(crate) const SUPPORTED_APP_THEMES: &[&str] = &["light", "dark", "auto"];
pub(crate) const SUPPORTED_ACCENT_COLORS: &[&str] = &[
    "dark", "gray", "red", "pink", "grape", "violet", "indigo", "blue", "cyan", "teal", "green",
    "lime", "yellow", "orange",
];
pub(crate) const BOARD_IMAGES_2D: &[&str] = crate::board_images::BOARD_IMAGES;

/// Removed 3D board image names, accepted only long enough to normalize stale
/// preferences to the default 2D board.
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

pub(crate) const MIN_FONT_SIZE: u32 = 50;
pub(crate) const MAX_FONT_SIZE: u32 = 200;

const MIN_LINES: u16 = 1;
const MAX_LINES: u16 = 32;
const MIN_DEPTH: u8 = 1;
const MAX_DEPTH: u8 = 64;

const MAX_PATH_BYTES: usize = 4096;
const MAX_ENGINES: usize = 64;
const MAX_RECENT: usize = 512;
const MAX_SHORTCUTS: usize = 128;
const MAX_ACTION_BYTES: usize = 64;
const MAX_BINDING_BYTES: usize = 64;
const MAX_FILE_BYTES: usize = 4 * 1024 * 1024;

#[cfg(test)]
const TEST_PERSISTENCE_DISABLED: &str =
    "preferences persistence is disabled under cfg(test); use isolated temporary directories";

/// Go mode selected in the "Generate report" dialog.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReportGoMode {
    Depth,
    Time,
    Nodes,
}

impl ReportGoMode {
    pub fn default_value(self) -> u32 {
        match self {
            Self::Depth => 20,
            Self::Time => 500,
            Self::Nodes => 1_000_000,
        }
    }
}

/// Persisted "Generate report" dialog settings (React `report-settings`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ReportSettings {
    pub novelty: bool,
    pub reversed: bool,
    pub variations: bool,
    pub go_mode: ReportGoMode,
    pub go_value: u32,
    pub engine: String,
}

impl Default for ReportSettings {
    fn default() -> Self {
        Self {
            novelty: true,
            reversed: true,
            variations: true,
            go_mode: ReportGoMode::Time,
            go_value: DEFAULT_REPORT_GO_VALUE,
            engine: DEFAULT_REPORT_ENGINE.to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Preferences {
    pub engines: Vec<PathBuf>,
    pub recent: Vec<PathBuf>,
    pub theme: String,
    pub locale: String,
    pub shortcuts: BTreeMap<String, String>,
    pub lines: u16,
    pub depth: u8,
    pub piece_set: String,
    pub notation: String,
    pub move_highlight: bool,
    pub show_dests: bool,
    pub show_sidebar: bool,
    pub show_tab_bar: bool,
    pub sound_collection: String,
    pub sound_volume: f32,
    pub report: ReportSettings,
    pub network_enabled: bool,
    pub show_coordinates: String,
    pub show_arrows: bool,
    pub show_variation_arrows: bool,
    pub show_consecutive_arrows: bool,
    pub snap_arrows: bool,
    pub move_method: String,
    pub piece_animation: String,
    pub auto_promote: bool,
    pub auto_save: bool,
    pub preview_board_on_hover: bool,
    pub flip_board_after_move: bool,
    pub board_scroll: bool,
    pub material_display: String,
    pub default_panel_tab: String,
    /// Engine key pinned above the notation panel (React `detached-engine`).
    pub detached_engine: String,
    /// Play setup defaults persisted with React's game atom shapes.
    pub game_input_color: GameInputColor,
    pub game_player1_settings: PlayOpponentSettings,
    pub game_player2_settings: PlayOpponentSettings,
    pub game_same_time_control: bool,
    pub game_opening_book_path: Option<String>,
    pub game_opening_book_enabled: bool,
    pub game_opening_book_max_ply: u32,
    /// Notation table view preference (React `table-view`).
    pub table_view: bool,
    pub erase_drawables_on_click: bool,
    pub spell_check: bool,
    pub move_input: bool,
    pub forced_en_passant: bool,
    pub app_theme: String,
    pub accent_color: String,
    pub font_size: u32,
    pub board_image: String,
    pub board_split_ratio: f32,
    pub is_3d: bool,
    pub telemetry_enabled: bool,
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            engines: Vec::new(),
            recent: Vec::new(),
            theme: DEFAULT_THEME.to_string(),
            locale: DEFAULT_LOCALE.to_string(),
            shortcuts: BTreeMap::new(),
            lines: DEFAULT_LINES,
            depth: DEFAULT_DEPTH,
            piece_set: DEFAULT_PIECE_SET.to_string(),
            notation: DEFAULT_NOTATION.to_string(),
            move_highlight: DEFAULT_MOVE_HIGHLIGHT,
            show_dests: DEFAULT_SHOW_DESTS,
            show_sidebar: DEFAULT_SHOW_SIDEBAR,
            show_tab_bar: DEFAULT_SHOW_TAB_BAR,
            sound_collection: DEFAULT_SOUND_COLLECTION.to_string(),
            sound_volume: DEFAULT_SOUND_VOLUME,
            report: ReportSettings::default(),
            network_enabled: true,
            show_coordinates: DEFAULT_SHOW_COORDINATES.to_string(),
            show_arrows: DEFAULT_SHOW_ARROWS,
            show_variation_arrows: DEFAULT_SHOW_VARIATION_ARROWS,
            show_consecutive_arrows: DEFAULT_SHOW_CONSECUTIVE_ARROWS,
            snap_arrows: DEFAULT_SNAP_ARROWS,
            move_method: DEFAULT_MOVE_METHOD.to_string(),
            piece_animation: DEFAULT_PIECE_ANIMATION.to_string(),
            auto_promote: DEFAULT_AUTO_PROMOTE,
            auto_save: DEFAULT_AUTO_SAVE,
            preview_board_on_hover: DEFAULT_PREVIEW_BOARD_ON_HOVER,
            flip_board_after_move: DEFAULT_FLIP_BOARD_AFTER_MOVE,
            board_scroll: DEFAULT_BOARD_SCROLL,
            material_display: DEFAULT_MATERIAL_DISPLAY.to_string(),
            default_panel_tab: DEFAULT_DEFAULT_PANEL_TAB.to_string(),
            detached_engine: String::new(),
            game_input_color: GameInputColor::White,
            game_player1_settings: PlayOpponentSettings::default_human(),
            game_player2_settings: PlayOpponentSettings::default_human(),
            game_same_time_control: true,
            game_opening_book_path: None,
            game_opening_book_enabled: false,
            game_opening_book_max_ply: DEFAULT_GAME_OPENING_BOOK_MAX_PLY,
            table_view: false,
            erase_drawables_on_click: DEFAULT_ERASE_DRAWABLES_ON_CLICK,
            spell_check: DEFAULT_SPELL_CHECK,
            move_input: DEFAULT_MOVE_INPUT,
            forced_en_passant: DEFAULT_FORCED_EN_PASSANT,
            app_theme: DEFAULT_APP_THEME.to_string(),
            accent_color: DEFAULT_ACCENT_COLOR.to_string(),
            font_size: DEFAULT_FONT_SIZE,
            board_image: DEFAULT_BOARD_IMAGE.to_string(),
            board_split_ratio: DEFAULT_BOARD_SPLIT_RATIO,
            is_3d: DEFAULT_IS_3D,
            telemetry_enabled: DEFAULT_TELEMETRY_ENABLED,
        }
    }
}

#[derive(Serialize)]
struct StoredPreferencesRef<'a> {
    version: u32,
    engines: &'a [PathBuf],
    recent: &'a [PathBuf],
    theme: &'a str,
    locale: &'a str,
    shortcuts: &'a BTreeMap<String, String>,
    lines: u16,
    depth: u8,
    piece_set: &'a str,
    notation: &'a str,
    move_highlight: bool,
    show_dests: bool,
    show_sidebar: bool,
    show_tab_bar: bool,
    sound_collection: &'a str,
    sound_volume: f32,
    report: &'a ReportSettings,
    network_enabled: bool,
    show_coordinates: &'a str,
    show_arrows: bool,
    show_variation_arrows: bool,
    show_consecutive_arrows: bool,
    snap_arrows: bool,
    move_method: &'a str,
    piece_animation: &'a str,
    auto_promote: bool,
    auto_save: bool,
    preview_board_on_hover: bool,
    flip_board_after_move: bool,
    board_scroll: bool,
    material_display: &'a str,
    default_panel_tab: &'a str,
    detached_engine: &'a str,
    game_input_color: GameInputColor,
    game_player1_settings: &'a PlayOpponentSettings,
    game_player2_settings: &'a PlayOpponentSettings,
    game_same_time_control: bool,
    game_opening_book_path: &'a Option<String>,
    game_opening_book_enabled: bool,
    game_opening_book_max_ply: u32,
    table_view: bool,
    erase_drawables_on_click: bool,
    spell_check: bool,
    move_input: bool,
    forced_en_passant: bool,
    app_theme: &'a str,
    accent_color: &'a str,
    font_size: u32,
    board_image: &'a str,
    board_split_ratio: f32,
    is_3d: bool,
    telemetry_enabled: bool,
}

fn default_theme() -> String {
    DEFAULT_THEME.to_string()
}

fn default_locale() -> String {
    DEFAULT_LOCALE.to_string()
}

fn default_lines() -> u16 {
    DEFAULT_LINES
}

fn default_depth() -> u8 {
    DEFAULT_DEPTH
}

fn default_piece_set() -> String {
    DEFAULT_PIECE_SET.to_string()
}

fn default_notation() -> String {
    DEFAULT_NOTATION.to_string()
}

fn default_move_highlight() -> bool {
    DEFAULT_MOVE_HIGHLIGHT
}

fn default_show_dests() -> bool {
    DEFAULT_SHOW_DESTS
}

fn default_show_sidebar() -> bool {
    DEFAULT_SHOW_SIDEBAR
}

fn default_show_tab_bar() -> bool {
    DEFAULT_SHOW_TAB_BAR
}

fn default_sound_collection() -> String {
    DEFAULT_SOUND_COLLECTION.to_string()
}

fn default_sound_volume() -> f32 {
    DEFAULT_SOUND_VOLUME
}

fn default_show_coordinates() -> String {
    DEFAULT_SHOW_COORDINATES.to_string()
}
fn default_show_arrows() -> bool {
    DEFAULT_SHOW_ARROWS
}
fn default_show_variation_arrows() -> bool {
    DEFAULT_SHOW_VARIATION_ARROWS
}
fn default_show_consecutive_arrows() -> bool {
    DEFAULT_SHOW_CONSECUTIVE_ARROWS
}
fn default_snap_arrows() -> bool {
    DEFAULT_SNAP_ARROWS
}
fn default_move_method() -> String {
    DEFAULT_MOVE_METHOD.to_string()
}
fn default_piece_animation() -> String {
    DEFAULT_PIECE_ANIMATION.to_string()
}
fn default_auto_promote() -> bool {
    DEFAULT_AUTO_PROMOTE
}
fn default_auto_save() -> bool {
    DEFAULT_AUTO_SAVE
}
fn default_preview_board_on_hover() -> bool {
    DEFAULT_PREVIEW_BOARD_ON_HOVER
}
fn default_flip_board_after_move() -> bool {
    DEFAULT_FLIP_BOARD_AFTER_MOVE
}
fn default_board_scroll() -> bool {
    DEFAULT_BOARD_SCROLL
}
fn default_material_display() -> String {
    DEFAULT_MATERIAL_DISPLAY.to_string()
}
fn default_default_panel_tab() -> String {
    DEFAULT_DEFAULT_PANEL_TAB.to_string()
}
fn default_erase_drawables_on_click() -> bool {
    DEFAULT_ERASE_DRAWABLES_ON_CLICK
}
fn default_spell_check() -> bool {
    DEFAULT_SPELL_CHECK
}
fn default_move_input() -> bool {
    DEFAULT_MOVE_INPUT
}
fn default_forced_en_passant() -> bool {
    DEFAULT_FORCED_EN_PASSANT
}
fn default_app_theme() -> String {
    DEFAULT_APP_THEME.to_string()
}
fn default_accent_color() -> String {
    DEFAULT_ACCENT_COLOR.to_string()
}
fn default_font_size() -> u32 {
    DEFAULT_FONT_SIZE
}
fn default_board_image() -> String {
    DEFAULT_BOARD_IMAGE.to_string()
}

fn default_board_split_ratio() -> f32 {
    DEFAULT_BOARD_SPLIT_RATIO
}
fn default_game_same_time_control() -> bool {
    true
}
fn default_game_opening_book_max_ply() -> u32 {
    DEFAULT_GAME_OPENING_BOOK_MAX_PLY
}
fn default_is_3d() -> bool {
    DEFAULT_IS_3D
}
fn default_telemetry_enabled() -> bool {
    DEFAULT_TELEMETRY_ENABLED
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredPreferences {
    version: u32,
    #[serde(default)]
    engines: Vec<PathBuf>,
    #[serde(default)]
    recent: Vec<PathBuf>,
    #[serde(default = "default_theme")]
    theme: String,
    #[serde(default = "default_locale")]
    locale: String,
    #[serde(default)]
    shortcuts: BTreeMap<String, String>,
    #[serde(default = "default_lines")]
    lines: u16,
    #[serde(default = "default_depth")]
    depth: u8,
    #[serde(default = "default_piece_set")]
    piece_set: String,
    #[serde(default = "default_notation")]
    notation: String,
    #[serde(default = "default_move_highlight")]
    move_highlight: bool,
    #[serde(default = "default_show_dests")]
    show_dests: bool,
    #[serde(default = "default_show_sidebar")]
    show_sidebar: bool,
    #[serde(default = "default_show_tab_bar")]
    show_tab_bar: bool,
    #[serde(default = "default_sound_collection")]
    sound_collection: String,
    #[serde(default = "default_sound_volume")]
    sound_volume: f32,
    #[serde(default)]
    report: ReportSettings,
    #[serde(default = "default_true")]
    network_enabled: bool,
    #[serde(default = "default_show_coordinates")]
    show_coordinates: String,
    #[serde(default = "default_show_arrows")]
    show_arrows: bool,
    #[serde(default = "default_show_variation_arrows")]
    show_variation_arrows: bool,
    #[serde(default = "default_show_consecutive_arrows")]
    show_consecutive_arrows: bool,
    #[serde(default = "default_snap_arrows")]
    snap_arrows: bool,
    #[serde(default = "default_move_method")]
    move_method: String,
    #[serde(default = "default_piece_animation")]
    piece_animation: String,
    #[serde(default = "default_auto_promote")]
    auto_promote: bool,
    #[serde(default = "default_auto_save")]
    auto_save: bool,
    #[serde(default = "default_preview_board_on_hover")]
    preview_board_on_hover: bool,
    #[serde(default = "default_flip_board_after_move")]
    flip_board_after_move: bool,
    #[serde(default = "default_board_scroll")]
    board_scroll: bool,
    #[serde(default = "default_material_display")]
    material_display: String,
    #[serde(default = "default_default_panel_tab")]
    default_panel_tab: String,
    #[serde(default)]
    detached_engine: String,
    #[serde(default)]
    game_input_color: GameInputColor,
    #[serde(default)]
    game_player1_settings: PlayOpponentSettings,
    #[serde(default)]
    game_player2_settings: PlayOpponentSettings,
    #[serde(default = "default_game_same_time_control")]
    game_same_time_control: bool,
    #[serde(default)]
    game_opening_book_path: Option<String>,
    #[serde(default)]
    game_opening_book_enabled: bool,
    #[serde(default = "default_game_opening_book_max_ply")]
    game_opening_book_max_ply: u32,
    #[serde(default)]
    table_view: bool,
    #[serde(default = "default_erase_drawables_on_click")]
    erase_drawables_on_click: bool,
    #[serde(default = "default_spell_check")]
    spell_check: bool,
    #[serde(default = "default_move_input")]
    move_input: bool,
    #[serde(default = "default_forced_en_passant")]
    forced_en_passant: bool,
    #[serde(default = "default_app_theme")]
    app_theme: String,
    #[serde(default = "default_accent_color")]
    accent_color: String,
    #[serde(default = "default_font_size")]
    font_size: u32,
    #[serde(default = "default_board_image")]
    board_image: String,
    #[serde(default = "default_board_split_ratio")]
    board_split_ratio: f32,
    #[serde(default = "default_is_3d")]
    is_3d: bool,
    #[serde(default = "default_telemetry_enabled")]
    telemetry_enabled: bool,
}

fn default_true() -> bool {
    true
}

impl From<StoredPreferences> for Preferences {
    fn from(stored: StoredPreferences) -> Self {
        Self {
            engines: stored.engines,
            recent: stored.recent,
            theme: stored.theme,
            locale: stored.locale,
            shortcuts: stored.shortcuts,
            lines: stored.lines,
            depth: stored.depth,
            piece_set: stored.piece_set,
            notation: stored.notation,
            move_highlight: stored.move_highlight,
            show_dests: stored.show_dests,
            show_sidebar: stored.show_sidebar,
            show_tab_bar: stored.show_tab_bar,
            sound_collection: stored.sound_collection,
            sound_volume: stored.sound_volume,
            report: stored.report,
            network_enabled: stored.network_enabled,
            show_coordinates: stored.show_coordinates,
            show_arrows: stored.show_arrows,
            show_variation_arrows: stored.show_variation_arrows,
            show_consecutive_arrows: stored.show_consecutive_arrows,
            snap_arrows: stored.snap_arrows,
            move_method: stored.move_method,
            piece_animation: stored.piece_animation,
            auto_promote: stored.auto_promote,
            auto_save: stored.auto_save,
            preview_board_on_hover: stored.preview_board_on_hover,
            flip_board_after_move: stored.flip_board_after_move,
            board_scroll: stored.board_scroll,
            material_display: stored.material_display,
            default_panel_tab: stored.default_panel_tab,
            detached_engine: stored.detached_engine,
            game_input_color: stored.game_input_color,
            game_player1_settings: stored.game_player1_settings,
            game_player2_settings: stored.game_player2_settings,
            game_same_time_control: stored.game_same_time_control,
            game_opening_book_path: stored.game_opening_book_path,
            game_opening_book_enabled: stored.game_opening_book_enabled,
            game_opening_book_max_ply: stored.game_opening_book_max_ply,
            table_view: stored.table_view,
            erase_drawables_on_click: stored.erase_drawables_on_click,
            spell_check: stored.spell_check,
            move_input: stored.move_input,
            forced_en_passant: stored.forced_en_passant,
            app_theme: stored.app_theme,
            accent_color: stored.accent_color,
            font_size: stored.font_size,
            board_image: if BOARD_IMAGES_2D.contains(&stored.board_image.as_str()) {
                stored.board_image
            } else if REMOVED_3D_BOARD_IMAGES.contains(&stored.board_image.as_str()) {
                DEFAULT_BOARD_IMAGE.to_string()
            } else {
                // Unknown names stay intact so validation still rejects them.
                stored.board_image
            },
            board_split_ratio: stored.board_split_ratio,
            is_3d: stored.is_3d,
            telemetry_enabled: stored.telemetry_enabled,
        }
    }
}

pub(crate) fn profile_dir_path() -> Result<PathBuf, String> {
    profile_dir()
}

impl Preferences {
    /// Reads preferences from the native preview profile.
    pub fn load() -> Result<Self, String> {
        let dir = profile_dir()?;
        load_file(&dir.join(FILE_NAME))
    }

    /// Atomically writes validated preferences to the native preview profile.
    pub fn save(&self) -> Result<(), String> {
        let dir = profile_dir()?;
        save_to_dir(&dir, self)
    }

    fn validate(&self) -> Result<(), String> {
        validate_paths(&self.engines, "engine", MAX_ENGINES)?;
        validate_paths(&self.recent, "recent file", MAX_RECENT)?;

        if !SUPPORTED_THEMES.contains(&self.theme.as_str()) {
            return Err(format!(
                "theme `{}` is not supported (expected one of: {})",
                self.theme,
                SUPPORTED_THEMES.join(", ")
            ));
        }
        validate_locale(&self.locale)?;
        if !SUPPORTED_PIECE_SETS.contains(&self.piece_set.as_str()) {
            return Err(format!(
                "piece set `{}` is not supported (expected one of: {})",
                self.piece_set,
                SUPPORTED_PIECE_SETS.join(", ")
            ));
        }
        if !SUPPORTED_NOTATION.contains(&self.notation.as_str()) {
            return Err(format!(
                "notation `{}` is not supported (expected one of: {})",
                self.notation,
                SUPPORTED_NOTATION.join(", ")
            ));
        }

        validate_choice(&self.show_coordinates, SUPPORTED_COORDINATES, "coordinates")?;
        validate_choice(&self.move_method, SUPPORTED_MOVE_METHODS, "move method")?;
        validate_choice(
            &self.piece_animation,
            SUPPORTED_PIECE_ANIMATIONS,
            "piece animation",
        )?;
        validate_choice(
            &self.material_display,
            SUPPORTED_MATERIAL_DISPLAY,
            "material display",
        )?;
        validate_choice(
            &self.default_panel_tab,
            SUPPORTED_PANEL_TABS,
            "default panel tab",
        )?;
        validate_choice(&self.app_theme, SUPPORTED_APP_THEMES, "app theme")?;
        validate_choice(&self.accent_color, SUPPORTED_ACCENT_COLORS, "accent color")?;
        if !(MIN_FONT_SIZE..=MAX_FONT_SIZE).contains(&self.font_size) {
            return Err(format!(
                "font size must be between {MIN_FONT_SIZE} and {MAX_FONT_SIZE}, got {}",
                self.font_size
            ));
        }
        if !BOARD_IMAGES_2D.contains(&self.board_image.as_str()) {
            return Err(format!(
                "board image `{}` is not supported",
                self.board_image
            ));
        }
        if !self.board_split_ratio.is_finite()
            || !(MIN_BOARD_SPLIT_RATIO..=MAX_BOARD_SPLIT_RATIO).contains(&self.board_split_ratio)
        {
            return Err(format!(
                "board split ratio must be between {MIN_BOARD_SPLIT_RATIO} and {MAX_BOARD_SPLIT_RATIO}, got {}",
                self.board_split_ratio
            ));
        }
        if self.lines < MIN_LINES || self.lines > MAX_LINES {
            return Err(format!(
                "lines must be between {MIN_LINES} and {MAX_LINES}, got {}",
                self.lines
            ));
        }
        if self.depth < MIN_DEPTH || self.depth > MAX_DEPTH {
            return Err(format!(
                "depth must be between {MIN_DEPTH} and {MAX_DEPTH}, got {}",
                self.depth
            ));
        }
        if !ec_sound::collections()
            .iter()
            .any(|collection| collection.id == self.sound_collection)
        {
            return Err(format!(
                "sound collection `{}` is not supported (expected one of: {})",
                self.sound_collection,
                ec_sound::collections()
                    .iter()
                    .map(|collection| collection.id)
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if !self.sound_volume.is_finite() || !(0.0..=1.0).contains(&self.sound_volume) {
            return Err(format!(
                "sound volume must be between 0 and 1, got {}",
                self.sound_volume
            ));
        }
        if self.report.go_value == 0 {
            return Err("report go value must be at least 1".to_string());
        }
        if self.report.engine.len() > MAX_REPORT_ENGINE_BYTES
            || self
                .report
                .engine
                .chars()
                .any(|character| character == '\0' || character.is_control())
        {
            return Err("report engine id is invalid".to_string());
        }
        if self.detached_engine.len() > MAX_DETACHED_ENGINE_BYTES
            || self
                .detached_engine
                .chars()
                .any(|character| character == '\0' || character.is_control())
        {
            return Err("detached engine id is invalid".to_string());
        }
        self.game_player1_settings
            .validate()
            .map_err(|error| format!("game player 1 settings: {error}"))?;
        self.game_player2_settings
            .validate()
            .map_err(|error| format!("game player 2 settings: {error}"))?;
        if let Some(path) = &self.game_opening_book_path {
            validate_path(Path::new(path))
                .map_err(|error| format!("opening book path is invalid: {error}"))?;
        }
        if self.game_opening_book_max_ply == 0 {
            return Err("opening book max ply must be at least 1".to_string());
        }

        if self.shortcuts.len() > MAX_SHORTCUTS {
            return Err(format!(
                "too many shortcuts: {} (maximum {MAX_SHORTCUTS})",
                self.shortcuts.len()
            ));
        }
        let mut bindings: BTreeMap<String, &str> = BTreeMap::new();
        for (action, binding) in &self.shortcuts {
            validate_action(action)?;
            validate_binding(binding)?;
            let normalized = binding.to_ascii_lowercase();
            if let Some(previous) = bindings.insert(normalized, action) {
                return Err(format!(
                    "shortcut `{binding}` is assigned to both `{previous}` and `{action}`"
                ));
            }
        }

        Ok(())
    }
}

fn validate_choice(value: &str, choices: &[&str], label: &str) -> Result<(), String> {
    if choices.contains(&value) {
        Ok(())
    } else {
        Err(format!(
            "{label} `{value}` is not supported (expected one of: {})",
            choices.join(", ")
        ))
    }
}

fn validate_paths(paths: &[PathBuf], label: &str, max_entries: usize) -> Result<(), String> {
    if paths.len() > max_entries {
        return Err(format!(
            "too many {label} paths: {} (maximum {max_entries})",
            paths.len()
        ));
    }
    let mut seen: BTreeSet<&Path> = BTreeSet::new();
    for (index, path) in paths.iter().enumerate() {
        validate_path(path).map_err(|err| format!("{label} path {}: {err}", index + 1))?;
        if !seen.insert(path.as_path()) {
            return Err(format!(
                "{label} path {} is duplicated: {}",
                index + 1,
                path.display()
            ));
        }
    }
    Ok(())
}

pub(crate) fn validate_path(path: &Path) -> Result<(), String> {
    let text = path
        .to_str()
        .ok_or_else(|| "path is not valid UTF-8".to_string())?;
    if text.trim().is_empty() {
        return Err("path must not be empty".to_string());
    }
    if text.trim() != text {
        return Err("path must not have leading or trailing whitespace".to_string());
    }
    if text.len() > MAX_PATH_BYTES {
        return Err(format!(
            "path is too long: {} bytes (maximum {MAX_PATH_BYTES})",
            text.len()
        ));
    }
    if text
        .chars()
        .any(|character| character == '\0' || character.is_control())
    {
        return Err("path must not contain NUL or control characters".to_string());
    }
    Ok(())
}

fn validate_locale(locale: &str) -> Result<(), String> {
    if locale.is_empty() || locale.len() > 35 {
        return Err(format!(
            "locale `{locale}` must be a non-empty language tag of at most 35 bytes"
        ));
    }
    let mut parts = locale.split(['-', '_']);
    let base = parts.next().unwrap_or_default();
    if !SUPPORTED_LANGUAGES
        .iter()
        .any(|language| language.eq_ignore_ascii_case(base))
    {
        return Err(format!(
            "locale `{locale}` uses an unsupported language (expected one of: {})",
            SUPPORTED_LANGUAGES.join(", ")
        ));
    }
    for part in parts {
        if part.is_empty()
            || part.len() > 8
            || !part.bytes().all(|byte| byte.is_ascii_alphanumeric())
        {
            return Err(format!(
                "locale `{locale}` has an invalid region or variant"
            ));
        }
    }
    Ok(())
}

fn validate_action(action: &str) -> Result<(), String> {
    if action.is_empty() || action.len() > MAX_ACTION_BYTES {
        return Err(format!(
            "shortcut action must be 1..={MAX_ACTION_BYTES} bytes long"
        ));
    }
    if !action
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
    {
        return Err(format!(
            "shortcut action `{action}` contains unsupported characters"
        ));
    }
    Ok(())
}

fn validate_binding(binding: &str) -> Result<(), String> {
    if binding.is_empty() || binding.len() > MAX_BINDING_BYTES {
        return Err(format!(
            "shortcut binding must be 1..={MAX_BINDING_BYTES} bytes long"
        ));
    }
    if !binding.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(format!(
            "shortcut binding `{binding}` must contain printable non-space ASCII only"
        ));
    }
    Ok(())
}

fn serialize_preferences(preferences: &Preferences) -> Result<Vec<u8>, String> {
    preferences
        .validate()
        .map_err(|err| format!("refusing to save invalid preferences: {err}"))?;
    let stored = StoredPreferencesRef {
        version: SCHEMA_VERSION,
        engines: &preferences.engines,
        recent: &preferences.recent,
        theme: &preferences.theme,
        locale: &preferences.locale,
        shortcuts: &preferences.shortcuts,
        lines: preferences.lines,
        depth: preferences.depth,
        piece_set: &preferences.piece_set,
        notation: &preferences.notation,
        move_highlight: preferences.move_highlight,
        show_dests: preferences.show_dests,
        show_sidebar: preferences.show_sidebar,
        show_tab_bar: preferences.show_tab_bar,
        sound_collection: &preferences.sound_collection,
        sound_volume: preferences.sound_volume,
        report: &preferences.report,
        network_enabled: preferences.network_enabled,
        show_coordinates: &preferences.show_coordinates,
        show_arrows: preferences.show_arrows,
        show_variation_arrows: preferences.show_variation_arrows,
        show_consecutive_arrows: preferences.show_consecutive_arrows,
        snap_arrows: preferences.snap_arrows,
        move_method: &preferences.move_method,
        piece_animation: &preferences.piece_animation,
        auto_promote: preferences.auto_promote,
        auto_save: preferences.auto_save,
        preview_board_on_hover: preferences.preview_board_on_hover,
        flip_board_after_move: preferences.flip_board_after_move,
        board_scroll: preferences.board_scroll,
        material_display: &preferences.material_display,
        default_panel_tab: &preferences.default_panel_tab,
        detached_engine: &preferences.detached_engine,
        game_input_color: preferences.game_input_color,
        game_player1_settings: &preferences.game_player1_settings,
        game_player2_settings: &preferences.game_player2_settings,
        game_same_time_control: preferences.game_same_time_control,
        game_opening_book_path: &preferences.game_opening_book_path,
        game_opening_book_enabled: preferences.game_opening_book_enabled,
        game_opening_book_max_ply: preferences.game_opening_book_max_ply,
        table_view: preferences.table_view,
        erase_drawables_on_click: preferences.erase_drawables_on_click,
        spell_check: preferences.spell_check,
        move_input: preferences.move_input,
        forced_en_passant: preferences.forced_en_passant,
        app_theme: &preferences.app_theme,
        accent_color: &preferences.accent_color,
        font_size: preferences.font_size,
        board_image: &preferences.board_image,
        board_split_ratio: preferences.board_split_ratio,
        is_3d: preferences.is_3d,
        telemetry_enabled: preferences.telemetry_enabled,
    };
    let mut bytes = serde_json::to_vec_pretty(&stored)
        .map_err(|err| format!("failed to serialize preferences: {err}"))?;
    bytes.push(b'\n');
    if bytes.len() > MAX_FILE_BYTES {
        return Err(format!(
            "serialized preferences exceed the {MAX_FILE_BYTES}-byte limit"
        ));
    }
    Ok(bytes)
}

fn load_file(path: &Path) -> Result<Preferences, String> {
    let display = path.display();
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Preferences::default());
        }
        Err(err) => {
            return Err(format!("failed to inspect preferences at {display}: {err}"));
        }
    };
    if metadata.file_type().is_symlink() {
        return Err(format!(
            "refusing to read preferences at {display}: path is a symbolic link"
        ));
    }
    if !metadata.file_type().is_file() {
        return Err(format!(
            "refusing to read preferences at {display}: not a regular file"
        ));
    }
    if metadata.len() > MAX_FILE_BYTES as u64 {
        return Err(format!(
            "preferences at {display} are too large: {} bytes (maximum {MAX_FILE_BYTES})",
            metadata.len()
        ));
    }
    let bytes =
        fs::read(path).map_err(|err| format!("failed to read preferences at {display}: {err}"))?;
    if bytes.len() > MAX_FILE_BYTES {
        return Err(format!(
            "preferences at {display} are too large: {} bytes (maximum {MAX_FILE_BYTES})",
            bytes.len()
        ));
    }
    let stored: StoredPreferences = serde_json::from_slice(&bytes)
        .map_err(|err| format!("failed to parse preferences at {display}: {err}"))?;
    if stored.version != SCHEMA_VERSION {
        return Err(format!(
            "unsupported preferences version {} at {display} (expected {SCHEMA_VERSION})",
            stored.version
        ));
    }
    let preferences = Preferences::from(stored);
    preferences
        .validate()
        .map_err(|err| format!("invalid preferences at {display}: {err}"))?;
    Ok(preferences)
}

pub(crate) fn load_from_dir(dir: &Path) -> Result<Preferences, String> {
    load_file(&dir.join(FILE_NAME))
}

/// True when a regular `preferences.json` exists in the profile directory.
pub(crate) fn preferences_file_exists(dir: &Path) -> bool {
    fs::symlink_metadata(dir.join(FILE_NAME)).is_ok_and(|metadata| metadata.file_type().is_file())
}

/// True when the first-run welcome marker exists as a regular file.
pub(crate) fn first_run_marker_exists(dir: &Path) -> bool {
    fs::symlink_metadata(dir.join(FIRST_RUN_MARKER))
        .is_ok_and(|metadata| metadata.file_type().is_file())
}

/// Writes the first-run marker atomically so the welcome screen does not
/// return after Start fresh.
pub(crate) fn mark_first_run_done(dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|err| {
        format!(
            "failed to create profile directory {}: {err}",
            dir.display()
        )
    })?;
    let path = dir.join(FIRST_RUN_MARKER);
    let mut temporary = tempfile::Builder::new()
        .prefix(".ec-gpui-first-run-")
        .suffix(".tmp")
        .tempfile_in(dir)
        .map_err(|err| {
            format!(
                "failed to create temporary first-run marker in {}: {err}",
                dir.display()
            )
        })?;
    temporary
        .write_all(b"done\n")
        .map_err(|err| format!("failed to write first-run marker: {err}"))?;
    temporary
        .as_file()
        .sync_all()
        .map_err(|err| format!("failed to flush first-run marker: {err}"))?;
    temporary.persist(&path).map_err(|err| {
        format!(
            "failed to write first-run marker at {}: {}",
            path.display(),
            err.error
        )
    })?;
    #[cfg(unix)]
    if let Ok(directory) = fs::File::open(dir) {
        let _ = directory.sync_all();
    }
    Ok(())
}

pub(crate) fn save_to_dir(dir: &Path, preferences: &Preferences) -> Result<(), String> {
    let bytes = serialize_preferences(preferences)?;
    fs::create_dir_all(dir).map_err(|err| {
        format!(
            "failed to create profile directory {}: {err}",
            dir.display()
        )
    })?;
    let path = dir.join(FILE_NAME);
    match fs::symlink_metadata(&path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                return Err(format!(
                    "refusing to replace preferences at {}: path is a symbolic link",
                    path.display()
                ));
            }
            if !metadata.file_type().is_file() {
                return Err(format!(
                    "refusing to replace preferences at {}: not a regular file",
                    path.display()
                ));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(format!(
                "failed to inspect preferences at {}: {err}",
                path.display()
            ));
        }
    }

    let mut temporary = tempfile::Builder::new()
        .prefix(".ec-gpui-preferences-")
        .suffix(".tmp")
        .tempfile_in(dir)
        .map_err(|err| {
            format!(
                "failed to create temporary preferences file in {}: {err}",
                dir.display()
            )
        })?;
    temporary
        .write_all(&bytes)
        .map_err(|err| format!("failed to write temporary preferences file: {err}"))?;
    temporary
        .as_file()
        .sync_all()
        .map_err(|err| format!("failed to flush temporary preferences file: {err}"))?;
    temporary.persist(&path).map_err(|err| {
        format!(
            "failed to atomically replace preferences at {}: {}",
            path.display(),
            err.error
        )
    })?;

    // Best-effort directory sync for crash durability; some filesystems do not
    // support fsync on directories.
    #[cfg(unix)]
    if let Ok(directory) = fs::File::open(dir) {
        let _ = directory.sync_all();
    }

    Ok(())
}

#[cfg(test)]
fn profile_dir() -> Result<PathBuf, String> {
    Err(TEST_PERSISTENCE_DISABLED.to_string())
}

#[cfg(not(test))]
fn profile_dir() -> Result<PathBuf, String> {
    resolve_profile_dir(
        std::env::var_os(PROFILE_ENV),
        nonempty_env("HOME"),
        nonempty_env("XDG_CONFIG_HOME"),
        nonempty_env("APPDATA"),
        nonempty_env("LOCALAPPDATA"),
    )
}

#[cfg(any(not(test), gpui_channel_stable))]
fn nonempty_env(name: &str) -> Option<OsString> {
    std::env::var_os(name).filter(|value| !value.is_empty())
}

fn resolve_profile_dir(
    profile: Option<OsString>,
    home: Option<OsString>,
    xdg_config_home: Option<OsString>,
    appdata: Option<OsString>,
    local_appdata: Option<OsString>,
) -> Result<PathBuf, String> {
    resolve_profile_dir_for(
        APP_DIR,
        profile,
        home,
        xdg_config_home,
        appdata,
        local_appdata,
    )
}

/// Resolves the default directory for a named GPUI profile (without the
/// `EC_GPUI_PROFILE` override). Used to locate the preview profile when the
/// stable channel performs its one-time migration.
#[cfg(gpui_channel_stable)]
pub(crate) fn preview_profile_dir_path() -> Result<PathBuf, String> {
    resolve_profile_dir_for(
        crate::brand::PREVIEW_PROFILE_DIR_NAME,
        None,
        nonempty_env("HOME"),
        nonempty_env("XDG_CONFIG_HOME"),
        nonempty_env("APPDATA"),
        nonempty_env("LOCALAPPDATA"),
    )
}

/// True when `EC_GPUI_PROFILE` overrides the default profile location.
#[cfg(gpui_channel_stable)]
pub(crate) fn profile_override_active() -> bool {
    std::env::var_os(PROFILE_ENV).is_some_and(|value| !value.is_empty())
}

fn resolve_profile_dir_for(
    app_dir: &str,
    profile: Option<OsString>,
    home: Option<OsString>,
    xdg_config_home: Option<OsString>,
    appdata: Option<OsString>,
    local_appdata: Option<OsString>,
) -> Result<PathBuf, String> {
    if let Some(profile) = profile {
        let path = PathBuf::from(profile);
        validate_profile_override(&path)?;
        return Ok(path);
    }

    #[cfg(target_os = "windows")]
    {
        let _ = (home, xdg_config_home);
        let root = appdata
            .filter(|value| !value.is_empty())
            .or_else(|| local_appdata.filter(|value| !value.is_empty()))
            .ok_or_else(|| {
                "neither APPDATA nor LOCALAPPDATA is set; set EC_GPUI_PROFILE".to_string()
            })?;
        let root = PathBuf::from(root);
        validate_base_dir(&root, "APPDATA/LOCALAPPDATA")?;
        return Ok(root.join(app_dir));
    }

    #[cfg(target_os = "macos")]
    {
        let _ = (xdg_config_home, appdata, local_appdata);
        let home = home
            .filter(|value| !value.is_empty())
            .ok_or_else(|| "HOME is not set; set EC_GPUI_PROFILE".to_string())?;
        let root = PathBuf::from(home);
        validate_base_dir(&root, "HOME")?;
        return Ok(root
            .join("Library")
            .join("Application Support")
            .join(app_dir));
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        let _ = (appdata, local_appdata);
        let xdg = xdg_config_home
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .filter(|path| path.is_absolute() && !os_has_nul(path.as_os_str()));
        let root = if let Some(root) = xdg {
            root
        } else {
            let home = home.filter(|value| !value.is_empty()).ok_or_else(|| {
                "HOME is not set and XDG_CONFIG_HOME is unusable; set EC_GPUI_PROFILE".to_string()
            })?;
            let root = PathBuf::from(home);
            validate_base_dir(&root, "HOME")?;
            root.join(".config")
        };
        Ok(root.join(app_dir))
    }
}

fn validate_base_dir(path: &Path, name: &str) -> Result<(), String> {
    if os_has_nul(path.as_os_str()) {
        return Err(format!("{name} contains NUL"));
    }
    if !path.is_absolute() {
        return Err(format!("{name} must be an absolute path"));
    }
    Ok(())
}

fn validate_profile_override(path: &Path) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Err(format!("{PROFILE_ENV} must not be empty"));
    }
    if os_has_nul(path.as_os_str()) {
        return Err(format!("{PROFILE_ENV} must not contain NUL"));
    }
    if !path.is_absolute() {
        return Err(format!("{PROFILE_ENV} must be an absolute path"));
    }
    let mut has_normal = false;
    for component in path.components() {
        match component {
            Component::Prefix(_) | Component::RootDir => {}
            Component::Normal(_) => has_normal = true,
            Component::CurDir | Component::ParentDir => {
                return Err(format!(
                    "{PROFILE_ENV} must not contain `.` or `..` components"
                ));
            }
        }
    }
    if !has_normal {
        return Err(format!(
            "{PROFILE_ENV} must point to a profile directory, not a filesystem root"
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn os_has_nul(value: &OsStr) -> bool {
    use std::os::unix::ffi::OsStrExt;
    value.as_bytes().contains(&0)
}

#[cfg(not(unix))]
fn os_has_nul(value: &OsStr) -> bool {
    value.to_string_lossy().contains('\0')
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Read;

    fn sample_preferences() -> Preferences {
        let mut shortcuts = BTreeMap::new();
        shortcuts.insert("open".to_string(), "cmd-o".to_string());
        shortcuts.insert("save".to_string(), ",".to_string());
        Preferences {
            engines: vec![PathBuf::from("/opt/engines/stockfish 16")],
            recent: vec![PathBuf::from("/home/user/games/study.pgn")],
            theme: "walnut".to_string(),
            locale: "de-DE".to_string(),
            shortcuts,
            lines: 4,
            depth: 14,
            piece_set: "cburnett".to_string(),
            notation: "letters".to_string(),
            move_highlight: false,
            show_dests: false,
            show_sidebar: false,
            show_tab_bar: false,
            sound_collection: "piano".to_string(),
            sound_volume: 0.35,
            report: ReportSettings {
                novelty: false,
                reversed: false,
                variations: false,
                go_mode: ReportGoMode::Depth,
                go_value: 12,
                engine: "engine-1".to_string(),
            },
            network_enabled: false,
            show_coordinates: "edge".to_string(),
            show_arrows: false,
            show_variation_arrows: true,
            show_consecutive_arrows: true,
            snap_arrows: false,
            move_method: "drag".to_string(),
            piece_animation: "fast".to_string(),
            auto_promote: false,
            auto_save: false,
            preview_board_on_hover: false,
            flip_board_after_move: false,
            board_scroll: false,
            material_display: "all".to_string(),
            default_panel_tab: "analysis".to_string(),
            detached_engine: "engine-1".to_string(),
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
                engine: None,
                go: PlayGoMode::Time { c: 500 },
                engine_settings: Some(Vec::new()),
            },
            game_same_time_control: false,
            game_opening_book_path: Some("/books/book.bin".into()),
            game_opening_book_enabled: true,
            game_opening_book_max_ply: 30,
            table_view: true,
            erase_drawables_on_click: true,
            spell_check: true,
            move_input: true,
            forced_en_passant: true,
            app_theme: "light".to_string(),
            accent_color: "violet".to_string(),
            font_size: 120,
            board_image: "wood.jpg".to_string(),
            board_split_ratio: 0.55,
            is_3d: true,
            telemetry_enabled: false,
        }
    }

    fn raw_file(dir: &Path, json: &str) -> PathBuf {
        let path = dir.join(FILE_NAME);
        fs::write(&path, json).unwrap();
        path
    }

    #[test]
    fn defaults_are_valid() {
        let preferences = Preferences::default();
        preferences.validate().unwrap();
        assert_eq!(preferences.engines, Vec::<PathBuf>::new());
        assert_eq!(preferences.recent, Vec::<PathBuf>::new());
        assert_eq!(preferences.theme, "gray");
        assert_eq!(preferences.locale, "en");
        assert!(preferences.shortcuts.is_empty());
        assert_eq!(preferences.lines, 1);
        assert_eq!(preferences.depth, 10);
        assert_eq!(preferences.piece_set, "cburnett");
        assert_eq!(preferences.notation, "symbols");
        assert!(preferences.move_highlight);
        assert!(preferences.show_dests);
        assert!(preferences.show_sidebar);
        assert!(preferences.show_tab_bar);
        assert_eq!(preferences.sound_collection, "standard");
        assert_eq!(preferences.sound_volume, 0.8);
        assert!(preferences.report.novelty);
        assert!(preferences.report.reversed);
        assert!(preferences.report.variations);
        assert_eq!(preferences.report.go_mode, ReportGoMode::Time);
        assert_eq!(preferences.report.go_value, 500);
        assert_eq!(preferences.report.engine, "");
        assert_eq!(preferences.show_coordinates, "no");
        assert!(preferences.show_arrows);
        assert!(!preferences.show_variation_arrows);
        assert!(!preferences.show_consecutive_arrows);
        assert!(preferences.snap_arrows);
        assert_eq!(preferences.move_method, "both");
        assert_eq!(preferences.piece_animation, "normal");
        assert!(preferences.auto_promote);
        assert!(preferences.auto_save);
        assert!(preferences.preview_board_on_hover);
        assert!(preferences.flip_board_after_move);
        assert!(preferences.board_scroll);
        assert_eq!(preferences.material_display, "diff");
        assert_eq!(preferences.default_panel_tab, "info");
        assert_eq!(preferences.detached_engine, "");
        assert_eq!(preferences.game_input_color, GameInputColor::White);
        assert_eq!(
            preferences.game_player1_settings,
            PlayOpponentSettings::default_human()
        );
        assert_eq!(
            preferences.game_player2_settings,
            PlayOpponentSettings::default_human()
        );
        assert!(preferences.game_same_time_control);
        assert_eq!(preferences.game_opening_book_path, None);
        assert!(!preferences.game_opening_book_enabled);
        assert_eq!(preferences.game_opening_book_max_ply, 40);
        assert!(!preferences.table_view);
        assert!(!preferences.erase_drawables_on_click);
        assert!(!preferences.spell_check);
        assert!(!preferences.move_input);
        assert!(!preferences.forced_en_passant);
        assert_eq!(preferences.app_theme, "dark");
        assert_eq!(preferences.accent_color, "blue");
        assert_eq!(preferences.font_size, 100);
        assert_eq!(preferences.board_image, "gray.svg");
        assert_eq!(preferences.board_split_ratio, DEFAULT_BOARD_SPLIT_RATIO);
        assert!(!preferences.is_3d);
        assert!(preferences.telemetry_enabled);
    }

    #[test]
    fn public_persistence_is_disabled_under_cfg_test() {
        assert!(Preferences::load().is_err());
        assert!(Preferences::default().save().is_err());
        assert!(profile_dir().is_err());
    }

    #[test]
    fn missing_file_loads_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let loaded = load_file(&dir.path().join(FILE_NAME)).unwrap();
        assert_eq!(loaded, Preferences::default());
    }

    #[test]
    fn roundtrip_writes_versioned_json_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let preferences = sample_preferences();
        save_to_dir(dir.path(), &preferences).unwrap();

        let path = dir.path().join(FILE_NAME);
        let text = fs::read_to_string(&path).unwrap();
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["version"], SCHEMA_VERSION);
        assert_eq!(value["theme"], "walnut");
        assert_eq!(value["locale"], "de-DE");
        assert_eq!(value["lines"], 4);
        assert_eq!(value["depth"], 14);
        assert_eq!(value["piece_set"], "cburnett");
        assert_eq!(value["notation"], "letters");
        assert_eq!(value["move_highlight"], false);
        assert_eq!(value["show_dests"], false);
        assert_eq!(value["show_sidebar"], false);
        assert_eq!(value["show_tab_bar"], false);
        assert_eq!(value["sound_collection"], "piano");
        assert_eq!(value["sound_volume"], 0.35);
        assert_eq!(value["report"]["go_mode"], "depth");
        assert_eq!(value["report"]["go_value"], 12);
        assert_eq!(value["report"]["engine"], "engine-1");
        assert_eq!(value["show_coordinates"], "edge");
        assert_eq!(value["show_arrows"], false);
        assert_eq!(value["show_variation_arrows"], true);
        assert_eq!(value["show_consecutive_arrows"], true);
        assert_eq!(value["snap_arrows"], false);
        assert_eq!(value["move_method"], "drag");
        assert_eq!(value["piece_animation"], "fast");
        assert_eq!(value["auto_promote"], false);
        assert_eq!(value["auto_save"], false);
        assert_eq!(value["preview_board_on_hover"], false);
        assert_eq!(value["flip_board_after_move"], false);
        assert_eq!(value["board_scroll"], false);
        assert_eq!(value["material_display"], "all");
        assert_eq!(value["default_panel_tab"], "analysis");
        assert_eq!(value["detached_engine"], "engine-1");
        assert_eq!(value["game_input_color"], "black");
        assert_eq!(value["game_player1_settings"]["type"], "human");
        assert_eq!(value["game_player1_settings"]["name"], "Alice");
        assert_eq!(value["game_player2_settings"]["type"], "engine");
        assert!(value["game_player2_settings"]["engine"].is_null());
        assert_eq!(value["game_player2_settings"]["go"]["t"], "Time");
        assert_eq!(value["game_player2_settings"]["go"]["c"], 500);
        assert_eq!(value["game_same_time_control"], false);
        assert_eq!(value["game_opening_book_path"], "/books/book.bin");
        assert_eq!(value["game_opening_book_enabled"], true);
        assert_eq!(value["game_opening_book_max_ply"], 30);
        assert_eq!(value["table_view"], true);
        assert_eq!(value["erase_drawables_on_click"], true);
        assert_eq!(value["spell_check"], true);
        assert_eq!(value["move_input"], true);
        assert_eq!(value["forced_en_passant"], true);
        assert_eq!(value["app_theme"], "light");
        assert_eq!(value["accent_color"], "violet");
        assert_eq!(value["font_size"], 120);
        assert_eq!(value["board_image"], "wood.jpg");
        assert_eq!(value["board_split_ratio"], 0.55);
        assert_eq!(value["is_3d"], true);
        assert_eq!(value["telemetry_enabled"], false);
        assert_eq!(load_file(&path).unwrap(), preferences);

        let entries: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(entries, vec![OsString::from(FILE_NAME)]);
    }

    #[test]
    fn save_atomically_replaces_existing_file() {
        let dir = tempfile::tempdir().unwrap();
        let first = Preferences::default();
        save_to_dir(dir.path(), &first).unwrap();
        let second = sample_preferences();
        save_to_dir(dir.path(), &second).unwrap();
        assert_eq!(load_file(&dir.path().join(FILE_NAME)).unwrap(), second);

        let leftovers = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.file_name() != FILE_NAME)
            .count();
        assert_eq!(leftovers, 0);
    }

    #[test]
    fn invalid_save_does_not_touch_existing_file() {
        let dir = tempfile::tempdir().unwrap();
        let valid = Preferences::default();
        save_to_dir(dir.path(), &valid).unwrap();
        let before = fs::read(dir.path().join(FILE_NAME)).unwrap();

        let mut invalid = sample_preferences();
        invalid.lines = 0;
        assert!(save_to_dir(dir.path(), &invalid).is_err());
        assert_eq!(fs::read(dir.path().join(FILE_NAME)).unwrap(), before);
    }

    #[test]
    fn invalid_save_does_not_create_profile_directory() {
        let parent = tempfile::tempdir().unwrap();
        let profile = parent.path().join("new-profile");
        let invalid = Preferences {
            depth: 0,
            ..Default::default()
        };
        assert!(save_to_dir(&profile, &invalid).is_err());
        assert!(!profile.exists());
    }

    #[test]
    fn partial_document_uses_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let path = raw_file(dir.path(), r#"{"version": 1, "theme": "blue"}"#);
        let loaded = load_file(&path).unwrap();
        assert_eq!(loaded.theme, "blue");
        assert_eq!(loaded.locale, "en");
        assert_eq!(loaded.lines, 1);
        assert_eq!(loaded.depth, 10);
        // Old preferences files keep loading with new fields defaulted.
        assert_eq!(loaded.show_coordinates, "no");
        assert!(loaded.show_arrows);
        assert_eq!(loaded.move_method, "both");
        assert_eq!(loaded.default_panel_tab, "info");
        assert_eq!(loaded.detached_engine, "");
        assert_eq!(loaded.game_input_color, GameInputColor::White);
        assert_eq!(
            loaded.game_player1_settings,
            PlayOpponentSettings::default_human()
        );
        assert!(loaded.game_same_time_control);
        assert_eq!(loaded.game_opening_book_path, None);
        assert!(!loaded.game_opening_book_enabled);
        assert_eq!(loaded.game_opening_book_max_ply, 40);
        assert!(!loaded.table_view);
        assert_eq!(loaded.app_theme, "dark");
        assert_eq!(loaded.accent_color, "blue");
        assert_eq!(loaded.font_size, 100);
        assert_eq!(loaded.board_image, "gray.svg");
        assert_eq!(loaded.board_split_ratio, DEFAULT_BOARD_SPLIT_RATIO);
        assert!(!loaded.is_3d);
        assert!(loaded.telemetry_enabled);
    }

    #[test]
    fn existing_preview_preferences_json_loads_after_play_type_move() {
        let dir = tempfile::tempdir().unwrap();
        let path = raw_file(
            dir.path(),
            r#"{
                "version": 1,
                "theme": "walnut",
                "locale": "de-DE",
                "game_input_color": "black",
                "game_player1_settings": {
                    "type": "human",
                    "name": "Alice",
                    "timeControl": {"milliseconds": 300000, "increment": 3000},
                    "timeUnit": "m",
                    "incrementUnit": "s"
                },
                "game_player2_settings": {
                    "type": "engine",
                    "timeUnit": "m",
                    "incrementUnit": "s",
                    "engine": {"type": "local", "name": "Stockfish", "path": "/opt/sf"},
                    "go": {"t": "Nodes", "c": 1000000}
                }
            }"#,
        );
        let loaded = load_file(&path).unwrap();
        loaded.validate().unwrap();
        assert_eq!(loaded.theme, "walnut");
        assert_eq!(loaded.game_input_color, GameInputColor::Black);
        assert_eq!(
            loaded.game_player1_settings,
            PlayOpponentSettings::Human {
                name: Some("Alice".into()),
                time_control: Some(PlayTimeControl {
                    milliseconds: 300_000,
                    increment: Some(3_000),
                    moves: None
                }),
                time_unit: Some(PlayTimeUnit::M),
                increment_unit: Some(PlayTimeUnit::S),
            }
        );
        assert_eq!(
            loaded.game_player2_settings,
            PlayOpponentSettings::Engine {
                time_control: None,
                time_unit: Some(PlayTimeUnit::M),
                increment_unit: Some(PlayTimeUnit::S),
                engine: Some(PlayEngine::from_path("/opt/sf", "Stockfish")),
                go: PlayGoMode::Nodes { c: 1_000_000 },
                engine_settings: None,
            }
        );
    }

    #[test]
    fn normalizes_removed_3d_board_images_on_load() {
        for image in REMOVED_3D_BOARD_IMAGES {
            let dir = tempfile::tempdir().unwrap();
            let path = raw_file(
                dir.path(),
                &format!(r#"{{"version": 1, "board_image": "{image}", "is_3d": true}}"#),
            );
            let loaded = load_file(&path).unwrap();
            assert_eq!(loaded.board_image, DEFAULT_BOARD_IMAGE, "{image}");
            loaded.validate().unwrap();
        }
    }

    #[test]
    fn rejects_malformed_json() {
        let dir = tempfile::tempdir().unwrap();
        let path = raw_file(dir.path(), "{ not json");
        let error = load_file(&path).unwrap_err();
        assert!(error.contains("failed to parse preferences"), "{error}");
    }

    #[test]
    fn rejects_unsupported_versions() {
        let dir = tempfile::tempdir().unwrap();
        for version in ["0", "2", "-1"] {
            let path = raw_file(
                dir.path(),
                &format!(r#"{{"version": {version}, "theme": "sage"}}"#),
            );
            let error = load_file(&path).unwrap_err();
            assert!(
                error.contains("unsupported preferences version")
                    || error.contains("failed to parse preferences"),
                "{error}"
            );
        }
        let missing = raw_file(dir.path(), r#"{"theme": "sage"}"#);
        assert!(load_file(&missing).is_err());
    }

    #[test]
    fn rejects_unknown_fields_and_duplicate_fields() {
        let dir = tempfile::tempdir().unwrap();
        let unknown = raw_file(
            dir.path(),
            r#"{"version": 1, "theme": "sage", "surprise": true}"#,
        );
        assert!(load_file(&unknown).unwrap_err().contains("unknown field"));
        let duplicate = raw_file(
            dir.path(),
            r#"{"version": 1, "theme": "sage", "theme": "blue"}"#,
        );
        assert!(load_file(&duplicate).is_err());
    }

    #[test]
    fn rejects_invalid_values_on_load() {
        let cases = [
            r#"{"version":1,"theme":"neon"}"#,
            r#"{"version":1,"piece_set":"fancy"}"#,
            r#"{"version":1,"notation":"algebraic"}"#,
            r#"{"version":1,"locale":"xx"}"#,
            r#"{"version":1,"locale":"english"}"#,
            r#"{"version":1,"locale":"en-"}"#,
            r#"{"version":1,"lines":0}"#,
            r#"{"version":1,"lines":33}"#,
            r#"{"version":1,"depth":0}"#,
            r#"{"version":1,"depth":65}"#,
            r#"{"version":1,"engines":[""]}"#,
            r#"{"version":1,"engines":["/a","/a"]}"#,
            r#"{"version":1,"recent":["/tmp/a\nb"]}"#,
            r#"{"version":1,"shortcuts":{"open":"a","save":"A"}}"#,
            r#"{"version":1,"shortcuts":{"bad action":"a"}}"#,
            r#"{"version":1,"shortcuts":{"open":"two keys"}}"#,
            r#"{"version":1,"sound_collection":"nope"}"#,
            r#"{"version":1,"sound_volume":"loud"}"#,
            r#"{"version":1,"sound_volume":-0.1}"#,
            r#"{"version":1,"sound_volume":1.5}"#,
            r#"{"version":1,"engines":[42]}"#,
            r#"{"version":1,"show_coordinates":"inside"}"#,
            r#"{"version":1,"move_method":"teleport"}"#,
            r#"{"version":1,"piece_animation":"warp"}"#,
            r#"{"version":1,"material_display":"some"}"#,
            r#"{"version":1,"default_panel_tab":"nope"}"#,
            r#"{"version":1,"app_theme":"neon"}"#,
            r#"{"version":1,"accent_color":"purple"}"#,
            r#"{"version":1,"font_size":49}"#,
            r#"{"version":1,"font_size":201}"#,
            r#"{"version":1,"board_image":"unknown.png"}"#,
            r#"{"version":1,"board_split_ratio":0.01}"#,
            r#"{"version":1,"board_split_ratio":1.5}"#,
        ];
        for json in cases {
            let dir = tempfile::tempdir().unwrap();
            let path = raw_file(dir.path(), json);
            assert!(load_file(&path).is_err(), "should reject {json}");
        }
    }

    #[test]
    fn validates_theme_locale_and_ranges() {
        let mut preferences = Preferences::default();
        for theme in SUPPORTED_THEMES {
            preferences.theme = (*theme).to_string();
            preferences.validate().unwrap();
        }
        preferences.theme = "unknown".to_string();
        assert!(preferences.validate().is_err());

        preferences = Preferences::default();
        for piece_set in SUPPORTED_PIECE_SETS {
            preferences.piece_set = (*piece_set).to_string();
            preferences.validate().unwrap();
        }
        preferences.piece_set = "fancy".to_string();
        assert!(preferences.validate().is_err());
        preferences = Preferences::default();
        for notation in SUPPORTED_NOTATION {
            preferences.notation = (*notation).to_string();
            preferences.validate().unwrap();
        }
        preferences.notation = "algebraic".to_string();
        assert!(preferences.validate().is_err());
        preferences.notation = "lan".to_string();
        preferences.validate().unwrap();

        preferences = Preferences::default();
        for locale in [
            "en", "en-US", "en-GB", "de_AT", "FR-ca", "es-ES", "it-IT", "pt-PT", "pl-PL", "cs-CZ",
            "ru-RU", "uk-UA", "be-BY", "nb-NO", "tr-TR", "ko-KR", "zh-CN", "zh-TW",
        ] {
            preferences.locale = locale.to_string();
            preferences.validate().unwrap();
        }
        for locale in ["", "ja", "english", "en-", "en--US", "en-US-"] {
            preferences.locale = locale.to_string();
            assert!(preferences.validate().is_err(), "should reject {locale}");
        }

        preferences = Preferences::default();
        for lines in [MIN_LINES, MAX_LINES] {
            preferences.lines = lines;
            preferences.validate().unwrap();
        }
        preferences.lines = MAX_LINES + 1;
        assert!(preferences.validate().is_err());

        preferences = Preferences::default();
        for collection in ec_sound::collections() {
            preferences.sound_collection = collection.id.to_string();
            preferences.validate().unwrap();
        }
        preferences.sound_collection = "unknown".to_string();
        assert!(preferences.validate().is_err());
        preferences = Preferences::default();
        for volume in [0.0, 0.5, 1.0] {
            preferences.sound_volume = volume;
            preferences.validate().unwrap();
        }
        for volume in [-0.01, 1.01, f32::NAN, f32::INFINITY] {
            preferences.sound_volume = volume;
            assert!(preferences.validate().is_err(), "should reject {volume}");
        }
        preferences = Preferences::default();
        for depth in [MIN_DEPTH, MAX_DEPTH] {
            preferences.depth = depth;
            preferences.validate().unwrap();
        }
        preferences.depth = MAX_DEPTH + 1;
        assert!(preferences.validate().is_err());

        preferences = Preferences::default();
        for app_theme in SUPPORTED_APP_THEMES {
            preferences.app_theme = (*app_theme).to_string();
            preferences.validate().unwrap();
        }
        preferences.app_theme = "neon".into();
        assert!(preferences.validate().is_err());

        preferences = Preferences::default();
        for accent in SUPPORTED_ACCENT_COLORS {
            preferences.accent_color = (*accent).to_string();
            preferences.validate().unwrap();
        }
        preferences.accent_color = "purple".into();
        assert!(preferences.validate().is_err());

        preferences = Preferences::default();
        for size in [MIN_FONT_SIZE, 125, MAX_FONT_SIZE] {
            preferences.font_size = size;
            preferences.validate().unwrap();
        }
        for size in [MIN_FONT_SIZE - 1, MAX_FONT_SIZE + 1] {
            preferences.font_size = size;
            assert!(preferences.validate().is_err());
        }

        preferences = Preferences::default();
        for image in BOARD_IMAGES_2D {
            preferences.board_image = (*image).to_string();
            preferences.validate().unwrap();
        }
        preferences.board_image = "unknown.png".into();
        assert!(preferences.validate().is_err());

        preferences = Preferences::default();
        for (field, choices) in [
            ("coordinates", SUPPORTED_COORDINATES),
            ("move method", SUPPORTED_MOVE_METHODS),
            ("piece animation", SUPPORTED_PIECE_ANIMATIONS),
            ("material display", SUPPORTED_MATERIAL_DISPLAY),
            ("panel tab", SUPPORTED_PANEL_TABS),
        ] {
            assert!(!choices.is_empty(), "{field}");
        }
        preferences.show_coordinates = "edge".into();
        preferences.move_method = "drag".into();
        preferences.piece_animation = "slow".into();
        preferences.material_display = "none".into();
        preferences.default_panel_tab = "database".into();
        preferences.validate().unwrap();
        preferences.show_coordinates = "inside".into();
        assert!(preferences.validate().is_err());
    }

    #[test]
    fn validates_paths_and_shortcuts() {
        let mut preferences = Preferences::default();
        for path in ["", "   ", " /tmp/engine", "/tmp/engine ", "/tmp/e\0ngine"] {
            preferences.engines = vec![PathBuf::from(path)];
            assert!(preferences.validate().is_err(), "should reject {path:?}");
        }
        preferences.engines = vec![PathBuf::from("/a"); MAX_ENGINES + 1];
        assert!(preferences.validate().is_err());

        preferences = Preferences::default();
        preferences.shortcuts.insert("open".into(), "cmd-o".into());
        preferences.shortcuts.insert("save".into(), "CMD-O".into());
        assert!(preferences.validate().is_err());
        preferences.shortcuts.clear();
        preferences.shortcuts.insert("".into(), "x".into());
        assert!(preferences.validate().is_err());
    }

    #[test]
    fn rejects_oversized_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        let file = fs::File::create(&path).unwrap();
        file.set_len(MAX_FILE_BYTES as u64 + 1).unwrap();
        let error = load_file(&path).unwrap_err();
        assert!(error.contains("too large"), "{error}");
    }

    #[test]
    fn rejects_non_regular_preferences_path() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        fs::create_dir(&path).unwrap();
        assert!(load_file(&path).is_err());
        assert!(save_to_dir(dir.path(), &Preferences::default()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_preferences_path() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target.json");
        fs::write(&target, "keep").unwrap();
        let path = dir.path().join(FILE_NAME);
        symlink(&target, &path).unwrap();
        assert!(load_file(&path).unwrap_err().contains("symbolic link"));
        assert!(
            save_to_dir(dir.path(), &Preferences::default())
                .unwrap_err()
                .contains("symbolic link")
        );
        assert_eq!(fs::read_to_string(&target).unwrap(), "keep");
    }

    #[test]
    fn resolves_profile_override_and_rejects_bad_overrides() {
        let dir = tempfile::tempdir().unwrap();
        let override_dir = dir.path().join("isolated profile");
        let resolved = resolve_profile_dir(
            Some(override_dir.as_os_str().to_os_string()),
            None,
            None,
            None,
            None,
        )
        .unwrap();
        assert_eq!(resolved, override_dir);

        for bad in ["", "relative/profile", "."] {
            assert!(
                resolve_profile_dir(Some(OsString::from(bad)), None, None, None, None).is_err()
            );
        }

        let relative_with_parent = dir.path().join("a").join("..").join("b");
        assert!(
            resolve_profile_dir(
                Some(relative_with_parent.into_os_string()),
                None,
                None,
                None,
                None
            )
            .is_err()
        );

        #[cfg(unix)]
        assert!(resolve_profile_dir(Some(OsString::from("/")), None, None, None, None).is_err());
    }

    #[test]
    fn resolves_platform_default_directories() {
        let home = tempfile::tempdir().unwrap();
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        let xdg = tempfile::tempdir().unwrap();

        #[cfg(target_os = "windows")]
        {
            let appdata = tempfile::tempdir().unwrap();
            let resolved = resolve_profile_dir(
                None,
                None,
                None,
                Some(appdata.path().as_os_str().to_os_string()),
                None,
            );
            assert_eq!(resolved.unwrap(), appdata.path().join(APP_DIR));
        }

        #[cfg(target_os = "macos")]
        {
            let resolved = resolve_profile_dir(
                None,
                Some(home.path().as_os_str().to_os_string()),
                None,
                None,
                None,
            );
            assert_eq!(
                resolved.unwrap(),
                home.path()
                    .join("Library/Application Support")
                    .join(APP_DIR)
            );
        }

        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        {
            let resolved = resolve_profile_dir(
                None,
                Some(home.path().as_os_str().to_os_string()),
                Some(xdg.path().as_os_str().to_os_string()),
                None,
                None,
            );
            assert_eq!(resolved.unwrap(), xdg.path().join(APP_DIR));

            // Relative XDG_CONFIG_HOME is ignored per the XDG spec.
            let resolved = resolve_profile_dir(
                None,
                Some(home.path().as_os_str().to_os_string()),
                Some(OsString::from("relative/config")),
                None,
                None,
            );
            assert_eq!(resolved.unwrap(), home.path().join(".config").join(APP_DIR));

            assert!(
                resolve_profile_dir(
                    None,
                    None,
                    Some(OsString::from("relative/config")),
                    None,
                    None
                )
                .is_err()
            );
        }
    }

    #[test]
    fn serialization_is_deterministic() {
        let preferences = sample_preferences();
        let first = serialize_preferences(&preferences).unwrap();
        let second = serialize_preferences(&preferences).unwrap();
        assert_eq!(first, second);
        assert!(first.ends_with(b"\n"));
        let mut reader: &[u8] = &first;
        let mut text = String::new();
        reader.read_to_string(&mut text).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert!(parsed["shortcuts"]["open"] == "cmd-o");
    }
}
