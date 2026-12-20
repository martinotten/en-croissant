//! Typed, UI-free target models for imported data.
//!
//! [`GpuiPreferences`] mirrors the persisted native preview preferences
//! (`apps/ec-gpui/src/preferences.rs`). The importer produces a
//! [`GpuiPreferencesPatch`] containing only fields that were present and valid
//! in the snapshot so applying an export never overwrites unrelated existing
//! settings with defaults.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use ec_domain::Tree;
use ec_practice::{PracticeAutoDifficulty, PracticeData};
use serde::{Deserialize, Serialize};

pub const DEFAULT_THEME: &str = "gray";
pub const DEFAULT_LOCALE: &str = "en";
pub const DEFAULT_LINES: u16 = 1;
pub const DEFAULT_DEPTH: u8 = 10;
pub const DEFAULT_PIECE_SET: &str = "staunty";
pub const DEFAULT_NOTATION: &str = "symbols";
pub const DEFAULT_SOUND_COLLECTION: &str = ec_sound::DEFAULT_COLLECTION;
pub const DEFAULT_SOUND_VOLUME: f32 = ec_sound::DEFAULT_VOLUME;
pub const DEFAULT_APP_THEME: &str = "dark";
pub const DEFAULT_ACCENT_COLOR: &str = "blue";
pub const DEFAULT_FONT_SIZE: u32 = 100;
pub const DEFAULT_BOARD_IMAGE: &str = "gray.svg";
pub const MIN_FONT_SIZE: u32 = 50;
pub const MAX_FONT_SIZE: u32 = 200;

pub const SUPPORTED_THEMES: &[&str] =
    &["gray", "sage", "walnut", "blue", "light", "dark", "system"];
pub const SUPPORTED_LANGUAGES: &[&str] = ec_i18n::SUPPORTED_LANGUAGE_BASES;
pub const SUPPORTED_PIECE_SETS: &[&str] = &[
    "anarcandy",
    "california",
    "cardinal",
    "cburnett",
    "chessnut",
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
    "letter",
    "libra",
    "maestro",
    "merida",
    "pirouetti",
    "pixel",
    "shapes",
    "spatial",
    "staunty",
    "tatiana",
];
pub const SUPPORTED_NOTATION: &[&str] = &["symbols", "letters", "lan"];
pub const SUPPORTED_COORDINATES: &[&str] = &["no", "edge", "all"];
pub const SUPPORTED_MOVE_METHODS: &[&str] = &["drag", "select", "both"];
pub const SUPPORTED_PIECE_ANIMATIONS: &[&str] = &["none", "fast", "normal", "slow"];
pub const SUPPORTED_MATERIAL_DISPLAY: &[&str] = &["diff", "all", "none"];
pub const SUPPORTED_PANEL_TABS: &[&str] = &["analysis", "database", "annotate", "info"];
pub const SUPPORTED_APP_THEMES: &[&str] = &["light", "dark", "auto"];
pub const SUPPORTED_ACCENT_COLORS: &[&str] = &[
    "dark", "gray", "red", "pink", "grape", "violet", "indigo", "blue", "cyan", "teal", "green",
    "lime", "yellow", "orange",
];
pub const BOARD_IMAGES_2D: &[&str] = &[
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
pub const BOARD_IMAGES_3D: &[&str] = &[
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

pub const MIN_LINES: u16 = 1;
pub const MAX_LINES: u16 = 32;
pub const MIN_DEPTH: u8 = 1;
pub const MAX_DEPTH: u8 = 64;

pub const MAX_PATH_BYTES: usize = 4096;
pub const MAX_ENGINES: usize = 64;
pub const MAX_RECENT: usize = 512;
pub const MAX_SHORTCUTS: usize = 128;
pub const MAX_ACTION_BYTES: usize = 64;
pub const MAX_BINDING_BYTES: usize = 64;

pub const DEFAULT_REPORT_GO_VALUE: u32 = 500;
pub const DEFAULT_REPORT_DEPTH: u32 = 20;
pub const DEFAULT_REPORT_TIME: u32 = 500;
pub const DEFAULT_REPORT_NODES: u32 = 1_000_000;
pub const MIN_REPORT_GO_VALUE: u32 = 1;
pub const MAX_REPORT_GO_VALUE: u32 = u32::MAX;
pub const MAX_REPORT_ENGINE_BYTES: usize = 512;
pub const MAX_DETACHED_ENGINE_BYTES: usize = 512;

/// Go mode selected in the "Generate report" dialog (React `goMode.t`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ReportGoMode {
    Depth,
    #[default]
    Time,
    Nodes,
}

impl ReportGoMode {
    pub fn default_value(self) -> u32 {
        match self {
            Self::Depth => DEFAULT_REPORT_DEPTH,
            Self::Time => DEFAULT_REPORT_TIME,
            Self::Nodes => DEFAULT_REPORT_NODES,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Depth => "depth",
            Self::Time => "time",
            Self::Nodes => "nodes",
        }
    }

    fn from_react_label(label: &str) -> Option<Self> {
        match label {
            "Depth" => Some(Self::Depth),
            "Time" => Some(Self::Time),
            "Nodes" => Some(Self::Nodes),
            _ => None,
        }
    }
}

/// Persisted "Generate report" dialog settings (React localStorage key
/// `report-settings`), serialized in camelCase for the native profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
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
            engine: String::new(),
        }
    }
}

impl ReportSettings {
    /// Mirrors the report-settings portion of `Preferences::validate` in
    /// `apps/ec-gpui/src/preferences.rs`.
    pub fn validate(&self) -> Result<(), String> {
        if self.go_value < MIN_REPORT_GO_VALUE {
            return Err("report go value must be at least 1".to_string());
        }
        if self.engine.len() > MAX_REPORT_ENGINE_BYTES
            || self
                .engine
                .chars()
                .any(|character| character == '\0' || character.is_control())
        {
            return Err("report engine id is invalid".to_string());
        }
        Ok(())
    }

    /// Parses the React `report-settings` localStorage JSON. The top-level
    /// value must be an object; missing or malformed fields fall back to the
    /// dialog defaults and `goMode.c` is clamped to a valid positive u32.
    pub fn from_react_json(raw: &str) -> Result<Self, String> {
        let value: serde_json::Value =
            serde_json::from_str(raw).map_err(|error| format!("invalid JSON: {error}"))?;
        Self::from_react_value(&value)
    }

    /// Lenient field-level parser for an already-parsed React value.
    pub fn from_react_value(value: &serde_json::Value) -> Result<Self, String> {
        let Some(object) = value.as_object() else {
            return Err("report-settings must be a JSON object".to_string());
        };
        let defaults = Self::default();
        let novelty = object
            .get("novelty")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(defaults.novelty);
        let reversed = object
            .get("reversed")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(defaults.reversed);
        let variations = object
            .get("variations")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(defaults.variations);
        let (go_mode, go_value) = parse_react_go_mode(object, &defaults);
        let engine = match object.get("engine") {
            Some(serde_json::Value::String(text)) if valid_report_engine(text) => text.clone(),
            _ => String::new(),
        };
        Ok(Self {
            novelty,
            reversed,
            variations,
            go_mode,
            go_value,
            engine,
        })
    }
}

fn valid_report_engine(engine: &str) -> bool {
    engine.len() <= MAX_REPORT_ENGINE_BYTES
        && !engine
            .chars()
            .any(|character| character == '\0' || character.is_control())
}

fn clamp_report_go_value(value: &serde_json::Value) -> Option<u32> {
    let serde_json::Value::Number(number) = value else {
        return None;
    };
    if let Some(integer) = number.as_u64() {
        let clamped = integer.clamp(MIN_REPORT_GO_VALUE as u64, MAX_REPORT_GO_VALUE as u64);
        return Some(clamped as u32);
    }
    if let Some(integer) = number.as_i64() {
        let clamped = integer.clamp(MIN_REPORT_GO_VALUE as i64, MAX_REPORT_GO_VALUE as i64);
        return Some(clamped as u32);
    }
    let float = number.as_f64()?;
    if !float.is_finite() {
        return None;
    }
    if float <= MIN_REPORT_GO_VALUE as f64 {
        return Some(MIN_REPORT_GO_VALUE);
    }
    if float >= MAX_REPORT_GO_VALUE as f64 {
        return Some(MAX_REPORT_GO_VALUE);
    }
    Some((float.trunc() as u32).max(MIN_REPORT_GO_VALUE))
}

fn parse_react_go_mode(
    object: &serde_json::Map<String, serde_json::Value>,
    defaults: &ReportSettings,
) -> (ReportGoMode, u32) {
    match object.get("goMode") {
        Some(serde_json::Value::Object(go)) => {
            let Some(go_mode) = go
                .get("t")
                .and_then(serde_json::Value::as_str)
                .and_then(ReportGoMode::from_react_label)
            else {
                return (defaults.go_mode, defaults.go_value);
            };
            let go_value = go
                .get("c")
                .and_then(clamp_report_go_value)
                .unwrap_or_else(|| go_mode.default_value());
            (go_mode, go_value)
        }
        // Also accept the native camelCase shape (goMode string + goValue).
        Some(serde_json::Value::String(label)) => {
            let Some(go_mode) = ReportGoMode::from_react_label(label).or_else(|| {
                match label.to_ascii_lowercase().as_str() {
                    "depth" => Some(ReportGoMode::Depth),
                    "time" => Some(ReportGoMode::Time),
                    "nodes" => Some(ReportGoMode::Nodes),
                    _ => None,
                }
            }) else {
                return (defaults.go_mode, defaults.go_value);
            };
            let go_value = object
                .get("goValue")
                .or_else(|| object.get("go_value"))
                .or_else(|| object.get("c"))
                .and_then(clamp_report_go_value)
                .unwrap_or_else(|| go_mode.default_value());
            (go_mode, go_value)
        }
        _ => (defaults.go_mode, defaults.go_value),
    }
}

/// React `GameInputColor` (`src/state/atoms/game.ts`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GameInputColor {
    #[default]
    White,
    Random,
    Black,
}

impl GameInputColor {
    pub const ALL: &'static [Self] = &[Self::White, Self::Random, Self::Black];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::White => "white",
            Self::Random => "random",
            Self::Black => "black",
        }
    }
}

/// React `TimeInput` units (`src/components/common/TimeInput.tsx`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PlayTimeUnit {
    Ms,
    S,
    M,
    H,
}

/// React `TimeControlField` (`src/domain/time/timeControl.ts`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlayTimeControl {
    pub milliseconds: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub increment: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub moves: Option<u32>,
}

impl PlayTimeControl {
    pub fn default_time_control() -> Self {
        Self {
            milliseconds: 180_000,
            increment: Some(2_000),
            moves: None,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.moves == Some(0) {
            return Err("time control moves must be at least 1".into());
        }
        Ok(())
    }
}

/// React `GoMode` persisted inside engine opponent settings.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t")]
pub enum PlayGoMode {
    Depth { c: u64 },
    Time { c: u64 },
    Nodes { c: u64 },
    Infinite,
    PlayersTime { c: serde_json::Value },
}

impl Default for PlayGoMode {
    fn default() -> Self {
        Self::Depth { c: 24 }
    }
}

impl PlayGoMode {
    pub fn validate(&self) -> Result<(), String> {
        match self {
            Self::Depth { c } | Self::Time { c } | Self::Nodes { c }
                if *c > u64::from(u32::MAX) =>
            {
                Err("engine go value is out of range".into())
            }
            Self::PlayersTime { c } if !c.is_object() => {
                Err("players time control must be an object".into())
            }
            _ => Ok(()),
        }
    }
}

/// React `LocalEngine` object stored in engine opponent settings.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PlayEngine {
    #[serde(rename = "type", default = "default_engine_kind")]
    pub kind: String,
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub version: String,
    pub path: String,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

fn default_engine_kind() -> String {
    "local".into()
}

impl PlayEngine {
    pub fn from_path(path: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            kind: default_engine_kind(),
            id: String::new(),
            name: name.into(),
            version: String::new(),
            path: path.into(),
            extra: BTreeMap::new(),
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.kind != "local" {
            return Err(format!("engine type `{}` is not local", self.kind));
        }
        validate_path(Path::new(&self.path))?;
        if self.name.trim().is_empty() {
            return Err("engine name must not be empty".into());
        }
        if self.version.chars().any(|ch| ch.is_control())
            || self.name.chars().any(|ch| ch.is_control())
        {
            return Err("engine name/version must not contain control characters".into());
        }
        Ok(())
    }
}

/// React `OpponentSettings` (`src/state/atoms/game.ts`), persisted for
/// `game-player1-settings` and `game-player2-settings`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum PlayOpponentSettings {
    #[serde(rename = "human")]
    Human {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        #[serde(
            rename = "timeControl",
            default,
            skip_serializing_if = "Option::is_none"
        )]
        time_control: Option<PlayTimeControl>,
        #[serde(rename = "timeUnit", default, skip_serializing_if = "Option::is_none")]
        time_unit: Option<PlayTimeUnit>,
        #[serde(
            rename = "incrementUnit",
            default,
            skip_serializing_if = "Option::is_none"
        )]
        increment_unit: Option<PlayTimeUnit>,
    },
    #[serde(rename = "engine")]
    Engine {
        #[serde(
            rename = "timeControl",
            default,
            skip_serializing_if = "Option::is_none"
        )]
        time_control: Option<PlayTimeControl>,
        #[serde(rename = "timeUnit", default, skip_serializing_if = "Option::is_none")]
        time_unit: Option<PlayTimeUnit>,
        #[serde(
            rename = "incrementUnit",
            default,
            skip_serializing_if = "Option::is_none"
        )]
        increment_unit: Option<PlayTimeUnit>,
        #[serde(default)]
        engine: Option<PlayEngine>,
        #[serde(default)]
        go: PlayGoMode,
        #[serde(
            rename = "engineSettings",
            default,
            skip_serializing_if = "Option::is_none"
        )]
        engine_settings: Option<Vec<serde_json::Value>>,
    },
}

impl Default for PlayOpponentSettings {
    fn default() -> Self {
        Self::default_human()
    }
}

impl PlayOpponentSettings {
    pub fn default_human() -> Self {
        Self::Human {
            name: Some("Player".into()),
            time_control: Some(PlayTimeControl::default_time_control()),
            time_unit: Some(PlayTimeUnit::M),
            increment_unit: Some(PlayTimeUnit::S),
        }
    }

    pub fn default_engine() -> Self {
        Self::Engine {
            time_control: None,
            time_unit: None,
            increment_unit: None,
            engine: None,
            go: PlayGoMode::default(),
            engine_settings: None,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        match self {
            Self::Human {
                name, time_control, ..
            } => {
                if let Some(name) = name {
                    if name.len() > 256 || name.chars().any(char::is_control) {
                        return Err("player name is invalid".into());
                    }
                }
                if let Some(time_control) = time_control {
                    time_control.validate()?;
                }
                Ok(())
            }
            Self::Engine {
                time_control,
                engine,
                go,
                engine_settings,
                ..
            } => {
                if let Some(time_control) = time_control {
                    time_control.validate()?;
                }
                if let Some(engine) = engine {
                    engine.validate()?;
                }
                go.validate()?;
                if let Some(settings) = engine_settings {
                    for option in settings {
                        let Some(object) = option.as_object() else {
                            return Err("engine settings entries must be objects".into());
                        };
                        if !object.get("name").is_some_and(|value| value.is_string()) {
                            return Err("engine settings entries need a string `name`".into());
                        }
                        match object.get("value") {
                            Some(serde_json::Value::String(_))
                            | Some(serde_json::Value::Number(_))
                            | Some(serde_json::Value::Bool(_))
                            | Some(serde_json::Value::Null)
                            | None => {}
                            Some(_) => {
                                return Err("engine setting value must be a scalar or null".into());
                            }
                        }
                    }
                }
                Ok(())
            }
        }
    }
}

fn default_game_opening_book_max_ply() -> u32 {
    40
}

/// Native GPUI preference model (the fields persisted in
/// `ec-gpui-preview/preferences.json`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GpuiPreferences {
    #[serde(default)]
    pub engines: Vec<PathBuf>,
    #[serde(default)]
    pub recent: Vec<PathBuf>,
    #[serde(default = "default_theme")]
    pub theme: String,
    #[serde(default = "default_locale")]
    pub locale: String,
    #[serde(default)]
    pub shortcuts: BTreeMap<String, String>,
    #[serde(default = "default_lines")]
    pub lines: u16,
    #[serde(default = "default_depth")]
    pub depth: u8,
    #[serde(default = "default_piece_set")]
    pub piece_set: String,
    #[serde(default = "default_notation")]
    pub notation: String,
    #[serde(default = "default_true")]
    pub move_highlight: bool,
    #[serde(default = "default_true")]
    pub show_dests: bool,
    #[serde(default = "default_true")]
    pub show_sidebar: bool,
    #[serde(default = "default_true")]
    pub show_tab_bar: bool,
    #[serde(default = "default_sound_collection")]
    pub sound_collection: String,
    #[serde(default = "default_sound_volume")]
    pub sound_volume: f32,
    #[serde(default)]
    pub report: ReportSettings,
    #[serde(default = "default_show_coordinates")]
    pub show_coordinates: String,
    #[serde(default = "default_true")]
    pub show_arrows: bool,
    #[serde(default)]
    pub show_variation_arrows: bool,
    #[serde(default)]
    pub show_consecutive_arrows: bool,
    #[serde(default = "default_true")]
    pub snap_arrows: bool,
    #[serde(default = "default_move_method")]
    pub move_method: String,
    #[serde(default = "default_piece_animation")]
    pub piece_animation: String,
    #[serde(default = "default_true")]
    pub auto_promote: bool,
    #[serde(default = "default_true")]
    pub auto_save: bool,
    #[serde(default = "default_true")]
    pub preview_board_on_hover: bool,
    #[serde(default = "default_true")]
    pub flip_board_after_move: bool,
    #[serde(default = "default_true")]
    pub board_scroll: bool,
    #[serde(default = "default_material_display")]
    pub material_display: String,
    #[serde(default = "default_default_panel_tab")]
    pub default_panel_tab: String,
    #[serde(default)]
    pub detached_engine: String,
    #[serde(default)]
    pub game_input_color: GameInputColor,
    #[serde(default)]
    pub game_player1_settings: PlayOpponentSettings,
    #[serde(default)]
    pub game_player2_settings: PlayOpponentSettings,
    #[serde(default = "default_true")]
    pub game_same_time_control: bool,
    #[serde(default)]
    pub game_opening_book_path: Option<String>,
    #[serde(default)]
    pub game_opening_book_enabled: bool,
    #[serde(default = "default_game_opening_book_max_ply")]
    pub game_opening_book_max_ply: u32,
    #[serde(default)]
    pub table_view: bool,
    #[serde(default)]
    pub erase_drawables_on_click: bool,
    #[serde(default)]
    pub spell_check: bool,
    #[serde(default)]
    pub move_input: bool,
    #[serde(default)]
    pub forced_en_passant: bool,
    #[serde(default = "default_app_theme")]
    pub app_theme: String,
    #[serde(default = "default_accent_color")]
    pub accent_color: String,
    #[serde(default = "default_font_size")]
    pub font_size: u32,
    #[serde(default = "default_board_image")]
    pub board_image: String,
    #[serde(default)]
    pub is_3d: bool,
    #[serde(default = "default_true")]
    pub telemetry_enabled: bool,
}

fn default_show_coordinates() -> String {
    "no".into()
}
fn default_move_method() -> String {
    "both".into()
}
fn default_piece_animation() -> String {
    "normal".into()
}
fn default_material_display() -> String {
    "diff".into()
}
fn default_default_panel_tab() -> String {
    "info".into()
}
fn default_app_theme() -> String {
    DEFAULT_APP_THEME.into()
}
fn default_accent_color() -> String {
    DEFAULT_ACCENT_COLOR.into()
}
fn default_font_size() -> u32 {
    DEFAULT_FONT_SIZE
}
fn default_board_image() -> String {
    DEFAULT_BOARD_IMAGE.into()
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

fn default_sound_collection() -> String {
    DEFAULT_SOUND_COLLECTION.to_string()
}

fn default_sound_volume() -> f32 {
    DEFAULT_SOUND_VOLUME
}

fn default_true() -> bool {
    true
}

impl Default for GpuiPreferences {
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
            move_highlight: true,
            show_dests: true,
            show_sidebar: true,
            show_tab_bar: true,
            sound_collection: DEFAULT_SOUND_COLLECTION.to_string(),
            sound_volume: DEFAULT_SOUND_VOLUME,
            report: ReportSettings::default(),
            show_coordinates: "no".into(),
            show_arrows: true,
            show_variation_arrows: false,
            show_consecutive_arrows: false,
            snap_arrows: true,
            move_method: "both".into(),
            piece_animation: "normal".into(),
            auto_promote: true,
            auto_save: true,
            preview_board_on_hover: true,
            flip_board_after_move: true,
            board_scroll: true,
            material_display: "diff".into(),
            default_panel_tab: "info".into(),
            detached_engine: String::new(),
            game_input_color: GameInputColor::White,
            game_player1_settings: PlayOpponentSettings::default_human(),
            game_player2_settings: PlayOpponentSettings::default_human(),
            game_same_time_control: true,
            game_opening_book_path: None,
            game_opening_book_enabled: false,
            game_opening_book_max_ply: default_game_opening_book_max_ply(),
            table_view: false,
            erase_drawables_on_click: false,
            spell_check: false,
            move_input: false,
            forced_en_passant: false,
            app_theme: DEFAULT_APP_THEME.into(),
            accent_color: DEFAULT_ACCENT_COLOR.into(),
            font_size: DEFAULT_FONT_SIZE,
            board_image: DEFAULT_BOARD_IMAGE.into(),
            is_3d: false,
            telemetry_enabled: true,
        }
    }
}

impl GpuiPreferences {
    /// Mirrors `Preferences::validate` in `apps/ec-gpui/src/preferences.rs`.
    pub fn validate(&self) -> Result<(), String> {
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
        if !BOARD_IMAGES_2D.contains(&self.board_image.as_str())
            && !BOARD_IMAGES_3D.contains(&self.board_image.as_str())
        {
            return Err(format!(
                "board image `{}` is not supported",
                self.board_image
            ));
        }
        if self.detached_engine.len() > MAX_DETACHED_ENGINE_BYTES
            || self
                .detached_engine
                .chars()
                .any(|character| character == '\0' || character.is_control())
        {
            return Err("detached engine id is invalid".to_string());
        }
        self.game_player1_settings.validate()?;
        self.game_player2_settings.validate()?;
        if let Some(path) = &self.game_opening_book_path {
            validate_path(Path::new(path))
                .map_err(|error| format!("opening book path is invalid: {error}"))?;
        }
        if self.game_opening_book_max_ply == 0 {
            return Err("opening book max ply must be at least 1".into());
        }
        self.report.validate()?;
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

/// Fields that a snapshot can update. `None` leaves the existing value alone.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct GpuiPreferencesPatch {
    pub theme: Option<String>,
    pub locale: Option<String>,
    pub piece_set: Option<String>,
    pub notation: Option<String>,
    pub move_highlight: Option<bool>,
    pub show_dests: Option<bool>,
    pub show_sidebar: Option<bool>,
    pub show_tab_bar: Option<bool>,
    pub lines: Option<u16>,
    pub depth: Option<u8>,
    pub shortcuts: Option<BTreeMap<String, String>>,
    pub sound_collection: Option<String>,
    pub sound_volume: Option<f32>,
    pub report: Option<ReportSettings>,
    pub show_coordinates: Option<String>,
    pub show_arrows: Option<bool>,
    pub show_variation_arrows: Option<bool>,
    pub show_consecutive_arrows: Option<bool>,
    pub snap_arrows: Option<bool>,
    pub move_method: Option<String>,
    pub piece_animation: Option<String>,
    pub auto_promote: Option<bool>,
    pub auto_save: Option<bool>,
    pub preview_board_on_hover: Option<bool>,
    pub flip_board_after_move: Option<bool>,
    pub board_scroll: Option<bool>,
    pub material_display: Option<String>,
    pub default_panel_tab: Option<String>,
    pub detached_engine: Option<String>,
    pub game_input_color: Option<GameInputColor>,
    pub game_player1_settings: Option<PlayOpponentSettings>,
    pub game_player2_settings: Option<PlayOpponentSettings>,
    pub game_same_time_control: Option<bool>,
    pub game_opening_book_path: Option<Option<String>>,
    pub game_opening_book_enabled: Option<bool>,
    pub game_opening_book_max_ply: Option<u32>,
    pub table_view: Option<bool>,
    pub erase_drawables_on_click: Option<bool>,
    pub spell_check: Option<bool>,
    pub move_input: Option<bool>,
    pub forced_en_passant: Option<bool>,
    pub app_theme: Option<String>,
    pub accent_color: Option<String>,
    pub font_size: Option<u32>,
    pub board_image: Option<String>,
    pub is_3d: Option<bool>,
    pub telemetry_enabled: Option<bool>,
}

impl GpuiPreferencesPatch {
    pub fn is_empty(&self) -> bool {
        self.theme.is_none()
            && self.locale.is_none()
            && self.piece_set.is_none()
            && self.notation.is_none()
            && self.move_highlight.is_none()
            && self.show_dests.is_none()
            && self.show_sidebar.is_none()
            && self.show_tab_bar.is_none()
            && self.lines.is_none()
            && self.depth.is_none()
            && self.shortcuts.is_none()
            && self.sound_collection.is_none()
            && self.sound_volume.is_none()
            && self.report.is_none()
            && self.show_coordinates.is_none()
            && self.show_arrows.is_none()
            && self.show_variation_arrows.is_none()
            && self.show_consecutive_arrows.is_none()
            && self.snap_arrows.is_none()
            && self.move_method.is_none()
            && self.piece_animation.is_none()
            && self.auto_promote.is_none()
            && self.auto_save.is_none()
            && self.preview_board_on_hover.is_none()
            && self.flip_board_after_move.is_none()
            && self.board_scroll.is_none()
            && self.material_display.is_none()
            && self.default_panel_tab.is_none()
            && self.detached_engine.is_none()
            && self.game_input_color.is_none()
            && self.game_player1_settings.is_none()
            && self.game_player2_settings.is_none()
            && self.game_same_time_control.is_none()
            && self.game_opening_book_path.is_none()
            && self.game_opening_book_enabled.is_none()
            && self.game_opening_book_max_ply.is_none()
            && self.table_view.is_none()
            && self.erase_drawables_on_click.is_none()
            && self.spell_check.is_none()
            && self.move_input.is_none()
            && self.forced_en_passant.is_none()
            && self.app_theme.is_none()
            && self.accent_color.is_none()
            && self.font_size.is_none()
            && self.board_image.is_none()
            && self.is_3d.is_none()
            && self.telemetry_enabled.is_none()
    }

    /// Applies present fields onto existing preferences. Shortcut overrides
    /// replace conflicting bindings for other actions so the resulting map
    /// always passes [`GpuiPreferences::validate`].
    pub fn apply_to(&self, preferences: &mut GpuiPreferences) {
        if let Some(theme) = &self.theme {
            preferences.theme = theme.clone();
        }
        if let Some(locale) = &self.locale {
            preferences.locale = locale.clone();
        }
        if let Some(piece_set) = &self.piece_set {
            preferences.piece_set = piece_set.clone();
        }
        if let Some(notation) = &self.notation {
            preferences.notation = notation.clone();
        }
        if let Some(move_highlight) = self.move_highlight {
            preferences.move_highlight = move_highlight;
        }
        if let Some(show_dests) = self.show_dests {
            preferences.show_dests = show_dests;
        }
        if let Some(show_sidebar) = self.show_sidebar {
            preferences.show_sidebar = show_sidebar;
        }
        if let Some(show_tab_bar) = self.show_tab_bar {
            preferences.show_tab_bar = show_tab_bar;
        }
        if let Some(lines) = self.lines {
            preferences.lines = lines;
        }
        if let Some(depth) = self.depth {
            preferences.depth = depth;
        }
        if let Some(sound_collection) = &self.sound_collection {
            preferences.sound_collection = sound_collection.clone();
        }
        if let Some(sound_volume) = self.sound_volume {
            preferences.sound_volume = sound_volume;
        }
        if let Some(report) = &self.report {
            preferences.report = report.clone();
        }
        if let Some(detached_engine) = &self.detached_engine {
            preferences.detached_engine = detached_engine.clone();
        }
        if let Some(color) = self.game_input_color {
            preferences.game_input_color = color;
        }
        if let Some(settings) = &self.game_player1_settings {
            preferences.game_player1_settings = settings.clone();
        }
        if let Some(settings) = &self.game_player2_settings {
            preferences.game_player2_settings = settings.clone();
        }
        if let Some(same_time) = self.game_same_time_control {
            preferences.game_same_time_control = same_time;
        }
        if let Some(path) = &self.game_opening_book_path {
            preferences.game_opening_book_path = path.clone();
        }
        if let Some(enabled) = self.game_opening_book_enabled {
            preferences.game_opening_book_enabled = enabled;
        }
        if let Some(max_ply) = self.game_opening_book_max_ply {
            preferences.game_opening_book_max_ply = max_ply;
        }
        if let Some(table_view) = self.table_view {
            preferences.table_view = table_view;
        }
        macro_rules! apply {
            ($($field:ident),* $(,)?) => {
                $(
                    if let Some(value) = &self.$field {
                        preferences.$field = value.clone();
                    }
                )*
            };
        }
        apply!(
            show_coordinates,
            show_arrows,
            show_variation_arrows,
            show_consecutive_arrows,
            snap_arrows,
            move_method,
            piece_animation,
            auto_promote,
            auto_save,
            preview_board_on_hover,
            flip_board_after_move,
            board_scroll,
            material_display,
            default_panel_tab,
            erase_drawables_on_click,
            spell_check,
            move_input,
            forced_en_passant,
            app_theme,
            accent_color,
            font_size,
            board_image,
            is_3d,
            telemetry_enabled,
        );
        if let Some(shortcuts) = &self.shortcuts {
            for (action, binding) in shortcuts {
                let lower = binding.to_ascii_lowercase();
                let conflicting: Vec<String> = preferences
                    .shortcuts
                    .iter()
                    .filter(|(existing, value)| {
                        *existing != action && value.eq_ignore_ascii_case(&lower)
                    })
                    .map(|(existing, _)| existing.clone())
                    .collect();
                for existing in conflicting {
                    preferences.shortcuts.remove(&existing);
                }
                preferences
                    .shortcuts
                    .insert(action.clone(), binding.clone());
            }
        }
    }
}

/// Merge helper for ordered, path-deduped lists (recent files, engines).
pub(crate) fn merge_paths_front(
    first: impl IntoIterator<Item = PathBuf>,
    existing: Vec<PathBuf>,
    limit: usize,
) -> Vec<PathBuf> {
    let mut result = Vec::new();
    let mut seen = BTreeSet::new();
    for path in first {
        if seen.insert(path.clone()) {
            result.push(path);
        }
    }
    for path in existing {
        if seen.insert(path.clone()) {
            result.push(path);
        }
    }
    result.truncate(limit);
    result
}

pub(crate) fn validate_choice(value: &str, choices: &[&str], label: &str) -> Result<(), String> {
    if choices.contains(&value) {
        Ok(())
    } else {
        Err(format!(
            "{label} `{value}` is not supported (expected one of: {})",
            choices.join(", ")
        ))
    }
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

pub(crate) fn validate_paths(
    paths: &[PathBuf],
    label: &str,
    max_entries: usize,
) -> Result<(), String> {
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

pub(crate) fn validate_locale(locale: &str) -> Result<(), String> {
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

/// Maps an exported interface language tag (for example `de-DE`, `en_US`,
/// `fr-FR`) to a GPUI-supported base locale (`en`, `de`, `fr`).
///
/// Returns `Ok(None)` for a syntactically valid tag whose language GPUI does
/// not support (the caller reports it as unsupported), and `Err` for a
/// malformed tag.
pub fn map_imported_locale(value: &str) -> Result<Option<&'static str>, String> {
    ec_i18n::map_locale(value)
}

/// Parses a dynamic practice deck key `deck-<file>-<game>` into its file and
/// game number (the inverse of `ec_practice::deck_storage_key`).
pub fn parse_deck_storage_key(key: &str) -> Option<(String, i64)> {
    let rest = key.strip_prefix(ec_practice::DECK_STORAGE_KEY_PREFIX)?;
    let (file, game) = rest.rsplit_once('-')?;
    let game: i64 = game.parse().ok()?;
    if game < 0 {
        return None;
    }
    if ec_practice::deck_storage_key(file, game) != key {
        return None;
    }
    Some((file.to_string(), game))
}

pub(crate) fn validate_action(action: &str) -> Result<(), String> {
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

pub(crate) fn validate_binding(binding: &str) -> Result<(), String> {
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

pub(crate) fn path_from_str(text: &str) -> Result<PathBuf, String> {
    let path = PathBuf::from(text);
    validate_path(&path)?;
    Ok(path)
}

/// Native puzzle page settings (`ec-gpui-preview/puzzles.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PuzzleSettings {
    #[serde(default)]
    pub databases: Vec<PathBuf>,
    #[serde(default)]
    pub selected: Option<PathBuf>,
    #[serde(default = "default_min_rating")]
    pub min_rating: u16,
    #[serde(default = "default_max_rating")]
    pub max_rating: u16,
    #[serde(default)]
    pub theme: Option<String>,
    #[serde(default)]
    pub hide_rating: bool,
    #[serde(default)]
    pub progressive: bool,
    #[serde(default)]
    pub jump_immediately: bool,
    #[serde(default = "default_true")]
    pub track_time: bool,
}

fn default_min_rating() -> u16 {
    1000
}

fn default_max_rating() -> u16 {
    1500
}

impl Default for PuzzleSettings {
    fn default() -> Self {
        Self {
            databases: Vec::new(),
            selected: None,
            min_rating: 1000,
            max_rating: 1500,
            theme: None,
            hide_rating: false,
            progressive: false,
            jump_immediately: false,
            track_time: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PuzzleSettingsPatch {
    pub databases: Option<Vec<PathBuf>>,
    /// `Some(None)` clears the selected database; `None` leaves it alone.
    pub selected: Option<Option<PathBuf>>,
    pub min_rating: Option<u16>,
    pub max_rating: Option<u16>,
    pub theme: Option<Option<String>>,
    pub hide_rating: Option<bool>,
    pub progressive: Option<bool>,
    pub jump_immediately: Option<bool>,
    pub track_time: Option<bool>,
}

impl PuzzleSettingsPatch {
    pub fn apply_to(&self, settings: &mut PuzzleSettings) -> Result<(), String> {
        if let Some(databases) = &self.databases {
            settings.databases = databases.clone();
        }
        if let Some(selected) = &self.selected {
            settings.selected = selected.clone();
        }
        if let Some(min_rating) = self.min_rating {
            settings.min_rating = min_rating;
        }
        if let Some(max_rating) = self.max_rating {
            settings.max_rating = max_rating;
        }
        if let Some(theme) = &self.theme {
            settings.theme = theme.clone();
        }
        if let Some(hide_rating) = self.hide_rating {
            settings.hide_rating = hide_rating;
        }
        if let Some(progressive) = self.progressive {
            settings.progressive = progressive;
        }
        if let Some(jump_immediately) = self.jump_immediately {
            settings.jump_immediately = jump_immediately;
        }
        if let Some(track_time) = self.track_time {
            settings.track_time = track_time;
        }
        if settings.min_rating > settings.max_rating {
            return Err(format!(
                "puzzle rating range is inverted: {}..{}",
                settings.min_rating, settings.max_rating
            ));
        }
        Ok(())
    }
}

/// Native databases profile state (`ec-gpui-preview/databases.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DatabasesProfile {
    #[serde(default)]
    pub opened: Vec<PathBuf>,
    #[serde(default)]
    pub reference: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DatabasesPatch {
    pub opened: Vec<PathBuf>,
    /// `Some(None)` clears the reference database; `None` leaves it alone.
    pub reference: Option<Option<PathBuf>>,
}

impl DatabasesPatch {
    pub fn apply_to(&self, databases: &mut DatabasesProfile) {
        for path in &self.opened {
            if !databases.opened.contains(path) {
                databases.opened.push(path.clone());
            }
        }
        if let Some(reference) = &self.reference {
            databases.reference = reference.clone();
        }
    }
}

/// Practice/repertoire fields exported by v1 plus practice paths carried in
/// tree sessions (parsed with `ec-practice` persistence types).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct PracticeImport {
    pub coverage_min_games: Option<i64>,
    pub auto_difficulty: Option<PracticeAutoDifficulty>,
    /// Exported `deck-<file>-<game>` practice decks keyed by `(file, game)`.
    pub decks: BTreeMap<(String, i64), PracticeData>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReferencePractice {
    #[serde(default = "default_coverage_min_games")]
    pub coverage_min_games: i64,
    #[serde(default)]
    pub auto_difficulty: PracticeAutoDifficulty,
    /// Canonical `deck-<file>-<game>` key to validated deck data.
    #[serde(default)]
    pub decks: BTreeMap<String, PracticeData>,
}

fn default_coverage_min_games() -> i64 {
    ec_practice::COVERAGE_MIN_GAMES_DEFAULT
}

impl Default for ReferencePractice {
    fn default() -> Self {
        Self {
            coverage_min_games: ec_practice::COVERAGE_MIN_GAMES_DEFAULT,
            auto_difficulty: PracticeAutoDifficulty::None,
            decks: BTreeMap::new(),
        }
    }
}

impl PracticeImport {
    pub fn apply_to(&self, practice: &mut ReferencePractice) {
        if let Some(coverage_min_games) = self.coverage_min_games {
            practice.coverage_min_games = coverage_min_games;
        }
        if let Some(auto_difficulty) = self.auto_difficulty {
            practice.auto_difficulty = auto_difficulty;
        }
        for ((file, game), data) in &self.decks {
            let key = ec_practice::deck_storage_key(file, *game);
            practice.decks.insert(key, data.clone());
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DirectoryKey {
    Document,
    Databases,
    Engines,
    Puzzles,
}

impl DirectoryKey {
    pub fn storage_key(self) -> &'static str {
        match self {
            DirectoryKey::Document => "document-dir",
            DirectoryKey::Databases => "databases-dir",
            DirectoryKey::Engines => "engines-dir",
            DirectoryKey::Puzzles => "puzzles-dir",
        }
    }
}

impl std::fmt::Display for DirectoryKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.storage_key())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomDirectory {
    pub key: DirectoryKey,
    pub path: PathBuf,
    pub exists: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RecentFileKind {
    Repertoire,
    Game,
    Tournament,
    Puzzle,
    Other,
}

impl RecentFileKind {
    pub fn as_str(self) -> &'static str {
        match self {
            RecentFileKind::Repertoire => "repertoire",
            RecentFileKind::Game => "game",
            RecentFileKind::Tournament => "tournament",
            RecentFileKind::Puzzle => "puzzle",
            RecentFileKind::Other => "other",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecentFile {
    pub name: String,
    pub path: PathBuf,
    pub kind: RecentFileKind,
    pub last_opened: i64,
    pub exists: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineEntry {
    /// Original React engine id, preserved so a migrated `detached-engine`
    /// preference can still resolve to the imported engine.
    pub id: String,
    /// Local executable path (empty for remote/cloud engines).
    pub path: PathBuf,
    pub name: String,
    pub enabled: bool,
    pub exists: bool,
    /// React engine type: `local`, `chessdb`, or `lichess`.
    pub kind: String,
    /// Remote endpoint URL (empty for local engines).
    pub url: String,
    pub image: Option<String>,
    pub loaded: Option<bool>,
    pub go: Option<serde_json::Value>,
    pub settings: Option<serde_json::Value>,
}

impl EngineEntry {
    pub fn is_remote(&self) -> bool {
        matches!(self.kind.as_str(), "chessdb" | "lichess")
    }

    pub fn is_local(&self) -> bool {
        !self.is_remote()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TabKind {
    New,
    Play,
    Analysis,
    Puzzles,
}

impl TabKind {
    pub fn as_str(self) -> &'static str {
        match self {
            TabKind::New => "new",
            TabKind::Play => "play",
            TabKind::Analysis => "analysis",
            TabKind::Puzzles => "puzzles",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ImportedFileType {
    Repertoire,
    Game,
    Tournament,
    Puzzle,
    Other,
}

impl ImportedFileType {
    pub fn as_str(self) -> &'static str {
        match self {
            ImportedFileType::Repertoire => "repertoire",
            ImportedFileType::Game => "game",
            ImportedFileType::Tournament => "tournament",
            ImportedFileType::Puzzle => "puzzle",
            ImportedFileType::Other => "other",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedFileMetadata {
    pub name: String,
    pub path: PathBuf,
    pub num_games: i64,
    pub file_type: ImportedFileType,
    pub tags: Vec<String>,
    pub last_modified: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportedGameOrigin {
    None,
    File {
        temp: bool,
        file: ImportedFileMetadata,
        game_number: i64,
    },
    Database {
        database: PathBuf,
        game_id: i64,
    },
}

impl ImportedGameOrigin {
    pub fn prefix(&self) -> &'static str {
        match self {
            ImportedGameOrigin::None => "none",
            ImportedGameOrigin::File { temp: false, .. } => "file",
            ImportedGameOrigin::File { temp: true, .. } => "temp_file",
            ImportedGameOrigin::Database { .. } => "database",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedTree {
    pub tree: Tree,
    pub dirty: bool,
    pub position: Vec<usize>,
    pub practice_path: Option<Vec<usize>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedTab {
    pub id: String,
    pub name: String,
    pub kind: TabKind,
    pub origin: ImportedGameOrigin,
    pub tree: Option<ImportedTree>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TabPlan {
    pub tabs: Vec<ImportedTab>,
    pub active: Option<String>,
}
