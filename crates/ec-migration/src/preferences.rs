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

pub const SUPPORTED_THEMES: &[&str] =
    &["gray", "sage", "walnut", "blue", "light", "dark", "system"];
pub const SUPPORTED_LANGUAGES: &[&str] = &["en", "de", "fr"];
pub const SUPPORTED_PIECE_SETS: &[&str] = &["staunty", "cburnett"];
pub const SUPPORTED_NOTATION: &[&str] = &["symbols", "letters"];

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
    #[serde(default = "default_sound_collection")]
    pub sound_collection: String,
    #[serde(default = "default_sound_volume")]
    pub sound_volume: f32,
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
            sound_collection: DEFAULT_SOUND_COLLECTION.to_string(),
            sound_volume: DEFAULT_SOUND_VOLUME,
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
    pub lines: Option<u16>,
    pub depth: Option<u8>,
    pub shortcuts: Option<BTreeMap<String, String>>,
    pub sound_collection: Option<String>,
    pub sound_volume: Option<f32>,
}

impl GpuiPreferencesPatch {
    pub fn is_empty(&self) -> bool {
        self.theme.is_none()
            && self.locale.is_none()
            && self.piece_set.is_none()
            && self.notation.is_none()
            && self.move_highlight.is_none()
            && self.show_dests.is_none()
            && self.lines.is_none()
            && self.depth.is_none()
            && self.shortcuts.is_none()
            && self.sound_collection.is_none()
            && self.sound_volume.is_none()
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
    if value.is_empty() || value.len() > 35 {
        return Err("language tag must be non-empty and at most 35 bytes".into());
    }
    let mut parts = value.split(['-', '_']);
    let base = parts.next().unwrap_or_default();
    if base.is_empty() || base.len() > 8 || !base.bytes().all(|byte| byte.is_ascii_alphabetic()) {
        return Err(format!("invalid language tag `{value}`"));
    }
    for part in parts {
        if part.is_empty()
            || part.len() > 8
            || !part.bytes().all(|byte| byte.is_ascii_alphanumeric())
        {
            return Err(format!("invalid language tag `{value}`"));
        }
    }
    Ok(match base.to_ascii_lowercase().as_str() {
        "en" => Some("en"),
        "de" => Some("de"),
        "fr" => Some("fr"),
        _ => None,
    })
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
    pub path: PathBuf,
    pub name: String,
    pub enabled: bool,
    pub exists: bool,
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
