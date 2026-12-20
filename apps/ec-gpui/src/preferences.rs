//! Native preferences for the GPUI preview, stored separately from Tauri.
//!
//! Preferences live in `preferences.json` inside the per-OS
//! `ec-gpui-preview` configuration directory:
//!
//! - Windows: `%APPDATA%\ec-gpui-preview` (or `%LOCALAPPDATA%` as fallback)
//! - macOS: `~/Library/Application Support/ec-gpui-preview`
//! - other Unix: `$XDG_CONFIG_HOME/ec-gpui-preview`, falling back to
//!   `~/.config/ec-gpui-preview`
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

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};

const APP_DIR: &str = "ec-gpui-preview";
const FILE_NAME: &str = "preferences.json";
const PROFILE_ENV: &str = "EC_GPUI_PROFILE";
const SCHEMA_VERSION: u32 = 1;

const DEFAULT_THEME: &str = "gray";
const DEFAULT_LOCALE: &str = "en";
const DEFAULT_LINES: u16 = 1;
const DEFAULT_DEPTH: u8 = 10;
const DEFAULT_PIECE_SET: &str = "staunty";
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

const SUPPORTED_THEMES: &[&str] = &["gray", "sage", "walnut", "blue", "light", "dark", "system"];
const SUPPORTED_LANGUAGES: &[&str] = &["en", "de", "fr"];
const SUPPORTED_PIECE_SETS: &[&str] = &["staunty", "cburnett"];
const SUPPORTED_NOTATION: &[&str] = &["symbols", "letters"];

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

fn validate_path(path: &Path) -> Result<(), String> {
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

#[cfg(not(test))]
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
        return Ok(root.join(APP_DIR));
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
            .join(APP_DIR));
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
        Ok(root.join(APP_DIR))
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
        assert_eq!(preferences.piece_set, "staunty");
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
            r#"{"version":1,"notation":"lan"}"#,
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
        preferences.notation = "lan".to_string();
        assert!(preferences.validate().is_err());

        preferences = Preferences::default();
        for locale in ["en", "en-US", "de_AT", "FR-ca"] {
            preferences.locale = locale.to_string();
            preferences.validate().unwrap();
        }
        for locale in ["", "es", "english", "en-", "en-", "en--US", "en-US-"] {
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
