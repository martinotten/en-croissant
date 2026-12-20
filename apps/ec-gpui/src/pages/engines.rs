//! Engines page: engine library, local binary add dialog with UCI autodetect,
//! option widgets, MultiPV, JSON view and persisted profiles.
//!
//! Adding an engine runs the selected executable once to read its `uci`
//! handshake (`id name`, `id author`, `option ...` lines). Saved engines are
//! never started automatically when the app or this page opens.

use crate::Workspace;
use crate::catalog::{self, CatalogPhase, InstallJob};
use crate::i18n::text as t;
use crate::text_input::TextField;
use crate::theme;
use crate::ui::{
    activate_with_key, button, card, danger_button, icon, icon_button, primary_button, segment,
    segment_group, switch,
};
use ec_accounts::{
    CancelToken as CatalogCancelToken, EngineCatalogEntry, engine_binary_exists,
    engine_binary_path, is_bmi2_compatible, platform_os,
};
use gpui::{
    AnyElement, Context, Div, Entity, FocusHandle, IntoElement, Role, Stateful, Window, div,
    prelude::*, px,
};
use serde::ser::SerializeStruct;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use vampirc_uci::{UciMessage, parse_one};

const ENGINES_FILE: &str = "engines.json";
const SCHEMA_VERSION: u32 = 1;
const REQUIRED_SETTINGS: &[&str] = &["MultiPV", "Threads", "Hash"];
const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// UCI option description as reported by the engine handshake.
///
/// Serialized with the same `{ type, value }` shape as the Tauri bindings.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", content = "value", rename_all = "camelCase")]
pub(crate) enum UciOptionConfig {
    Check {
        name: String,
        #[serde(default)]
        default: Option<bool>,
    },
    Spin {
        name: String,
        #[serde(default)]
        default: Option<i64>,
        #[serde(default)]
        min: Option<i64>,
        #[serde(default)]
        max: Option<i64>,
    },
    Combo {
        name: String,
        #[serde(default)]
        default: Option<String>,
        #[serde(default)]
        var: Vec<String>,
    },
    Button {
        name: String,
    },
    String {
        name: String,
        #[serde(default)]
        default: Option<String>,
    },
}

impl UciOptionConfig {
    pub(crate) fn name(&self) -> &str {
        match self {
            Self::Check { name, .. }
            | Self::Spin { name, .. }
            | Self::Combo { name, .. }
            | Self::Button { name }
            | Self::String { name, .. } => name,
        }
    }

    pub(crate) fn is_button(&self) -> bool {
        matches!(self, Self::Button { .. })
    }

    pub(crate) fn default_value(&self) -> serde_json::Value {
        match self {
            Self::Check { default, .. } => serde_json::Value::Bool(default.unwrap_or(false)),
            Self::Spin { default, .. } => serde_json::Value::Number(default.unwrap_or(0).into()),
            Self::Combo { default, .. } => {
                serde_json::Value::String(default.clone().unwrap_or_default())
            }
            Self::String { default, .. } => {
                serde_json::Value::String(default.clone().unwrap_or_default())
            }
            Self::Button { .. } => serde_json::Value::Null,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub(crate) struct EngineConfig {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub author: String,
    #[serde(default)]
    pub options: Vec<UciOptionConfig>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "t", content = "c")]
pub(crate) enum GoMode {
    Depth(u32),
    Time(u32),
    Nodes(u32),
    Infinite,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub(crate) struct EngineSetting {
    pub name: String,
    #[serde(default)]
    pub value: serde_json::Value,
}

fn default_engine_type() -> String {
    "local".into()
}

fn default_true() -> bool {
    true
}

fn null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

fn deserialize_loaded<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<bool>::deserialize(deserializer)?.unwrap_or(true))
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub(crate) struct EngineProfile {
    #[serde(rename = "type", default = "default_engine_type")]
    pub kind: String,
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub path: PathBuf,
    #[serde(default)]
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elo: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub go: Option<GoMode>,
    #[serde(default, deserialize_with = "null_default")]
    pub settings: Vec<EngineSetting>,
    #[serde(default = "default_true", deserialize_with = "deserialize_loaded")]
    pub loaded: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<EngineConfig>,
}

impl Serialize for EngineProfile {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let remote = self.is_remote();
        let mut state =
            serializer.serialize_struct("EngineProfile", if remote { 8 } else { 11 })?;
        state.serialize_field("type", &self.kind)?;
        state.serialize_field("id", &self.id)?;
        state.serialize_field("name", &self.name)?;
        if remote {
            state.serialize_field("url", &self.url)?;
            if self.image.is_some() {
                state.serialize_field("image", &self.image)?;
            }
            if self.go.is_some() {
                state.serialize_field("go", &self.go)?;
            }
            state.serialize_field("settings", &self.settings)?;
            state.serialize_field("loaded", &self.loaded)?;
        } else {
            state.serialize_field("version", &self.version)?;
            state.serialize_field("path", &self.path)?;
            if self.image.is_some() {
                state.serialize_field("image", &self.image)?;
            }
            if self.elo.is_some() {
                state.serialize_field("elo", &self.elo)?;
            }
            if self.go.is_some() {
                state.serialize_field("go", &self.go)?;
            }
            state.serialize_field("settings", &self.settings)?;
            state.serialize_field("loaded", &self.loaded)?;
            if self.config.is_some() {
                state.serialize_field("config", &self.config)?;
            }
        }
        state.end()
    }
}

impl EngineProfile {
    /// Saved UCI options as `setoption` name/value pairs. Button options and
    /// unset values have nothing to send.
    pub(crate) fn uci_options(&self) -> Vec<(String, String)> {
        self.settings
            .iter()
            .filter_map(|setting| {
                let value = match &setting.value {
                    serde_json::Value::String(text) => text.clone(),
                    serde_json::Value::Bool(flag) => flag.to_string(),
                    serde_json::Value::Number(number) => number.to_string(),
                    _ => return None,
                };
                Some((setting.name.clone(), value))
            })
            .collect()
    }
}

impl Default for EngineProfile {
    fn default() -> Self {
        Self {
            kind: default_engine_type(),
            id: String::new(),
            name: String::new(),
            version: String::new(),
            path: PathBuf::new(),
            url: String::new(),
            image: None,
            elo: None,
            go: None,
            settings: Vec::new(),
            loaded: true,
            config: None,
        }
    }
}

impl EngineProfile {
    /// Whether this profile is a remote cloud engine (`chessdb` or `lichess`).
    pub(crate) fn is_remote(&self) -> bool {
        matches!(self.kind.as_str(), "chessdb" | "lichess")
    }

    pub(crate) fn is_local(&self) -> bool {
        !self.is_remote()
    }

    pub(crate) fn file_name(&self) -> String {
        if self.is_remote() {
            if self.url.is_empty() {
                self.kind.clone()
            } else {
                self.url.clone()
            }
        } else {
            self.path
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_else(|| self.path.display().to_string())
        }
    }

    pub(crate) fn missing(&self) -> bool {
        !self.is_remote() && !self.path.is_file()
    }

    pub(crate) fn setting_value(&self, name: &str) -> Option<&serde_json::Value> {
        self.settings
            .iter()
            .find(|setting| setting.name == name)
            .map(|setting| &setting.value)
    }

    pub(crate) fn multi_pv(&self) -> u16 {
        self.setting_value("MultiPV")
            .and_then(|value| {
                value
                    .as_u64()
                    .or_else(|| value.as_str().and_then(|text| text.trim().parse().ok()))
            })
            .unwrap_or(1)
            .clamp(1, 5) as u16
    }

    pub(crate) fn setting_i64(&self, name: &str, default: i64) -> i64 {
        self.setting_value(name)
            .and_then(|value| {
                value
                    .as_i64()
                    .or_else(|| value.as_f64().map(|v| v as i64))
                    .or_else(|| value.as_str().and_then(|s| s.trim().parse().ok()))
            })
            .unwrap_or(default)
    }

    #[cfg(test)]
    pub(crate) fn setting_bool(&self, name: &str, default: bool) -> bool {
        self.setting_value(name)
            .and_then(|value| {
                value
                    .as_bool()
                    .or_else(|| value.as_str().map(|s| s == "true" || s == "1"))
            })
            .unwrap_or(default)
    }

    #[cfg(test)]
    pub(crate) fn setting_string(&self, name: &str, default: &str) -> String {
        self.setting_value(name)
            .and_then(|value| {
                value
                    .as_str()
                    .map(str::to_owned)
                    .or_else(|| (!value.is_null()).then(|| value.to_string()))
            })
            .unwrap_or_else(|| default.to_string())
    }

    /// Sets a setting, keeping required settings and dropping optional ones
    /// that were reset to their default, matching the React behavior.
    pub(crate) fn apply_setting(
        &mut self,
        name: &str,
        value: serde_json::Value,
        default: &serde_json::Value,
    ) {
        if let Some(existing) = self
            .settings
            .iter_mut()
            .find(|setting| setting.name == name)
        {
            existing.value = value.clone();
        } else {
            self.settings.push(EngineSetting {
                name: name.to_string(),
                value: value.clone(),
            });
        }
        if value == *default && !REQUIRED_SETTINGS.contains(&name) {
            self.settings.retain(|setting| setting.name != name);
        }
    }

    pub(crate) fn reset_settings(&mut self) {
        let mut settings = Vec::new();
        if let Some(config) = &self.config {
            for option in &config.options {
                if REQUIRED_SETTINGS.contains(&option.name()) && !option.is_button() {
                    settings.push(EngineSetting {
                        name: option.name().to_string(),
                        value: option.default_value(),
                    });
                }
            }
        }
        self.settings = settings;
    }

    pub(crate) fn merge_missing_required(&mut self) {
        let Some(config) = &self.config else {
            return;
        };
        let missing: Vec<(String, serde_json::Value)> = REQUIRED_SETTINGS
            .iter()
            .filter(|name| !self.settings.iter().any(|setting| setting.name == **name))
            .filter_map(|name| {
                config
                    .options
                    .iter()
                    .find(|option| option.name() == *name && !option.is_button())
                    .map(|option| (option.name().to_string(), option.default_value()))
            })
            .collect();
        for (name, value) in missing {
            self.settings.push(EngineSetting { name, value });
        }
    }

    pub(crate) fn option_value(&self, option: &UciOptionConfig) -> serde_json::Value {
        match option {
            UciOptionConfig::Button { .. } => serde_json::Value::Null,
            _ => {
                let default = option.default_value();
                let value = self
                    .setting_value(option.name())
                    .cloned()
                    .unwrap_or(default);
                match option {
                    UciOptionConfig::Check { .. } => match value {
                        serde_json::Value::Bool(_) => value,
                        serde_json::Value::String(text) => {
                            serde_json::Value::Bool(text == "true" || text == "1")
                        }
                        _ => serde_json::Value::Bool(false),
                    },
                    UciOptionConfig::Spin { .. } => {
                        let default = option.default_value();
                        let number = value
                            .as_i64()
                            .or_else(|| value.as_f64().map(|v| v as i64))
                            .or_else(|| value.as_str().and_then(|s| s.trim().parse().ok()))
                            .unwrap_or_else(|| default.as_i64().unwrap_or(0));
                        serde_json::Value::Number(number.into())
                    }
                    UciOptionConfig::Combo { .. } | UciOptionConfig::String { .. } => {
                        let text = match value {
                            serde_json::Value::String(text) => text,
                            serde_json::Value::Null => String::new(),
                            other => other.to_string(),
                        };
                        serde_json::Value::String(text)
                    }
                    UciOptionConfig::Button { .. } => serde_json::Value::Null,
                }
            }
        }
    }

    pub(crate) fn json_pretty(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "{}".to_string())
    }
}

#[derive(Serialize)]
struct StoredEngines<'a> {
    version: u32,
    engines: &'a [EngineProfile],
}

#[derive(Deserialize)]
struct LoadedEngines {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    engines: Vec<EngineProfile>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum EngineAddTab {
    Download,
    Cloud,
    Local,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OptionFieldKind {
    Text,
    Number,
}

/// UI state for the Engines page and dialogs.
pub(crate) struct EnginesState {
    pub(crate) profile_dir: Option<PathBuf>,
    pub(crate) runtime: tokio::runtime::Runtime,
    pub(crate) search: Entity<TextField>,
    pub(crate) selected: Option<String>,
    pub(crate) name: Entity<TextField>,
    pub(crate) version: Entity<TextField>,
    pub(crate) elo: Entity<TextField>,
    option_fields: BTreeMap<String, (Entity<TextField>, OptionFieldKind)>,
    syncing: bool,
    // Add dialog.
    pub(crate) add_open: bool,
    pub(crate) add_tab: EngineAddTab,
    pub(crate) add_path: Option<PathBuf>,
    pub(crate) add_config: Option<EngineConfig>,
    pub(crate) add_loading: bool,
    pub(crate) add_error: String,
    add_name: Entity<TextField>,
    add_elo: Entity<TextField>,
    add_generation: u64,
    catalog_entries: Vec<EngineCatalogEntry>,
    catalog_loading: bool,
    catalog_error: String,
    catalog_generation: u64,
    catalog_cancel: Option<CatalogCancelToken>,
    downloads: BTreeMap<usize, InstallJob>,
    download_errors: BTreeMap<usize, String>,
    job_counter: u64,
    // Confirm delete dialog.
    pub(crate) delete_confirm: Option<String>,
    // JSON view dialog.
    pub(crate) json_open: bool,
    // Detect options on the selected profile.
    pub(crate) detecting: bool,
    pub(crate) error: Option<String>,
    pub(crate) message: String,
    counter: u64,
}

fn field(
    cx: &mut Context<Workspace>,
    debug: &'static str,
    aria: &'static str,
    placeholder: &'static str,
) -> Entity<TextField> {
    cx.new(|cx| {
        TextField::new(cx, t(placeholder))
            .with_identity(debug, t(aria))
            .without_icon()
    })
}

impl EnginesState {
    pub(crate) fn new(cx: &mut Context<Workspace>) -> Self {
        let dialog_field = |cx: &mut Context<Workspace>,
                            debug: &'static str,
                            aria: &'static str,
                            placeholder: &'static str| {
            let weak = cx.weak_entity();
            cx.new(move |cx| {
                TextField::new(cx, t(placeholder))
                    .with_identity(debug, t(aria))
                    .without_icon()
                    .with_on_escape(move |window, cx| {
                        let _ = weak.update(cx, |view, cx| {
                            if view.engines_page.add_open {
                                view.engine_close_add_dialog(window, cx);
                            }
                        });
                    })
            })
        };
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("ec-engines")
            .enable_all()
            .build()
            .expect("failed to create engines runtime");
        Self {
            profile_dir: None,
            runtime,
            search: cx.new(|cx| {
                TextField::new(cx, t("Search")).with_identity("engines-search", t("Search engines"))
            }),
            selected: None,
            name: field(cx, "engine-name", "Engine name", "Name"),
            version: field(cx, "engine-version", "Engine version", "?"),
            elo: field(cx, "engine-elo", "Engine ELO", "Unknown"),
            option_fields: BTreeMap::new(),
            syncing: false,
            add_open: false,
            add_tab: EngineAddTab::Download,
            add_path: None,
            add_config: None,
            add_loading: false,
            add_error: String::new(),
            add_name: dialog_field(cx, "engine-add-name", "Engine name", "Autodetect"),
            add_elo: dialog_field(cx, "engine-add-elo", "Engine ELO", "Engine's Elo"),
            add_generation: 0,
            catalog_entries: Vec::new(),
            catalog_loading: false,
            catalog_error: String::new(),
            catalog_generation: 0,
            catalog_cancel: None,
            downloads: BTreeMap::new(),
            download_errors: BTreeMap::new(),
            job_counter: 0,
            delete_confirm: None,
            json_open: false,
            detecting: false,
            error: None,
            message: String::new(),
            counter: 0,
        }
    }

    fn next_id(&mut self) -> String {
        self.counter += 1;
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        format!("engine-{nanos}-{}", self.counter)
    }
}

/// Runs the UCI handshake and returns the detected name, author and options.
pub(crate) async fn fetch_uci_config(path: PathBuf) -> Result<EngineConfig, String> {
    fetch_uci_config_timeout(path, DEFAULT_HANDSHAKE_TIMEOUT).await
}

pub(crate) async fn fetch_uci_config_timeout(
    path: PathBuf,
    timeout: Duration,
) -> Result<EngineConfig, String> {
    if !path.is_file() {
        return Err(format!("engine not found: {}", path.display()));
    }
    let mut command = tokio::process::Command::new(&path);
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        command.current_dir(parent);
    }
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    #[cfg(unix)]
    command.process_group(0);
    #[cfg(target_os = "windows")]
    command.creation_flags(0x08000000);
    let mut child = command
        .spawn()
        .map_err(|error| format!("failed to start engine {}: {error}", path.display()))?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| "engine stdin was not piped".to_string())?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "engine stdout was not piped".to_string())?;
    let mut reader = BufReader::new(stdout).lines();

    let setup = async {
        write_engine_line(&mut stdin, "uci").await?;
        let mut config = EngineConfig::default();
        loop {
            let line = reader
                .next_line()
                .await
                .map_err(|error| format!("failed to read engine output: {error}"))?
                .ok_or_else(|| "engine disconnected before uciok".to_string())?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            match parse_one(trimmed) {
                UciMessage::Id { name, author } => {
                    if let Some(name) = name {
                        config.name = name;
                    }
                    if let Some(author) = author {
                        config.author = author;
                    }
                }
                UciMessage::Option(option) => config.options.push(convert_uci_option(option)),
                UciMessage::UciOk => break,
                _ => {}
            }
        }
        Ok::<EngineConfig, String>(config)
    };

    let result = match tokio::time::timeout(timeout, setup).await {
        Ok(result) => result,
        Err(_) => Err(format!(
            "UCI handshake timed out after {}s",
            timeout.as_secs()
        )),
    };
    let _ = write_engine_line(&mut stdin, "quit").await;
    drop(stdin);
    match result {
        Ok(config) => {
            let _ = tokio::time::timeout(Duration::from_millis(300), child.wait()).await;
            if child.try_wait().ok().flatten().is_none() {
                let _ = child.start_kill();
                let _ = child.wait().await;
            }
            Ok(config)
        }
        Err(error) => {
            let _ = child.start_kill();
            let _ = child.wait().await;
            Err(error)
        }
    }
}

async fn write_engine_line(
    stdin: &mut tokio::process::ChildStdin,
    line: &str,
) -> Result<(), String> {
    let mut bytes = Vec::with_capacity(line.len() + 1);
    bytes.extend_from_slice(line.as_bytes());
    bytes.push(b'\n');
    stdin
        .write_all(&bytes)
        .await
        .map_err(|error| format!("failed to write to engine: {error}"))?;
    stdin
        .flush()
        .await
        .map_err(|error| format!("failed to flush engine input: {error}"))
}

fn convert_uci_option(option: vampirc_uci::UciOptionConfig) -> UciOptionConfig {
    use vampirc_uci::UciOptionConfig as V;
    match option {
        V::Check { name, default } => UciOptionConfig::Check { name, default },
        V::Spin {
            name,
            default,
            min,
            max,
        } => UciOptionConfig::Spin {
            name,
            default,
            min,
            max,
        },
        V::Combo { name, default, var } => UciOptionConfig::Combo { name, default, var },
        V::Button { name } => UciOptionConfig::Button { name },
        V::String { name, default } => UciOptionConfig::String { name, default },
    }
}

/// Runs a one-shot UCI button command (`setoption name <name>`).
pub(crate) async fn run_uci_button(path: PathBuf, name: String) -> Result<(), String> {
    if !path.is_file() {
        return Err(format!("engine not found: {}", path.display()));
    }
    let mut command = tokio::process::Command::new(&path);
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        command.current_dir(parent);
    }
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    #[cfg(unix)]
    command.process_group(0);
    #[cfg(target_os = "windows")]
    command.creation_flags(0x08000000);
    let mut child = command
        .spawn()
        .map_err(|error| format!("failed to start engine {}: {error}", path.display()))?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| "engine stdin was not piped".to_string())?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "engine stdout was not piped".to_string())?;
    let mut reader = BufReader::new(stdout).lines();
    let run = async {
        write_engine_line(&mut stdin, "uci").await?;
        loop {
            let line = reader
                .next_line()
                .await
                .map_err(|error| format!("failed to read engine output: {error}"))?
                .ok_or_else(|| "engine disconnected before uciok".to_string())?;
            if line.trim().starts_with("uciok") {
                break;
            }
        }
        write_engine_line(&mut stdin, &format!("setoption name {name}")).await?;
        write_engine_line(&mut stdin, "isready").await?;
        loop {
            let line = reader
                .next_line()
                .await
                .map_err(|error| format!("failed to read engine output: {error}"))?
                .ok_or_else(|| "engine disconnected before readyok".to_string())?;
            if line.trim().starts_with("readyok") {
                break;
            }
        }
        Ok::<(), String>(())
    };
    let result = match tokio::time::timeout(DEFAULT_HANDSHAKE_TIMEOUT, run).await {
        Ok(result) => result,
        Err(_) => Err("engine timed out".to_string()),
    };
    let _ = write_engine_line(&mut stdin, "quit").await;
    drop(stdin);
    if result.is_ok() {
        let _ = tokio::time::timeout(Duration::from_millis(300), child.wait()).await;
    }
    if child.try_wait().ok().flatten().is_none() {
        let _ = child.start_kill();
        let _ = child.wait().await;
    }
    result
}

fn spawn_runtime_call<T, Fut>(
    cx: &mut Context<Workspace>,
    runtime: &tokio::runtime::Runtime,
    future: Fut,
    handler: impl FnOnce(&mut Workspace, T, &mut Context<Workspace>) + 'static,
) where
    T: Send + 'static,
    Fut: std::future::Future<Output = T> + Send + 'static,
{
    let slot = Arc::new(Mutex::new(None::<T>));
    let task_slot = Arc::clone(&slot);
    runtime.spawn(async move {
        let value = future.await;
        if let Ok(mut slot) = task_slot.lock() {
            *slot = Some(value);
        }
    });
    let executor = cx.background_executor().clone();
    cx.spawn(async move |this, cx| {
        loop {
            let value = slot.lock().ok().and_then(|mut slot| slot.take());
            if let Some(value) = value {
                this.update(cx, |view, cx| {
                    handler(view, value, cx);
                    cx.notify();
                })
                .ok();
                return;
            }
            executor.timer(Duration::from_millis(10)).await;
            if this.update(cx, |_, _| ()).is_err() {
                return;
            }
        }
    })
    .detach();
}

impl Workspace {
    #[allow(dead_code)]
    pub(crate) fn engine_name_for_path(&self, path: &Path) -> Option<String> {
        self.engines
            .iter()
            .find(|engine| engine.path == path)
            .map(|engine| engine.name.clone())
            .or_else(|| {
                path.file_name()
                    .map(|name| name.to_string_lossy().into_owned())
            })
    }

    pub(crate) fn load_engine_state_from_dir(&mut self, dir: PathBuf, cx: &mut Context<Self>) {
        self.engines_page.profile_dir = Some(dir.clone());
        let path = dir.join(ENGINES_FILE);
        let mut loaded = false;
        if let Ok(bytes) = std::fs::read(&path) {
            match serde_json::from_slice::<LoadedEngines>(&bytes) {
                Ok(stored) if stored.version == SCHEMA_VERSION || stored.version == 0 => {
                    self.engines = stored.engines;
                    loaded = true;
                }
                Ok(stored) => {
                    self.engines_page.error = Some(format!(
                        "Unsupported engines file version {}",
                        stored.version
                    ));
                }
                Err(error) => {
                    self.engines_page.error = Some(format!("Engine settings invalid: {error}"));
                }
            }
        }
        if !loaded && self.engines.is_empty() {
            // Migrate the old simple path list from preferences.json without
            // starting any engine.
            let legacy = self.preferences.engines.clone();
            for (index, path) in legacy.into_iter().enumerate() {
                let name = path
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_else(|| format!("Engine {}", index + 1));
                self.engines.push(EngineProfile {
                    id: format!("legacy-{index}-{}", path.display()),
                    name,
                    path,
                    ..Default::default()
                });
            }
        }
        self.engines_page.selected = self.engines.first().map(|engine| engine.id.clone());
        self.engine_sync_selected_fields(cx);
        cx.notify();
    }

    pub(crate) fn persist_engines(&mut self) {
        let Some(dir) = self.engines_page.profile_dir.clone() else {
            return;
        };
        let result = (|| -> Result<(), String> {
            std::fs::create_dir_all(&dir)
                .map_err(|error| format!("failed to create profile directory: {error}"))?;
            let stored = StoredEngines {
                version: SCHEMA_VERSION,
                engines: &self.engines,
            };
            let mut bytes = serde_json::to_vec_pretty(&stored)
                .map_err(|error| format!("failed to serialize engines: {error}"))?;
            bytes.push(b'\n');
            let path = dir.join(ENGINES_FILE);
            let temporary = tempfile::Builder::new()
                .prefix(".ec-gpui-engines-")
                .suffix(".tmp")
                .tempfile_in(&dir)
                .map_err(|error| format!("failed to create temporary file: {error}"))?;
            std::io::Write::write_all(&mut temporary.as_file(), &bytes)
                .map_err(|error| format!("failed to write engines: {error}"))?;
            temporary
                .persist(&path)
                .map_err(|error| format!("failed to save engines: {}", error.error))?;
            Ok(())
        })();
        match result {
            Ok(()) => self.engines_page.error = None,
            Err(error) => self.engines_page.error = Some(error),
        }
    }

    pub(crate) fn engine_selected(&self) -> Option<&EngineProfile> {
        let id = self.engines_page.selected.as_ref()?;
        self.engines.iter().find(|engine| &engine.id == id)
    }

    fn engine_selected_mut(&mut self) -> Option<&mut EngineProfile> {
        let id = self.engines_page.selected.clone()?;
        self.engines.iter_mut().find(|engine| engine.id == id)
    }

    pub(crate) fn engine_select(&mut self, id: String, cx: &mut Context<Self>) {
        if self.engines_page.selected.as_ref() == Some(&id) {
            return;
        }
        self.engines_page.selected = Some(id);
        self.engine_sync_selected_fields(cx);
        self.engines_page.message.clear();
        cx.notify();
    }

    fn sync_engine_text(
        &mut self,
        field: &Entity<TextField>,
        value: String,
        cx: &mut Context<Self>,
    ) {
        field.update(cx, |field, cx| field.set_text(value, cx));
    }

    fn ensure_option_field(
        &mut self,
        name: &str,
        kind: OptionFieldKind,
        value: String,
        cx: &mut Context<Self>,
    ) {
        if let Some((field, existing_kind)) = self.engines_page.option_fields.get(name)
            && *existing_kind == kind
        {
            let field = field.clone();
            self.sync_engine_text(&field, value, cx);
            return;
        }
        let debug = format!("engine-option-{name}");
        let aria = format!("{name} value");
        let field = cx.new(|cx| {
            TextField::new(cx, "")
                .with_identity(debug, aria)
                .without_icon()
        });
        field.update(cx, |field, cx| field.set_text(value, cx));
        let observed_name = name.to_string();
        cx.observe(&field, move |view, field, cx| {
            let text = field.read(cx).text();
            view.engine_option_text_changed(&observed_name, text, cx);
        })
        .detach();
        self.engines_page
            .option_fields
            .insert(name.to_string(), (field, kind));
    }

    fn engine_sync_selected_fields(&mut self, cx: &mut Context<Self>) {
        let Some(engine) = self.engine_selected().cloned() else {
            self.engines_page.syncing = true;
            self.sync_engine_text(&self.engines_page.name.clone(), String::new(), cx);
            self.sync_engine_text(&self.engines_page.version.clone(), String::new(), cx);
            self.sync_engine_text(&self.engines_page.elo.clone(), String::new(), cx);
            self.engines_page.syncing = false;
            return;
        };
        self.engines_page.syncing = true;
        let name_field = self.engines_page.name.clone();
        self.sync_engine_text(&name_field, engine.name.clone(), cx);
        let version_field = self.engines_page.version.clone();
        self.sync_engine_text(&version_field, engine.version.clone(), cx);
        let elo_field = self.engines_page.elo.clone();
        self.sync_engine_text(
            &elo_field,
            engine.elo.map(|elo| elo.to_string()).unwrap_or_default(),
            cx,
        );
        if let Some(config) = engine.config.clone() {
            for option in &config.options {
                match option {
                    UciOptionConfig::Spin { name, .. } if name == "MultiPV" => {}
                    UciOptionConfig::Spin { name, .. } => {
                        let value = engine.option_value(option);
                        let text = value.to_string();
                        self.ensure_option_field(name, OptionFieldKind::Number, text, cx);
                    }
                    UciOptionConfig::String { name, .. } => {
                        let value = engine.option_value(option);
                        let text = value.as_str().unwrap_or_default().to_string();
                        self.ensure_option_field(name, OptionFieldKind::Text, text, cx);
                    }
                    _ => {}
                }
            }
        }
        self.engines_page.syncing = false;
    }

    pub(crate) fn engine_field_edited(
        &mut self,
        which: EngineField,
        field: Entity<TextField>,
        cx: &mut Context<Self>,
    ) {
        if self.engines_page.syncing {
            return;
        }
        let text = field.read(cx).text();
        let Some(engine) = self.engine_selected_mut() else {
            return;
        };
        match which {
            EngineField::Name => engine.name = text,
            EngineField::Version => engine.version = text,
            EngineField::Elo => {
                engine.elo = text.trim().parse::<u32>().ok();
            }
        }
        self.persist_engines();
        cx.notify();
    }

    fn engine_option_text_changed(&mut self, name: &str, text: String, cx: &mut Context<Self>) {
        if self.engines_page.syncing {
            return;
        }
        let Some(option) = self
            .engine_selected()
            .and_then(|engine| engine.config.as_ref())
            .and_then(|config| config.options.iter().find(|option| option.name() == name))
            .cloned()
        else {
            return;
        };
        match option {
            UciOptionConfig::Spin {
                ref name,
                default,
                min,
                max,
            } => {
                let Ok(mut value) = text.trim().parse::<i64>() else {
                    return;
                };
                if let Some(min) = min {
                    value = value.max(min);
                }
                if let Some(max) = max {
                    value = value.min(max);
                }
                let default = serde_json::Value::Number(default.unwrap_or(0).into());
                let Some(engine) = self.engine_selected_mut() else {
                    return;
                };
                engine.apply_setting(name, serde_json::Value::Number(value.into()), &default);
                self.persist_engines();
                cx.notify();
            }
            UciOptionConfig::String { ref name, default } => {
                let default = serde_json::Value::String(default.unwrap_or_default());
                let Some(engine) = self.engine_selected_mut() else {
                    return;
                };
                engine.apply_setting(name, serde_json::Value::String(text), &default);
                self.persist_engines();
                cx.notify();
            }
            _ => {}
        }
    }

    pub(crate) fn engine_set_multi_pv(&mut self, lines: u16, cx: &mut Context<Self>) {
        let default = serde_json::Value::Number(1.into());
        let Some(engine) = self.engine_selected_mut() else {
            return;
        };
        engine.apply_setting(
            "MultiPV",
            serde_json::Value::Number((lines.clamp(1, 5) as u64).into()),
            &default,
        );
        self.persist_engines();
        cx.notify();
    }

    pub(crate) fn engine_step_spin(&mut self, name: &str, delta: i64, cx: &mut Context<Self>) {
        let Some(option) = self
            .engine_selected()
            .and_then(|engine| engine.config.as_ref())
            .and_then(|config| config.options.iter().find(|option| option.name() == name))
            .cloned()
        else {
            return;
        };
        let UciOptionConfig::Spin {
            ref name,
            default,
            min,
            max,
        } = option
        else {
            return;
        };
        let Some(engine) = self.engine_selected_mut() else {
            return;
        };
        let current = engine.setting_i64(name, default.unwrap_or(0));
        let mut next = current.saturating_add(delta);
        if let Some(min) = min {
            next = next.max(min);
        }
        if let Some(max) = max {
            next = next.min(max);
        }
        let default_value = serde_json::Value::Number(default.unwrap_or(0).into());
        engine.apply_setting(name, serde_json::Value::Number(next.into()), &default_value);
        let field = self.engines_page.option_fields.get(name).cloned();
        self.persist_engines();
        if let Some((field, _)) = field {
            let field = field.clone();
            self.engines_page.syncing = true;
            self.sync_engine_text(&field, next.to_string(), cx);
            self.engines_page.syncing = false;
        }
        cx.notify();
    }

    pub(crate) fn engine_set_check(&mut self, name: &str, checked: bool, cx: &mut Context<Self>) {
        let default = self
            .engine_selected()
            .and_then(|engine| engine.config.as_ref())
            .and_then(|config| config.options.iter().find(|option| option.name() == name))
            .map(UciOptionConfig::default_value)
            .unwrap_or(serde_json::Value::Bool(false));
        let Some(engine) = self.engine_selected_mut() else {
            return;
        };
        engine.apply_setting(name, serde_json::Value::Bool(checked), &default);
        self.persist_engines();
        cx.notify();
    }

    pub(crate) fn engine_set_combo(&mut self, name: &str, value: String, cx: &mut Context<Self>) {
        let default = self
            .engine_selected()
            .and_then(|engine| engine.config.as_ref())
            .and_then(|config| config.options.iter().find(|option| option.name() == name))
            .map(UciOptionConfig::default_value)
            .unwrap_or(serde_json::Value::Null);
        let Some(engine) = self.engine_selected_mut() else {
            return;
        };
        engine.apply_setting(name, serde_json::Value::String(value), &default);
        self.persist_engines();
        cx.notify();
    }

    pub(crate) fn engine_set_string(&mut self, name: &str, value: String, cx: &mut Context<Self>) {
        let default = serde_json::Value::String(
            self.engine_selected()
                .and_then(|engine| engine.config.as_ref())
                .and_then(|config| config.options.iter().find(|option| option.name() == name))
                .and_then(|option| match option {
                    UciOptionConfig::String { default, .. } => default.clone(),
                    _ => None,
                })
                .unwrap_or_default(),
        );
        let Some(engine) = self.engine_selected_mut() else {
            return;
        };
        engine.apply_setting(name, serde_json::Value::String(value.clone()), &default);
        self.persist_engines();
        let field = self.engines_page.option_fields.get(name).cloned();
        if let Some((field, _)) = field {
            let field = field.clone();
            self.engines_page.syncing = true;
            self.sync_engine_text(&field, value, cx);
            self.engines_page.syncing = false;
        }
        cx.notify();
    }

    pub(crate) fn engine_reset_settings(&mut self, cx: &mut Context<Self>) {
        let Some(engine) = self.engine_selected_mut() else {
            return;
        };
        if engine.config.is_none() {
            return;
        }
        engine.reset_settings();
        self.persist_engines();
        self.engine_sync_selected_fields(cx);
        cx.notify();
    }

    pub(crate) fn engine_duplicate_selected(&mut self, cx: &mut Context<Self>) {
        let Some(index) = self.engines.iter().position(|engine| {
            self.engines_page
                .selected
                .as_ref()
                .is_some_and(|id| &engine.id == id)
        }) else {
            return;
        };
        let id = self.engines_page.next_id();
        let mut duplicate = self.engines[index].clone();
        duplicate.id = id.clone();
        duplicate.name = format!("{} (Copy)", duplicate.name);
        self.engines.insert(index + 1, duplicate);
        self.engines_page.selected = Some(id);
        self.persist_engines();
        self.engine_sync_selected_fields(cx);
        cx.notify();
    }

    pub(crate) fn engine_detect_selected_options(&mut self, cx: &mut Context<Self>) {
        let Some(engine) = self.engine_selected().cloned() else {
            return;
        };
        if engine.is_remote() || self.engines_page.detecting {
            return;
        }
        self.engines_page.detecting = true;
        self.engines_page.message = t("Detecting UCI options…").to_string();
        let id = engine.id.clone();
        spawn_runtime_call(
            cx,
            &self.engines_page.runtime,
            fetch_uci_config(engine.path.clone()),
            move |view, result, cx| {
                view.engines_page.detecting = false;
                match result {
                    Ok(config) => {
                        if let Some(profile) =
                            view.engines.iter_mut().find(|engine| engine.id == id)
                        {
                            if profile.name.is_empty() && !config.name.is_empty() {
                                profile.name = config.name.clone();
                            }
                            profile.config = Some(config);
                            profile.merge_missing_required();
                        }
                        view.persist_engines();
                        view.engine_sync_selected_fields(cx);
                        view.engines_page.message = t("UCI options updated.").to_string();
                    }
                    Err(error) => {
                        view.engines_page.error = Some(error);
                    }
                }
            },
        );
        cx.notify();
    }

    pub(crate) fn engine_run_button_option(&mut self, name: String, cx: &mut Context<Self>) {
        let Some(engine) = self.engine_selected().cloned() else {
            return;
        };
        self.engines_page.message = format!("{}…", t("Running engine option"));
        let id = engine.id.clone();
        spawn_runtime_call(
            cx,
            &self.engines_page.runtime,
            run_uci_button(engine.path.clone(), name),
            move |view, result, _cx| {
                if view.engine_selected().map(|engine| &engine.id) != Some(&id) {
                    return;
                }
                match result {
                    Ok(()) => view.engines_page.message = t("Engine option completed.").to_string(),
                    Err(error) => view.engines_page.error = Some(error),
                }
            },
        );
        cx.notify();
    }

    pub(crate) fn engine_request_delete(
        &mut self,
        id: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.remember_dialog_opener(window, cx);
        self.engines_page.delete_confirm = Some(id);
        self.focus_dialog_control(window, cx);
        cx.notify();
    }

    pub(crate) fn engine_cancel_delete(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.engines_page.delete_confirm = None;
        self.restore_dialog_opener(window, cx);
        cx.notify();
    }

    pub(crate) fn engine_confirm_delete(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(id) = self.engines_page.delete_confirm.take() else {
            return;
        };
        self.engines.retain(|engine| engine.id != id);
        if self.engines_page.selected.as_ref() == Some(&id) {
            self.engines_page.selected = self.engines.first().map(|engine| engine.id.clone());
        }
        self.persist_engines();
        self.engine_sync_selected_fields(cx);
        self.restore_dialog_opener(window, cx);
        cx.notify();
    }

    pub(crate) fn engine_open_json(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.engine_selected().is_some() {
            self.remember_dialog_opener(window, cx);
            self.engines_page.json_open = true;
            self.focus_dialog_control(window, cx);
            cx.notify();
        }
    }

    pub(crate) fn engine_close_json(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.engines_page.json_open = false;
        self.restore_dialog_opener(window, cx);
        cx.notify();
    }

    pub(crate) fn engine_copy_json(&mut self, cx: &mut Context<Self>) {
        if let Some(engine) = self.engine_selected() {
            cx.write_to_clipboard(gpui::ClipboardItem::new_string(engine.json_pretty()));
            self.engines_page.message = t("Engine configuration copied.").to_string();
        }
        cx.notify();
    }

    pub(crate) fn engine_open_add_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.remember_dialog_opener(window, cx);
        self.engines_page.add_open = true;
        self.engines_page.add_tab = EngineAddTab::Download;
        self.engines_page.add_path = None;
        self.engines_page.add_config = None;
        self.engines_page.add_loading = false;
        self.engines_page.add_error.clear();
        self.engines_page.add_generation += 1;
        let add_name = self.engines_page.add_name.clone();
        add_name.update(cx, |field, cx| field.set_text(String::new(), cx));
        let add_elo = self.engines_page.add_elo.clone();
        add_elo.update(cx, |field, cx| field.set_text(String::new(), cx));
        if self.engines_page.catalog_entries.is_empty()
            || !self.engines_page.catalog_error.is_empty()
        {
            self.engine_fetch_catalog(cx);
        }
        self.focus_dialog_control(window, cx);
        cx.notify();
    }

    pub(crate) fn engine_close_add_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.engines_page.add_open = false;
        self.engines_page.add_loading = false;
        self.engines_page.add_generation += 1;
        if let Some(cancel) = self.engines_page.catalog_cancel.take() {
            cancel.cancel();
        }
        self.engines_page.catalog_generation += 1;
        self.engines_page.catalog_loading = false;
        self.restore_dialog_opener(window, cx);
        cx.notify();
    }

    fn engine_add_dialog_tab(&mut self, tab: EngineAddTab, cx: &mut Context<Self>) {
        self.engines_page.add_tab = tab;
        if tab == EngineAddTab::Download
            && !self.engines_page.catalog_loading
            && (self.engines_page.catalog_entries.is_empty()
                || !self.engines_page.catalog_error.is_empty())
        {
            self.engine_fetch_catalog(cx);
        }
        cx.notify();
    }

    pub(crate) fn engine_dir(&self) -> Option<PathBuf> {
        self.engines_page
            .profile_dir
            .as_ref()
            .map(|dir| crate::files::directory_path(Some(dir), crate::files::ENGINES_DIR_KEY))
    }

    fn engine_fetch_catalog(&mut self, cx: &mut Context<Self>) {
        if let Some(cancel) = self.engines_page.catalog_cancel.take() {
            cancel.cancel();
        }
        self.engines_page.catalog_generation += 1;
        let generation = self.engines_page.catalog_generation;
        self.engines_page.catalog_loading = true;
        self.engines_page.catalog_error.clear();
        let cancel = CatalogCancelToken::new();
        self.engines_page.catalog_cancel = Some(cancel.clone());
        let client = self.catalog.client();
        let os = platform_os().to_string();
        let bmi2 = is_bmi2_compatible();
        catalog::spawn_task(
            cx,
            &self.catalog,
            async move { client.fetch_engines(&os, bmi2, &cancel).await },
            move |view, result, cx| {
                if view.engines_page.catalog_generation != generation {
                    return;
                }
                view.engines_page.catalog_loading = false;
                match result {
                    Ok(entries) => {
                        view.engines_page.catalog_entries = entries;
                        view.engines_page.catalog_error.clear();
                    }
                    Err(_) => {
                        view.engines_page.catalog_error =
                            t("Couldn't load the list of downloads").to_string();
                    }
                }
                cx.notify();
            },
        );
        cx.notify();
    }

    pub(crate) fn engine_catalog_retry(&mut self, cx: &mut Context<Self>) {
        self.engine_fetch_catalog(cx);
    }

    fn engine_catalog_installed(&self, entry: &EngineCatalogEntry) -> bool {
        if self.engines.iter().any(|engine| engine.name == entry.name) {
            return true;
        }
        let Some(dir) = self.engine_dir() else {
            return false;
        };
        engine_binary_exists(&dir, entry)
    }

    pub(crate) fn engine_install_catalog(&mut self, index: usize, cx: &mut Context<Self>) {
        if self.engines_page.downloads.contains_key(&index) {
            return;
        }
        let Some(entry) = self.engines_page.catalog_entries.get(index).cloned() else {
            return;
        };
        let Some(dir) = self.engine_dir() else {
            self.engines_page
                .download_errors
                .insert(index, t("Profile directory is unavailable.").to_string());
            cx.notify();
            return;
        };
        if let Err(error) = catalog::ensure_dir(&dir) {
            self.engines_page.download_errors.insert(index, error);
            cx.notify();
            return;
        }
        if let Some(path) = engine_binary_path(&dir, &entry.path)
            && path.exists()
        {
            cx.notify();
            return;
        }
        self.engines_page.download_errors.remove(&index);
        self.engines_page.job_counter += 1;
        let generation = self.engines_page.job_counter;
        let cancel = CatalogCancelToken::new();
        self.engines_page.downloads.insert(
            index,
            InstallJob {
                phase: CatalogPhase::Downloading { percent: None },
                cancel: cancel.clone(),
                generation,
            },
        );
        let client = self.catalog.client();
        let id = format!("engine_{index}");
        let entry_for_task = entry.clone();
        catalog::spawn_install(
            cx,
            &self.catalog,
            cancel,
            move |sink, token| async move {
                client
                    .install_engine(
                        &id,
                        &entry_for_task,
                        &dir,
                        &*sink,
                        &ec_accounts::NoopLogSink,
                        &token,
                    )
                    .await
            },
            move |view, event| {
                if let Some(job) = view.engines_page.downloads.get_mut(&index)
                    && job.generation == generation
                {
                    catalog::apply_progress(job, &event);
                }
            },
            move |view, result, cx| {
                let matches = view
                    .engines_page
                    .downloads
                    .get(&index)
                    .is_some_and(|job| job.generation == generation);
                if !matches {
                    return;
                }
                view.engines_page.downloads.remove(&index);
                match result {
                    Ok(binary_path) => {
                        view.engines_page.download_errors.remove(&index);
                        view.finish_engine_catalog_install(index, entry.clone(), binary_path, cx);
                    }
                    Err(error) => match catalog::catalog_error_text(&error) {
                        Some(message) => {
                            view.engines_page.download_errors.insert(index, message);
                        }
                        None => {
                            view.engines_page.download_errors.remove(&index);
                        }
                    },
                }
                cx.notify();
            },
        );
        cx.notify();
    }

    pub(crate) fn engine_cancel_catalog_install(&mut self, index: usize, cx: &mut Context<Self>) {
        if let Some(job) = self.engines_page.downloads.remove(&index) {
            job.cancel.cancel();
        }
        self.engines_page.download_errors.remove(&index);
        cx.notify();
    }

    fn finish_engine_catalog_install(
        &mut self,
        index: usize,
        entry: EngineCatalogEntry,
        binary_path: PathBuf,
        cx: &mut Context<Self>,
    ) {
        let path_for_task = binary_path.clone();
        spawn_runtime_call(
            cx,
            &self.engines_page.runtime,
            fetch_uci_config(path_for_task),
            move |view, result, cx| match result {
                Ok(config) => {
                    let mut name = entry.name.clone();
                    if name.trim().is_empty() {
                        name = config.name.clone();
                    }
                    if name.trim().is_empty() {
                        name = binary_path
                            .file_name()
                            .map(|name| name.to_string_lossy().into_owned())
                            .unwrap_or_else(|| "Engine".to_string());
                    }
                    if view.engines.iter().any(|engine| engine.name == name) {
                        let mut suffix = 2;
                        let base = name.clone();
                        while view.engines.iter().any(|engine| engine.name == name) {
                            name = format!("{base} ({suffix})");
                            suffix += 1;
                        }
                    }
                    let settings = config
                        .options
                        .iter()
                        .filter(|option| {
                            !option.is_button() && REQUIRED_SETTINGS.contains(&option.name())
                        })
                        .map(|option| EngineSetting {
                            name: option.name().to_string(),
                            value: option.default_value(),
                        })
                        .collect();
                    let id = view.engines_page.next_id();
                    let mut profile = EngineProfile {
                        id: id.clone(),
                        name,
                        version: entry.version.clone(),
                        path: binary_path.clone(),
                        image: entry.image.clone(),
                        elo: entry.elo,
                        settings,
                        config: Some(config),
                        ..Default::default()
                    };
                    profile.merge_missing_required();
                    view.engines.push(profile);
                    view.engines_page.selected = Some(id);
                    view.engines_page.message = t("Engine added").to_string();
                    view.engines_page.error = None;
                    view.engines_page.download_errors.remove(&index);
                    view.persist_engines();
                    view.engine_sync_selected_fields(cx);
                }
                Err(error) => {
                    view.engines_page
                        .download_errors
                        .insert(index, format!("{}: {error}", t("Engine handshake failed")));
                }
            },
        );
        cx.notify();
    }

    pub(crate) fn engine_add_choose_binary(&mut self, cx: &mut Context<Self>) {
        let paths = cx.prompt_for_paths(gpui::PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(t("Select engine binary").into()),
        });
        cx.spawn(async move |this, cx| {
            let result = paths.await;
            this.update(cx, |view, cx| match result {
                Ok(Ok(Some(mut paths))) => {
                    if let Some(path) = paths.pop() {
                        view.engine_add_set_binary(path, cx);
                    }
                }
                Ok(Err(error)) => {
                    view.engines_page.add_error = error.to_string();
                    cx.notify();
                }
                _ => {}
            })
            .ok();
        })
        .detach();
    }

    pub(crate) fn engine_add_set_binary(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        self.engines_page.add_path = Some(path.clone());
        self.engines_page.add_config = None;
        self.engines_page.add_error.clear();
        self.engines_page.add_loading = true;
        self.engines_page.add_generation += 1;
        let generation = self.engines_page.add_generation;
        let add_name = self.engines_page.add_name.clone();
        spawn_runtime_call(
            cx,
            &self.engines_page.runtime,
            fetch_uci_config(path),
            move |view, result, cx| {
                if view.engines_page.add_generation != generation {
                    return;
                }
                view.engines_page.add_loading = false;
                match result {
                    Ok(config) => {
                        let name = config.name.clone();
                        view.engines_page.add_config = Some(config);
                        if !name.is_empty() {
                            view.engines_page.syncing = true;
                            view.sync_engine_text(&add_name, name, cx);
                            view.engines_page.syncing = false;
                        }
                    }
                    Err(error) => {
                        view.engines_page.add_error = error;
                    }
                }
            },
        );
        cx.notify();
    }

    pub(crate) fn engine_add_confirm(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(path) = self.engines_page.add_path.clone() else {
            self.engines_page.add_error = t("Path is required").to_string();
            cx.notify();
            return;
        };
        let name = self
            .engines_page
            .add_name
            .read(cx)
            .text()
            .trim()
            .to_string();
        if name.is_empty() {
            self.engines_page.add_error = t("Name is required").to_string();
            cx.notify();
            return;
        }
        if self.engines.iter().any(|engine| engine.name == name) {
            self.engines_page.add_error = t("Name already used").to_string();
            cx.notify();
            return;
        }
        let elo_text = self.engines_page.add_elo.read(cx).text();
        let elo = elo_text.trim().parse::<u32>().ok();
        let id = self.engines_page.next_id();
        let mut profile = EngineProfile {
            id: id.clone(),
            name,
            path,
            elo,
            config: self.engines_page.add_config.clone(),
            ..Default::default()
        };
        profile.merge_missing_required();
        self.engines.push(profile);
        self.engines_page.selected = Some(id);
        self.engines_page.add_open = false;
        self.engines_page.add_loading = false;
        self.persist_engines();
        self.engine_sync_selected_fields(cx);
        self.restore_dialog_opener(window, cx);
        cx.notify();
    }

    /// Adds one of React's cloud engines (`chessdb` or `lichess`) from the
    /// Add Engine Cloud tab. Each remote type is added at most once.
    pub(crate) fn engine_add_cloud(&mut self, kind: &'static str, cx: &mut Context<Self>) {
        let (name, url) = match kind {
            "chessdb" => ("ChessDB", "https://chessdb.cn"),
            "lichess" => ("Lichess Cloud", "https://lichess.org"),
            _ => return,
        };
        if self.engines.iter().any(|engine| engine.kind == kind) {
            return;
        }
        let id = self.engines_page.next_id();
        self.engines.push(EngineProfile {
            kind: kind.to_string(),
            id: id.clone(),
            name: name.to_string(),
            url: url.to_string(),
            settings: vec![EngineSetting {
                name: "MultiPV".into(),
                value: serde_json::json!("1"),
            }],
            loaded: true,
            ..Default::default()
        });
        self.engines_page.selected = Some(id);
        self.engines_page.message = t("Engine added").to_string();
        self.engines_page.error = None;
        self.persist_engines();
        self.engine_sync_selected_fields(cx);
        cx.notify();
    }

    /// Adds a local binary selected outside the Engines page (toolbar or Play
    /// chooser), reusing an existing profile when the path is already saved.
    pub(crate) fn engine_quick_add_then(
        &mut self,
        path: PathBuf,
        cx: &mut Context<Self>,
        done: impl FnOnce(&mut Self, PathBuf, &mut Context<Self>) + 'static,
    ) {
        if let Some(existing) = self.engines.iter().find(|engine| engine.path == path) {
            let id = existing.id.clone();
            self.engines_page.selected = Some(id);
            self.engine_sync_selected_fields(cx);
            done(self, path, cx);
            cx.notify();
            return;
        }
        let display_name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.display().to_string());
        let path_for_task = path.clone();
        spawn_runtime_call(
            cx,
            &self.engines_page.runtime,
            fetch_uci_config(path_for_task),
            move |view, result, cx| match result {
                Ok(config) => {
                    let mut name = if config.name.trim().is_empty() {
                        display_name
                    } else {
                        config.name.clone()
                    };
                    if view.engines.iter().any(|engine| engine.name == name) {
                        name = format!("{name} ({})", view.engines.len() + 1);
                    }
                    let id = view.engines_page.next_id();
                    let mut profile = EngineProfile {
                        id: id.clone(),
                        name,
                        path: path.clone(),
                        config: Some(config),
                        ..Default::default()
                    };
                    profile.merge_missing_required();
                    view.engines.push(profile);
                    view.engines_page.selected = Some(id);
                    view.persist_engines();
                    view.engine_sync_selected_fields(cx);
                    view.engines_page.message.clear();
                    done(view, path, cx);
                }
                Err(error) => {
                    view.engines_page.error = Some(error);
                }
            },
        );
        cx.notify();
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum EngineField {
    Name,
    Version,
    Elo,
}

fn labeled(label: impl Into<String>, child: impl IntoElement) -> Div {
    div()
        .flex()
        .flex_col()
        .gap(px(4.))
        .min_w_0()
        .child(
            div()
                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                .font_weight(theme::WEIGHT_MEDIUM)
                .text_color(theme::text())
                .child(label.into()),
        )
        .child(child)
}

fn divider_label(label: &'static str) -> Div {
    div()
        .flex()
        .items_center()
        .gap(px(8.))
        .w_full()
        .child(div().flex_1().h(px(1.)).bg(theme::border()))
        .child(
            div()
                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                .text_color(theme::dimmed())
                .child(t(label)),
        )
        .child(div().flex_1().h(px(1.)).bg(theme::border()))
}

fn error_banner(message: String) -> Div {
    div()
        .flex()
        .items_start()
        .gap(px(8.))
        .p(px(8.))
        .rounded(px(theme::RADIUS_SM))
        .border_1()
        .border_color(theme::danger().opacity(0.5))
        .bg(theme::danger().opacity(0.1))
        .text_size(px(theme::scaled_font(theme::FONT_XS)))
        .text_color(theme::danger())
        .child(icon("alert-triangle", 16., theme::danger()))
        .child(div().flex_1().min_w_0().child(message))
}

fn engine_matches_search(engine: &EngineProfile, query: &str) -> bool {
    let values = [
        engine.name.as_str(),
        engine.id.as_str(),
        engine.kind.as_str(),
        engine.path.to_str().unwrap_or_default(),
        engine.url.as_str(),
        engine.version.as_str(),
        &engine.elo.map(|elo| elo.to_string()).unwrap_or_default(),
    ];
    values
        .iter()
        .any(|value| value.to_lowercase().contains(query))
}

impl Workspace {
    pub(crate) fn engines_page(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        let query = self
            .engines_page
            .search
            .read(cx)
            .text()
            .trim()
            .to_lowercase();
        let filtered: Vec<(usize, EngineProfile)> = self
            .engines
            .iter()
            .enumerate()
            .filter(|(_, engine)| query.is_empty() || engine_matches_search(engine, &query))
            .map(|(index, engine)| (index, engine.clone()))
            .collect();
        let selected = self.engine_selected().cloned();

        let mut left = card()
            .w(px(theme::scaled_font(430.)))
            .min_w(px(theme::scaled_font(300.)))
            .h_full()
            .min_h_0()
            .overflow_hidden()
            .border_2()
            .border_color(theme::border());
        left = left.child(
            div()
                .flex()
                .items_center()
                .gap(px(8.))
                .p(px(10.))
                .flex_none()
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .child(self.engines_page.search.clone()),
                )
                .child(
                    icon_button("engine-add", "plus", "Add New", false, 32.)
                        .debug_selector(|| "engine-add".into())
                        .on_click(cx.listener(|view, _, window, cx| {
                            view.engine_open_add_dialog(window, cx);
                        })),
                ),
        );
        left = left.child(div().h(px(1.)).bg(theme::border()).flex_none());
        let mut list = div()
            .id("engines-list")
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .p(px(10.))
            .gap(px(10.));
        if filtered.is_empty() {
            let has_search = !query.is_empty();
            let has_engines = !self.engines.is_empty();
            list = list.child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .items_center()
                    .justify_center()
                    .gap(px(10.))
                    .py(px(48.))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_center()
                            .size(px(64.))
                            .rounded_full()
                            .bg(theme::surface_hover())
                            .child(icon("cpu", 32., theme::dimmed())),
                    )
                    .child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_SM)))
                            .font_weight(theme::WEIGHT_MEDIUM)
                            .text_color(theme::dimmed())
                            .child(t(if has_search {
                                "No results"
                            } else {
                                "No engines installed"
                            })),
                    )
                    .when(!has_search && !has_engines, |column| {
                        column.child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                .text_color(theme::dimmed())
                                .child(t("Add an engine to get started")),
                        )
                    }),
            );
        } else {
            let mut grid = div().grid().grid_cols(2).gap(px(10.));
            for (index, engine) in filtered {
                let is_selected = selected
                    .as_ref()
                    .is_some_and(|selected| selected.id == engine.id);
                let missing = engine.missing();
                let id = engine.id.clone();
                let name = engine.name.clone();
                let file_name = engine.file_name();
                let elo = engine
                    .elo
                    .map(|elo| elo.to_string())
                    .unwrap_or_else(|| "??".to_string());
                let version = engine.version.clone();
                grid = grid.child(
                    div()
                        .id(("engine-card", index))
                        .debug_selector(move || format!("engine-card-{index}"))
                        .role(Role::Button)
                        .aria_label(format!(
                            "{}{}",
                            engine.name,
                            if missing { t(" (file missing)") } else { "" }
                        ))
                        .aria_selected(is_selected)
                        .tab_index(0)
                        .focus(|style| style.border_color(theme::focus_ring()))
                        .flex()
                        .flex_col()
                        .justify_between()
                        .gap(px(10.))
                        .min_h(px(92.))
                        .p(px(12.))
                        .rounded(px(theme::RADIUS_MD))
                        .border_1()
                        .border_color(if is_selected {
                            theme::primary()
                        } else {
                            theme::border()
                        })
                        .bg(if is_selected {
                            theme::primary_light()
                        } else {
                            theme::surface()
                        })
                        .cursor_pointer()
                        .hover(|style| style.bg(theme::surface_hover()))
                        .on_click(cx.listener(move |view, _, window, cx| {
                            view.focus.focus(window, cx);
                            view.engine_select(id.clone(), cx);
                        }))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(8.))
                                .min_w_0()
                                .child(icon(
                                    if engine.is_remote() { "world" } else { "cpu" },
                                    32.,
                                    theme::text(),
                                ))
                                .child(
                                    div()
                                        .flex()
                                        .flex_col()
                                        .min_w_0()
                                        .gap(px(1.))
                                        .child(
                                            div()
                                                .min_w_0()
                                                .truncate()
                                                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                                .font_weight(theme::WEIGHT_SEMIBOLD)
                                                .text_color(if missing {
                                                    theme::danger()
                                                } else {
                                                    theme::text_bright()
                                                })
                                                .child(if missing {
                                                    format!("{} (file missing)", name)
                                                } else {
                                                    name
                                                }),
                                        )
                                        .child(
                                            div()
                                                .min_w_0()
                                                .truncate()
                                                .text_size(px(theme::scaled_font(11.)))
                                                .text_color(theme::dimmed())
                                                .child(file_name),
                                        ),
                                ),
                        )
                        .child(if engine.is_remote() {
                            div()
                                .flex()
                                .flex_col()
                                .child(
                                    div()
                                        .text_size(px(theme::scaled_font(10.)))
                                        .font_weight(theme::WEIGHT_BOLD)
                                        .text_color(theme::dimmed())
                                        .child(t("Type")),
                                )
                                .child(
                                    div()
                                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                        .font_weight(theme::WEIGHT_BOLD)
                                        .text_color(theme::text_bright())
                                        .child(t("Cloud")),
                                )
                        } else {
                            div()
                                .flex()
                                .items_end()
                                .gap(px(14.))
                                .child(
                                    div()
                                        .flex()
                                        .flex_col()
                                        .child(
                                            div()
                                                .text_size(px(theme::scaled_font(10.)))
                                                .font_weight(theme::WEIGHT_BOLD)
                                                .text_color(theme::dimmed())
                                                .child(t("ELO")),
                                        )
                                        .child(
                                            div()
                                                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                                .font_weight(theme::WEIGHT_BOLD)
                                                .text_color(theme::text_bright())
                                                .child(elo),
                                        ),
                                )
                                .when(!version.is_empty(), |row| {
                                    row.child(
                                        div()
                                            .flex()
                                            .flex_col()
                                            .min_w_0()
                                            .child(
                                                div()
                                                    .text_size(px(theme::scaled_font(10.)))
                                                    .font_weight(theme::WEIGHT_BOLD)
                                                    .text_color(theme::dimmed())
                                                    .child(t("Version")),
                                            )
                                            .child(
                                                div()
                                                    .truncate()
                                                    .text_size(px(theme::scaled_font(
                                                        theme::FONT_XS,
                                                    )))
                                                    .font_weight(theme::WEIGHT_BOLD)
                                                    .text_color(theme::text_bright())
                                                    .child(version),
                                            ),
                                    )
                                })
                        }),
                );
            }
            list = list.child(grid);
        }
        left = left.child(list);

        let right = card()
            .flex_1()
            .min_w_0()
            .h_full()
            .min_h_0()
            .overflow_hidden()
            .border_2()
            .border_color(theme::border());
        let mut right_inner = div()
            .id("engine-settings-scroll")
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .p(px(theme::SPACE_LG))
            .gap(px(14.));
        if let Some(error) = &self.engines_page.error {
            right_inner = right_inner.child(error_banner(error.clone()));
        }
        if !self.engines_page.message.is_empty() {
            right_inner = right_inner.child(
                div()
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(theme::dimmed())
                    .child(self.engines_page.message.clone()),
            );
        }
        let mut page = div()
            .id("engines-page")
            .debug_selector(|| "engines-page".into())
            .relative()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .w_full();
        page = page.child(
            div()
                .flex()
                .items_baseline()
                .gap(px(10.))
                .px(px(theme::SPACE_MD))
                .pt(px(14.))
                .pb(px(8.))
                .flex_none()
                .child(
                    div()
                        .text_size(px(theme::scaled_font(24.)))
                        .font_weight(theme::WEIGHT_BOLD)
                        .text_color(theme::text_bright())
                        .child(t("Engines")),
                )
                .child(
                    div()
                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                        .text_color(theme::dimmed())
                        .child(format!("{} {}", self.engines.len(), t("saved"))),
                ),
        );
        let body = if let Some(engine) = selected {
            self.engine_settings_panel(engine, cx)
        } else {
            div()
                .flex()
                .flex_col()
                .flex_1()
                .items_center()
                .justify_center()
                .gap(px(12.))
                .py(px(64.))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_center()
                        .size(px(80.))
                        .rounded_full()
                        .bg(theme::surface_hover())
                        .child(icon("cpu", 40., theme::dimmed())),
                )
                .child(
                    div()
                        .text_size(px(theme::scaled_font(theme::FONT_LG)))
                        .font_weight(theme::WEIGHT_MEDIUM)
                        .text_color(theme::dimmed())
                        .child(t("No engine selected")),
                )
                .into_any_element()
        };
        right_inner = right_inner.child(body);
        page = page.child(
            div()
                .flex()
                .flex_1()
                .min_h_0()
                .gap(px(theme::SPACE_MD))
                .px(px(theme::SPACE_MD))
                .pb(px(theme::SPACE_MD))
                .child(left)
                .child(right.child(right_inner)),
        );

        if self.engines_page.add_open {
            page = page.child(self.engine_add_dialog(cx));
        }
        if let Some(id) = self.engines_page.delete_confirm.clone() {
            page = page.child(self.engine_delete_dialog(id, cx));
        }
        if self.engines_page.json_open
            && let Some(engine) = self.engine_selected()
        {
            page = page.child(self.engine_json_dialog(engine, cx));
        }
        page
    }

    fn engine_settings_panel(&self, engine: EngineProfile, cx: &mut Context<Self>) -> AnyElement {
        if engine.is_remote() {
            let number_of_lines = div()
                .flex()
                .flex_col()
                .gap(px(4.))
                .child(
                    div()
                        .text_size(px(theme::scaled_font(theme::FONT_SM)))
                        .font_weight(theme::WEIGHT_MEDIUM)
                        .text_color(theme::text_bright())
                        .child(t("Number of lines")),
                )
                .child(
                    div()
                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                        .text_color(theme::dimmed())
                        .child(t("Principal variations requested per search")),
                )
                .child(
                    segment_group([1u16, 2, 3, 4, 5].into_iter().map(|lines| {
                        segment(
                            ("engine-multipv", lines as usize),
                            match lines {
                                1 => "1",
                                2 => "2",
                                3 => "3",
                                4 => "4",
                                _ => "5",
                            },
                            engine.multi_pv() == lines,
                        )
                        .debug_selector(move || format!("engine-multipv-{lines}"))
                        .on_click(cx.listener(move |view, _, _, cx| {
                            view.engine_set_multi_pv(lines, cx);
                        }))
                    }))
                    .w(px(260.)),
                );
            let mut panel = div().flex().flex_col().gap(px(14.)).w_full();
            panel = panel.child(divider_label("General settings"));
            panel = panel.child(labeled(t("Name"), self.engines_page.name.clone()));
            if !engine.url.is_empty() {
                panel = panel.child(
                    div()
                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                        .text_color(theme::dimmed())
                        .child(engine.url.clone()),
                );
            }
            panel = panel.child(number_of_lines);
            let engine_id = engine.id.clone();
            panel = panel.child(
                div()
                    .flex()
                    .items_center()
                    .justify_end()
                    .gap(px(8.))
                    .pt(px(4.))
                    .child(
                        danger_button("engine-remove", "Remove", "Remove engine")
                            .debug_selector(|| "engine-remove".into())
                            .on_click(cx.listener(move |view, _, window, cx| {
                                view.engine_request_delete(engine_id.clone(), window, cx)
                            })),
                    ),
            );
            return panel.into_any_element();
        }
        let mut panel = div().flex().flex_col().gap(px(14.)).w_full();
        panel = panel.child(divider_label("General settings"));
        let name_input = labeled(t("Name"), self.engines_page.name.clone());
        let version_input = labeled(t("Version"), self.engines_page.version.clone());
        let elo_input = labeled(t("ELO"), self.engines_page.elo.clone());
        panel = panel.child(
            div()
                .flex()
                .items_end()
                .gap(px(10.))
                .child(div().flex_1().min_w_0().child(name_input))
                .child(div().w(px(110.)).child(version_input))
                .child(div().w(px(120.)).child(elo_input)),
        );
        panel = panel.child(
            div()
                .flex()
                .flex_col()
                .gap(px(4.))
                .child(
                    div()
                        .text_size(px(theme::scaled_font(theme::FONT_SM)))
                        .font_weight(theme::WEIGHT_MEDIUM)
                        .text_color(theme::text_bright())
                        .child(t("Number of lines")),
                )
                .child(
                    div()
                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                        .text_color(theme::dimmed())
                        .child(t("Principal variations requested per search")),
                )
                .child(
                    segment_group([1u16, 2, 3, 4, 5].into_iter().map(|lines| {
                        segment(
                            ("engine-multipv", lines as usize),
                            match lines {
                                1 => "1",
                                2 => "2",
                                3 => "3",
                                4 => "4",
                                _ => "5",
                            },
                            engine.multi_pv() == lines,
                        )
                        .debug_selector(move || format!("engine-multipv-{lines}"))
                        .on_click(cx.listener(move |view, _, _, cx| {
                            view.engine_set_multi_pv(lines, cx);
                        }))
                    }))
                    .w(px(260.)),
                ),
        );
        let engine_id = engine.id.clone();
        panel = panel.child(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .justify_end()
                .gap(px(8.))
                .pt(px(4.))
                .child(
                    button("Detect options")
                        .debug_selector(|| "engine-detect-options".into())
                        .when(self.engines_page.detecting, |d| d.opacity(0.6))
                        .on_click(cx.listener(|view, _, _, cx| {
                            view.engine_detect_selected_options(cx);
                        })),
                )
                .child(
                    button("Reset to default")
                        .debug_selector(|| "engine-reset".into())
                        .on_click(cx.listener(|view, _, _, cx| view.engine_reset_settings(cx))),
                )
                .child(
                    button("Duplicate")
                        .debug_selector(|| "engine-duplicate".into())
                        .on_click(cx.listener(|view, _, _, cx| view.engine_duplicate_selected(cx))),
                )
                .child(
                    button("Edit JSON")
                        .debug_selector(|| "engine-json".into())
                        .on_click(
                            cx.listener(|view, _, window, cx| view.engine_open_json(window, cx)),
                        ),
                )
                .child(
                    danger_button("engine-remove", "Remove", "Remove engine")
                        .debug_selector(|| "engine-remove".into())
                        .on_click(cx.listener(move |view, _, window, cx| {
                            view.engine_request_delete(engine_id.clone(), window, cx)
                        })),
                ),
        );
        panel = panel.child(divider_label("Advanced settings"));
        if let Some(config) = &engine.config {
            if config.author.is_empty() {
                panel = panel.child(
                    div()
                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                        .text_color(theme::dimmed())
                        .child(format!("{}: {}", t("Author"), config.author)),
                );
            }
            let options: Vec<(usize, UciOptionConfig)> = config
                .options
                .iter()
                .cloned()
                .enumerate()
                .filter(|(_, option)| !option.is_button() && option.name() != "MultiPV")
                .collect();
            if options.is_empty() {
                panel = panel.child(
                    div()
                        .text_size(px(theme::scaled_font(theme::FONT_SM)))
                        .text_color(theme::dimmed())
                        .child(t("No configurable UCI options.")),
                );
            } else {
                let mut grid = div().grid().grid_cols(2).gap(px(12.));
                for (index, option) in options {
                    grid = grid.child(self.engine_option_widget(&engine, index, option, cx));
                }
                panel = panel.child(grid);
            }
            let buttons: Vec<(usize, UciOptionConfig)> = config
                .options
                .iter()
                .cloned()
                .enumerate()
                .filter(|(_, option)| option.is_button())
                .collect();
            if !buttons.is_empty() {
                panel = panel.child(divider_label("Engine buttons"));
                let mut row = div().flex().flex_wrap().gap(px(8.));
                for (_, option) in buttons {
                    let name = option.name().to_string();
                    row = row.child(
                        div()
                            .id(format!("engine-button-{name}"))
                            .debug_selector({
                                let name = name.clone();
                                move || format!("engine-button-{name}")
                            })
                            .role(Role::Button)
                            .aria_label(format!("{} {name}", t("Run engine option")))
                            .tab_index(0)
                            .focus(|style| style.border_color(theme::focus_ring()))
                            .flex()
                            .items_center()
                            .h(px(theme::scaled_font(32.)))
                            .px(px(theme::SPACE_SM))
                            .rounded(px(theme::RADIUS_SM))
                            .border_1()
                            .border_color(theme::border())
                            .bg(theme::surface())
                            .text_size(px(theme::scaled_font(theme::FONT_SM)))
                            .text_color(theme::text_bright())
                            .cursor_pointer()
                            .hover(|style| style.bg(theme::surface_hover()))
                            .child(name.clone())
                            .on_click(cx.listener(move |view, _, _, cx| {
                                view.engine_run_button_option(name.clone(), cx);
                            })),
                    );
                }
                panel = panel.child(row);
            }
        } else {
            panel = panel.child(
                div()
                    .flex()
                    .flex_col()
                    .items_start()
                    .gap(px(8.))
                    .child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_SM)))
                            .text_color(theme::dimmed())
                            .child(t("UCI options have not been detected yet.")),
                    )
                    .child(
                        button(if self.engines_page.detecting {
                            "Detecting…"
                        } else {
                            "Detect options"
                        })
                        .debug_selector(|| "engine-detect".into())
                        .on_click(cx.listener(|view, _, _, cx| {
                            view.engine_detect_selected_options(cx);
                        })),
                    ),
            );
        }
        panel.into_any_element()
    }

    fn engine_option_widget(
        &self,
        engine: &EngineProfile,
        index: usize,
        option: UciOptionConfig,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let name = option.name().to_string();
        let value = engine.option_value(&option);
        match option {
            UciOptionConfig::Check { default, .. } => {
                let checked = value.as_bool().unwrap_or(default.unwrap_or(false));
                let disabled = name == "UCI_Chess960";
                let widget = switch(format!("engine-check-{index}"), name.clone(), checked)
                    .debug_selector({
                        let name = name.clone();
                        move || format!("engine-option-check-{name}")
                    })
                    .when(disabled, |d| d.opacity(0.5))
                    .on_click(cx.listener({
                        let name = name.clone();
                        move |view, _, _, cx| {
                            if disabled {
                                return;
                            }
                            view.engine_set_check(&name, !checked, cx);
                        }
                    }));
                labeled(
                    if disabled {
                        format!("{name} ({})", t("fixed"))
                    } else {
                        name.clone()
                    },
                    div()
                        .flex()
                        .items_center()
                        .h(px(theme::CONTROL_HEIGHT))
                        .child(widget),
                )
                .into_any_element()
            }
            UciOptionConfig::Spin {
                default, min, max, ..
            } => {
                let value_i = engine.setting_i64(&name, default.unwrap_or(0));
                let min = min.unwrap_or(i64::MIN);
                let max = max.unwrap_or(i64::MAX);
                let field = self
                    .engines_page
                    .option_fields
                    .get(&name)
                    .map(|(field, _)| field.clone());
                let field_element: AnyElement = match field {
                    Some(field) => field.into_any_element(),
                    None => div().into_any_element(),
                };
                let dec_name = name.clone();
                let inc_name = name.clone();
                labeled(
                    format!("{name} ({}–{})", min.max(0), max),
                    div()
                        .flex()
                        .items_center()
                        .gap(px(4.))
                        .child(
                            button("−")
                                .debug_selector({
                                    let name = name.clone();
                                    move || format!("engine-spin-dec-{name}")
                                })
                                .aria_label(format!("Decrease {name}"))
                                .when(value_i <= min, |d| d.opacity(0.4))
                                .on_click(cx.listener(move |view, _, _, cx| {
                                    view.engine_step_spin(&dec_name, -1, cx);
                                })),
                        )
                        .child(div().flex_1().min_w_0().child(field_element))
                        .child(
                            button("+")
                                .debug_selector({
                                    let name = name.clone();
                                    move || format!("engine-spin-inc-{name}")
                                })
                                .aria_label(format!("Increase {name}"))
                                .when(value_i >= max, |d| d.opacity(0.4))
                                .on_click(cx.listener(move |view, _, _, cx| {
                                    view.engine_step_spin(&inc_name, 1, cx);
                                })),
                        ),
                )
                .into_any_element()
            }
            UciOptionConfig::Combo { default, var, .. } => {
                let current = value
                    .as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| default.clone().unwrap_or_default());
                let mut chips = div().flex().flex_wrap().gap(px(4.));
                for choice in var {
                    let active = choice == current;
                    let choice_id = choice.clone();
                    let option_name = name.clone();
                    chips = chips.child(
                        div()
                            .id(format!("engine-combo-{index}-{choice}"))
                            .role(Role::Button)
                            .aria_label(format!("{option_name}: {choice}"))
                            .aria_selected(active)
                            .tab_index(0)
                            .focus(|style| style.border_color(theme::focus_ring()))
                            .px(px(8.))
                            .py(px(4.))
                            .rounded(px(theme::RADIUS_SM))
                            .border_1()
                            .border_color(if active {
                                theme::primary()
                            } else {
                                theme::border()
                            })
                            .bg(if active {
                                theme::primary_light()
                            } else {
                                theme::surface()
                            })
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .text_color(if active {
                                theme::primary_light_text()
                            } else {
                                theme::text()
                            })
                            .cursor_pointer()
                            .hover(|style| style.bg(theme::surface_hover()))
                            .child(choice.clone())
                            .on_click(cx.listener(move |view, _, _, cx| {
                                view.engine_set_combo(&option_name, choice_id.clone(), cx);
                            })),
                    );
                }
                labeled(name, chips).into_any_element()
            }
            UciOptionConfig::String { .. } => {
                let text = value.as_str().unwrap_or_default().to_string();
                let lower = name.to_lowercase();
                let field = self
                    .engines_page
                    .option_fields
                    .get(&name)
                    .map(|(field, _)| field.clone());
                let field_element: AnyElement = match field {
                    Some(field) => field.into_any_element(),
                    None => div().into_any_element(),
                };
                let mut row = div().flex().items_end().gap(px(6.)).child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .child(labeled(name.clone(), field_element)),
                );
                if lower == "syzygypath" {
                    let option_name = name.clone();
                    row = row.child(
                        button("Open")
                            .debug_selector(|| "engine-option-open-dir".into())
                            .on_click(cx.listener(move |_, _, _, cx| {
                                let paths = cx.prompt_for_paths(gpui::PathPromptOptions {
                                    files: false,
                                    directories: true,
                                    multiple: true,
                                    prompt: Some(t("Select Syzygy tablebase folders").into()),
                                });
                                let option_name = option_name.clone();
                                cx.spawn(async move |this, cx| {
                                    let result = paths.await;
                                    this.update(cx, |view, cx| {
                                        if let Ok(Ok(Some(paths))) = result
                                            && !paths.is_empty()
                                        {
                                            let separator = if cfg!(target_os = "windows") {
                                                ";"
                                            } else {
                                                ":"
                                            };
                                            let joined = paths
                                                .into_iter()
                                                .map(|path| path.display().to_string())
                                                .collect::<Vec<_>>()
                                                .join(separator);
                                            view.engine_set_string(&option_name, joined, cx);
                                        }
                                    })
                                    .ok();
                                })
                                .detach();
                            })),
                    );
                } else if lower.contains("file") {
                    let option_name = name.clone();
                    row = row.child(
                        button("Open")
                            .debug_selector(|| "engine-option-open-file".into())
                            .on_click(cx.listener(move |_, _, _, cx| {
                                let paths = cx.prompt_for_paths(gpui::PathPromptOptions {
                                    files: true,
                                    directories: false,
                                    multiple: false,
                                    prompt: Some(t("Select file").into()),
                                });
                                let option_name = option_name.clone();
                                cx.spawn(async move |this, cx| {
                                    let result = paths.await;
                                    this.update(cx, |view, cx| {
                                        if let Ok(Ok(Some(mut paths))) = result
                                            && let Some(path) = paths.pop()
                                        {
                                            view.engine_set_string(
                                                &option_name,
                                                path.display().to_string(),
                                                cx,
                                            );
                                        }
                                    })
                                    .ok();
                                })
                                .detach();
                            })),
                    );
                }
                let _ = text;
                row.into_any_element()
            }
            UciOptionConfig::Button { name } => div()
                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                .child(name)
                .into_any_element(),
        }
    }

    fn engine_add_dialog(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        let mut tabs_row = div()
            .flex()
            .items_center()
            .gap(px(2.))
            .px(px(theme::SPACE_MD))
            .pt(px(8.))
            .flex_none();
        for (tab, label, debug) in [
            (
                EngineAddTab::Download,
                "Download",
                "engine-add-tab-download",
            ),
            (EngineAddTab::Cloud, "Cloud", "engine-add-tab-cloud"),
            (EngineAddTab::Local, "Local", "engine-add-tab-local"),
        ] {
            let selected = self.engines_page.add_tab == tab;
            let tab_el = div()
                .id(debug)
                .debug_selector(move || debug.into())
                .role(Role::Tab)
                .aria_label(t(label))
                .aria_selected(selected)
                .tab_index(0)
                .px(px(12.))
                .py(px(6.))
                .rounded(px(theme::RADIUS_SM))
                .border_b_2()
                .border_color(if selected {
                    theme::primary()
                } else {
                    theme::border().opacity(0.0)
                })
                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                .text_color(if selected {
                    theme::text_bright()
                } else {
                    theme::dimmed()
                })
                .cursor_pointer()
                .hover(|style| style.bg(theme::surface_hover()))
                .child(t(label))
                .on_click(cx.listener(move |view, _, _, cx| {
                    cx.stop_propagation();
                    view.engine_add_dialog_tab(tab, cx);
                }));
            let tab_el = activate_with_key(tab_el, cx, move |view, _, cx| {
                view.engine_add_dialog_tab(tab, cx);
            });
            tabs_row = tabs_row.child(tab_el);
        }

        let mut content = div()
            .id("engine-add-content")
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .overflow_y_scroll()
            .content_start()
            .p(px(theme::SPACE_MD));
        match self.engines_page.add_tab {
            EngineAddTab::Download => {
                if self.engines_page.catalog_loading && self.engines_page.catalog_entries.is_empty()
                {
                    content = content.child(
                        div()
                            .flex()
                            .items_center()
                            .justify_center()
                            .gap(px(8.))
                            .py(px(24.))
                            .text_size(px(theme::scaled_font(theme::FONT_SM)))
                            .text_color(theme::dimmed())
                            .child(icon("loader", 16., theme::primary_light_text()))
                            .child(t("Loading…")),
                    );
                }
                if !self.engines_page.catalog_error.is_empty() {
                    content = content.child(catalog::catalog_error_alert(
                        cx,
                        "engine-add",
                        self.engines_page.catalog_error.clone(),
                        |view, _, cx| view.engine_catalog_retry(cx),
                    ));
                }
                let mut grid = div()
                    .grid()
                    .grid_cols(2)
                    .gap(px(10.))
                    .min_w_0()
                    .content_start();
                for (index, entry) in self.engines_page.catalog_entries.iter().enumerate() {
                    let installed = self.engine_catalog_installed(entry);
                    let job = self.engines_page.downloads.get(&index);
                    let error = self.engines_page.download_errors.get(&index).cloned();
                    let title = if entry.version.is_empty() {
                        entry.name.clone()
                    } else {
                        format!("{} {}", entry.name, entry.version)
                    };
                    let elo = entry
                        .elo
                        .map(|elo| format!("{elo} ELO"))
                        .unwrap_or_else(|| t("ELO ?").to_string());
                    let size = catalog::format_bytes(entry.download_size.unwrap_or(0));
                    let mut card = div()
                        .flex()
                        .flex_col()
                        .gap(px(8.))
                        .p(px(theme::SPACE_SM))
                        .min_w_0()
                        .rounded(px(theme::RADIUS_MD))
                        .border_1()
                        .border_color(theme::border())
                        .bg(theme::surface())
                        .child(
                            div()
                                .text_size(px(theme::scaled_font(10.)))
                                .font_weight(theme::WEIGHT_BOLD)
                                .text_color(theme::dimmed())
                                .child(t("Engine").to_uppercase()),
                        )
                        .child(
                            div()
                                .min_w_0()
                                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                .font_weight(theme::WEIGHT_BOLD)
                                .text_color(theme::text_bright())
                                .child(title),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(6.))
                                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                .text_color(theme::text())
                                .child(icon("trophy", 14., theme::dimmed()))
                                .child(elo),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(6.))
                                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                .text_color(theme::dimmed())
                                .child(icon("database", 14., theme::dimmed()))
                                .child(size),
                        )
                        .child(catalog::install_control(
                            cx,
                            format!("engine-install-{index}"),
                            format!("engine-install-{index}"),
                            installed,
                            job,
                            entry.download_link.is_none(),
                            move |view, _, cx| view.engine_install_catalog(index, cx),
                            move |view, _, cx| view.engine_cancel_catalog_install(index, cx),
                        ));
                    if let Some(error) = error {
                        card = card.child(
                            div()
                                .min_w_0()
                                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                .text_color(theme::danger())
                                .child(error),
                        );
                    }
                    grid = grid.child(card);
                }
                content = content.child(grid);
            }
            EngineAddTab::Cloud => {
                let mut grid = div()
                    .grid()
                    .grid_cols(2)
                    .gap(px(10.))
                    .min_w_0()
                    .content_start();
                for (kind, name, url, debug) in [
                    (
                        "chessdb",
                        "ChessDB",
                        "https://chessdb.cn",
                        "engine-cloud-add-chessdb",
                    ),
                    (
                        "lichess",
                        "Lichess Cloud",
                        "https://lichess.org",
                        "engine-cloud-add-lichess",
                    ),
                ] {
                    let installed = self.engines.iter().any(|engine| engine.kind == kind);
                    let add = primary_button(debug, "Add", "Add engine")
                        .debug_selector(move || debug.into())
                        .when(installed, |button| button.opacity(0.5))
                        .when(!installed, |button| {
                            button.on_click(cx.listener(move |view, _, _, cx| {
                                view.engine_add_cloud(kind, cx);
                            }))
                        });
                    grid = grid.child(
                        div()
                            .id((
                                "engine-cloud-card",
                                if kind == "chessdb" { 0usize } else { 1usize },
                            ))
                            .debug_selector({
                                let debug = format!("engine-cloud-card-{kind}");
                                move || debug.clone()
                            })
                            .flex()
                            .flex_col()
                            .gap(px(8.))
                            .p(px(theme::SPACE_SM))
                            .min_w_0()
                            .rounded(px(theme::RADIUS_MD))
                            .border_1()
                            .border_color(theme::border())
                            .bg(theme::surface())
                            .child(
                                div()
                                    .text_size(px(theme::scaled_font(10.)))
                                    .font_weight(theme::WEIGHT_BOLD)
                                    .text_color(theme::dimmed())
                                    .child(t("Engine").to_uppercase()),
                            )
                            .child(
                                div()
                                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                    .font_weight(theme::WEIGHT_BOLD)
                                    .text_color(theme::text_bright())
                                    .child(name),
                            )
                            .child(
                                div()
                                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                    .text_color(theme::dimmed())
                                    .child(url),
                            )
                            .child(add),
                    );
                }
                content = content.child(grid);
            }
            EngineAddTab::Local => {
                let path_text = self
                    .engines_page
                    .add_path
                    .as_ref()
                    .map(|path| path.display().to_string())
                    .unwrap_or_else(|| t("No binary selected").to_string());
                let status = if self.engines_page.add_loading {
                    Some(format!("{}…", t("Reading engine options")))
                } else {
                    self.engines_page.add_config.as_ref().map(|config| {
                        format!(
                            "{}: {} · {} {}",
                            t("Detected"),
                            if config.name.is_empty() {
                                t("Unnamed engine")
                            } else {
                                &config.name
                            },
                            config.options.len(),
                            t("options")
                        )
                    })
                };
                let mut body = div().flex().flex_col().gap(px(14.)).min_w_0();
                body = body.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(4.))
                        .min_w_0()
                        .child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                .font_weight(theme::WEIGHT_MEDIUM)
                                .child(t("Binary file")),
                        )
                        .child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                .text_color(theme::dimmed())
                                .child(t("Click to select the binary file")),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(8.))
                                .min_w_0()
                                .child(
                                    button("Choose binary…")
                                        .debug_selector(|| "engine-add-choose".into())
                                        .on_click(cx.listener(|view, _, _, cx| {
                                            view.engine_add_choose_binary(cx);
                                        })),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .truncate()
                                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                        .text_color(theme::dimmed())
                                        .child(path_text),
                                ),
                        ),
                );
                if let Some(status) = status {
                    body = body.child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.))
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .text_color(theme::primary_light_text())
                            .when(self.engines_page.add_loading, |row| {
                                row.child(icon("loader", 14., theme::primary_light_text()))
                            })
                            .child(status),
                    );
                }
                if !self.engines_page.add_error.is_empty() {
                    body = body.child(error_banner(self.engines_page.add_error.clone()));
                }
                body = body.child(labeled(t("Name"), self.engines_page.add_name.clone()));
                body = body.child(labeled(t("Elo"), self.engines_page.add_elo.clone()));
                body = body.child(
                    crate::ui::dialog_buttons()
                        .pt(px(4.))
                        .child(activate_with_key(
                            button("Cancel")
                                .debug_selector(|| "engine-add-cancel".into())
                                .on_click(cx.listener(|view, _, window, cx| {
                                    view.engine_close_add_dialog(window, cx);
                                })),
                            cx,
                            |view, window, cx| view.engine_close_add_dialog(window, cx),
                        ))
                        .child(activate_with_key(
                            primary_button("engine-add-confirm", "Add", "Add engine")
                                .debug_selector(|| "engine-add-confirm".into())
                                .when(self.engines_page.add_loading, |d| d.opacity(0.6))
                                .on_click(cx.listener(|view, _, window, cx| {
                                    view.engine_add_confirm(window, cx);
                                })),
                            cx,
                            |view, window, cx| view.engine_add_confirm(window, cx),
                        )),
                );
                content = content.child(body);
            }
        }
        let body = div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .overflow_hidden()
            .child(tabs_row)
            .child(content);
        modal_shell(
            "engine-add-dialog",
            t("Add Engine"),
            |view, window, cx| view.engine_close_add_dialog(window, cx),
            body,
            860.,
            &self.dialog_focus,
            cx,
        )
    }

    fn engine_delete_dialog(&self, id: String, cx: &mut Context<Self>) -> Stateful<Div> {
        let name = self
            .engines
            .iter()
            .find(|engine| engine.id == id)
            .map(|engine| engine.name.clone())
            .unwrap_or_default();
        let body = div()
            .flex()
            .flex_col()
            .gap(px(12.))
            .p(px(theme::SPACE_MD))
            .child(
                div()
                    .text_size(px(theme::scaled_font(theme::FONT_LG)))
                    .font_weight(theme::WEIGHT_BOLD)
                    .child(t("Remove Engine")),
            )
            .child(
                div()
                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                    .text_color(theme::text())
                    .child(format!(
                        "{}: {}",
                        t(crate::brand::REMOVE_ENGINE_MESSAGE),
                        name
                    )),
            )
            .child(
                div()
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(theme::dimmed())
                    .child(t("This action cannot be undone.")),
            )
            .child(
                crate::ui::dialog_buttons()
                    .pt(px(4.))
                    .child(activate_with_key(
                        button("Cancel")
                            .debug_selector(|| "engine-delete-cancel".into())
                            .on_click(cx.listener(|view, _, window, cx| {
                                view.engine_cancel_delete(window, cx);
                            })),
                        cx,
                        |view, window, cx| view.engine_cancel_delete(window, cx),
                    ))
                    .child(activate_with_key(
                        danger_button("engine-delete-confirm", "Remove", "Confirm remove engine")
                            .debug_selector(|| "engine-delete-confirm".into())
                            .on_click(cx.listener(|view, _, window, cx| {
                                view.engine_confirm_delete(window, cx);
                            })),
                        cx,
                        |view, window, cx| view.engine_confirm_delete(window, cx),
                    )),
            );
        modal_shell(
            "engine-delete-dialog",
            t("Remove Engine"),
            |view, window, cx| view.engine_cancel_delete(window, cx),
            body,
            440.,
            &self.dialog_focus,
            cx,
        )
    }

    fn engine_json_dialog(&self, engine: &EngineProfile, cx: &mut Context<Self>) -> Stateful<Div> {
        let json = engine.json_pretty();
        let body = div()
            .flex()
            .flex_col()
            .gap(px(10.))
            .p(px(theme::SPACE_MD))
            .child(
                div()
                    .id("engine-json-view")
                    .debug_selector(|| "engine-json-view".into())
                    .flex()
                    .flex_col()
                    .gap(px(2.))
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .p(px(10.))
                    .rounded(px(theme::RADIUS_SM))
                    .border_1()
                    .border_color(theme::border())
                    .bg(theme::surface_deep())
                    .font_family("monospace")
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(theme::text())
                    .children(json.lines().map(|line| div().child(line.to_string()))),
            )
            .child(
                crate::ui::dialog_buttons()
                    .child(activate_with_key(
                        button("Copy JSON")
                            .debug_selector(|| "engine-json-copy".into())
                            .on_click(cx.listener(|view, _, _, cx| view.engine_copy_json(cx))),
                        cx,
                        |view, _, cx| view.engine_copy_json(cx),
                    ))
                    .child(activate_with_key(
                        button("Close")
                            .debug_selector(|| "engine-json-close".into())
                            .on_click(cx.listener(|view, _, window, cx| {
                                view.engine_close_json(window, cx)
                            })),
                        cx,
                        |view, window, cx| view.engine_close_json(window, cx),
                    )),
            );
        modal_shell(
            "engine-json-dialog",
            t("Edit JSON"),
            |view, window, cx| view.engine_close_json(window, cx),
            body,
            640.,
            &self.dialog_focus,
            cx,
        )
    }
}

fn modal_shell(
    id: &'static str,
    title: &'static str,
    close: fn(&mut Workspace, &mut gpui::Window, &mut gpui::Context<Workspace>),
    body: impl IntoElement,
    width: f32,
    focus: &FocusHandle,
    cx: &mut Context<Workspace>,
) -> Stateful<Div> {
    div()
        .id(id)
        .debug_selector(move || id.into())
        .absolute()
        .inset_0()
        .flex()
        .items_center()
        .justify_center()
        .bg(theme::dim_black())
        .child(
            crate::ui::dialog_card(width)
                .max_h(px(600.))
                .overflow_hidden()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .p(px(theme::SPACE_MD))
                        .border_b_1()
                        .border_color(theme::border())
                        .child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_LG)))
                                .font_weight(theme::WEIGHT_BOLD)
                                .child(t(title)),
                        )
                        .child(activate_with_key(
                            icon_button(format!("{id}-close"), "x", "Close", false, 28.)
                                .track_focus(focus)
                                .on_click(
                                    cx.listener(move |view, _, window, cx| close(view, window, cx)),
                                ),
                            cx,
                            close,
                        )),
                )
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .flex_1()
                        .min_h_0()
                        .overflow_hidden()
                        .child(body),
                ),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Page;

    #[test]
    fn saved_settings_become_uci_options() {
        let profile = EngineProfile {
            settings: vec![
                EngineSetting {
                    name: "Threads".into(),
                    value: serde_json::json!(4),
                },
                EngineSetting {
                    name: "Ponder".into(),
                    value: serde_json::json!(false),
                },
                EngineSetting {
                    name: "SyzygyPath".into(),
                    value: serde_json::json!("/tb"),
                },
                EngineSetting {
                    name: "Clear Hash".into(),
                    value: serde_json::Value::Null,
                },
            ],
            ..Default::default()
        };
        assert_eq!(
            profile.uci_options(),
            [
                ("Threads".to_string(), "4".to_string()),
                ("Ponder".to_string(), "false".to_string()),
                ("SyzygyPath".to_string(), "/tb".to_string()),
            ]
        );
    }
    use crate::bind_keys;
    use crate::catalog::test_support::{MockReply, TestHttp};
    use gpui::{App, Entity, TestAppContext, VisualTestContext};
    use std::time::Instant;

    #[cfg(unix)]
    fn write_engine_script(dir: &Path, name: &str, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(name);
        std::fs::write(&path, body).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    fn wait_until(
        cx: &mut VisualTestContext,
        workspace: &Entity<Workspace>,
        mut check: impl FnMut(&Workspace, &App) -> bool,
    ) {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            cx.executor().advance_clock(Duration::from_millis(25));
            cx.run_until_parked();
            if workspace.read_with(cx, |view, app| check(view, app)) {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for engine state"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn open_workspace<'a>(
        cx: &'a mut TestAppContext,
        profile: &Path,
    ) -> (Entity<Workspace>, &'a mut VisualTestContext) {
        cx.update(bind_keys);
        cx.add_window_view(|window, cx| {
            let mut view = Workspace::new(cx);
            view.load_engine_state_from_dir(profile.to_path_buf(), cx);
            view.focus.focus(window, cx);
            view
        })
    }

    #[test]
    fn uci_option_json_shape_matches_bindings() {
        let config = EngineConfig {
            name: "Test".into(),
            author: "Author".into(),
            options: vec![
                UciOptionConfig::Spin {
                    name: "Hash".into(),
                    default: Some(16),
                    min: Some(1),
                    max: Some(1024),
                },
                UciOptionConfig::Check {
                    name: "OwnBook".into(),
                    default: Some(false),
                },
                UciOptionConfig::Combo {
                    name: "Style".into(),
                    default: Some("Normal".into()),
                    var: vec!["Normal".into(), "Aggressive".into()],
                },
                UciOptionConfig::String {
                    name: "SyzygyPath".into(),
                    default: Some("<empty>".into()),
                },
                UciOptionConfig::Button {
                    name: "Clear Hash".into(),
                },
            ],
        };
        let json = serde_json::to_value(&config).unwrap();
        assert_eq!(
            json["options"][0],
            serde_json::json!({
                "type": "spin",
                "value": { "name": "Hash", "default": 16, "min": 1, "max": 1024 }
            })
        );
        assert_eq!(
            json["options"][1],
            serde_json::json!({ "type": "check", "value": { "name": "OwnBook", "default": false } })
        );
        assert_eq!(
            json["options"][2],
            serde_json::json!({
                "type": "combo",
                "value": { "name": "Style", "default": "Normal", "var": ["Normal", "Aggressive"] }
            })
        );
        assert_eq!(
            json["options"][3],
            serde_json::json!({ "type": "string", "value": { "name": "SyzygyPath", "default": "<empty>" } })
        );
        assert_eq!(
            json["options"][4],
            serde_json::json!({ "type": "button", "value": { "name": "Clear Hash" } })
        );
        let roundtrip: EngineConfig = serde_json::from_value(json).unwrap();
        assert_eq!(roundtrip, config);
    }

    #[test]
    fn required_defaults_and_optional_setting_reset() {
        let mut engine = EngineProfile {
            config: Some(EngineConfig {
                name: "Test".into(),
                author: String::new(),
                options: vec![
                    UciOptionConfig::Spin {
                        name: "MultiPV".into(),
                        default: Some(1),
                        min: Some(1),
                        max: Some(5),
                    },
                    UciOptionConfig::Spin {
                        name: "Threads".into(),
                        default: Some(2),
                        min: Some(1),
                        max: Some(8),
                    },
                    UciOptionConfig::Spin {
                        name: "Hash".into(),
                        default: Some(128),
                        min: Some(1),
                        max: Some(1024),
                    },
                    UciOptionConfig::Check {
                        name: "OwnBook".into(),
                        default: Some(false),
                    },
                ],
            }),
            ..Default::default()
        };
        engine.merge_missing_required();
        assert_eq!(engine.setting_i64("MultiPV", 1), 1);
        assert_eq!(engine.setting_i64("Threads", 0), 2);
        assert_eq!(engine.setting_i64("Hash", 0), 128);
        engine.apply_setting(
            "Hash",
            serde_json::Value::Number(64.into()),
            &serde_json::Value::Number(128.into()),
        );
        assert_eq!(engine.setting_i64("Hash", 0), 64);
        engine.apply_setting(
            "OwnBook",
            serde_json::Value::Bool(true),
            &serde_json::Value::Bool(false),
        );
        assert!(engine.setting_bool("OwnBook", false));
        engine.apply_setting(
            "OwnBook",
            serde_json::Value::Bool(false),
            &serde_json::Value::Bool(false),
        );
        assert!(engine.setting_value("OwnBook").is_none());
        engine.reset_settings();
        assert_eq!(engine.settings.len(), 3);
        assert_eq!(engine.setting_i64("Hash", 0), 128);
    }

    #[cfg(unix)]
    #[gpui::test]
    fn add_edit_persist_reload_delete_engine(cx: &mut TestAppContext) {
        let scratch = tempfile::tempdir().unwrap();
        let profile = tempfile::tempdir().unwrap();
        let script = write_engine_script(
            scratch.path(),
            "scripted-engine.sh",
            r#"#!/bin/sh
LOG="$(dirname "$0")/engine.log"
while IFS= read -r cmd; do
  printf '%s\n' "$cmd" >> "$LOG"
  case "$cmd" in
    uci)
      printf 'id name ScriptedEngine 1.0\n'
      printf 'id author Test Author\n'
      printf 'option name Hash type spin default 32 min 1 max 1024\n'
      printf 'option name Threads type spin default 2 min 1 max 64\n'
      printf 'option name MultiPV type spin default 1 min 1 max 5\n'
      printf 'option name OwnBook type check default false\n'
      printf 'option name Style type combo default Normal var Normal var Aggressive\n'
      printf 'option name SyzygyPath type string default <empty>\n'
      printf 'option name UCI_Chess960 type check default false\n'
      printf 'option name Clear Hash type button\n'
      printf 'uciok\n'
      ;;
    isready) printf 'readyok\n' ;;
    quit) exit 0 ;;
  esac
done
"#,
        );

        let (workspace, cx) = open_workspace(cx, profile.path());
        workspace.update(cx, |view, cx| view.navigate_sidebar(Page::Engines, cx));
        cx.run_until_parked();
        assert!(cx.debug_bounds("engines-page").is_some());
        assert!(cx.debug_bounds("engine-card-0").is_none());

        // Open the Add Engine dialog through the UI and feed it the scripted
        // binary (the file picker is replaced by the same selection hook).
        let add = cx.debug_bounds("engine-add").unwrap().center();
        cx.simulate_click(add, Default::default());
        cx.run_until_parked();
        assert!(cx.debug_bounds("engine-add-dialog").is_some());
        let local = cx.debug_bounds("engine-add-tab-local").unwrap().center();
        cx.simulate_click(local, Default::default());
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            view.engine_add_set_binary(script.clone(), cx);
        });
        wait_until(cx, &workspace, |view, _| {
            view.engines_page.add_config.is_some() && !view.engines_page.add_loading
        });
        let config =
            workspace.read_with(cx, |view, _| view.engines_page.add_config.clone().unwrap());
        assert_eq!(config.name, "ScriptedEngine 1.0");
        assert_eq!(config.author, "Test Author");
        assert_eq!(config.options.len(), 8);
        let confirm = cx.debug_bounds("engine-add-confirm").unwrap().center();
        cx.simulate_click(confirm, Default::default());
        cx.run_until_parked();
        workspace.read_with(cx, |view, _| {
            assert_eq!(view.engines.len(), 1);
            let engine = &view.engines[0];
            assert_eq!(engine.name, "ScriptedEngine 1.0");
            assert_eq!(engine.path, script);
            assert_eq!(engine.setting_i64("Hash", 0), 32);
            assert_eq!(engine.setting_i64("Threads", 0), 2);
            assert_eq!(engine.multi_pv(), 1);
            assert_eq!(engine.config.as_ref().unwrap().options.len(), 8);
        });
        assert!(profile.path().join("engines.json").is_file());
        assert!(cx.debug_bounds("engine-card-0").is_some());

        // Edit via the widgets / methods.
        let multipv3 = cx.debug_bounds("engine-multipv-3").unwrap().center();
        cx.simulate_click(multipv3, Default::default());
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            view.engine_step_spin("Hash", 1, cx);
            view.engine_set_check("OwnBook", true, cx);
            view.engine_set_combo("Style", "Aggressive".into(), cx);
            view.engine_set_string("SyzygyPath", "/tmp/tb".into(), cx);
            view.engines_page.name.update(cx, |field, cx| {
                field.set_text("Renamed Engine".into(), cx);
            });
        });
        cx.run_until_parked();
        workspace.read_with(cx, |view, _| {
            let engine = &view.engines[0];
            assert_eq!(engine.name, "Renamed Engine");
            assert_eq!(engine.setting_i64("Hash", 0), 33);
            assert!(engine.setting_bool("OwnBook", false));
            assert_eq!(engine.setting_string("Style", ""), "Aggressive");
            assert_eq!(engine.setting_string("SyzygyPath", ""), "/tmp/tb");
            assert_eq!(engine.multi_pv(), 3);
        });
        workspace.update_in(cx, |view, window, cx| view.engine_open_json(window, cx));
        cx.run_until_parked();
        assert!(cx.debug_bounds("engine-json-view").is_some());
        workspace.update_in(cx, |view, window, cx| view.engine_close_json(window, cx));
        cx.run_until_parked();
        assert!(cx.debug_bounds("engine-json-view").is_none());

        // Reload from the profile in a fresh workspace: settings survive and
        // the engine is not started automatically.
        let log_path = scratch.path().join("engine.log");
        let log_before = std::fs::read_to_string(&log_path).unwrap_or_default();
        let (reloaded, cx2) = open_workspace(cx, profile.path());
        cx2.run_until_parked();
        reloaded.read_with(cx2, |view, _| {
            assert_eq!(view.engines.len(), 1);
            let engine = &view.engines[0];
            assert_eq!(engine.name, "Renamed Engine");
            assert_eq!(engine.path, script);
            assert_eq!(engine.multi_pv(), 3);
            assert_eq!(engine.setting_i64("Hash", 0), 33);
            assert!(engine.setting_bool("OwnBook", false));
            assert_eq!(engine.setting_string("Style", ""), "Aggressive");
            assert_eq!(engine.config.as_ref().unwrap().author, "Test Author");
        });
        assert_eq!(
            std::fs::read_to_string(&log_path).unwrap_or_default(),
            log_before,
            "loading saved engines must not execute them"
        );

        // Delete requires confirmation; cancel keeps the engine.
        reloaded.update_in(cx2, |view, window, cx| {
            view.navigate_sidebar(Page::Engines, cx);
            let id = view.engines[0].id.clone();
            view.engine_request_delete(id, window, cx);
        });
        cx2.run_until_parked();
        assert!(cx2.debug_bounds("engine-delete-dialog").is_some());
        let cancel = cx2.debug_bounds("engine-delete-cancel").unwrap().center();
        cx2.simulate_click(cancel, Default::default());
        cx2.run_until_parked();
        reloaded.read_with(cx2, |view, _| assert_eq!(view.engines.len(), 1));
        reloaded.update_in(cx2, |view, window, cx| {
            let id = view.engines[0].id.clone();
            view.engine_request_delete(id, window, cx);
        });
        cx2.run_until_parked();
        let confirm_delete = cx2.debug_bounds("engine-delete-confirm").unwrap().center();
        cx2.simulate_click(confirm_delete, Default::default());
        cx2.run_until_parked();
        reloaded.read_with(cx2, |view, _| {
            assert!(view.engines.is_empty());
            assert!(view.engines_page.selected.is_none());
        });

        let (third, cx3) = open_workspace(cx2, profile.path());
        cx3.run_until_parked();
        third.read_with(cx3, |view, _| assert!(view.engines.is_empty()));
    }

    #[cfg(unix)]
    #[test]
    fn handshake_reports_missing_or_broken_engine_without_leaking_processes() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let missing = runtime.block_on(fetch_uci_config(PathBuf::from("/nonexistent/engine")));
        assert!(missing.unwrap_err().contains("engine not found"));

        let scratch = tempfile::tempdir().unwrap();
        let script = write_engine_script(
            scratch.path(),
            "broken.sh",
            "#!/bin/sh\nwhile IFS= read -r cmd; do case \"$cmd\" in uci) exit 1 ;; esac; done\n",
        );
        let error = runtime.block_on(fetch_uci_config_timeout(script, Duration::from_secs(5)));
        assert!(error.unwrap_err().contains("disconnected"));

        let hang = write_engine_script(
            scratch.path(),
            "hang.sh",
            "#!/bin/sh\nwhile IFS= read -r cmd; do case \"$cmd\" in uci) sleep 30 ;; esac; done\n",
        );
        let started = SystemTime::now();
        let error = runtime.block_on(fetch_uci_config_timeout(hang, Duration::from_millis(250)));
        assert!(error.unwrap_err().contains("timed out"));
        assert!(started.elapsed().unwrap() < Duration::from_secs(3));
    }

    #[cfg(unix)]
    #[gpui::test]
    fn add_engine_download_catalog_installs_detects_options_and_selects(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let script = r#"#!/bin/sh
while IFS= read -r cmd; do
  case "$cmd" in
    uci)
      printf 'id name Catalog Engine 1.0\n'
      printf 'id author Test Author\n'
      printf 'option name Hash type spin default 64 min 1 max 1024\n'
      printf 'option name Threads type spin default 4 min 1 max 64\n'
      printf 'option name MultiPV type spin default 2 min 1 max 5\n'
      printf 'uciok\n'
      ;;
    isready) printf 'readyok\n' ;;
    quit) exit 0 ;;
  esac
done
"#;
        let catalog = serde_json::json!([
            {
                "name": "Catalog Engine",
                "version": "1.0",
                "os": platform_os(),
                "bmi2": is_bmi2_compatible(),
                "image": null,
                "downloadLink": "https://example.test/catalog-engine.sh",
                "path": "catalog-engine.sh",
                "elo": 3200,
                "downloadSize": 2048
            },
            {
                "name": "Other OS",
                "version": "1",
                "os": "plan9",
                "bmi2": false,
                "downloadLink": "https://example.test/other",
                "path": "other",
                "elo": 1,
                "downloadSize": 1
            }
        ]);
        let http = TestHttp::new(vec![
            MockReply::json(catalog),
            MockReply::bytes(script.as_bytes().to_vec()),
        ]);
        let (workspace, cx) = open_workspace(cx, profile.path());
        workspace.update(cx, |view, _| {
            view.set_catalog_test_backend(http.clone(), ec_accounts::NetworkPolicy::none());
        });
        workspace.update(cx, |view, cx| view.navigate_sidebar(Page::Engines, cx));
        cx.run_until_parked();
        let add = cx.debug_bounds("engine-add").unwrap().center();
        cx.simulate_click(add, Default::default());
        cx.run_until_parked();
        wait_until(cx, &workspace, |view, _| {
            !view.engines_page.catalog_loading && view.engines_page.catalog_entries.len() == 1
        });
        let requests = http.requests();
        assert_eq!(
            requests[0].url,
            format!(
                "https://www.encroissant.org/engines?os={}&bmi2={}",
                platform_os(),
                is_bmi2_compatible()
            )
        );
        assert!(cx.debug_bounds("engine-install-0").is_some());
        let install = cx.debug_bounds("engine-install-0").unwrap().center();
        cx.simulate_click(install, Default::default());
        cx.run_until_parked();
        wait_until(cx, &workspace, |view, _| {
            view.engines.len() == 1 && view.engines_page.downloads.is_empty()
        });
        workspace.read_with(cx, |view, _| {
            let engine = &view.engines[0];
            assert_eq!(engine.name, "Catalog Engine");
            assert_eq!(engine.version, "1.0");
            assert_eq!(engine.elo, Some(3200));
            assert_eq!(
                engine.path,
                profile.path().join("engines").join("catalog-engine.sh")
            );
            assert_eq!(engine.setting_i64("Hash", 0), 64);
            assert_eq!(engine.setting_i64("Threads", 0), 4);
            assert_eq!(engine.multi_pv(), 2);
            assert!(engine.config.is_some());
            assert_eq!(
                view.engines_page.selected.as_deref(),
                Some(engine.id.as_str())
            );
            assert_eq!(view.engines_page.message, t("Engine added"));
        });
        let binary = profile.path().join("engines/catalog-engine.sh");
        assert!(binary.is_file());
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&binary).unwrap().permissions().mode() & 0o777,
                0o755
            );
        }
        assert!(profile.path().join("engines.json").is_file());
        let before = http.request_count();
        workspace.update(cx, |view, cx| view.engine_install_catalog(0, cx));
        cx.run_until_parked();
        assert_eq!(http.request_count(), before);
    }
    #[gpui::test]
    fn configured_engines_directory_is_used(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let custom = tempfile::tempdir().unwrap();
        crate::files::set_directory(profile.path(), crate::files::ENGINES_DIR_KEY, custom.path())
            .unwrap();
        cx.update(bind_keys);
        let profile_dir = profile.path().to_path_buf();
        let (workspace, _cx) = cx.add_window_view(move |window, cx| {
            let mut view = Workspace::new_with_profile_dir(cx, profile_dir.clone());
            view.load_engine_state_from_dir(profile_dir.clone(), cx);
            view.focus.focus(window, cx);
            view
        });
        _cx.run_until_parked();
        workspace.read_with(_cx, |view, _| {
            assert_eq!(view.engine_dir(), Some(custom.path().to_path_buf()));
            assert_eq!(
                view.engines_page.profile_dir.as_deref(),
                Some(profile.path())
            );
        });
    }

    #[test]
    fn react_remote_engine_shape_roundtrips() {
        let value = serde_json::json!({
            "type": "chessdb",
            "id": "react-chessdb",
            "name": "ChessDB",
            "url": "https://chessdb.cn",
            "image": null,
            "loaded": null,
            "settings": null
        });
        let profile: EngineProfile = serde_json::from_value(value).unwrap();
        assert_eq!(profile.kind, "chessdb");
        assert_eq!(profile.id, "react-chessdb");
        assert_eq!(profile.name, "ChessDB");
        assert_eq!(profile.url, "https://chessdb.cn");
        assert!(profile.loaded);
        assert!(profile.settings.is_empty());
        assert!(profile.is_remote());
        assert!(!profile.missing());
        let stored = serde_json::to_value(&profile).unwrap();
        assert_eq!(stored["type"], "chessdb");
        assert_eq!(stored["url"], "https://chessdb.cn");
        assert_eq!(stored["loaded"], true);
        assert!(stored.get("path").is_none());
        assert!(stored.get("version").is_none());
        assert!(stored.get("elo").is_none());
        assert!(stored.get("config").is_none());

        let lichess = serde_json::json!({
            "type": "lichess",
            "name": "Lichess Cloud",
            "url": "https://lichess.org",
            "loaded": true,
            "settings": [{"name": "MultiPV", "value": "2"}]
        });
        let profile: EngineProfile = serde_json::from_value(lichess).unwrap();
        assert!(profile.is_remote());
        assert_eq!(profile.multi_pv(), 2);
    }

    #[gpui::test]
    fn cloud_tab_adds_persists_and_reloads_remote_engines(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let (workspace, cx) = open_workspace(cx, profile.path());
        workspace.update(cx, |view, cx| view.navigate_sidebar(Page::Engines, cx));
        cx.run_until_parked();
        let add = cx.debug_bounds("engine-add").unwrap().center();
        cx.simulate_click(add, Default::default());
        cx.run_until_parked();
        assert!(cx.debug_bounds("engine-add-dialog").is_some());
        for id in [
            "engine-add-tab-download",
            "engine-add-tab-cloud",
            "engine-add-tab-local",
        ] {
            assert!(cx.debug_bounds(id).is_some(), "missing add tab {id}");
        }
        let cloud = cx.debug_bounds("engine-add-tab-cloud").unwrap().center();
        cx.simulate_click(cloud, Default::default());
        cx.run_until_parked();
        for id in [
            "engine-cloud-card-chessdb",
            "engine-cloud-card-lichess",
            "engine-cloud-add-chessdb",
            "engine-cloud-add-lichess",
        ] {
            assert!(cx.debug_bounds(id).is_some(), "missing cloud control {id}");
        }
        let add_chessdb = cx
            .debug_bounds("engine-cloud-add-chessdb")
            .unwrap()
            .center();
        cx.simulate_click(add_chessdb, Default::default());
        cx.run_until_parked();
        workspace.read_with(cx, |view, _| {
            assert_eq!(view.engines.len(), 1);
            let engine = &view.engines[0];
            assert_eq!(engine.kind, "chessdb");
            assert_eq!(engine.name, "ChessDB");
            assert_eq!(engine.url, "https://chessdb.cn");
            assert!(engine.is_remote());
            assert!(engine.loaded);
            assert_eq!(engine.multi_pv(), 1);
            assert_eq!(
                engine.settings[0],
                EngineSetting {
                    name: "MultiPV".into(),
                    value: serde_json::json!("1"),
                }
            );
            assert_eq!(
                view.engines_page.selected.as_deref(),
                Some(engine.id.as_str())
            );
        });
        // The Cloud card disables Add once that remote type is saved.
        let add_chessdb = cx
            .debug_bounds("engine-cloud-add-chessdb")
            .unwrap()
            .center();
        cx.simulate_click(add_chessdb, Default::default());
        cx.run_until_parked();
        workspace.read_with(cx, |view, _| assert_eq!(view.engines.len(), 1));
        let add_lichess = cx
            .debug_bounds("engine-cloud-add-lichess")
            .unwrap()
            .center();
        cx.simulate_click(add_lichess, Default::default());
        cx.run_until_parked();
        workspace.read_with(cx, |view, _| {
            assert_eq!(view.engines.len(), 2);
            assert_eq!(view.engines[1].kind, "lichess");
            assert_eq!(view.engines[1].name, "Lichess Cloud");
            assert_eq!(view.engines[1].url, "https://lichess.org");
            assert_eq!(
                view.engines_page.selected.as_deref(),
                Some(view.engines[1].id.as_str())
            );
        });
        // Remote settings show the compact cloud panel.
        cx.simulate_keystrokes("escape");
        cx.run_until_parked();
        let first_card = cx.debug_bounds("engine-card-0").unwrap().center();
        cx.simulate_click(first_card, Default::default());
        cx.run_until_parked();
        assert!(cx.debug_bounds("engine-remove").is_some());
        assert!(cx.debug_bounds("engine-detect-options").is_none());
        let stored: serde_json::Value =
            serde_json::from_slice(&std::fs::read(profile.path().join("engines.json")).unwrap())
                .unwrap();
        assert_eq!(stored["version"], 1);
        assert_eq!(stored["engines"].as_array().unwrap().len(), 2);
        assert_eq!(stored["engines"][0]["type"], "chessdb");
        assert_eq!(stored["engines"][0]["url"], "https://chessdb.cn");
        assert!(stored["engines"][0].get("path").is_none());
        assert_eq!(stored["engines"][1]["type"], "lichess");
        assert_eq!(stored["engines"][1]["url"], "https://lichess.org");
        assert!(stored["engines"][1].get("config").is_none());

        let (reloaded, cx2) = open_workspace(cx, profile.path());
        cx2.run_until_parked();
        reloaded.read_with(cx2, |view, _| {
            assert_eq!(view.engines.len(), 2);
            assert_eq!(view.engines[0].kind, "chessdb");
            assert_eq!(view.engines[0].url, "https://chessdb.cn");
            assert_eq!(view.engines[1].kind, "lichess");
            assert_eq!(view.engines[1].name, "Lichess Cloud");
            assert_eq!(view.engines[1].multi_pv(), 1);
            assert_eq!(
                view.engines_page.selected.as_deref(),
                Some(view.engines[0].id.as_str())
            );
        });
    }
}
