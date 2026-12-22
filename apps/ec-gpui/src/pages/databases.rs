//! Databases pages, analysis-board database panel and database game editing.
//!
//! New databases live in the GPUI preview profile's `databases/` directory.
//! Existing databases can be opened explicitly for browsing, but stay
//! read-only at the GPUI layer until the migration gate allows writes to
//! shared libraries (ec-db currently opens DuckDB pools read-write).

use crate::board::{index, piece_path, position};
use crate::catalog::{self, CatalogPhase, InstallJob};
#[path = "fen_editor.rs"]
pub(crate) mod fen_editor;

use crate::document::DatabaseOrigin;
use crate::fonts::SymbolFallback;
use crate::i18n::text as t;
use crate::text_input::TextField;
use crate::theme;
use crate::ui::{
    button, card, icon, icon_button, light_button, option_chip, primary_button, segment,
    segment_group, select_option, select_trigger, tooltip_owned,
};
use crate::{Document, Page, PanelTab, Workspace};
use chrono::{Datelike, NaiveDate};
use ec_accounts::{
    AccessToken, AccountsError, CancelToken as AccountsCancelToken,
    CancelToken as CatalogCancelToken, DatabaseCatalogEntry, ExplorerClient, ExplorerEndpoint,
    ExplorerError, HttpClient, LichessExplorerOptions, LichessGameSpeed, LichessRating,
    MastersExplorerOptions, NetworkPolicy, PlayerColor, PositionGame, PositionMove,
    ReqwestHttpClient, database_target_path,
};
use ec_db::scoutfish::{
    ConditionRule, ConditionRuleType, PIECES, QueryMode as ScoutfishMode, STM_OPTIONS,
    ScoutfishCondition, ScoutfishQueryState, build_imbalance, build_material, build_scoutfish_json,
    build_scoutfish_json_string, change_query_mode, create_empty_condition, create_empty_rule,
    get_available_rule_types, get_default_query_state, get_duplicate_rule_types,
    has_duplicate_rules, parse_imbalance, parse_material, parse_piece_counts,
    serialize_piece_counts,
};
use ec_db::{
    CancelToken, DatabaseInfo, DbError, DbProgressEvent, DbProgressSink, DbService, Event,
    GameQuery, GameSort, NormalizedGame, Outcome, Player, PlayerGameInfo, PlayerQuery, PlayerSort,
    PositionQueryJs, PositionStats, QueryOptions, Sides, SortDirection, TournamentQuery,
    TournamentSort, channel_sink,
};
use ec_domain::Tree;
use gpui::{
    AnyElement, App, Context, Div, Entity, MouseButton, Role, Stateful, UniformListScrollHandle,
    div, img, prelude::*, px, relative, uniform_list,
};
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const STATE_FILE: &str = "databases.json";
pub(crate) const PANEL_OPTIONS_FILE: &str = "database-panel.json";
pub(crate) const PANEL_OPTIONS_VERSION: u32 = 1;
const PANEL_DEBOUNCE_MS: u64 = 50;
const PANEL_PAGE_SIZE: i32 = 20;
const MIN_EXPLORER_YEAR: i32 = 1952;
const CLIENT_VERSION: Option<&str> = Some(env!("CARGO_PKG_VERSION"));
const DEFAULT_FEN: &str = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1";
const GAME_ROW_HEIGHT: f32 = 46.;
const PLAYER_ROW_HEIGHT: f32 = 36.;
const TOURNAMENT_ROW_HEIGHT: f32 = 36.;

/// Database source selected in the analysis-board Database panel (React
/// `currentDbTypeAtom`, tab-scoped, default Local).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum DbPanelSource {
    #[default]
    Local,
    LichessAll,
    LichessMasters,
}

impl DbPanelSource {
    fn is_explorer(self) -> bool {
        !matches!(self, Self::Local)
    }

    fn label(self) -> &'static str {
        match self {
            Self::Local => "Local",
            Self::LichessAll => "Lichess All",
            Self::LichessMasters => "Lichess Masters",
        }
    }

    fn key(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::LichessAll => "lichess",
            Self::LichessMasters => "masters",
        }
    }
}

/// Database panel sub-tab (React `currentDbTabAtom`, tab-scoped, default
/// Stats).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum DbPanelTab {
    #[default]
    Stats,
    Games,
    Options,
}

impl DbPanelTab {
    fn label(self) -> &'static str {
        match self {
            Self::Stats => "Stats",
            Self::Games => "Games",
            Self::Options => "Options",
        }
    }

    fn key(self) -> &'static str {
        match self {
            Self::Stats => "stats",
            Self::Games => "games",
            Self::Options => "options",
        }
    }
}

/// React `currentLocalOptionsAtom` shape (tab-scoped filters). Text fields
/// keep the raw input; [`build_local_panel_query`] validates dates/ELO ranges.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LocalPanelOptions {
    pub player1: String,
    pub player2: String,
    pub elo1_min: String,
    pub elo1_max: String,
    pub elo2_min: String,
    pub elo2_max: String,
    pub tournament: String,
    pub start_date: String,
    pub end_date: String,
    pub sides: Sides,
    pub outcome: Option<String>,
}

impl Default for LocalPanelOptions {
    fn default() -> Self {
        Self {
            player1: String::new(),
            player2: String::new(),
            elo1_min: String::new(),
            elo1_max: String::new(),
            elo2_min: String::new(),
            elo2_max: String::new(),
            tournament: String::new(),
            start_date: String::new(),
            end_date: String::new(),
            sides: Sides::WhiteBlack,
            outcome: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct StoredPanelOptions {
    #[serde(default)]
    pub(crate) version: u32,
    #[serde(default = "LichessExplorerOptions::react_defaults")]
    pub(crate) lichess: LichessExplorerOptions,
    #[serde(default)]
    pub(crate) masters: MastersExplorerOptions,
}

impl Default for StoredPanelOptions {
    fn default() -> Self {
        Self {
            version: PANEL_OPTIONS_VERSION,
            lichess: LichessExplorerOptions::react_defaults(),
            masters: MastersExplorerOptions::react_defaults(),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
struct ExplorerKey {
    source: DbPanelSource,
    fen: String,
    lichess: Option<LichessExplorerOptions>,
    masters: Option<MastersExplorerOptions>,
}

#[derive(Clone, Debug, PartialEq)]
struct OpeningRow {
    move_: String,
    total: f64,
    white: f64,
    draw: f64,
    black: f64,
}

#[derive(Clone, Debug)]
enum PanelExplorerError {
    Explorer(ExplorerError),
    Cancelled,
}

impl PanelExplorerError {
    fn text(&self) -> String {
        match self {
            Self::Explorer(error) => panel_explorer_error_text(error),
            Self::Cancelled => t("Operation cancelled").to_string(),
        }
    }
}

#[derive(Default, Clone, Serialize, Deserialize)]
pub(crate) struct DatabaseProfileState {
    #[serde(default)]
    pub(crate) opened: Vec<PathBuf>,
    #[serde(default)]
    pub(crate) reference: Option<PathBuf>,
    /// Per-database persistence for the Games filter panel disclosure.
    #[serde(default)]
    pub(crate) filters_open: BTreeMap<String, bool>,
}

/// Owned runtime + `ec-db` service. All blocking DuckDB work runs on the
/// runtime's blocking pool; long jobs expose progress through a bounded sink.
pub(crate) struct DatabaseService {
    pub(crate) runtime: tokio::runtime::Runtime,
    pub(crate) db: DbService,
    pub(crate) extension: Option<PathBuf>,
    pub(crate) extension_error: Option<String>,
}

impl Databases {
    #[cfg(test)]
    pub(crate) fn panel_stats_error(&self) -> Option<String> {
        self.panel.stats_error.clone()
    }
}

impl Workspace {
    /// Perf-recorder hook: import a PGN into a disposable managed database
    /// without going through the add-database dialog.
    pub(crate) fn perf_start_import(
        &mut self,
        pgn: PathBuf,
        cx: &mut Context<Self>,
    ) -> Result<PathBuf, String> {
        let Some(dir) = self.database_dir() else {
            return Err("database storage directory unavailable".into());
        };
        std::fs::create_dir_all(&dir).map_err(|error| error.to_string())?;
        let dest = dir.join("perf-db.duckdb");
        if dest.exists() {
            std::fs::remove_file(&dest).map_err(|error| error.to_string())?;
        }
        self.start_import_job(vec![pgn], dest.clone(), "Perf DB".into(), None, cx);
        Ok(dest)
    }

    pub(crate) fn perf_database_busy(&self) -> bool {
        self.databases.job.is_some()
    }

    pub(crate) fn perf_database_error(&self) -> String {
        self.databases.error.clone()
    }

    /// `(loading, loaded_rows, total_games, error)` for the open database view.
    pub(crate) fn perf_games_state(&self) -> Option<(bool, usize, usize, String)> {
        self.databases.view.as_ref().map(|view| {
            (
                view.games_loading,
                view.games.len(),
                view.games_count.unwrap_or(view.games.len() as i32).max(0) as usize,
                view.games_error.clone(),
            )
        })
    }
}

impl DatabaseService {
    fn new() -> Self {
        let resolved = resolve_aix_extension();
        let (extension, extension_error) = match resolved {
            Some(path) => match Self::probe(&path) {
                Ok(()) => (Some(path), None),
                Err(error) => (
                    None,
                    Some(format!(
                        "{}{}: {error}",
                        t("The AIX extension could not be loaded on this platform."),
                        path.display()
                    )),
                ),
            },
            None => (
                None,
                Some(
                    t("aixchess.duckdb_extension was not found next to the application resources.")
                        .to_string(),
                ),
            ),
        };
        let db = match &extension {
            Some(path) => DbService::with_extension_path(path.clone()),
            None => DbService::default(),
        };
        Self::from_parts(db, extension, extension_error)
    }

    /// A service without the AIX extension, whatever this machine has installed.
    #[cfg(test)]
    pub(crate) fn without_extension() -> Self {
        Self::from_parts(DbService::default(), None, None)
    }

    fn from_parts(
        db: DbService,
        extension: Option<PathBuf>,
        extension_error: Option<String>,
    ) -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("ec-db")
            .enable_all()
            .build()
            .expect("failed to create database runtime");
        Self {
            runtime,
            db,
            extension,
            extension_error,
        }
    }

    /// Probes that DuckDB on this host can actually load `path` by opening a
    /// scratch database built without the extension and then re-opening it
    /// through a service configured with `path`.
    ///
    /// Results are cached per path for the process lifetime: probing loads the
    /// extension into a scratch DuckDB and can be slow (or wait on a loader
    /// error for an incompatible build) without changing for the same file.
    pub(crate) fn probe(path: &Path) -> Result<(), String> {
        use std::collections::HashMap;
        use std::sync::{Mutex, OnceLock};
        static CACHE: OnceLock<Mutex<HashMap<PathBuf, Result<(), String>>>> = OnceLock::new();
        let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
        if let Ok(guard) = cache.lock()
            && let Some(result) = guard.get(path)
        {
            return result.clone();
        }
        let result = Self::probe_uncached(path);
        if let Ok(mut guard) = cache.lock() {
            guard.insert(path.to_path_buf(), result.clone());
        }
        result
    }

    fn probe_uncached(path: &Path) -> Result<(), String> {
        if !path.is_file() {
            return Err(format!("not found at {}", path.display()));
        }
        check_extension_platform(path)?;
        let scratch = tempfile::tempdir().map_err(|error| error.to_string())?;
        let pgn = scratch.path().join("probe.pgn");
        std::fs::write(
            &pgn,
            "[White \"A\"]\n[Black \"B\"]\n[Result \"*\"]\n\n1. e4 *\n",
        )
        .map_err(|error| error.to_string())?;
        let file = scratch.path().join("probe.duckdb");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|error| error.to_string())?;
        let seed = DbService::default();
        runtime
            .block_on(seed.convert_pgn(
                vec![pgn],
                file.clone(),
                None,
                "Probe".into(),
                None,
                Arc::new(ec_db::NoopProgressSink),
                CancelToken::new(),
            ))
            .map_err(|error| error.to_string())?;
        let service = DbService::with_extension_path(path);
        runtime
            .block_on(service.get_db_info(file))
            .map(|_| ())
            .map_err(|error| error.to_string())
    }
}

/// Resolves the packaged AIX extension through the shared installed-app
/// resource resolver (`src/resources.rs`), including legacy `/usr/lib` and
/// `/usr/libexec/en-croissant` copies and `EC_AIX_EXTENSION`.
fn resolve_aix_extension() -> Option<PathBuf> {
    crate::resources::aix_extension_path()
}

/// Rejects a DuckDB extension built for another operating system before
/// handing it to DuckDB (loading a mismatched binary can block for a long
/// loader timeout before failing).
fn check_extension_platform(path: &Path) -> Result<(), String> {
    use std::io::Read;
    let mut file = std::fs::File::open(path).map_err(|error| error.to_string())?;
    let mut magic = [0u8; 4];
    file.read_exact(&mut magic)
        .map_err(|_| format!("extension at {} is too short", path.display()))?;
    let format = if magic == *b"\x7fELF" {
        "ELF"
    } else if magic == [0xcf, 0xfa, 0xed, 0xfe]
        || magic == [0xce, 0xfa, 0xed, 0xfe]
        || magic == [0xca, 0xfe, 0xba, 0xbe]
        || magic == [0xbe, 0xba, 0xfe, 0xca]
    {
        "Mach-O"
    } else if &magic[..2] == b"MZ" {
        "PE"
    } else {
        "unknown"
    };
    let expected = if cfg!(target_os = "macos") {
        "Mach-O"
    } else if cfg!(target_os = "windows") {
        "PE"
    } else {
        "ELF"
    };
    if format != expected {
        return Err(format!(
            "extension at {} is {format}, but this platform requires {expected}",
            path.display()
        ));
    }
    Ok(())
}

struct CancelOnProgressSink {
    inner: Arc<dyn DbProgressSink>,
    threshold: u32,
    token: CancelToken,
}

impl DbProgressSink for CancelOnProgressSink {
    fn emit(&self, event: DbProgressEvent) {
        if let DbProgressEvent::Convert { games, .. } = &event
            && *games >= self.threshold
        {
            self.token.cancel();
        }
        self.inner.emit(event);
    }
}

fn spawn_db_future<T, Fut>(
    cx: &mut Context<Workspace>,
    service: &Arc<DatabaseService>,
    future: Fut,
    handler: impl FnOnce(&mut Workspace, T, &mut Context<Workspace>) + 'static,
) where
    T: Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
{
    let slot = Arc::new(Mutex::new(None::<T>));
    let task_slot = Arc::clone(&slot);
    service.runtime.spawn(async move {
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

fn spawn_db_future_in<T, Fut>(
    cx: &mut Context<Workspace>,
    window: &mut gpui::Window,
    service: &Arc<DatabaseService>,
    future: Fut,
    handler: impl FnOnce(&mut Workspace, &mut gpui::Window, T, &mut Context<Workspace>) + 'static,
) where
    T: Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
{
    let slot = Arc::new(Mutex::new(None::<T>));
    let task_slot = Arc::clone(&slot);
    service.runtime.spawn(async move {
        let value = future.await;
        if let Ok(mut slot) = task_slot.lock() {
            *slot = Some(value);
        }
    });
    let executor = cx.background_executor().clone();
    cx.spawn_in(window, async move |this, cx| {
        loop {
            let value = slot.lock().ok().and_then(|mut slot| slot.take());
            if let Some(value) = value {
                this.update_in(cx, |view, window, cx| {
                    handler(view, window, value, cx);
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

/// Runs an async explorer/HTTP future on a Tokio runtime off the UI thread
/// and delivers the result on the GPUI foreground executor.
fn spawn_panel_runtime_call<T, Fut>(
    cx: &mut Context<Workspace>,
    runtime: &tokio::runtime::Runtime,
    future: Fut,
    handler: impl FnOnce(&mut Workspace, T, &mut Context<Workspace>) + 'static,
) where
    T: Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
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

/// Runs an `ec-db` future on the owned runtime and forwards its progress
/// events from `ec_db::channel_sink` into GPUI state.
fn spawn_progress_task<T, Fut>(
    cx: &mut Context<Workspace>,
    service: &Arc<DatabaseService>,
    token: CancelToken,
    cancel_after_games: Option<u32>,
    build: impl FnOnce(Arc<dyn DbProgressSink>, CancelToken) -> Fut + Send + 'static,
    mut on_event: impl FnMut(&mut Workspace, DbProgressEvent) + 'static,
    mut on_done: impl FnMut(&mut Workspace, Result<T, DbError>, &mut Context<Workspace>) + 'static,
) where
    T: Send + 'static,
    Fut: Future<Output = Result<T, DbError>> + Send + 'static,
{
    let (mut rx, sink) = channel_sink(256);
    let sink: Arc<dyn DbProgressSink> = match cancel_after_games {
        Some(threshold) => Arc::new(CancelOnProgressSink {
            inner: sink,
            threshold,
            token: token.clone(),
        }),
        None => sink,
    };
    let queue = Arc::new(Mutex::new(Vec::<DbProgressEvent>::new()));
    let drain_queue = Arc::clone(&queue);
    service.runtime.spawn(async move {
        while let Some(event) = rx.recv().await {
            if let Ok(mut queue) = drain_queue.lock() {
                queue.push(event);
            }
        }
    });
    let slot = Arc::new(Mutex::new(None::<Result<T, DbError>>));
    let task_slot = Arc::clone(&slot);
    let future = build(sink, token);
    service.runtime.spawn(async move {
        let result = future.await;
        if let Ok(mut slot) = task_slot.lock() {
            *slot = Some(result);
        }
    });
    let executor = cx.background_executor().clone();
    cx.spawn(async move |this, cx| {
        let mut result: Option<Result<T, DbError>> = None;
        let mut waited = false;
        loop {
            let events: Vec<DbProgressEvent> = queue
                .lock()
                .ok()
                .map(|mut queue| queue.drain(..).collect())
                .unwrap_or_default();
            let got = if result.is_none() {
                slot.lock().ok().and_then(|mut slot| slot.take())
            } else {
                None
            };
            if got.is_some() {
                result = got;
                waited = false;
            } else if result.is_some() {
                waited = true;
            }
            if !events.is_empty()
                && this
                    .update(cx, |view, _| {
                        for event in events {
                            on_event(view, event);
                        }
                    })
                    .is_err()
            {
                return;
            }
            if waited && result.is_some() {
                let result = result.take().unwrap();
                let mut done = false;
                if this
                    .update(cx, |view, cx| {
                        on_done(view, result, cx);
                        cx.notify();
                        done = true;
                    })
                    .is_err()
                {
                    return;
                }
                if done {
                    return;
                }
            }
            executor.timer(Duration::from_millis(10)).await;
            if this.update(cx, |_, _| ()).is_err() {
                return;
            }
        }
    })
    .detach();
}

#[derive(Clone)]
pub(crate) struct DatabaseEntry {
    pub(crate) path: PathBuf,
    pub(crate) info: Option<DatabaseInfo>,
    pub(crate) error: String,
    pub(crate) managed: bool,
}

impl DatabaseEntry {
    fn filename(&self) -> String {
        self.path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| self.path.display().to_string())
    }

    fn title(&self) -> String {
        self.info
            .as_ref()
            .map(|info| {
                if info.title.trim().is_empty() {
                    info.filename.clone()
                } else {
                    info.title.clone()
                }
            })
            .unwrap_or_else(|| self.filename())
    }

    fn description(&self) -> String {
        self.info
            .as_ref()
            .map(|info| info.description.clone())
            .unwrap_or_else(|| self.error.clone())
    }

    pub(crate) fn ready(&self) -> Option<&DatabaseInfo> {
        self.info.as_ref().filter(|info| !info.needs_conversion)
    }

    fn is_legacy(&self) -> bool {
        self.info.as_ref().is_some_and(|info| info.needs_conversion)
    }

    fn is_error(&self) -> bool {
        self.info.is_none()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AddTab {
    Web,
    Import,
    Open,
}

struct GameFilterFields {
    player1: Entity<TextField>,
    player2: Entity<TextField>,
    elo1_min: Entity<TextField>,
    elo1_max: Entity<TextField>,
    elo2_min: Entity<TextField>,
    elo2_max: Entity<TextField>,
    event: Entity<TextField>,
    from: Entity<TextField>,
    to: Entity<TextField>,
    position: Entity<TextField>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PositionFilter {
    Fen(String),
    Scoutfish(String),
}

pub(crate) struct ScoutfishModalState {
    pub(crate) state: ScoutfishQueryState,
    pub(crate) show_json: bool,
    selected_piece: Option<char>,
    open_boards: HashSet<(String, usize)>,
    rule_type_open: Option<(String, usize)>,
    collapsed: HashSet<String>,
    fields: RefCell<HashMap<String, Entity<TextField>>>,
}

impl ScoutfishModalState {
    fn new() -> Self {
        Self {
            state: get_default_query_state(),
            show_json: false,
            selected_piece: None,
            open_boards: HashSet::new(),
            rule_type_open: None,
            collapsed: HashSet::new(),
            fields: RefCell::new(HashMap::new()),
        }
    }

    fn clear_fields(&self) {
        self.fields.borrow_mut().clear();
    }
}

pub(crate) struct PositionEditorState {
    pub(crate) open: bool,
    selected_piece: Option<char>,
}

struct PlayerFilterFields {
    min_elo: Entity<TextField>,
    max_elo: Entity<TextField>,
}

enum JobKind {
    Import { dest: PathBuf },
    Legacy { dest: PathBuf },
    AddGames { dest: PathBuf },
}

struct DatabaseJob {
    id: u64,
    kind: JobKind,
    label: String,
    cancel: CancelToken,
    cancelling: bool,
    progress_games: u32,
    progress_elapsed: u32,
    progress_name: Option<String>,
    started: Instant,
    _temp_dir: Option<tempfile::TempDir>,
}

enum JobOutcome {
    Done,
    Cancelled,
    Failed(String),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DbTab {
    Games,
    Players,
    Tournaments,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TournamentTab {
    Games,
    Leaderboard,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TournamentSortField {
    Date,
    PlyCount,
}

#[derive(Default)]
struct GameSelection {
    ids: HashSet<i32>,
}

pub(crate) struct DatabaseViewState {
    pub(crate) path: PathBuf,
    title: String,
    managed: bool,
    tab: DbTab,
    // Games
    games: Vec<NormalizedGame>,
    games_count: Option<i32>,
    games_loading: bool,
    games_error: String,
    games_generation: u64,
    games_page: i32,
    games_page_size: i32,
    games_sort: GameSort,
    games_direction: SortDirection,
    filter_sides: Sides,
    filter_outcome: Option<String>,
    filters_open: bool,
    games_selection: GameSelection,
    selected_game: Option<usize>,
    selected_game_id: Option<i32>,
    preview_tree: Option<Tree>,
    // Players
    players: Vec<Player>,
    players_count: Option<i32>,
    players_loading: bool,
    players_error: String,
    players_generation: u64,
    players_debounce: u64,
    players_page: i32,
    players_page_size: i32,
    players_sort: PlayerSort,
    players_direction: SortDirection,
    selected_player: Option<usize>,
    selected_player_name: Option<String>,
    player_info: Option<PlayerGameInfo>,
    player_info_loading: bool,
    player_info_error: String,
    player_info_generation: u64,
    player_progress: Option<f64>,
    // Tournaments
    tournaments: Vec<Event>,
    tournaments_count: Option<i32>,
    tournaments_loading: bool,
    tournaments_error: String,
    tournaments_generation: u64,
    tournaments_debounce: u64,
    tournaments_page: i32,
    tournaments_page_size: i32,
    tournaments_sort: TournamentSort,
    tournaments_direction: SortDirection,
    selected_tournament: Option<usize>,
    selected_tournament_name: Option<String>,
    tournament_games: Vec<NormalizedGame>,
    tournament_games_loading: bool,
    tournament_games_error: String,
    tournament_games_generation: u64,
    tournament_tab: TournamentTab,
    tournament_page: i32,
    tournament_page_size: i32,
    tournament_sort: TournamentSortField,
    tournament_direction: SortDirection,
}

impl DatabaseViewState {
    fn new(path: PathBuf, title: String, managed: bool) -> Self {
        Self {
            path,
            title,
            managed,
            tab: DbTab::Games,
            games: Vec::new(),
            games_count: None,
            games_loading: false,
            games_error: String::new(),
            games_generation: 0,
            games_page: 1,
            games_page_size: 25,
            games_sort: GameSort::Date,
            games_direction: SortDirection::Desc,
            filter_sides: Sides::WhiteBlack,
            filter_outcome: None,
            filters_open: false,
            games_selection: GameSelection::default(),
            selected_game: None,
            selected_game_id: None,
            preview_tree: None,
            players: Vec::new(),
            players_count: None,
            players_loading: false,
            players_error: String::new(),
            players_generation: 0,
            players_debounce: 0,
            players_page: 1,
            players_page_size: 25,
            players_sort: PlayerSort::Name,
            players_direction: SortDirection::Asc,
            selected_player: None,
            selected_player_name: None,
            player_info: None,
            player_info_loading: false,
            player_info_error: String::new(),
            player_info_generation: 0,
            player_progress: None,
            tournaments: Vec::new(),
            tournaments_count: None,
            tournaments_loading: false,
            tournaments_error: String::new(),
            tournaments_generation: 0,
            tournaments_debounce: 0,
            tournaments_page: 1,
            tournaments_page_size: 25,
            tournaments_sort: TournamentSort::Name,
            tournaments_direction: SortDirection::Asc,
            selected_tournament: None,
            selected_tournament_name: None,
            tournament_games: Vec::new(),
            tournament_games_loading: false,
            tournament_games_error: String::new(),
            tournament_games_generation: 0,
            tournament_tab: TournamentTab::Games,
            tournament_page: 1,
            tournament_page_size: 10,
            tournament_sort: TournamentSortField::Date,
            tournament_direction: SortDirection::Asc,
        }
    }
}

struct CollectionDialog {
    kind: CollectionDialogKind,
    file: PathBuf,
    ids: Vec<i32>,
    title: String,
    create_new: bool,
    destination: Option<PathBuf>,
    error: String,
}

enum CollectionDialogKind {
    Copy,
    Delete,
}

struct DatabasePanelState {
    fen: String,
    reference: Option<PathBuf>,
    source: DbPanelSource,
    tab: DbPanelTab,
    local: LocalPanelOptions,
    generation: u64,
    games_generation: u64,
    debounce_generation: u64,
    cancel: Option<CancelToken>,
    stats: Vec<PositionStats>,
    stats_games_len: usize,
    loading_stats: bool,
    stats_error: Option<String>,
    stats_done: Option<(PathBuf, String)>,
    games: Vec<NormalizedGame>,
    games_count: Option<i32>,
    games_page: i32,
    loading_games: bool,
    games_error: Option<String>,
    games_done: Option<(PathBuf, String, i32)>,
    selected_game: Option<usize>,
    selected_game_id: Option<i32>,
    explorer_generation: u64,
    explorer_cancel: Option<AccountsCancelToken>,
    explorer_attempt_key: Option<ExplorerKey>,
    explorer_done_key: Option<ExplorerKey>,
    explorer_openings: Vec<OpeningRow>,
    explorer_games: Vec<NormalizedGame>,
    explorer_games_page: i32,
    explorer_loading: bool,
    explorer_error: Option<String>,
}

impl Default for DatabasePanelState {
    fn default() -> Self {
        Self {
            fen: String::new(),
            reference: None,
            source: DbPanelSource::Local,
            tab: DbPanelTab::Stats,
            local: LocalPanelOptions::default(),
            generation: 0,
            games_generation: 0,
            debounce_generation: 0,
            cancel: None,
            stats: Vec::new(),
            stats_games_len: 0,
            loading_stats: false,
            stats_error: None,
            stats_done: None,
            games: Vec::new(),
            games_count: None,
            games_page: 1,
            loading_games: false,
            games_error: None,
            games_done: None,
            selected_game: None,
            selected_game_id: None,
            explorer_generation: 0,
            explorer_cancel: None,
            explorer_attempt_key: None,
            explorer_done_key: None,
            explorer_openings: Vec::new(),
            explorer_games: Vec::new(),
            explorer_games_page: 1,
            explorer_loading: false,
            explorer_error: None,
        }
    }
}

struct PanelOptionFields {
    local_player1: Entity<TextField>,
    local_player2: Entity<TextField>,
    local_elo1_min: Entity<TextField>,
    local_elo1_max: Entity<TextField>,
    local_elo2_min: Entity<TextField>,
    local_elo2_max: Entity<TextField>,
    local_event: Entity<TextField>,
    local_from: Entity<TextField>,
    local_to: Entity<TextField>,
    lichess_since: Entity<TextField>,
    lichess_until: Entity<TextField>,
    lichess_player: Entity<TextField>,
    masters_since: Entity<TextField>,
    masters_until: Entity<TextField>,
}

impl PanelOptionFields {
    fn all(&self) -> Vec<Entity<TextField>> {
        vec![
            self.local_player1.clone(),
            self.local_player2.clone(),
            self.local_elo1_min.clone(),
            self.local_elo1_max.clone(),
            self.local_elo2_min.clone(),
            self.local_elo2_max.clone(),
            self.local_event.clone(),
            self.local_from.clone(),
            self.local_to.clone(),
            self.lichess_since.clone(),
            self.lichess_until.clone(),
            self.lichess_player.clone(),
            self.masters_since.clone(),
            self.masters_until.clone(),
        ]
    }
}

pub(crate) struct Databases {
    pub(crate) service: Arc<DatabaseService>,
    pub(crate) profile_dir: Option<PathBuf>,
    state: DatabaseProfileState,
    pub(crate) entries: Vec<DatabaseEntry>,
    list_generation: u64,
    list_loading: bool,
    pub(crate) search: Entity<TextField>,
    pub(crate) selected: Option<PathBuf>,
    pub(crate) reference: Option<PathBuf>,
    error: String,
    message: String,
    add_open: bool,
    add_tab: AddTab,
    add_files: Vec<PathBuf>,
    add_error: String,
    catalog_entries: Vec<DatabaseCatalogEntry>,
    catalog_loading: bool,
    catalog_error: String,
    catalog_generation: u64,
    catalog_cancel: Option<CatalogCancelToken>,
    downloads: BTreeMap<usize, InstallJob>,
    download_errors: BTreeMap<usize, String>,
    catalog_job_counter: u64,
    add_title: Entity<TextField>,
    add_description: Entity<TextField>,
    edit_title: Entity<TextField>,
    edit_description: Entity<TextField>,
    merge_player1: Entity<TextField>,
    merge_player2: Entity<TextField>,
    job: Option<DatabaseJob>,
    job_counter: u64,
    #[cfg(test)]
    pub(crate) cancel_after_games: Option<u32>,
    delete_confirm: Option<PathBuf>,
    delete_game_confirm: Option<(PathBuf, i32, String)>,
    game_filter_fields: GameFilterFields,
    filter_sides: Sides,
    filter_outcome: Option<String>,
    pub(crate) filter_position: Option<PositionFilter>,
    position_editor: PositionEditorState,
    pub(crate) scoutfish: Option<ScoutfishModalState>,
    player_filter_fields: PlayerFilterFields,
    pub(crate) players_search: Entity<TextField>,
    pub(crate) tournaments_search: Entity<TextField>,
    pub(crate) view: Option<DatabaseViewState>,
    pub(crate) player_card: crate::player_card::PlayerCardState,
    collection_dialog: Option<CollectionDialog>,
    panel: DatabasePanelState,
    panel_options: StoredPanelOptions,
    panel_fields: PanelOptionFields,
    panel_reference_open: bool,
    explorer_http: Arc<dyn HttpClient>,
    explorer_policy: NetworkPolicy,
    explorer_network_enabled: bool,
    explorer: ExplorerClient,
    game_scroll: UniformListScrollHandle,
    player_scroll: UniformListScrollHandle,
    tournament_scroll: UniformListScrollHandle,
}

fn text_field(
    cx: &mut Context<Workspace>,
    debug: &'static str,
    aria: &'static str,
    placeholder: &'static str,
    value: &str,
) -> Entity<TextField> {
    cx.new(|cx| {
        let mut field = TextField::new(cx, t(placeholder))
            .with_identity(debug, t(aria))
            .without_icon()
            .with_font_size(theme::scaled_font(theme::FONT_SM));
        field.set_text(value.to_string(), cx);
        field
    })
}

impl Databases {
    pub(crate) fn new(cx: &mut Context<Workspace>) -> Self {
        let search = cx.new(|cx| {
            TextField::new(cx, t("Search"))
                .with_identity("databases-search", t("Search databases"))
                .with_font_size(theme::scaled_font(theme::FONT_SM))
        });
        let make = |cx: &mut Context<Workspace>,
                    debug: &'static str,
                    aria: &'static str,
                    placeholder: &'static str| {
            text_field(cx, debug, aria, placeholder, "")
        };
        let game_filter_fields = GameFilterFields {
            player1: make(cx, "db-filter-player1", "Player 1", "Player 1"),
            player2: make(cx, "db-filter-player2", "Player 2", "Player 2"),
            elo1_min: make(cx, "db-filter-elo1-min", "Player 1 minimum ELO", "0"),
            elo1_max: make(cx, "db-filter-elo1-max", "Player 1 maximum ELO", "4000"),
            elo2_min: make(cx, "db-filter-elo2-min", "Player 2 minimum ELO", "0"),
            elo2_max: make(cx, "db-filter-elo2-max", "Player 2 maximum ELO", "4000"),
            event: make(cx, "db-filter-event", "Tournament or event", "Event"),
            from: make(cx, "db-filter-from", "From date", "From"),
            to: make(cx, "db-filter-to", "To date", "To"),
            position: make(cx, "db-filter-fen", "Position FEN", "FEN"),
        };
        let player_filter_fields = PlayerFilterFields {
            min_elo: make(cx, "db-player-filter-min", "Minimum ELO", "Min ELO"),
            max_elo: make(cx, "db-player-filter-max", "Maximum ELO", "Max ELO"),
        };
        let players_search = cx.new(|cx| {
            TextField::new(cx, t("Search"))
                .with_identity("db-players-search", t("Search players"))
                .with_font_size(theme::scaled_font(theme::FONT_SM))
        });
        let tournaments_search = cx.new(|cx| {
            TextField::new(cx, t("Search"))
                .with_identity("db-tournaments-search", t("Search events"))
                .with_font_size(theme::scaled_font(theme::FONT_SM))
        });
        let mut make_value =
            |debug: &'static str, aria: &'static str, placeholder: &'static str| {
                text_field(cx, debug, aria, placeholder, "")
            };
        let panel_fields = PanelOptionFields {
            local_player1: make_value("db-panel-local-player1", "Player 1", "Player 1"),
            local_player2: make_value("db-panel-local-player2", "Player 2", "Player 2"),
            local_elo1_min: make_value("db-panel-local-elo1-min", "Min ELO", "Min ELO"),
            local_elo1_max: make_value("db-panel-local-elo1-max", "Max ELO", "Max ELO"),
            local_elo2_min: make_value("db-panel-local-elo2-min", "Min ELO", "Min ELO"),
            local_elo2_max: make_value("db-panel-local-elo2-max", "Max ELO", "Max ELO"),
            local_event: make_value(
                "db-panel-local-event",
                "Tournament / Event",
                "Tournament / Event",
            ),
            local_from: make_value("db-panel-local-from", "From", "YYYY-MM-DD"),
            local_to: make_value("db-panel-local-to", "To", "YYYY-MM-DD"),
            lichess_since: make_value("db-panel-lichess-since", "Since", "YYYY-MM"),
            lichess_until: make_value("db-panel-lichess-until", "Until", "YYYY-MM"),
            lichess_player: make_value("db-panel-lichess-player", "Player", "Player's username"),
            masters_since: make_value("db-panel-masters-since", "Since", "YYYY"),
            masters_until: make_value("db-panel-masters-until", "Until", "YYYY"),
        };
        let (explorer_http, explorer_policy): (Arc<dyn HttpClient>, NetworkPolicy) =
            match explorer_mock_http() {
                Some(http) => (http, NetworkPolicy::none()),
                None => (Arc::new(ReqwestHttpClient::new()), NetworkPolicy::default()),
            };
        let explorer_network_enabled = true;
        let explorer = build_explorer_client(
            explorer_http.clone(),
            explorer_policy.clone(),
            explorer_network_enabled,
        );
        Self {
            service: Arc::new(DatabaseService::new()),
            profile_dir: None,
            state: DatabaseProfileState::default(),
            entries: Vec::new(),
            list_generation: 0,
            list_loading: false,
            search,
            selected: None,
            reference: None,
            error: String::new(),
            message: String::new(),
            add_open: false,
            add_tab: AddTab::Web,
            add_files: Vec::new(),
            add_error: String::new(),
            catalog_entries: Vec::new(),
            catalog_loading: false,
            catalog_error: String::new(),
            catalog_generation: 0,
            catalog_cancel: None,
            downloads: BTreeMap::new(),
            download_errors: BTreeMap::new(),
            catalog_job_counter: 0,
            add_title: text_field(cx, "db-add-title", "Database name", "Name", ""),
            add_description: text_field(
                cx,
                "db-add-description",
                "Database description",
                "Description",
                "",
            ),
            edit_title: text_field(cx, "db-edit-title", "Database name", "Name", ""),
            edit_description: text_field(
                cx,
                "db-edit-description",
                "Database description",
                "Description",
                "",
            ),
            merge_player1: text_field(cx, "db-merge-player1", "Player 1", "Player 1", ""),
            merge_player2: text_field(cx, "db-merge-player2", "Player 2", "Player 2", ""),
            job: None,
            job_counter: 0,
            #[cfg(test)]
            cancel_after_games: None,
            delete_confirm: None,
            delete_game_confirm: None,
            game_filter_fields,
            filter_sides: Sides::WhiteBlack,
            filter_outcome: None,
            filter_position: None,
            position_editor: PositionEditorState {
                open: false,
                selected_piece: None,
            },
            scoutfish: None,
            player_filter_fields,
            players_search,
            tournaments_search,
            view: None,
            player_card: crate::player_card::PlayerCardState::default(),
            collection_dialog: None,
            panel: DatabasePanelState::default(),
            panel_options: StoredPanelOptions::default(),
            panel_fields,
            panel_reference_open: false,
            explorer_http,
            explorer_policy,
            explorer_network_enabled,
            explorer,
            game_scroll: UniformListScrollHandle::new(),
            player_scroll: UniformListScrollHandle::new(),
            tournament_scroll: UniformListScrollHandle::new(),
        }
    }
}

fn format_number(value: i32) -> String {
    let negative = value < 0;
    let digits = value.unsigned_abs().to_string();
    let mut out = String::new();
    for (i, ch) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    if negative { format!("-{out}") } else { out }
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["Bytes", "KB", "MB", "GB", "TB"];
    if bytes == 0 {
        return "0 Bytes".to_string();
    }
    let mut value = bytes as f64;
    let mut unit = 0usize;
    while value >= 1024. && unit < UNITS.len() - 1 {
        value /= 1024.;
        unit += 1;
    }
    format!("{:.2} {}", value, UNITS[unit])
}

fn build_explorer_client(
    http: Arc<dyn HttpClient>,
    policy: NetworkPolicy,
    network_enabled: bool,
) -> ExplorerClient {
    ExplorerClient::new(http, policy)
        .with_user_agent_version(CLIENT_VERSION)
        .with_network_enabled(network_enabled)
}

#[cfg(debug_assertions)]
fn explorer_mock_dir() -> Option<PathBuf> {
    std::env::var_os("EC_GPUI_EXPLORER_MOCK")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

#[cfg(not(debug_assertions))]
fn explorer_mock_dir() -> Option<PathBuf> {
    None
}

#[cfg(debug_assertions)]
pub(crate) fn explorer_mock_http() -> Option<Arc<dyn HttpClient>> {
    explorer_mock_dir().map(|dir| Arc::new(MockExplorerHttp { dir }) as Arc<dyn HttpClient>)
}

#[cfg(not(debug_assertions))]
pub(crate) fn explorer_mock_http() -> Option<Arc<dyn HttpClient>> {
    None
}

/// Debug-only file-backed explorer HTTP client used by the visual smoke
/// script (`EC_GPUI_EXPLORER_MOCK=<dir>`): `explorer.json` / `lichess.json` /
/// `masters.json` answer explorer requests and `<id>.pgn` or `game.pgn`
/// answers Lichess game export requests. Tests use their own mock HTTP.
#[cfg(debug_assertions)]
struct MockExplorerHttp {
    dir: PathBuf,
}

#[cfg(debug_assertions)]
impl MockExplorerHttp {
    fn reply(&self, request: &str) -> (u16, &'static str, Vec<u8>) {
        let candidate = if request.contains("/game/export/") {
            let id = request
                .split("/game/export/")
                .nth(1)
                .unwrap_or("")
                .chars()
                .take(8)
                .collect::<String>();
            let specific = self.dir.join(format!("{id}.pgn"));
            if specific.is_file() {
                std::fs::read(specific).ok().map(|body| (200, "OK", body))
            } else {
                None
            }
            .or_else(|| {
                std::fs::read(self.dir.join("game.pgn"))
                    .ok()
                    .map(|body| (200, "OK", body))
            })
        } else {
            let primary = if request.contains("/masters") {
                "masters.json"
            } else {
                "lichess.json"
            };
            std::fs::read(self.dir.join(primary))
                .ok()
                .or_else(|| std::fs::read(self.dir.join("explorer.json")).ok())
                .map(|body| (200, "OK", body))
        };
        candidate.unwrap_or_else(|| (404, "Not Found", Vec::new()))
    }
}

#[cfg(debug_assertions)]
#[async_trait::async_trait]
impl HttpClient for MockExplorerHttp {
    async fn send(
        &self,
        request: ec_accounts::HttpRequest,
        cancel: &CatalogCancelToken,
    ) -> Result<ec_accounts::HttpResponse, ec_accounts::HttpError> {
        if cancel.is_cancelled() {
            return Err(ec_accounts::HttpError::Cancelled);
        }
        let (status, status_text, body) = self.reply(&request.url);
        Ok(ec_accounts::HttpResponse {
            status,
            status_text: status_text.into(),
            url: request.url,
            headers: ec_accounts::HttpHeaders::new().with("Content-Type", "application/json"),
            body,
        })
    }

    async fn stream(
        &self,
        _request: ec_accounts::HttpRequest,
        _cancel: &CatalogCancelToken,
    ) -> Result<ec_accounts::HttpStream, ec_accounts::HttpError> {
        Err(ec_accounts::HttpError::Transport(
            "stream is not used by the explorer mock".into(),
        ))
    }
}

fn format_grouped_i64(value: i64) -> String {
    let negative = value < 0;
    let digits = value.unsigned_abs().to_string();
    let mut out = String::new();
    for (i, ch) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    if negative { format!("-{out}") } else { out }
}

/// JavaScript `Intl.NumberFormat()`-style count formatting used by React's
/// `formatNumber` (grouped integer part; up to 3 fraction digits).
fn format_count(value: f64) -> String {
    if !value.is_finite() {
        return "0".to_string();
    }
    let value = if value == 0.0 { 0.0 } else { value };
    let rounded = value.round();
    if (value - rounded).abs() < 1e-9 {
        return format_grouped_i64(rounded as i64);
    }
    let negative = value < 0.0;
    let abs = value.abs();
    let whole = abs.trunc() as i64;
    let fraction = format!("{:.3}", abs - abs.trunc());
    let fraction = fraction
        .trim_start_matches('0')
        .trim_end_matches('0')
        .trim_end_matches('.');
    let sign = if negative { "-" } else { "" };
    format!("{sign}{}{}", format_grouped_i64(whole), fraction)
}

fn opening_rows_from_positions(stats: &[PositionStats]) -> Vec<OpeningRow> {
    stats
        .iter()
        .map(|stat| OpeningRow {
            move_: stat.move_.clone(),
            total: stat.total.max(0) as f64,
            white: stat.white.max(0) as f64,
            draw: stat.draw.max(0) as f64,
            black: stat.black.max(0) as f64,
        })
        .collect()
}

fn opening_rows_from_explorer(moves: &[PositionMove]) -> Vec<OpeningRow> {
    moves
        .iter()
        .map(|mv| OpeningRow {
            move_: mv.san.clone(),
            total: mv.white + mv.black + mv.draws,
            white: mv.white,
            draw: mv.draws,
            black: mv.black,
        })
        .collect()
}

fn openings_totals(rows: &[OpeningRow]) -> (f64, f64, f64, f64) {
    let mut total = 0.0;
    let mut white = 0.0;
    let mut draw = 0.0;
    let mut black = 0.0;
    for row in rows {
        total += row.total;
        white += row.white;
        draw += row.draw;
        black += row.black;
    }
    (total, white, draw, black)
}

/// Percentage of games for a move (`total / grandTotal * 100`, 0 when the
/// position has no games). Mirrors React's `OpeningsTable`.
fn opening_percentage(total: f64, grand_total: f64) -> f64 {
    if grand_total > 0.0 {
        total / grand_total * 100.0
    } else {
        0.0
    }
}

fn format_opening_percentage(percent: f64) -> String {
    format!("{percent:.0}%")
}

/// White/draw/black percentages of a stacked results bar; `None` when there
/// are no games (React renders a dimmed em dash).
fn result_percentages(white: f64, draw: f64, black: f64) -> Option<(f64, f64, f64)> {
    let total = white + draw + black;
    if total <= 0.0 || !total.is_finite() {
        return None;
    }
    Some((
        white / total * 100.0,
        draw / total * 100.0,
        black / total * 100.0,
    ))
}

fn result_bar_fractions(white: f64, draw: f64, black: f64) -> (f32, f32, f32) {
    let Some((w, d, b)) = result_percentages(white, draw, black) else {
        return (0.0, 0.0, 0.0);
    };
    ((w / 100.0) as f32, (d / 100.0) as f32, (b / 100.0) as f32)
}

fn format_result_label(percent: f64) -> String {
    format!("{percent:.1}%")
}

fn tag_value(tree: &Tree, name: &str) -> Option<String> {
    tree.tags()
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn mainline_ply_count(tree: &Tree) -> i32 {
    let nodes = tree.nodes();
    let mut current = 0usize;
    let mut count = 0i32;
    while let Some(&child) = nodes[current].children.first() {
        count += 1;
        current = child;
    }
    count
}

/// React's `convertToNormalized`: parse the exported PGN and expose the same
/// `NormalizedGame` shape used by the local database Games table.
fn normalized_from_pgn(pgn: &str, position: &PositionGame, id: i32) -> Option<NormalizedGame> {
    let tree = Tree::parse(pgn).ok()?;
    let white = tag_value(&tree, "White").unwrap_or_else(|| position.white.name.clone());
    let black = tag_value(&tree, "Black").unwrap_or_else(|| position.black.name.clone());
    let white_elo = tag_value(&tree, "WhiteElo").and_then(|value| value.parse::<i32>().ok());
    let black_elo = tag_value(&tree, "BlackElo").and_then(|value| value.parse::<i32>().ok());
    let result = tag_value(&tree, "Result")
        .or_else(|| Some(tree.result().to_string()))
        .and_then(|value| value.parse::<Outcome>().ok())
        .unwrap_or(Outcome::Unknown);
    Some(NormalizedGame {
        id,
        fen: tag_value(&tree, "FEN").unwrap_or_else(|| DEFAULT_FEN.to_string()),
        event: tag_value(&tree, "Event").unwrap_or_default(),
        site: tag_value(&tree, "Site").unwrap_or_default(),
        date: tag_value(&tree, "Date"),
        time: tag_value(&tree, "Time"),
        round: tag_value(&tree, "Round"),
        white,
        white_elo,
        black,
        black_elo,
        result,
        ply_count: Some(mainline_ply_count(&tree)),
        moves: pgn.to_string(),
        time_control: tag_value(&tree, "TimeControl"),
        other: None,
    })
}

fn panel_explorer_error_text(error: &ExplorerError) -> String {
    match error {
        ExplorerError::RateLimited { .. } => {
            let mut text = error.to_string();
            if let Some(hint) = error.retry_hint()
                && !text.contains(&hint)
            {
                text.push_str(&format!(" ({hint})"));
            }
            text
        }
        ExplorerError::NetworkDisabled { .. } => {
            format!("{} {}", error, t("Network access is disabled in Settings."))
        }
        _ => error.to_string(),
    }
}

fn parse_elo_bound(value: &str, default: i32, label: &str) -> Result<i32, String> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(default);
    }
    value
        .parse::<i32>()
        .map_err(|_| format!("{}: {label}", t("Invalid ELO range")))
}

/// Upper bound used when a maximum ELO is left empty. Engine games go well
/// beyond 3000.
const MAX_ELO: i32 = 4000;

/// Builds the local `search_position` / `query_games` GameQuery from the
/// panel filters and the board position (React `fetchOpening` local branch).
fn build_local_panel_query(
    options: &LocalPanelOptions,
    fen: &str,
    page: Option<i32>,
) -> Result<GameQuery, String> {
    let player1 = options.player1.trim().to_string();
    let player2 = options.player2.trim().to_string();
    let tournament = options.tournament.trim().to_string();
    let range1 = {
        let min = parse_elo_bound(&options.elo1_min, 0, t("Min ELO"))?;
        let max = parse_elo_bound(&options.elo1_max, MAX_ELO, t("Max ELO"))?;
        if min < 0 || max < 0 || min > max {
            return Err(t("Invalid ELO range").to_string());
        }
        (min != 0 || max != MAX_ELO).then_some((min, max))
    };
    let range2 = {
        let min = parse_elo_bound(&options.elo2_min, 0, t("Min ELO"))?;
        let max = parse_elo_bound(&options.elo2_max, MAX_ELO, t("Max ELO"))?;
        if min < 0 || max < 0 || min > max {
            return Err(t("Invalid ELO range").to_string());
        }
        (min != 0 || max != MAX_ELO).then_some((min, max))
    };
    let start_date = normalize_date(&options.start_date)?;
    let end_date = normalize_date(&options.end_date)?;
    if let (Some(start), Some(end)) = (&start_date, &end_date)
        && start > end
    {
        return Err(t("The start date must be before the end date.").to_string());
    }
    let fen = fen.trim();
    let query_options = page.map(|page| QueryOptions {
        skip_count: false,
        page: Some(page.max(1)),
        page_size: Some(PANEL_PAGE_SIZE),
        sort: GameSort::AverageElo,
        direction: SortDirection::Desc,
    });
    Ok(GameQuery {
        options: query_options,
        player1: (!player1.is_empty()).then_some(player1),
        player2: (!player2.is_empty()).then_some(player2),
        tournament: (!tournament.is_empty()).then_some(tournament),
        start_date,
        end_date,
        range1,
        range2,
        sides: Some(options.sides.clone()),
        outcome: options.outcome.clone(),
        position: (!fen.is_empty()).then(|| PositionQueryJs {
            fen: fen.to_string(),
            type_: "exact".into(),
        }),
        wanted_result: None,
    })
}

fn parse_month_input(value: &str) -> Option<NaiveDate> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    let normalized = value.replace('/', "-");
    let parts: Vec<&str> = normalized.split('-').collect();
    if parts.len() < 2 || parts.len() > 3 {
        return None;
    }
    let year: i32 = parts[0].parse().ok()?;
    let month: u32 = parts[1].parse().ok()?;
    let day: u32 = if parts.len() == 3 {
        parts[2].parse().ok()?
    } else {
        1
    };
    if year < MIN_EXPLORER_YEAR {
        return None;
    }
    NaiveDate::from_ymd_opt(year, month, day)
}

fn parse_year_input(value: &str) -> Option<NaiveDate> {
    let value = value.trim();
    if value.len() != 4 {
        return None;
    }
    let year: i32 = value.parse().ok()?;
    if year < MIN_EXPLORER_YEAR {
        return None;
    }
    NaiveDate::from_ymd_opt(year, 1, 1)
}

fn format_month_value(date: Option<NaiveDate>) -> String {
    date.map(|date| format!("{:04}-{:02}", date.year(), date.month()))
        .unwrap_or_default()
}

fn format_year_value(date: Option<NaiveDate>) -> String {
    date.map(|date| date.year().to_string()).unwrap_or_default()
}

fn outcome_text(outcome: &Outcome) -> &'static str {
    match outcome {
        Outcome::WhiteWin => "1-0",
        Outcome::BlackWin => "0-1",
        Outcome::Draw => "1/2-1/2",
        Outcome::Unknown => "*",
    }
}

fn result_display(outcome: &Outcome) -> &'static str {
    match outcome {
        Outcome::WhiteWin => "1–0",
        Outcome::BlackWin => "0–1",
        Outcome::Draw => "½–½",
        Outcome::Unknown => "*",
    }
}

fn sides_label(sides: &Sides) -> &'static str {
    match sides {
        Sides::WhiteBlack => "White / Black",
        Sides::BlackWhite => "Black / White",
        Sides::Any => "Any",
    }
}

fn outcome_cycle(current: &Option<String>) -> Option<String> {
    match current.as_deref() {
        None => Some("1-0".into()),
        Some("1-0") => Some("0-1".into()),
        Some("0-1") => Some("1/2-1/2".into()),
        _ => None,
    }
}

fn outcome_cycle_label(value: &Option<String>) -> String {
    match value.as_deref() {
        None => t("Any result").to_string(),
        Some("1-0") => "1–0".to_string(),
        Some("0-1") => "0–1".to_string(),
        Some("1/2-1/2") => "½–½".to_string(),
        Some(other) => other.to_string(),
    }
}

fn sanitize_filename(name: &str) -> String {
    let cleaned: String = name
        .trim()
        .chars()
        .map(|ch| {
            if ch.is_control() || matches!(ch, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
            {
                '_'
            } else {
                ch
            }
        })
        .collect();
    let trimmed = cleaned.trim().trim_matches('.').to_string();
    if trimmed.is_empty() {
        "database".into()
    } else {
        trimmed
    }
}

fn normalize_date(value: &str) -> Result<Option<String>, String> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    let normalized = value.replace('-', ".");
    let parts: Vec<&str> = normalized.split('.').collect();
    if parts.len() == 3
        && parts[0].len() == 4
        && parts[1].len() == 2
        && parts[2].len() == 2
        && parts
            .iter()
            .all(|part| part.chars().all(|ch| ch.is_ascii_digit()))
    {
        Ok(Some(normalized))
    } else {
        Err(t("Use dates in YYYY-MM-DD format.").to_string())
    }
}

fn parse_elo_range(min: &str, max: &str) -> Result<Option<(i32, i32)>, String> {
    let min = min.trim();
    let max = max.trim();
    let min = if min.is_empty() {
        0
    } else {
        min.parse::<i32>()
            .map_err(|_| t("Invalid ELO range").to_string())?
    };
    let max = if max.is_empty() {
        MAX_ELO
    } else {
        max.parse::<i32>()
            .map_err(|_| t("Invalid ELO range").to_string())?
    };
    if min < 0 || max < 0 || min > max {
        return Err(t("Invalid ELO range").to_string());
    }
    if min == 0 && max == MAX_ELO {
        Ok(None)
    } else {
        Ok(Some((min, max)))
    }
}

fn pgn_for_game(game: &NormalizedGame) -> String {
    let mut tags: Vec<(&str, String)> = Vec::new();
    tags.push((
        "Event",
        if game.event.trim().is_empty() {
            "?".into()
        } else {
            game.event.clone()
        },
    ));
    tags.push((
        "Site",
        if game.site.trim().is_empty() {
            "?".into()
        } else {
            game.site.clone()
        },
    ));
    tags.push((
        "Date",
        game.date
            .clone()
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(|| "????.??.??".into()),
    ));
    if let Some(round) = &game.round
        && !round.trim().is_empty()
    {
        tags.push(("Round", round.clone()));
    }
    tags.push((
        "White",
        if game.white.trim().is_empty() {
            "?".into()
        } else {
            game.white.clone()
        },
    ));
    tags.push((
        "Black",
        if game.black.trim().is_empty() {
            "?".into()
        } else {
            game.black.clone()
        },
    ));
    tags.push(("Result", outcome_text(&game.result).to_string()));
    if let Some(elo) = game.white_elo
        && elo > 0
    {
        tags.push(("WhiteElo", elo.to_string()));
    }
    if let Some(elo) = game.black_elo
        && elo > 0
    {
        tags.push(("BlackElo", elo.to_string()));
    }
    if let Some(time_control) = &game.time_control
        && !time_control.trim().is_empty()
    {
        tags.push(("TimeControl", time_control.clone()));
    }
    if game.fen != DEFAULT_FEN {
        tags.push(("SetUp", "1".into()));
        tags.push(("FEN", game.fen.clone()));
    }
    if let Some(other) = &game.other {
        for key in ["WhiteTitle", "BlackTitle"] {
            if let Some(value) = other.get(key)
                && !value.trim().is_empty()
            {
                tags.push((key, value.clone()));
            }
        }
    }
    let mut pgn = String::new();
    for (name, value) in tags {
        pgn.push('[');
        pgn.push_str(name);
        pgn.push_str(" \"");
        for ch in value.chars() {
            if ch == '\\' || ch == '"' {
                pgn.push('\\');
            }
            pgn.push(ch);
        }
        pgn.push_str("\"]\n");
    }
    pgn.push('\n');
    let moves = game.moves.trim();
    pgn.push_str(moves);
    if !moves.is_empty() {
        pgn.push(' ');
    }
    pgn.push_str(outcome_text(&game.result));
    pgn.push('\n');
    pgn
}

fn tree_from_game(game: &NormalizedGame) -> Result<Tree, String> {
    Tree::parse(&pgn_for_game(game)).map_err(|error| error.to_string())
}

fn select_mainline_end(tree: &mut Tree) {
    loop {
        let next = tree.nodes()[tree.current()].children.first().copied();
        match next {
            Some(child) => tree.select(child),
            None => break,
        }
    }
}

pub(crate) fn db_error_text(error: &DbError) -> String {
    match error {
        DbError::Cancelled => t("Operation cancelled").to_string(),
        other => {
            let message = other.to_string();
            let lower = message.to_ascii_lowercase();
            if lower.contains("aixchess")
                || lower.contains("match_fen")
                || lower.contains("matches_fen")
                || lower.contains("next_move_at_fen")
                || lower.contains("extension")
            {
                format!(
                    "{} {message}",
                    t(
                        "Position search needs the AIX extension, which is not available on this platform."
                    )
                )
            } else {
                message
            }
        }
    }
}

fn ensure_pgn_path(path: PathBuf) -> PathBuf {
    if path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("pgn"))
    {
        path
    } else {
        let mut value = path.into_os_string();
        value.push(".pgn");
        PathBuf::from(value)
    }
}

fn tournament_leaderboard(games: &[NormalizedGame]) -> Vec<(String, f64)> {
    let mut points: BTreeMap<String, f64> = BTreeMap::new();
    let points_for = |game: &NormalizedGame, player: &str| -> f64 {
        let white = game.white == player;
        match (&game.result, white) {
            (Outcome::WhiteWin, true) | (Outcome::BlackWin, false) => 1.0,
            (Outcome::WhiteWin, false) | (Outcome::BlackWin, true) => 0.0,
            (Outcome::Draw, _) => 0.5,
            (Outcome::Unknown, _) => 0.0,
        }
    };
    for game in games {
        if !game.white.trim().is_empty() {
            *points.entry(game.white.clone()).or_default() += points_for(game, &game.white);
        }
        if !game.black.trim().is_empty() {
            *points.entry(game.black.clone()).or_default() += points_for(game, &game.black);
        }
    }
    let mut rows: Vec<(String, f64)> = points.into_iter().collect();
    rows.sort_by(|a, b| {
        b.1.partial_cmp(&a.1)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.0.to_lowercase().cmp(&b.0.to_lowercase()))
    });
    rows
}

impl Workspace {
    #[cfg(test)]
    pub(crate) fn configure_database_extension(&mut self, path: PathBuf) {
        self.databases.service = Arc::new(DatabaseService {
            runtime: tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .thread_name("ec-db")
                .enable_all()
                .build()
                .expect("failed to create database runtime"),
            db: DbService::with_extension_path(path.clone()),
            extension: Some(path),
            extension_error: None,
        });
    }

    #[cfg(test)]
    pub(crate) fn configure_database_panel_http(
        &mut self,
        http: Arc<dyn HttpClient>,
        policy: NetworkPolicy,
    ) {
        self.databases.explorer_http = http.clone();
        self.databases.explorer_policy = policy.clone();
        self.databases.explorer =
            build_explorer_client(http, policy, self.databases.explorer_network_enabled);
    }

    fn database_dir(&self) -> Option<PathBuf> {
        self.databases
            .profile_dir
            .as_ref()
            .map(|dir| crate::files::directory_path(Some(dir), crate::files::DATABASES_DIR_KEY))
    }

    fn is_managed_path(&self, path: &Path) -> bool {
        let Some(dir) = self.database_dir() else {
            return false;
        };
        if path.starts_with(&dir) {
            return true;
        }
        match (path.canonicalize(), dir.canonicalize()) {
            (Ok(path), Ok(dir)) => path.starts_with(dir),
            _ => false,
        }
    }

    fn persist_database_state(&mut self) {
        let Some(dir) = self.databases.profile_dir.clone() else {
            return;
        };
        self.databases.state.reference = self.databases.reference.clone();
        let _ = std::fs::create_dir_all(&dir);
        match serde_json::to_vec_pretty(&self.databases.state) {
            Ok(bytes) => {
                if let Err(error) = std::fs::write(dir.join(STATE_FILE), bytes) {
                    self.databases.error = format!("{}: {error}", t("Database storage error"));
                }
            }
            Err(error) => {
                self.databases.error = format!("{}: {error}", t("Database storage error"));
            }
        }
    }

    fn fill_edit_fields(&mut self, entry: &DatabaseEntry, cx: &mut Context<Self>) {
        let title = entry.title();
        let description = entry
            .info
            .as_ref()
            .map(|info| info.description.clone())
            .unwrap_or_default();
        self.databases
            .edit_title
            .update(cx, |field, cx| field.set_text(title, cx));
        self.databases
            .edit_description
            .update(cx, |field, cx| field.set_text(description, cx));
        self.databases
            .merge_player1
            .update(cx, |field, cx| field.set_text(String::new(), cx));
        self.databases
            .merge_player2
            .update(cx, |field, cx| field.set_text(String::new(), cx));
    }

    pub(crate) fn load_database_state_from_dir(&mut self, dir: PathBuf, cx: &mut Context<Self>) {
        self.databases.profile_dir = Some(dir.clone());
        if let Some(managed) = self.database_dir() {
            let _ = std::fs::create_dir_all(managed);
        }
        if let Ok(bytes) = std::fs::read(dir.join(STATE_FILE)) {
            match serde_json::from_slice::<DatabaseProfileState>(&bytes) {
                Ok(state) => self.databases.state = state,
                Err(error) => {
                    self.databases.error = format!("{}: {error}", t("Database settings invalid"));
                }
            }
        }
        self.databases.reference = self.databases.state.reference.clone();
        self.load_database_panel_options_from_dir(&dir, cx);
        self.databases.explorer = build_explorer_client(
            self.databases.explorer_http.clone(),
            self.databases.explorer_policy.clone(),
            self.databases.explorer_network_enabled,
        );
        self.refresh_database_list(cx);
        cx.notify();
    }

    pub(crate) fn refresh_database_list(&mut self, cx: &mut Context<Self>) {
        let managed_dir = self.database_dir();
        let mut paths: Vec<PathBuf> = Vec::new();
        if let Some(dir) = &managed_dir
            && let Ok(entries) = std::fs::read_dir(dir)
        {
            let mut found: Vec<PathBuf> = entries
                .filter_map(|entry| entry.ok())
                .map(|entry| entry.path())
                .filter(|path| {
                    path.extension().is_some_and(|ext| {
                        ext.eq_ignore_ascii_case("duckdb") || ext.eq_ignore_ascii_case("db3")
                    })
                })
                .collect();
            found.sort();
            paths.extend(found);
        }
        for path in &self.databases.state.opened {
            if !paths.contains(path) {
                paths.push(path.clone());
            }
        }
        paths.sort();
        paths.dedup();
        let generation = {
            self.databases.list_generation += 1;
            self.databases.list_loading = true;
            self.databases.list_generation
        };
        let service = Arc::clone(&self.databases.service);
        let db = service.db.clone();
        // Databases outside the GPUI profile belong to the user or the Tauri
        // app: DuckDB opens them read-only, so no code path can change them.
        for path in &paths {
            let managed = managed_dir
                .as_ref()
                .is_some_and(|dir| path.starts_with(dir));
            if let Err(error) = db.set_read_only(path, !managed) {
                self.databases.error = db_error_text(&error);
            }
        }
        let managed_dir_for_task = managed_dir.clone();
        spawn_db_future(
            cx,
            &service,
            async move {
                let mut entries = Vec::new();
                for path in paths {
                    let managed = managed_dir_for_task
                        .as_ref()
                        .is_some_and(|dir| path.starts_with(dir));
                    match db.get_db_info(path.clone()).await {
                        Ok(info) => entries.push(DatabaseEntry {
                            path,
                            info: Some(info),
                            error: String::new(),
                            managed,
                        }),
                        Err(error) => entries.push(DatabaseEntry {
                            path,
                            info: None,
                            error: db_error_text(&error),
                            managed,
                        }),
                    }
                }
                (generation, entries)
            },
            |view, (generation, entries), cx| {
                if view.databases.list_generation != generation {
                    return;
                }
                view.databases.list_loading = false;
                view.databases.entries = entries;
                if let Some(selected) = view.databases.selected.clone()
                    && !view
                        .databases
                        .entries
                        .iter()
                        .any(|entry| entry.path == selected)
                {
                    view.databases.selected = None;
                }
                if let Some(reference) = view.databases.reference.clone()
                    && !view
                        .databases
                        .entries
                        .iter()
                        .any(|entry| entry.path == reference && entry.ready().is_some())
                {
                    view.databases.reference = None;
                    view.persist_database_state();
                }
                if let Some(entry) = view.databases.selected.clone().and_then(|selected| {
                    view.databases
                        .entries
                        .iter()
                        .find(|entry| entry.path == selected)
                        .cloned()
                }) {
                    view.fill_edit_fields(&entry, cx);
                }
            },
        );
    }

    pub(crate) fn show_databases_page(&mut self, cx: &mut Context<Self>) {
        self.page = Page::Databases;
        self.refresh_database_list(cx);
        cx.notify();
    }

    pub(crate) fn database_open_add_dialog(&mut self, cx: &mut Context<Self>) {
        if self.databases.job.is_some() {
            return;
        }
        self.databases.add_open = true;
        self.databases.add_tab = AddTab::Web;
        self.databases.add_error.clear();
        self.databases.add_files.clear();
        self.databases
            .add_title
            .update(cx, |field, cx| field.set_text(String::new(), cx));
        self.databases
            .add_description
            .update(cx, |field, cx| field.set_text(String::new(), cx));
        if self.databases.catalog_entries.is_empty() || !self.databases.catalog_error.is_empty() {
            self.database_fetch_catalog(cx);
        }
        cx.notify();
    }

    pub(crate) fn database_close_add_dialog(&mut self, cx: &mut Context<Self>) {
        if self.databases.job.is_some() {
            return;
        }
        self.databases.add_open = false;
        self.databases.add_error.clear();
        if let Some(cancel) = self.databases.catalog_cancel.take() {
            cancel.cancel();
        }
        self.databases.catalog_generation += 1;
        self.databases.catalog_loading = false;
        cx.notify();
    }

    fn database_add_dialog_tab(&mut self, tab: AddTab, cx: &mut Context<Self>) {
        self.databases.add_tab = tab;
        self.databases.add_error.clear();
        if tab == AddTab::Web
            && !self.databases.catalog_loading
            && (self.databases.catalog_entries.is_empty()
                || !self.databases.catalog_error.is_empty())
        {
            self.database_fetch_catalog(cx);
        }
        cx.notify();
    }

    fn database_fetch_catalog(&mut self, cx: &mut Context<Self>) {
        if let Some(cancel) = self.databases.catalog_cancel.take() {
            cancel.cancel();
        }
        self.databases.catalog_generation += 1;
        let generation = self.databases.catalog_generation;
        self.databases.catalog_loading = true;
        self.databases.catalog_error.clear();
        let cancel = CatalogCancelToken::new();
        self.databases.catalog_cancel = Some(cancel.clone());
        let client = self.catalog.client();
        catalog::spawn_task(
            cx,
            &self.catalog,
            async move { client.fetch_databases(&cancel).await },
            move |view, result, cx| {
                if view.databases.catalog_generation != generation {
                    return;
                }
                view.databases.catalog_loading = false;
                match result {
                    Ok(entries) => {
                        view.databases.catalog_entries = entries;
                        view.databases.catalog_error.clear();
                    }
                    Err(_) => {
                        view.databases.catalog_error =
                            t("Couldn't load the list of downloads").to_string();
                    }
                }
                cx.notify();
            },
        );
        cx.notify();
    }

    pub(crate) fn database_catalog_retry(&mut self, cx: &mut Context<Self>) {
        self.database_fetch_catalog(cx);
    }

    fn database_catalog_installed(&self, entry: &DatabaseCatalogEntry) -> bool {
        if let Some(dir) = self.database_dir()
            && database_target_path(&dir, &entry.title).exists()
        {
            return true;
        }
        let filename = format!("{}.duckdb", entry.title);
        self.databases.entries.iter().any(|database| {
            database.info.as_ref().is_some_and(|info| {
                !info.needs_conversion && (info.title == entry.title || info.filename == filename)
            })
        })
    }

    pub(crate) fn database_install_catalog(&mut self, index: usize, cx: &mut Context<Self>) {
        if self.databases.downloads.contains_key(&index) {
            return;
        }
        let Some(entry) = self.databases.catalog_entries.get(index).cloned() else {
            return;
        };
        let Some(dir) = self.database_dir() else {
            self.databases
                .download_errors
                .insert(index, t("Profile directory is unavailable.").to_string());
            cx.notify();
            return;
        };
        if let Err(error) = catalog::ensure_dir(&dir) {
            self.databases.download_errors.insert(index, error);
            cx.notify();
            return;
        }
        if database_target_path(&dir, &entry.title).exists() {
            cx.notify();
            return;
        }
        self.databases.download_errors.remove(&index);
        self.databases.catalog_job_counter += 1;
        let generation = self.databases.catalog_job_counter;
        let cancel = CatalogCancelToken::new();
        self.databases.downloads.insert(
            index,
            InstallJob {
                phase: CatalogPhase::Downloading { percent: None },
                cancel: cancel.clone(),
                generation,
            },
        );
        let client = self.catalog.client();
        let id = format!("db_{index}");
        catalog::spawn_install(
            cx,
            &self.catalog,
            cancel,
            move |sink, token| async move {
                client
                    .install_database(&id, &entry, &dir, &*sink, &ec_accounts::NoopLogSink, &token)
                    .await
            },
            move |view, event| {
                if let Some(job) = view.databases.downloads.get_mut(&index)
                    && job.generation == generation
                {
                    catalog::apply_progress(job, &event);
                }
            },
            move |view, result, cx| {
                let matches = view
                    .databases
                    .downloads
                    .get(&index)
                    .is_some_and(|job| job.generation == generation);
                if !matches {
                    return;
                }
                view.databases.downloads.remove(&index);
                match result {
                    Ok(path) => {
                        view.databases.download_errors.remove(&index);
                        view.databases.selected = Some(path);
                        view.refresh_database_list(cx);
                    }
                    Err(error) => match catalog::catalog_error_text(&error) {
                        Some(message) => {
                            view.databases.download_errors.insert(index, message);
                        }
                        None => {
                            view.databases.download_errors.remove(&index);
                        }
                    },
                }
                cx.notify();
            },
        );
        cx.notify();
    }

    pub(crate) fn database_cancel_catalog_install(&mut self, index: usize, cx: &mut Context<Self>) {
        if let Some(job) = self.databases.downloads.remove(&index) {
            job.cancel.cancel();
        }
        self.databases.download_errors.remove(&index);
        cx.notify();
    }

    pub(crate) fn database_pick_pgn_files(&mut self, cx: &mut Context<Self>) {
        let paths = cx.prompt_for_paths(gpui::PathPromptOptions {
            files: true,
            directories: false,
            multiple: true,
            prompt: Some(t("Select PGN files").into()),
        });
        cx.spawn(async move |this, cx| {
            let result = paths.await;
            this.update(cx, |view, cx| match result {
                Ok(Ok(Some(paths))) => {
                    if !paths.is_empty() {
                        view.databases.add_files = paths.clone();
                        let title = view.databases.add_title.read(cx).text();
                        if title.trim().is_empty()
                            && let Some(first) = paths.first()
                        {
                            let name = first
                                .file_name()
                                .map(|name| name.to_string_lossy().into_owned())
                                .unwrap_or_default();
                            let lower = name.to_ascii_lowercase();
                            let trimmed =
                                if lower.ends_with(".pgn.zst") || lower.ends_with(".pgn.bz2") {
                                    &name[..name.len() - 8]
                                } else if lower.ends_with(".pgn") {
                                    &name[..name.len() - 4]
                                } else {
                                    name.as_str()
                                };
                            let title = trimmed.replace(['_', '-'], " ").trim().to_string();
                            let mut chars = title.chars();
                            let title = match chars.next() {
                                Some(first) => {
                                    format!("{}{}", first.to_uppercase(), chars.as_str())
                                }
                                None => title,
                            };
                            view.databases.add_title.update(cx, |field, cx| {
                                field.set_text(title, cx);
                            });
                        }
                    }
                    view.databases.add_error.clear();
                    cx.notify();
                }
                Ok(Err(error)) => {
                    view.databases.add_error =
                        format!("{}: {error}", t("Could not open file picker"));
                    cx.notify();
                }
                _ => {}
            })
            .ok();
        })
        .detach();
    }

    pub(crate) fn database_pick_existing(&mut self, cx: &mut Context<Self>) {
        let paths = cx.prompt_for_paths(gpui::PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(t("Open database file").into()),
        });
        cx.spawn(async move |this, cx| {
            let result = paths.await;
            this.update(cx, |view, cx| match result {
                Ok(Ok(Some(mut paths))) => {
                    if let Some(path) = paths.pop() {
                        view.database_add_existing(path, cx);
                    }
                }
                Ok(Err(error)) => {
                    view.databases.add_error =
                        format!("{}: {error}", t("Could not open file picker"));
                    cx.notify();
                }
                _ => {}
            })
            .ok();
        })
        .detach();
    }

    pub(crate) fn database_add_existing(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        let extension_ok = path.extension().is_some_and(|ext| {
            ext.eq_ignore_ascii_case("duckdb") || ext.eq_ignore_ascii_case("db3")
        });
        if !extension_ok {
            self.databases.add_error = t("Select a .duckdb or .db3 database file.").to_string();
            cx.notify();
            return;
        }
        let service = Arc::clone(&self.databases.service);
        let db = service.db.clone();
        let task_path = path.clone();
        spawn_db_future(
            cx,
            &service,
            async move { db.get_db_info(task_path).await },
            move |view, result, cx| match result {
                Ok(_info) => {
                    view.databases.add_error.clear();
                    let managed = view.is_managed_path(&path);
                    if !managed && !view.databases.state.opened.contains(&path) {
                        view.databases.state.opened.push(path.clone());
                    }
                    view.databases.selected = Some(path.clone());
                    view.databases.add_open = false;
                    view.persist_database_state();
                    view.refresh_database_list(cx);
                }
                Err(error) => {
                    view.databases.add_error = db_error_text(&error);
                }
            },
        );
        cx.notify();
    }

    fn unique_database_path(&self, source: &Path, extension: &str) -> Option<PathBuf> {
        let dir = self.database_dir()?;
        let _ = std::fs::create_dir_all(&dir);
        let stem = sanitize_filename(
            source
                .file_stem()
                .and_then(|value| value.to_str())
                .unwrap_or("database"),
        );
        let mut candidate = dir.join(format!("{stem}.{extension}"));
        let mut suffix = 1u32;
        while candidate.exists() {
            candidate = dir.join(format!("{stem} ({suffix}).{extension}"));
            suffix += 1;
        }
        Some(candidate)
    }

    pub(crate) fn database_start_import(&mut self, cx: &mut Context<Self>) {
        let title = self.databases.add_title.read(cx).text().trim().to_string();
        let description = self
            .databases
            .add_description
            .read(cx)
            .text()
            .trim()
            .to_string();
        let files = self.databases.add_files.clone();
        if title.is_empty() {
            self.databases.add_error = t("Name is required").to_string();
            cx.notify();
            return;
        }
        if files.is_empty() {
            self.databases.add_error = t("Path is required").to_string();
            cx.notify();
            return;
        }
        if self
            .databases
            .entries
            .iter()
            .filter_map(|entry| entry.info.as_ref())
            .any(|info| !info.needs_conversion && info.title == title)
        {
            self.databases.add_error = t("Name already used").to_string();
            cx.notify();
            return;
        }
        let Some(dir) = self.database_dir() else {
            self.databases.add_error = t("Database storage error").to_string();
            cx.notify();
            return;
        };
        let _ = std::fs::create_dir_all(&dir);
        let stem = sanitize_filename(&title);
        let mut dest = dir.join(format!("{stem}.duckdb"));
        let mut suffix = 1u32;
        while dest.exists() {
            dest = dir.join(format!("{stem} ({suffix}).duckdb"));
            suffix += 1;
        }
        self.databases.add_error.clear();
        let description_opt = if description.is_empty() {
            None
        } else {
            Some(description)
        };
        self.start_import_job(files, dest, title, description_opt, cx);
    }

    #[cfg(test)]
    pub(crate) fn database_start_import_files(
        &mut self,
        files: Vec<PathBuf>,
        title: String,
        description: String,
        cx: &mut Context<Self>,
    ) {
        let title = title.trim().to_string();
        if title.is_empty() {
            self.databases.add_error = t("Name is required").to_string();
            cx.notify();
            return;
        }
        if files.is_empty() {
            self.databases.add_error = t("Path is required").to_string();
            cx.notify();
            return;
        }
        let Some(dir) = self.database_dir() else {
            self.databases.add_error = t("Database storage error").to_string();
            cx.notify();
            return;
        };
        let _ = std::fs::create_dir_all(&dir);
        let stem = sanitize_filename(&title);
        let mut dest = dir.join(format!("{stem}.duckdb"));
        let mut suffix = 1u32;
        while dest.exists() {
            dest = dir.join(format!("{stem} ({suffix}).duckdb"));
            suffix += 1;
        }
        self.databases.add_error.clear();
        let description_opt = if description.trim().is_empty() {
            None
        } else {
            Some(description.trim().to_string())
        };
        self.start_import_job(files, dest, title, description_opt, cx);
    }

    fn start_import_job(
        &mut self,
        files: Vec<PathBuf>,
        dest: PathBuf,
        title: String,
        description: Option<String>,
        cx: &mut Context<Self>,
    ) {
        let job_id = {
            self.databases.job_counter += 1;
            self.databases.job_counter
        };
        let token = CancelToken::new();
        let label = files
            .first()
            .and_then(|path| path.file_name())
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| title.clone());
        self.databases.job = Some(DatabaseJob {
            id: job_id,
            kind: JobKind::Import { dest: dest.clone() },
            label,
            cancel: token.clone(),
            cancelling: false,
            progress_games: 0,
            progress_elapsed: 0,
            progress_name: None,
            started: Instant::now(),
            _temp_dir: None,
        });
        #[cfg(test)]
        let cancel_after = self.databases.cancel_after_games.take();
        #[cfg(not(test))]
        let cancel_after: Option<u32> = None;
        let service = Arc::clone(&self.databases.service);
        let db = service.db.clone();
        let dest_task = dest.clone();
        let title_task = title.clone();
        spawn_progress_task(
            cx,
            &service,
            token,
            cancel_after,
            move |sink, cancel| async move {
                db.convert_pgn(
                    files,
                    dest_task,
                    None,
                    title_task,
                    description,
                    sink,
                    cancel,
                )
                .await
            },
            move |view, event| {
                if let Some(job) = &mut view.databases.job
                    && job.id == job_id
                    && let DbProgressEvent::Convert {
                        games,
                        elapsed,
                        name,
                    } = event
                {
                    job.progress_games = games;
                    job.progress_elapsed = elapsed;
                    if name.is_some() {
                        job.progress_name = name;
                    }
                }
            },
            move |view, result, cx| {
                let outcome = match result {
                    Ok(()) => JobOutcome::Done,
                    Err(DbError::Cancelled) => JobOutcome::Cancelled,
                    Err(error) => JobOutcome::Failed(db_error_text(&error)),
                };
                view.finish_database_job(job_id, outcome, cx);
            },
        );
        cx.notify();
    }

    pub(crate) fn database_convert_legacy(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        if self.databases.job.is_some() {
            return;
        }
        let Some(dest) = self.unique_database_path(&path, "duckdb") else {
            self.databases.error = t("Database storage error").to_string();
            cx.notify();
            return;
        };
        let temp_dir = match tempfile::tempdir() {
            Ok(dir) => dir,
            Err(error) => {
                self.databases.error = format!("{}: {error}", t("Database error"));
                cx.notify();
                return;
            }
        };
        let copy_path = temp_dir.path().join("legacy-copy.db3");
        let job_id = {
            self.databases.job_counter += 1;
            self.databases.job_counter
        };
        let token = CancelToken::new();
        let label = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.display().to_string());
        self.databases.job = Some(DatabaseJob {
            id: job_id,
            kind: JobKind::Legacy { dest: dest.clone() },
            label,
            cancel: token.clone(),
            cancelling: false,
            progress_games: 0,
            progress_elapsed: 0,
            progress_name: None,
            started: Instant::now(),
            _temp_dir: Some(temp_dir),
        });
        self.databases.add_open = false;
        #[cfg(test)]
        let cancel_after = self.databases.cancel_after_games.take();
        #[cfg(not(test))]
        let cancel_after: Option<u32> = None;
        let service = Arc::clone(&self.databases.service);
        let db = service.db.clone();
        let source_task = path.clone();
        let dest_task = dest.clone();
        spawn_progress_task(
            cx,
            &service,
            token,
            cancel_after,
            move |sink, cancel| async move {
                let copy_for_task = copy_path.clone();
                tokio::task::spawn_blocking(move || std::fs::copy(&source_task, &copy_for_task))
                    .await
                    .map_err(|error| DbError::Io(std::io::Error::other(error.to_string())))?
                    .map_err(DbError::Io)?;
                db.convert_legacy_database(copy_path, dest_task, sink, cancel)
                    .await
            },
            move |view, event| {
                if let Some(job) = &mut view.databases.job
                    && job.id == job_id
                    && let DbProgressEvent::Convert {
                        games,
                        elapsed,
                        name,
                    } = event
                {
                    job.progress_games = games;
                    job.progress_elapsed = elapsed;
                    if name.is_some() {
                        job.progress_name = name;
                    }
                }
            },
            move |view, result, cx| {
                let outcome = match result {
                    Ok(()) => JobOutcome::Done,
                    Err(DbError::Cancelled) => JobOutcome::Cancelled,
                    Err(error) => JobOutcome::Failed(db_error_text(&error)),
                };
                view.finish_database_job(job_id, outcome, cx);
            },
        );
        cx.notify();
    }

    pub(crate) fn database_cancel_job(&mut self, cx: &mut Context<Self>) {
        if let Some(job) = &mut self.databases.job {
            job.cancel.cancel();
            job.cancelling = true;
            cx.notify();
        }
    }

    fn finish_database_job(&mut self, id: u64, outcome: JobOutcome, cx: &mut Context<Self>) {
        let Some(job) = self.databases.job.take() else {
            return;
        };
        if job.id != id {
            self.databases.job = Some(job);
            return;
        }
        let dest = match &job.kind {
            JobKind::Import { dest } | JobKind::Legacy { dest } | JobKind::AddGames { dest } => {
                dest.clone()
            }
        };
        match outcome {
            JobOutcome::Done => {
                let games = job.progress_games;
                match &job.kind {
                    JobKind::Import { .. } => {
                        self.databases.selected = Some(dest);
                        self.databases.add_open = false;
                        self.databases.error.clear();
                        self.databases.message = format!("{} {games}", t("Imported games:"));
                    }
                    JobKind::Legacy { .. } => {
                        self.databases.selected = Some(dest);
                        self.databases.add_open = false;
                        self.databases.error.clear();
                        self.databases.message = t("Database converted").to_string();
                    }
                    JobKind::AddGames { .. } => {
                        self.databases.error.clear();
                        self.databases.message = format!("{} {games}", t("Added games:"));
                    }
                }
                self.refresh_database_list(cx);
            }
            JobOutcome::Cancelled => {
                if dest.exists() {
                    self.databases.selected = Some(dest);
                }
                self.databases.add_open = false;
                self.databases.error = t("Import cancelled.").to_string();
                self.refresh_database_list(cx);
            }
            JobOutcome::Failed(error) => {
                self.databases.add_open = false;
                self.databases.error = format!("{}: {error}", t("Database error"));
                self.refresh_database_list(cx);
            }
        }
        cx.notify();
    }

    pub(crate) fn database_select_entry(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        self.databases.selected = Some(path.clone());
        if let Some(entry) = self
            .databases
            .entries
            .iter()
            .find(|entry| entry.path == path)
            .cloned()
        {
            self.fill_edit_fields(&entry, cx);
        }
        cx.notify();
    }

    pub(crate) fn database_set_reference(&mut self, path: Option<PathBuf>, cx: &mut Context<Self>) {
        if let Some(path) = &path
            && !self
                .databases
                .entries
                .iter()
                .any(|entry| entry.path == *path && entry.ready().is_some())
        {
            return;
        }
        self.databases.reference = path;
        self.persist_database_state();
        self.sync_database_panel(cx);
        cx.notify();
    }

    fn readonly_error(&mut self) -> bool {
        self.databases.error =
            t("This database was opened read-only outside the GPUI profile.").to_string();
        true
    }

    pub(crate) fn database_save_info(&mut self, cx: &mut Context<Self>) {
        let Some(path) = self.databases.selected.clone() else {
            return;
        };
        if !self.is_managed_path(&path) && self.readonly_error() {
            cx.notify();
            return;
        }
        let title = self.databases.edit_title.read(cx).text().trim().to_string();
        if title.is_empty() {
            self.databases.error = t("Name is required").to_string();
            cx.notify();
            return;
        }
        let description = self.databases.edit_description.read(cx).text();
        let service = Arc::clone(&self.databases.service);
        let db = service.db.clone();
        spawn_db_future(
            cx,
            &service,
            async move { db.edit_db_info(path, Some(title), Some(description)).await },
            |view, result, cx| match result {
                Ok(()) => {
                    view.databases.error.clear();
                    view.databases.message = t("Database info saved").to_string();
                    view.refresh_database_list(cx);
                }
                Err(error) => {
                    view.databases.error = format!("{}: {error}", t("Database error"));
                }
            },
        );
        cx.notify();
    }

    pub(crate) fn database_compact(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        if !self.is_managed_path(&path) && self.readonly_error() {
            cx.notify();
            return;
        }
        let has_open = self.documents.iter().any(|doc| {
            doc.read(cx)
                .database
                .as_ref()
                .is_some_and(|origin| origin.path == path)
        });
        if has_open {
            self.databases.error =
                t("Close games opened from this database before compacting it.").to_string();
            cx.notify();
            return;
        }
        let service = Arc::clone(&self.databases.service);
        let db = service.db.clone();
        spawn_db_future(
            cx,
            &service,
            async move { db.compact_database(path).await },
            |view, result, cx| match result {
                Ok(()) => {
                    view.databases.error.clear();
                    view.databases.message = t("Database compacted").to_string();
                    view.refresh_database_list(cx);
                }
                Err(error) => {
                    view.databases.error = format!("{}: {error}", t("Database error"));
                }
            },
        );
        cx.notify();
    }

    pub(crate) fn database_remove_duplicates(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        if !self.is_managed_path(&path) && self.readonly_error() {
            cx.notify();
            return;
        }
        let service = Arc::clone(&self.databases.service);
        let db = service.db.clone();
        spawn_db_future(
            cx,
            &service,
            async move { db.delete_duplicated_games(path).await },
            |view, result, cx| match result {
                Ok(()) => {
                    view.databases.error.clear();
                    view.databases.message = t("Duplicate games removed").to_string();
                    view.refresh_database_list(cx);
                    view.reload_current_view(cx);
                }
                Err(error) => {
                    view.databases.error = format!("{}: {error}", t("Database error"));
                }
            },
        );
        cx.notify();
    }

    pub(crate) fn database_remove_empty(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        if !self.is_managed_path(&path) && self.readonly_error() {
            cx.notify();
            return;
        }
        let service = Arc::clone(&self.databases.service);
        let db = service.db.clone();
        spawn_db_future(
            cx,
            &service,
            async move { db.delete_empty_games(path).await },
            |view, result, cx| match result {
                Ok(()) => {
                    view.databases.error.clear();
                    view.databases.message = t("Empty games removed").to_string();
                    view.refresh_database_list(cx);
                    view.reload_current_view(cx);
                }
                Err(error) => {
                    view.databases.error = format!("{}: {error}", t("Database error"));
                }
            },
        );
        cx.notify();
    }

    pub(crate) fn database_merge_players(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        if !self.is_managed_path(&path) && self.readonly_error() {
            cx.notify();
            return;
        }
        let player1 = self
            .databases
            .merge_player1
            .read(cx)
            .text()
            .trim()
            .to_string();
        let player2 = self
            .databases
            .merge_player2
            .read(cx)
            .text()
            .trim()
            .to_string();
        if player1.is_empty() || player2.is_empty() || player1 == player2 {
            self.databases.error = t("Enter two different player names.").to_string();
            cx.notify();
            return;
        }
        let service = Arc::clone(&self.databases.service);
        let db = service.db.clone();
        spawn_db_future(
            cx,
            &service,
            async move { db.merge_players(path, player1, player2).await },
            |view, result, cx| match result {
                Ok(()) => {
                    view.databases.error.clear();
                    view.databases.message = t("Players merged").to_string();
                    view.refresh_database_list(cx);
                    view.reload_current_view(cx);
                }
                Err(error) => {
                    view.databases.error = format!("{}: {error}", t("Database error"));
                }
            },
        );
        cx.notify();
    }

    pub(crate) fn database_request_delete(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        if !self.is_managed_path(&path) && self.readonly_error() {
            cx.notify();
            return;
        }
        self.databases.delete_confirm = Some(path);
        cx.notify();
    }

    pub(crate) fn database_cancel_delete(&mut self, cx: &mut Context<Self>) {
        self.databases.delete_confirm = None;
        cx.notify();
    }

    pub(crate) fn database_confirm_delete(&mut self, cx: &mut Context<Self>) {
        let Some(path) = self.databases.delete_confirm.take() else {
            return;
        };
        if !self.is_managed_path(&path) && self.readonly_error() {
            cx.notify();
            return;
        }
        let service = Arc::clone(&self.databases.service);
        let db = service.db.clone();
        let path_task = path.clone();
        spawn_db_future(
            cx,
            &service,
            async move { db.delete_database(path_task).await },
            move |view, result, cx| match result {
                Ok(()) => {
                    view.databases.error.clear();
                    view.databases.message = t("Database deleted").to_string();
                    view.databases.state.opened.retain(|item| item != &path);
                    if view.databases.selected.as_ref() == Some(&path) {
                        view.databases.selected = None;
                        view.databases.view = None;
                    }
                    if view.databases.reference.as_ref() == Some(&path) {
                        view.databases.reference = None;
                    }
                    view.persist_database_state();
                    view.refresh_database_list(cx);
                }
                Err(error) => {
                    view.databases.error = format!("{}: {error}", t("Database error"));
                }
            },
        );
        cx.notify();
    }

    pub(crate) fn database_add_games_picker(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        if self.databases.job.is_some() {
            return;
        }
        if !self.is_managed_path(&path) && self.readonly_error() {
            cx.notify();
            return;
        }
        let paths = cx.prompt_for_paths(gpui::PathPromptOptions {
            files: true,
            directories: false,
            multiple: true,
            prompt: Some(t("Select PGN files").into()),
        });
        cx.spawn(async move |this, cx| {
            let result = paths.await;
            this.update(cx, |view, cx| match result {
                Ok(Ok(Some(files))) if !files.is_empty() => {
                    view.database_add_games(path.clone(), files, cx);
                }
                Ok(Err(error)) => {
                    view.databases.error = format!("{}: {error}", t("Could not open file picker"));
                    cx.notify();
                }
                _ => {}
            })
            .ok();
        })
        .detach();
    }

    pub(crate) fn database_add_games(
        &mut self,
        path: PathBuf,
        files: Vec<PathBuf>,
        cx: &mut Context<Self>,
    ) {
        if !self.is_managed_path(&path) && self.readonly_error() {
            cx.notify();
            return;
        }
        if files.is_empty() || self.databases.job.is_some() {
            return;
        }
        let job_id = {
            self.databases.job_counter += 1;
            self.databases.job_counter
        };
        let token = CancelToken::new();
        let label = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        self.databases.job = Some(DatabaseJob {
            id: job_id,
            kind: JobKind::AddGames { dest: path.clone() },
            label,
            cancel: token.clone(),
            cancelling: false,
            progress_games: 0,
            progress_elapsed: 0,
            progress_name: None,
            started: Instant::now(),
            _temp_dir: None,
        });
        #[cfg(test)]
        let cancel_after = self.databases.cancel_after_games.take();
        #[cfg(not(test))]
        let cancel_after: Option<u32> = None;
        let service = Arc::clone(&self.databases.service);
        let db = service.db.clone();
        let dest_task = path.clone();
        spawn_progress_task(
            cx,
            &service,
            token,
            cancel_after,
            move |sink, cancel| async move {
                db.convert_pgn(files, dest_task, None, String::new(), None, sink, cancel)
                    .await
            },
            move |view, event| {
                if let Some(job) = &mut view.databases.job
                    && job.id == job_id
                    && let DbProgressEvent::Convert {
                        games,
                        elapsed,
                        name,
                    } = event
                {
                    job.progress_games = games;
                    job.progress_elapsed = elapsed;
                    if name.is_some() {
                        job.progress_name = name;
                    }
                }
            },
            move |view, result, cx| {
                let outcome = match result {
                    Ok(()) => JobOutcome::Done,
                    Err(DbError::Cancelled) => JobOutcome::Cancelled,
                    Err(error) => JobOutcome::Failed(db_error_text(&error)),
                };
                view.finish_database_job(job_id, outcome, cx);
            },
        );
        cx.notify();
    }

    pub(crate) fn database_export_picker(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        let folder = self
            .databases
            .profile_dir
            .clone()
            .or_else(std::env::home_dir)
            .unwrap_or_else(|| PathBuf::from("."));
        let suggested = path
            .file_stem()
            .map(|stem| format!("{}.pgn", stem.to_string_lossy()))
            .unwrap_or_else(|| "database.pgn".into());
        let prompt = cx.prompt_for_new_path(&folder, Some(&suggested));
        cx.spawn(async move |this, cx| {
            let result = prompt.await;
            this.update(cx, |view, cx| match result {
                Ok(Ok(Some(dest))) => {
                    view.export_database_to_pgn(path.clone(), dest, cx);
                }
                Ok(Err(error)) => {
                    view.databases.error = format!("{}: {error}", t("Export failed"));
                    cx.notify();
                }
                _ => {}
            })
            .ok();
        })
        .detach();
    }

    pub(crate) fn export_database_to_pgn(
        &mut self,
        file: PathBuf,
        dest: PathBuf,
        cx: &mut Context<Self>,
    ) {
        let dest = ensure_pgn_path(dest);
        if dest.exists() {
            self.databases.error =
                t("Choose a new output file; existing files are not overwritten.").to_string();
            cx.notify();
            return;
        }
        let service = Arc::clone(&self.databases.service);
        let db = service.db.clone();
        let dest_task = dest.clone();
        spawn_db_future(
            cx,
            &service,
            async move { db.export_to_pgn(file, dest_task).await },
            move |view, result, _cx| match result {
                Ok(()) => {
                    view.databases.error.clear();
                    view.databases.message = format!("{} {}", t("Exported to"), dest.display());
                }
                Err(error) => {
                    view.databases.error = format!("{}: {error}", t("Export failed"));
                }
            },
        );
        cx.notify();
    }

    #[cfg(test)]
    pub(crate) fn database_panel_player_filters(&self) -> (String, String) {
        (
            self.databases.panel.local.player1.clone(),
            self.databases.panel.local.player2.clone(),
        )
    }

    pub(crate) fn databases_player_card_state(&self) -> &crate::player_card::PlayerCardState {
        &self.databases.player_card
    }

    pub(crate) fn databases_player_card_state_mut(
        &mut self,
    ) -> &mut crate::player_card::PlayerCardState {
        &mut self.databases.player_card
    }

    /// Opens a new analysis tab with the Database panel filtered to this
    /// player's games (React OpeningsPanel "Open in analysis").
    pub(crate) fn database_open_player_openings(
        &mut self,
        player: String,
        white: bool,
        file: Option<PathBuf>,
        cx: &mut Context<Self>,
    ) {
        if let Some(path) = file.clone()
            && self
                .databases
                .entries
                .iter()
                .any(|entry| entry.path == path && entry.ready().is_some())
        {
            self.databases.reference = Some(path);
            self.persist_database_state();
        }
        let mut doc = Document::new(Tree::default(), None, 0, None);
        doc.custom_title = Some(format!(
            "{player} {} Database",
            if white { "White" } else { "Black" }
        ));
        self.add_or_convert_new_tab(doc, cx);
        self.page = Page::Board;
        self.panel_tab = PanelTab::Database;
        let mut local = self.databases.panel.local.clone();
        local.player1 = if white { player.clone() } else { String::new() };
        local.player2 = if white { String::new() } else { player };
        local.outcome = None;
        local.sides = Sides::WhiteBlack;
        self.databases.panel.local = local.clone();
        self.databases.panel.source = DbPanelSource::Local;
        self.databases.panel.tab = DbPanelTab::Stats;
        let active = self.documents[self.game].clone();
        active.update(cx, |doc, _| {
            doc.database_source = DbPanelSource::Local;
            doc.database_tab = DbPanelTab::Stats;
            doc.database_local = local;
        });
        self.load_panel_local_fields(cx);
        self.reset_local_panel_results();
        self.sync_database_panel(cx);
        self.mark_session_dirty(cx);
        cx.notify();
    }

    pub(crate) fn database_open_view(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        let Some(entry) = self
            .databases
            .entries
            .iter()
            .find(|entry| entry.path == path)
            .cloned()
        else {
            return;
        };
        if entry.ready().is_none() {
            return;
        }
        let title = entry.title();
        let managed = entry.managed;
        self.databases.selected = Some(path.clone());
        let filters_open = self
            .databases
            .state
            .filters_open
            .get(&path.to_string_lossy().into_owned())
            .copied()
            .unwrap_or(false);
        let mut view = DatabaseViewState::new(path, title, managed);
        view.filters_open = filters_open;
        self.databases.view = Some(view);
        self.reset_view_filters(cx);
        self.page = Page::DatabaseView;
        self.reload_games(cx);
        self.sync_database_panel(cx);
        cx.notify();
    }

    fn reset_view_filters(&mut self, cx: &mut Context<Self>) {
        for field in [
            &self.databases.game_filter_fields.player1,
            &self.databases.game_filter_fields.player2,
            &self.databases.game_filter_fields.elo1_min,
            &self.databases.game_filter_fields.elo1_max,
            &self.databases.game_filter_fields.elo2_min,
            &self.databases.game_filter_fields.elo2_max,
            &self.databases.game_filter_fields.event,
            &self.databases.game_filter_fields.from,
            &self.databases.game_filter_fields.to,
            &self.databases.game_filter_fields.position,
            &self.databases.player_filter_fields.min_elo,
            &self.databases.player_filter_fields.max_elo,
            &self.databases.players_search,
            &self.databases.tournaments_search,
        ] {
            field.update(cx, |field, cx| field.set_text(String::new(), cx));
        }
        self.databases.filter_sides = Sides::WhiteBlack;
        self.databases.filter_outcome = None;
        self.databases.filter_position = None;
        self.databases.position_editor.open = false;
        self.databases.position_editor.selected_piece = None;
        self.databases.scoutfish = None;
    }

    pub(crate) fn database_back_to_list(&mut self, cx: &mut Context<Self>) {
        self.databases.view = None;
        self.databases.collection_dialog = None;
        self.databases.delete_game_confirm = None;
        self.page = Page::Databases;
        self.refresh_database_list(cx);
        cx.notify();
    }

    fn database_select_view_tab(&mut self, tab: DbTab, cx: &mut Context<Self>) {
        let Some(view) = &mut self.databases.view else {
            return;
        };
        if view.tab == tab {
            return;
        }
        view.tab = tab;
        match tab {
            DbTab::Games => self.reload_games(cx),
            DbTab::Players => self.reload_players(cx),
            DbTab::Tournaments => self.reload_tournaments(cx),
        }
        cx.notify();
    }

    pub(crate) fn reload_current_view(&mut self, cx: &mut Context<Self>) {
        let Some(tab) = self.databases.view.as_ref().map(|view| view.tab) else {
            return;
        };
        match tab {
            DbTab::Games => self.reload_games(cx),
            DbTab::Players => {
                self.reload_players(cx);
                if let Some(name) = self
                    .databases
                    .view
                    .as_ref()
                    .and_then(|view| view.selected_player_name.clone())
                {
                    self.start_player_info(name, cx);
                }
            }
            DbTab::Tournaments => {
                self.reload_tournaments(cx);
                if self
                    .databases
                    .view
                    .as_ref()
                    .is_some_and(|view| view.selected_tournament_name.is_some())
                {
                    self.reload_tournament_games(cx);
                }
            }
        }
    }

    fn database_game_query(&self, cx: &App) -> Result<GameQuery, String> {
        let Some(view) = self.databases.view.as_ref() else {
            return Err(t("No database selected").to_string());
        };
        let text = |field: &Entity<TextField>| field.read(cx).text().trim().to_string();
        let fields = &self.databases.game_filter_fields;
        let player1 = text(&fields.player1);
        let player2 = text(&fields.player2);
        let event = text(&fields.event);
        let range1 = parse_elo_range(&text(&fields.elo1_min), &text(&fields.elo1_max))?;
        let range2 = parse_elo_range(&text(&fields.elo2_min), &text(&fields.elo2_max))?;
        let start_date = normalize_date(&text(&fields.from))?;
        let end_date = normalize_date(&text(&fields.to))?;
        if let (Some(start), Some(end)) = (&start_date, &end_date)
            && start > end
        {
            return Err(t("The start date must be before the end date.").to_string());
        }
        Ok(GameQuery {
            options: Some(QueryOptions {
                skip_count: false,
                page: Some(view.games_page),
                page_size: Some(view.games_page_size),
                sort: view.games_sort.clone(),
                direction: view.games_direction.clone(),
            }),
            player1: (!player1.is_empty()).then_some(player1),
            player2: (!player2.is_empty()).then_some(player2),
            tournament: (!event.is_empty()).then_some(event),
            start_date,
            end_date,
            range1,
            range2,
            sides: Some(view.filter_sides.clone()),
            outcome: view.filter_outcome.clone(),
            position: match &self.databases.filter_position {
                Some(PositionFilter::Fen(fen)) => Some(PositionQueryJs {
                    fen: fen.clone(),
                    type_: "exact".into(),
                }),
                Some(PositionFilter::Scoutfish(json)) => Some(PositionQueryJs {
                    fen: json.clone(),
                    type_: "scoutfish".into(),
                }),
                None => None,
            },
            wanted_result: None,
        })
    }

    fn database_collection_query(&self, cx: &App) -> Result<GameQuery, String> {
        let mut query = self.database_game_query(cx)?;
        query.options = Some(QueryOptions {
            skip_count: true,
            page: None,
            page_size: None,
            sort: GameSort::Id,
            direction: SortDirection::Asc,
        });
        Ok(query)
    }

    pub(crate) fn database_apply_filters(&mut self, cx: &mut Context<Self>) {
        let position_text = self
            .databases
            .game_filter_fields
            .position
            .read(cx)
            .text()
            .trim()
            .to_string();
        if !position_text.is_empty()
            && let Err(error) = Tree::from_fen(&position_text)
        {
            if let Some(view) = &mut self.databases.view {
                view.games_error = format!("{}: {error}", t("Invalid FEN"));
            }
            cx.notify();
            return;
        }
        if !position_text.is_empty() {
            self.databases.filter_position = Some(PositionFilter::Fen(position_text));
        } else if matches!(self.databases.filter_position, Some(PositionFilter::Fen(_))) {
            self.databases.filter_position = None;
        }
        let Some(view) = &mut self.databases.view else {
            return;
        };
        view.games_error.clear();
        view.games_page = 1;
        view.selected_game = None;
        view.selected_game_id = None;
        view.preview_tree = None;
        view.games_selection = GameSelection::default();
        self.reload_games(cx);
        cx.notify();
    }

    pub(crate) fn database_cycle_sides(&mut self, cx: &mut Context<Self>) {
        self.databases.filter_sides = match self.databases.filter_sides {
            Sides::WhiteBlack => Sides::BlackWhite,
            Sides::BlackWhite => Sides::Any,
            Sides::Any => Sides::WhiteBlack,
        };
        if let Some(view) = &mut self.databases.view {
            view.filter_sides = self.databases.filter_sides.clone();
        }
        self.database_apply_filters(cx);
    }

    pub(crate) fn database_cycle_outcome(&mut self, cx: &mut Context<Self>) {
        self.databases.filter_outcome = outcome_cycle(&self.databases.filter_outcome);
        if let Some(view) = &mut self.databases.view {
            view.filter_outcome = self.databases.filter_outcome.clone();
        }
        self.database_apply_filters(cx);
    }

    pub(crate) fn database_clear_filters(&mut self, cx: &mut Context<Self>) {
        for field in [
            &self.databases.game_filter_fields.player1,
            &self.databases.game_filter_fields.player2,
            &self.databases.game_filter_fields.elo1_min,
            &self.databases.game_filter_fields.elo1_max,
            &self.databases.game_filter_fields.elo2_min,
            &self.databases.game_filter_fields.elo2_max,
            &self.databases.game_filter_fields.event,
            &self.databases.game_filter_fields.from,
            &self.databases.game_filter_fields.to,
            &self.databases.game_filter_fields.position,
        ] {
            field.update(cx, |field, cx| field.set_text(String::new(), cx));
        }
        self.databases.filter_sides = Sides::WhiteBlack;
        self.databases.filter_outcome = None;
        self.databases.filter_position = None;
        self.databases.position_editor.open = false;
        self.databases.position_editor.selected_piece = None;
        self.databases.scoutfish = None;
        if let Some(view) = &mut self.databases.view {
            view.filter_sides = Sides::WhiteBlack;
            view.filter_outcome = None;
        }
        self.database_apply_filters(cx);
    }

    pub(crate) fn database_toggle_filters(&mut self, cx: &mut Context<Self>) {
        let Some(view) = self.databases.view.as_mut() else {
            return;
        };
        view.filters_open = !view.filters_open;
        let open = view.filters_open;
        let key = view.path.to_string_lossy().into_owned();
        self.databases.state.filters_open.insert(key, open);
        self.persist_database_state();
        cx.notify();
    }

    pub(crate) fn database_toggle_position_editor(&mut self, cx: &mut Context<Self>) {
        self.databases.position_editor.open = !self.databases.position_editor.open;
        self.databases.position_editor.selected_piece = None;
        cx.notify();
    }

    pub(crate) fn database_position_select_piece(
        &mut self,
        piece: Option<char>,
        cx: &mut Context<Self>,
    ) {
        self.databases.position_editor.selected_piece = piece;
        cx.notify();
    }

    pub(crate) fn database_position_set_fen(&mut self, fen: String, cx: &mut Context<Self>) {
        let field = self.databases.game_filter_fields.position.clone();
        field.update(cx, |field, cx| field.set_text(fen, cx));
        cx.notify();
    }

    pub(crate) fn database_position_square(&mut self, square: usize, cx: &mut Context<Self>) {
        let current = self.databases.game_filter_fields.position.read(cx).text();
        let piece = self.databases.position_editor.selected_piece;
        let fen = fen_editor::set_square(&current, square, piece);
        self.database_position_set_fen(fen, cx);
    }

    pub(crate) fn database_open_scoutfish_modal(&mut self, cx: &mut Context<Self>) {
        self.databases.scoutfish = Some(ScoutfishModalState::new());
        cx.notify();
    }

    pub(crate) fn database_close_scoutfish_modal(&mut self, cx: &mut Context<Self>) {
        self.databases.scoutfish = None;
        cx.notify();
    }

    fn scoutfish_rule_field(
        &self,
        cx: &mut Context<Self>,
        key: String,
        placeholder: &'static str,
        value: String,
    ) -> Entity<TextField> {
        if let Some(modal) = &self.databases.scoutfish
            && let Some(field) = modal.fields.borrow().get(&key).cloned()
        {
            return field;
        }
        let weak = cx.weak_entity();
        let key_for_change = key.clone();
        let key_for_debug = key.clone();
        let field = cx.new(|cx| {
            let mut field = TextField::new(cx, t(placeholder))
                .with_identity(format!("scoutfish-field-{key_for_debug}"), t(placeholder))
                .without_icon()
                .with_font_size(theme::scaled_font(theme::FONT_SM));
            field.set_text(value.clone(), cx);
            field.with_on_change(move |text, cx| {
                let key = key_for_change.clone();
                let _ = weak.update(cx, |view, cx| {
                    view.scoutfish_field_changed(&key, text, cx);
                });
            })
        });
        if let Some(modal) = &self.databases.scoutfish {
            modal.fields.borrow_mut().insert(key, field.clone());
        }
        field
    }

    fn parse_scoutfish_key(key: &str) -> Option<(String, usize)> {
        let (condition_id, rule_index) = key.rsplit_once(':')?;
        Some((condition_id.to_string(), rule_index.parse().ok()?))
    }

    fn scoutfish_field_changed(&mut self, key: &str, text: String, cx: &mut Context<Self>) {
        let Some((condition_id, rule_index)) = Self::parse_scoutfish_key(key) else {
            return;
        };
        let values: Vec<String> = text
            .split(',')
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
            .collect();
        if let Some(modal) = &mut self.databases.scoutfish
            && let Some(condition) = modal
                .state
                .conditions
                .iter_mut()
                .find(|condition| condition.id == condition_id)
            && let Some(rule) = condition.rules.get_mut(rule_index)
        {
            rule.values = values;
        }
        cx.notify();
    }

    pub(crate) fn scoutfish_set_mode(&mut self, mode: ScoutfishMode, cx: &mut Context<Self>) {
        if let Some(modal) = &mut self.databases.scoutfish {
            let next = change_query_mode(&modal.state, mode);
            modal.state = next;
            modal.rule_type_open = None;
            modal.clear_fields();
        }
        cx.notify();
    }

    pub(crate) fn scoutfish_toggle_json(&mut self, cx: &mut Context<Self>) {
        if let Some(modal) = &mut self.databases.scoutfish {
            modal.show_json = !modal.show_json;
        }
        cx.notify();
    }

    pub(crate) fn scoutfish_clear_all(&mut self, cx: &mut Context<Self>) {
        if let Some(modal) = &mut self.databases.scoutfish {
            modal.state = get_default_query_state();
            modal.rule_type_open = None;
            modal.open_boards.clear();
            modal.collapsed.clear();
            modal.selected_piece = None;
            modal.clear_fields();
        }
        cx.notify();
    }

    pub(crate) fn scoutfish_add_condition(&mut self, cx: &mut Context<Self>) {
        if let Some(modal) = &mut self.databases.scoutfish {
            modal.state.conditions.push(create_empty_condition());
            modal.clear_fields();
        }
        cx.notify();
    }

    pub(crate) fn scoutfish_remove_condition(&mut self, index: usize, cx: &mut Context<Self>) {
        if let Some(modal) = &mut self.databases.scoutfish
            && modal.state.conditions.len() > 1
            && index < modal.state.conditions.len()
        {
            modal.state.conditions.remove(index);
            modal.rule_type_open = None;
            modal.clear_fields();
        }
        cx.notify();
    }

    pub(crate) fn scoutfish_move_condition(
        &mut self,
        index: usize,
        delta: i32,
        cx: &mut Context<Self>,
    ) {
        if let Some(modal) = &mut self.databases.scoutfish {
            let len = modal.state.conditions.len();
            let target = index as i32 + delta;
            if target >= 0 && (target as usize) < len && index < len {
                modal.state.conditions.swap(index, target as usize);
                modal.clear_fields();
            }
        }
        cx.notify();
    }

    pub(crate) fn scoutfish_toggle_collapse(&mut self, condition_id: &str, cx: &mut Context<Self>) {
        if let Some(modal) = &mut self.databases.scoutfish {
            if modal.collapsed.contains(condition_id) {
                modal.collapsed.remove(condition_id);
            } else {
                modal.collapsed.insert(condition_id.to_string());
            }
        }
        cx.notify();
    }

    pub(crate) fn scoutfish_toggle_rule_type_menu(
        &mut self,
        condition_id: &str,
        rule_index: usize,
        cx: &mut Context<Self>,
    ) {
        if let Some(modal) = &mut self.databases.scoutfish {
            let key = (condition_id.to_string(), rule_index);
            modal.rule_type_open = if modal.rule_type_open.as_ref() == Some(&key) {
                None
            } else {
                Some(key)
            };
        }
        cx.notify();
    }

    pub(crate) fn scoutfish_set_rule_type(
        &mut self,
        condition_index: usize,
        rule_index: usize,
        rule_type: ConditionRuleType,
        cx: &mut Context<Self>,
    ) {
        if let Some(modal) = &mut self.databases.scoutfish {
            if let Some(rule) = modal
                .state
                .conditions
                .get_mut(condition_index)
                .and_then(|condition| condition.rules.get_mut(rule_index))
            {
                rule.rule_type = rule_type;
                rule.values.clear();
            }
            modal.rule_type_open = None;
            modal.clear_fields();
        }
        cx.notify();
    }

    pub(crate) fn scoutfish_add_rule(&mut self, condition_index: usize, cx: &mut Context<Self>) {
        if let Some(modal) = &mut self.databases.scoutfish {
            if let Some(condition) = modal.state.conditions.get_mut(condition_index)
                && let Some(rule_type) = get_available_rule_types(&condition.rules).first().copied()
            {
                condition.rules.push(create_empty_rule(rule_type));
            }
            modal.clear_fields();
        }
        cx.notify();
    }

    pub(crate) fn scoutfish_remove_rule(
        &mut self,
        condition_index: usize,
        rule_index: usize,
        cx: &mut Context<Self>,
    ) {
        if let Some(modal) = &mut self.databases.scoutfish {
            if let Some(condition) = modal.state.conditions.get_mut(condition_index)
                && condition.rules.len() > 1
                && rule_index < condition.rules.len()
            {
                condition.rules.remove(rule_index);
            }
            modal.rule_type_open = None;
            modal.clear_fields();
        }
        cx.notify();
    }

    pub(crate) fn scoutfish_set_values(
        &mut self,
        condition_index: usize,
        rule_index: usize,
        values: Vec<String>,
        cx: &mut Context<Self>,
    ) {
        if let Some(modal) = &mut self.databases.scoutfish
            && let Some(rule) = modal
                .state
                .conditions
                .get_mut(condition_index)
                .and_then(|condition| condition.rules.get_mut(rule_index))
        {
            rule.values = values;
        }
        cx.notify();
    }

    pub(crate) fn scoutfish_adjust_piece_count(
        &mut self,
        condition_index: usize,
        rule_index: usize,
        white: bool,
        role: char,
        delta: i32,
        cx: &mut Context<Self>,
    ) {
        let Some(modal) = &mut self.databases.scoutfish else {
            return;
        };
        let Some(rule) = modal
            .state
            .conditions
            .get_mut(condition_index)
            .and_then(|condition| condition.rules.get_mut(rule_index))
        else {
            return;
        };
        let kind = rule.rule_type;
        let value = rule.values.first().cloned().unwrap_or_default();
        let (mut white_counts, mut black_counts) = if kind == ConditionRuleType::Material {
            parse_material(&value)
        } else {
            parse_imbalance(&value)
        };
        let Some(piece_index) = PIECES.iter().position(|piece| piece.role == role) else {
            return;
        };
        let counts = if white {
            &mut white_counts
        } else {
            &mut black_counts
        };
        let next = (counts[piece_index] as i32 + delta).clamp(0, 9) as u8;
        counts[piece_index] = next;
        let next_value = if kind == ConditionRuleType::Material {
            build_material(&white_counts, &black_counts)
        } else {
            build_imbalance(&white_counts, &black_counts)
        };
        rule.values = if next_value.is_empty() {
            Vec::new()
        } else {
            vec![next_value]
        };
        cx.notify();
    }

    pub(crate) fn scoutfish_toggle_moved_piece(
        &mut self,
        condition_index: usize,
        rule_index: usize,
        role: char,
        cx: &mut Context<Self>,
    ) {
        if let Some(modal) = &mut self.databases.scoutfish
            && let Some(rule) = modal
                .state
                .conditions
                .get_mut(condition_index)
                .and_then(|condition| condition.rules.get_mut(rule_index))
        {
            let current = rule.values.first().cloned().unwrap_or_default();
            let mut counts = parse_piece_counts(&current);
            if let Some(index) = PIECES.iter().position(|piece| piece.role == role) {
                counts[index] = if counts[index] > 0 { 0 } else { 1 };
            }
            rule.values = vec![serialize_piece_counts(&counts)];
        }
        cx.notify();
    }

    pub(crate) fn scoutfish_toggle_board(
        &mut self,
        condition_id: &str,
        rule_index: usize,
        cx: &mut Context<Self>,
    ) {
        if let Some(modal) = &mut self.databases.scoutfish {
            let key = (condition_id.to_string(), rule_index);
            if modal.open_boards.contains(&key) {
                modal.open_boards.remove(&key);
            } else {
                modal.open_boards.insert(key);
                modal.selected_piece = None;
            }
        }
        cx.notify();
    }

    pub(crate) fn scoutfish_select_piece(&mut self, piece: Option<char>, cx: &mut Context<Self>) {
        if let Some(modal) = &mut self.databases.scoutfish {
            modal.selected_piece = piece;
        }
        cx.notify();
    }

    pub(crate) fn scoutfish_board_square(
        &mut self,
        condition_index: usize,
        rule_index: usize,
        square: usize,
        cx: &mut Context<Self>,
    ) {
        let Some(modal) = &mut self.databases.scoutfish else {
            return;
        };
        let selected = modal.selected_piece;
        let Some(rule) = modal
            .state
            .conditions
            .get_mut(condition_index)
            .and_then(|condition| condition.rules.get_mut(rule_index))
        else {
            return;
        };
        let current = rule.values.first().cloned().unwrap_or_default();
        let fen = fen_editor::set_square(&current, square, selected);
        if rule.values.is_empty() {
            rule.values.push(fen);
        } else {
            rule.values[0] = fen;
        }
        modal.clear_fields();
        cx.notify();
    }

    pub(crate) fn scoutfish_apply(&mut self, cx: &mut Context<Self>) {
        let Some(modal) = &self.databases.scoutfish else {
            return;
        };
        let Some(json) = build_scoutfish_json_string(&modal.state) else {
            return;
        };
        self.databases.filter_position = Some(PositionFilter::Scoutfish(json));
        let field = self.databases.game_filter_fields.position.clone();
        field.update(cx, |field, cx| field.set_text(String::new(), cx));
        self.databases.scoutfish = None;
        self.database_apply_filters(cx);
    }

    pub(crate) fn database_clear_position_filter(&mut self, cx: &mut Context<Self>) {
        self.databases.filter_position = None;
        let field = self.databases.game_filter_fields.position.clone();
        field.update(cx, |field, cx| field.set_text(String::new(), cx));
        self.database_apply_filters(cx);
    }

    fn reload_games(&mut self, cx: &mut Context<Self>) {
        let Some(view) = self.databases.view.as_ref() else {
            return;
        };
        let path = view.path.clone();
        let query = match self.database_game_query(cx) {
            Ok(query) => query,
            Err(error) => {
                if let Some(view) = &mut self.databases.view {
                    view.games_loading = false;
                    view.games_error = error;
                }
                cx.notify();
                return;
            }
        };
        if query.position.is_some() && self.databases.service.db.extension_path().is_none() {
            if let Some(view) = self.databases.view.as_mut() {
                view.games_loading = false;
                view.games_error = format!(
                    "{} {}",
                    t(
                        "Position search needs the AIX extension, which is not available on this platform."
                    ),
                    self.databases
                        .service
                        .extension_error
                        .clone()
                        .unwrap_or_default()
                );
            }
            cx.notify();
            return;
        }
        let previous_selected = self
            .databases
            .view
            .as_ref()
            .and_then(|view| view.selected_game_id);
        let generation = {
            let view = self.databases.view.as_mut().unwrap();
            view.games_generation += 1;
            view.games_loading = true;
            view.games_error.clear();
            view.games_generation
        };
        let service = Arc::clone(&self.databases.service);
        let db = service.db.clone();
        spawn_db_future(
            cx,
            &service,
            async move { db.get_games(path, query).await },
            move |view, result, _cx| {
                let Some(state) = view.databases.view.as_mut() else {
                    return;
                };
                if state.games_generation != generation {
                    return;
                }
                state.games_loading = false;
                match result {
                    Ok(response) => {
                        state.games = response.data;
                        state.games_count = response.count;
                        state.preview_tree = None;
                        state.selected_game = None;
                        state.selected_game_id = None;
                        if let Some(id) = previous_selected
                            && let Some(index) = state.games.iter().position(|game| game.id == id)
                        {
                            state.selected_game = Some(index);
                            state.selected_game_id = Some(id);
                            state.preview_tree = tree_from_game(&state.games[index]).ok();
                        }
                    }
                    Err(error) => {
                        state.games_error =
                            format!("{}: {}", t("Database error"), db_error_text(&error));
                    }
                }
            },
        );
    }

    pub(crate) fn database_games_page(&mut self, page: i32, cx: &mut Context<Self>) {
        if let Some(view) = &mut self.databases.view {
            if page < 1 {
                return;
            }
            view.games_page = page;
            view.selected_game = None;
            view.selected_game_id = None;
            view.preview_tree = None;
        }
        self.reload_games(cx);
        cx.notify();
    }

    pub(crate) fn database_games_page_size(&mut self, size: i32, cx: &mut Context<Self>) {
        if let Some(view) = &mut self.databases.view {
            view.games_page_size = size.max(1);
            view.games_page = 1;
            view.selected_game = None;
            view.selected_game_id = None;
            view.preview_tree = None;
        }
        self.reload_games(cx);
        cx.notify();
    }

    pub(crate) fn database_sort_games(&mut self, sort: GameSort, cx: &mut Context<Self>) {
        let Some(view) = &mut self.databases.view else {
            return;
        };
        if view.games_sort == sort {
            view.games_direction = match view.games_direction {
                SortDirection::Asc => SortDirection::Desc,
                SortDirection::Desc => SortDirection::Asc,
            };
        } else {
            view.games_sort = sort;
            view.games_direction = SortDirection::Desc;
        }
        view.games_page = 1;
        self.reload_games(cx);
        cx.notify();
    }

    pub(crate) fn database_select_game(&mut self, index: usize, cx: &mut Context<Self>) {
        let Some(view) = &mut self.databases.view else {
            return;
        };
        let Some(game) = view.games.get(index).cloned() else {
            return;
        };
        view.selected_game = Some(index);
        view.selected_game_id = Some(game.id);
        view.preview_tree = tree_from_game(&game).ok();
        if let Some(tree) = &mut view.preview_tree {
            select_mainline_end(tree);
        }
        cx.notify();
    }

    pub(crate) fn database_open_game_index(&mut self, index: usize, cx: &mut Context<Self>) {
        let Some((path, managed, title, game)) = self.databases.view.as_ref().and_then(|view| {
            view.games
                .get(index)
                .cloned()
                .map(|game| (view.path.clone(), view.managed, view.title.clone(), game))
        }) else {
            return;
        };
        self.open_database_game(&path, &game, managed, &title, cx);
    }

    pub(crate) fn database_open_selected_game(&mut self, cx: &mut Context<Self>) {
        if let Some(index) = self
            .databases
            .view
            .as_ref()
            .and_then(|view| view.selected_game)
        {
            self.database_open_game_index(index, cx);
        }
    }

    pub(crate) fn open_database_game(
        &mut self,
        path: &Path,
        game: &NormalizedGame,
        managed: bool,
        title: &str,
        cx: &mut Context<Self>,
    ) {
        let tree = match tree_from_game(game) {
            Ok(tree) => tree,
            Err(error) => {
                self.databases.error = format!("{}: {error}", t("Could not load game"));
                cx.notify();
                return;
            }
        };
        let white = if game.white.trim().is_empty() {
            "?"
        } else {
            game.white.trim()
        };
        let black = if game.black.trim().is_empty() {
            "?"
        } else {
            game.black.trim()
        };
        let mut doc = Document::new(tree, None, 0, None);
        doc.database = Some(DatabaseOrigin {
            path: path.to_path_buf(),
            game_id: game.id,
            managed,
            title: format!("{white} - {black}"),
        });
        if doc.database.as_ref().is_some_and(|origin| !origin.managed) {
            let _ = title;
        }
        self.add_tab(doc, cx);
    }

    #[allow(dead_code)]
    pub(crate) fn save_document_to_database(&mut self, cx: &mut Context<Self>) {
        let Some(target) = self.documents.get(self.game).cloned() else {
            return;
        };
        let origin = target.read(cx).database.clone();
        let Some(origin) = origin else {
            return;
        };
        if !origin.managed {
            self.message =
                t("This database was opened read-only. Use Save As to export a copy.").to_string();
            cx.notify();
            return;
        }
        if target.read(cx).saving || !self.remember_note(cx) {
            return;
        }
        let tree = target.read(cx).tree.clone();
        let revision = target.update(cx, |doc, _| {
            doc.saving = true;
            doc.revision
        });
        let pgn = tree.to_pgn();
        self.message = t("Saving to database…").to_string();
        cx.notify();
        let service = Arc::clone(&self.databases.service);
        let db = service.db.clone();
        let path = origin.path.clone();
        spawn_db_future(
            cx,
            &service,
            async move { db.write_db_game(path, origin.game_id, pgn).await },
            move |view, result, cx| {
                target.update(cx, |doc, _| {
                    doc.saving = false;
                    if result.is_ok() {
                        doc.saved = revision;
                        doc.auto_save_paused = None;
                    } else {
                        let message = match &result {
                            Ok(()) => String::new(),
                            Err(error) => {
                                format!("{}: {}", t("Database error"), db_error_text(error))
                            }
                        };
                        doc.auto_save_paused = Some(crate::document::AutoSaveFailure::Other {
                            path: Some(origin.path.clone()),
                            message,
                        });
                    }
                });
                match result {
                    Ok(()) => {
                        view.message = t("Saved to database").to_string();
                        if view
                            .databases
                            .view
                            .as_ref()
                            .is_some_and(|state| state.path == origin.path)
                        {
                            view.reload_current_view(cx);
                        }
                    }
                    Err(error) => {
                        view.message = format!("{}: {}", t("Database error"), db_error_text(&error))
                    }
                }
            },
        );
    }

    /// Saves a database-origin document through the same `write_db_game`
    /// path as the "Save to database" button, invoking the optional callback
    /// so Ctrl/Cmd+S and close-dirty Save can share it.
    pub(crate) fn save_document_to_database_at(
        &mut self,
        index: usize,
        window: &mut gpui::Window,
        on_done: Option<crate::tabs::SaveCallback>,
        cx: &mut Context<Self>,
    ) {
        let Some(target) = self.documents.get(index).cloned() else {
            if let Some(callback) = on_done {
                callback(self, window, false, cx);
            }
            return;
        };
        let Some(origin) = target.read(cx).database.clone() else {
            if let Some(callback) = on_done {
                callback(self, window, false, cx);
            }
            return;
        };
        if !origin.managed {
            target.update(cx, |doc, _| {
                doc.auto_save_paused = Some(crate::document::AutoSaveFailure::ReadOnly(
                    origin.path.clone(),
                ));
            });
            self.message =
                t("This database was opened read-only. Use Save As to export a copy.").to_string();
            if let Some(callback) = on_done {
                callback(self, window, false, cx);
            }
            cx.notify();
            return;
        }
        if target.read(cx).saving || (index == self.game && !self.remember_note(cx)) {
            if let Some(callback) = on_done {
                callback(self, window, false, cx);
            }
            return;
        }
        let tree = target.read(cx).tree.clone();
        let revision = target.update(cx, |doc, _| {
            doc.saving = true;
            doc.revision
        });
        let pgn = tree.to_pgn();
        self.message = t("Saving to database…").to_string();
        cx.notify();
        let service = Arc::clone(&self.databases.service);
        let db = service.db.clone();
        let path = origin.path.clone();
        spawn_db_future_in(
            cx,
            window,
            &service,
            async move { db.write_db_game(path, origin.game_id, pgn).await },
            move |view, window, result, cx| {
                target.update(cx, |doc, _| {
                    doc.saving = false;
                    match &result {
                        Ok(()) => {
                            doc.saved = revision;
                            doc.auto_save_paused = None;
                        }
                        Err(error) => {
                            let message =
                                format!("{}: {}", t("Database error"), db_error_text(error));
                            doc.auto_save_paused = Some(crate::document::AutoSaveFailure::Other {
                                path: Some(origin.path.clone()),
                                message,
                            });
                        }
                    }
                });
                match result {
                    Ok(()) => {
                        view.message = t("Saved to database").to_string();
                        if view
                            .databases
                            .view
                            .as_ref()
                            .is_some_and(|state| state.path == origin.path)
                        {
                            view.reload_current_view(cx);
                        }
                        view.mark_session_dirty(cx);
                        view.schedule_auto_save(cx);
                        if let Some(callback) = on_done {
                            callback(view, window, true, cx);
                        }
                    }
                    Err(error) => {
                        view.message =
                            format!("{}: {}", t("Database error"), db_error_text(&error));
                        if let Some(callback) = on_done {
                            callback(view, window, false, cx);
                        }
                    }
                }
            },
        );
    }

    pub(crate) fn database_toggle_game_selected(&mut self, id: i32, cx: &mut Context<Self>) {
        if let Some(view) = &mut self.databases.view {
            if !view.games_selection.ids.remove(&id) {
                view.games_selection.ids.insert(id);
            }
            cx.notify();
        }
    }

    pub(crate) fn database_clear_selection(&mut self, cx: &mut Context<Self>) {
        if let Some(view) = &mut self.databases.view {
            view.games_selection.ids.clear();
            cx.notify();
        }
    }

    pub(crate) fn database_select_all_matching(&mut self, cx: &mut Context<Self>) {
        let Some(view) = self.databases.view.as_ref() else {
            return;
        };
        let path = view.path.clone();
        let query = match self.database_collection_query(cx) {
            Ok(query) => query,
            Err(error) => {
                self.databases.error = error;
                cx.notify();
                return;
            }
        };
        let generation = view.games_generation;
        let service = Arc::clone(&self.databases.service);
        let db = service.db.clone();
        spawn_db_future(
            cx,
            &service,
            async move { db.collection_ids(path, query).await },
            move |view, result, cx| {
                let Some(state) = view.databases.view.as_mut() else {
                    return;
                };
                if state.games_generation != generation {
                    return;
                }
                match result {
                    Ok(ids) => {
                        state.games_selection.ids = ids.into_iter().collect();
                        view.databases.error.clear();
                    }
                    Err(error) => {
                        view.databases.error =
                            format!("{}: {}", t("Database error"), db_error_text(&error));
                    }
                }
                cx.notify();
            },
        );
        cx.notify();
    }

    fn selected_game_ids(&self) -> Vec<i32> {
        let Some(view) = self.databases.view.as_ref() else {
            return Vec::new();
        };
        let mut ids: Vec<i32> = view.games_selection.ids.iter().copied().collect();
        ids.sort_unstable();
        ids
    }

    pub(crate) fn database_export_selection_picker(&mut self, cx: &mut Context<Self>) {
        let Some(view) = self.databases.view.as_ref() else {
            return;
        };
        let ids = self.selected_game_ids();
        if ids.is_empty() {
            return;
        }
        let file = view.path.clone();
        let folder = self
            .databases
            .profile_dir
            .clone()
            .or_else(std::env::home_dir)
            .unwrap_or_else(|| PathBuf::from("."));
        let prompt = cx.prompt_for_new_path(&folder, Some("collection.pgn"));
        cx.spawn(async move |this, cx| {
            let result = prompt.await;
            this.update(cx, |view, cx| match result {
                Ok(Ok(Some(dest))) => {
                    view.export_collection_to_pgn(file.clone(), ids.clone(), dest, cx);
                }
                Ok(Err(error)) => {
                    view.databases.error = format!("{}: {error}", t("Export failed"));
                    cx.notify();
                }
                _ => {}
            })
            .ok();
        })
        .detach();
    }

    pub(crate) fn export_collection_to_pgn(
        &mut self,
        file: PathBuf,
        ids: Vec<i32>,
        dest: PathBuf,
        cx: &mut Context<Self>,
    ) {
        let dest = ensure_pgn_path(dest);
        if dest.exists() {
            self.databases.error =
                t("Choose a new output file; existing files are not overwritten.").to_string();
            cx.notify();
            return;
        }
        if ids.is_empty() {
            return;
        }
        let count = ids.len();
        let service = Arc::clone(&self.databases.service);
        let db = service.db.clone();
        let dest_task = dest.clone();
        spawn_db_future(
            cx,
            &service,
            async move { db.export_collection(file, ids, dest_task).await },
            move |view, result, _cx| match result {
                Ok(()) => {
                    view.databases.error.clear();
                    view.databases.message = format!(
                        "{} {count} {} {}",
                        t("Exported games:"),
                        t("to"),
                        dest.display()
                    );
                }
                Err(error) => {
                    view.databases.error = format!("{}: {error}", t("Export failed"));
                }
            },
        );
        cx.notify();
    }

    pub(crate) fn database_copy_selection_dialog(&mut self, cx: &mut Context<Self>) {
        let Some(view) = self.databases.view.as_ref() else {
            return;
        };
        let ids = self.selected_game_ids();
        if ids.is_empty() {
            return;
        }
        let file = view.path.clone();
        let title = view.title.clone();
        self.databases.collection_dialog = Some(CollectionDialog {
            kind: CollectionDialogKind::Copy,
            file,
            ids,
            title,
            create_new: false,
            destination: None,
            error: String::new(),
        });
        cx.notify();
    }

    pub(crate) fn database_delete_selection_dialog(&mut self, cx: &mut Context<Self>) {
        let Some(view) = self.databases.view.as_ref() else {
            return;
        };
        let managed = view.managed;
        let ids = self.selected_game_ids();
        if ids.is_empty() {
            return;
        }
        let file = view.path.clone();
        let title = view.title.clone();
        if !managed && self.readonly_error() {
            cx.notify();
            return;
        }
        self.databases.collection_dialog = Some(CollectionDialog {
            kind: CollectionDialogKind::Delete,
            file,
            ids,
            title,
            create_new: false,
            destination: None,
            error: String::new(),
        });
        cx.notify();
    }

    pub(crate) fn database_collection_dialog_cancel(&mut self, cx: &mut Context<Self>) {
        self.databases.collection_dialog = None;
        cx.notify();
    }

    pub(crate) fn database_copy_dialog_mode(&mut self, create_new: bool, cx: &mut Context<Self>) {
        if let Some(dialog) = &mut self.databases.collection_dialog {
            dialog.create_new = create_new;
            dialog.destination = None;
            dialog.error.clear();
            cx.notify();
        }
    }

    pub(crate) fn database_copy_dialog_destination(
        &mut self,
        destination: PathBuf,
        cx: &mut Context<Self>,
    ) {
        if let Some(dialog) = &mut self.databases.collection_dialog {
            dialog.destination = Some(destination);
            dialog.create_new = false;
            dialog.error.clear();
            cx.notify();
        }
    }

    pub(crate) fn database_copy_dialog_pick_new(&mut self, cx: &mut Context<Self>) {
        let folder = self
            .database_dir()
            .or_else(|| self.databases.profile_dir.clone())
            .or_else(std::env::home_dir)
            .unwrap_or_else(|| PathBuf::from("."));
        let prompt = cx.prompt_for_new_path(&folder, Some("collection.duckdb"));
        cx.spawn(async move |this, cx| {
            let result = prompt.await;
            this.update(cx, |view, cx| match result {
                Ok(Ok(Some(path))) => {
                    if let Some(dialog) = &mut view.databases.collection_dialog {
                        dialog.create_new = true;
                        dialog.destination = Some(path);
                        dialog.error.clear();
                        cx.notify();
                    }
                }
                Ok(Err(error)) => {
                    if let Some(dialog) = &mut view.databases.collection_dialog {
                        dialog.error = error.to_string();
                        cx.notify();
                    }
                }
                _ => {}
            })
            .ok();
        })
        .detach();
    }

    pub(crate) fn database_confirm_collection_dialog(&mut self, cx: &mut Context<Self>) {
        let Some(dialog) = self.databases.collection_dialog.take() else {
            return;
        };
        match dialog.kind {
            CollectionDialogKind::Delete => {
                let file = dialog.file.clone();
                let title = dialog.title.clone();
                let ids = dialog.ids.clone();
                let service = Arc::clone(&self.databases.service);
                let db = service.db.clone();
                spawn_db_future(
                    cx,
                    &service,
                    async move { db.delete_collection(file, ids).await },
                    move |view, result, cx| match result {
                        Ok(changed) => {
                            view.databases.error.clear();
                            view.databases.message = format!("{} {changed}", t("Deleted games:"));
                            if let Some(state) = &mut view.databases.view {
                                state.games_selection.ids.clear();
                                state.selected_game = None;
                                state.selected_game_id = None;
                                state.preview_tree = None;
                            }
                            view.refresh_database_list(cx);
                            view.reload_current_view(cx);
                        }
                        Err(error) => {
                            view.databases.error = format!("{}: {error}", t("Database error"));
                        }
                    },
                );
                let _ = title;
            }
            CollectionDialogKind::Copy => {
                let Some(destination) = dialog.destination.clone() else {
                    self.databases.collection_dialog = Some(dialog);
                    return;
                };
                if !self.is_managed_path(&destination) {
                    self.readonly_error();
                    self.databases.collection_dialog = Some(dialog);
                    cx.notify();
                    return;
                }
                if dialog.create_new && destination.exists() {
                    let mut dialog = dialog;
                    dialog.error =
                        t("The new database already exists. Choose another name.").to_string();
                    self.databases.collection_dialog = Some(dialog);
                    cx.notify();
                    return;
                }
                let file = dialog.file.clone();
                let ids = dialog.ids.clone();
                let create = dialog.create_new;
                let dest_for_message = destination.clone();
                let service = Arc::clone(&self.databases.service);
                let db = service.db.clone();
                spawn_db_future(
                    cx,
                    &service,
                    async move { db.copy_collection(file, ids, destination, create).await },
                    move |view, result, cx| match result {
                        Ok(count) => {
                            view.databases.error.clear();
                            view.databases.message = format!(
                                "{} {count} {} {}",
                                t("Copied games:"),
                                t("to"),
                                dest_for_message.display()
                            );
                            view.refresh_database_list(cx);
                        }
                        Err(error) => {
                            view.databases.error = format!("{}: {error}", t("Database error"));
                        }
                    },
                );
            }
        }
        cx.notify();
    }

    pub(crate) fn database_request_delete_game(
        &mut self,
        file: PathBuf,
        id: i32,
        title: String,
        cx: &mut Context<Self>,
    ) {
        if !self.is_managed_path(&file) && self.readonly_error() {
            cx.notify();
            return;
        }
        self.databases.delete_game_confirm = Some((file, id, title));
        cx.notify();
    }

    pub(crate) fn database_cancel_delete_game(&mut self, cx: &mut Context<Self>) {
        self.databases.delete_game_confirm = None;
        cx.notify();
    }

    pub(crate) fn database_confirm_delete_game(&mut self, cx: &mut Context<Self>) {
        let Some((file, id, _title)) = self.databases.delete_game_confirm.take() else {
            return;
        };
        if !self.is_managed_path(&file) && self.readonly_error() {
            cx.notify();
            return;
        }
        let service = Arc::clone(&self.databases.service);
        let db = service.db.clone();
        spawn_db_future(
            cx,
            &service,
            async move { db.delete_db_game(file, id).await },
            |view, result, cx| match result {
                Ok(()) => {
                    view.databases.error.clear();
                    view.databases.message = t("Game deleted").to_string();
                    view.refresh_database_list(cx);
                    view.reload_current_view(cx);
                }
                Err(error) => {
                    view.databases.error = format!("{}: {error}", t("Database error"));
                }
            },
        );
        cx.notify();
    }

    pub(crate) fn database_preview_move(&mut self, id: usize, cx: &mut Context<Self>) {
        if let Some(view) = &mut self.databases.view
            && let Some(tree) = &mut view.preview_tree
        {
            if id < tree.nodes().len() {
                tree.select(id);
            }
            cx.notify();
        }
    }

    pub(crate) fn database_preview_nav(&mut self, back: bool, cx: &mut Context<Self>) {
        if let Some(view) = &mut self.databases.view
            && let Some(tree) = &mut view.preview_tree
        {
            if back {
                tree.back();
            } else {
                tree.forward();
            }
            cx.notify();
        }
    }

    fn database_player_query(&self, cx: &App) -> Result<PlayerQuery, String> {
        let Some(view) = self.databases.view.as_ref() else {
            return Err(t("No database selected").to_string());
        };
        let name = self
            .databases
            .players_search
            .read(cx)
            .text()
            .trim()
            .to_string();
        let range = parse_elo_range(
            &self.databases.player_filter_fields.min_elo.read(cx).text(),
            &self.databases.player_filter_fields.max_elo.read(cx).text(),
        )?;
        Ok(PlayerQuery {
            options: QueryOptions {
                skip_count: false,
                page: Some(view.players_page),
                page_size: Some(view.players_page_size),
                sort: view.players_sort.clone(),
                direction: view.players_direction.clone(),
            },
            name: (!name.is_empty()).then_some(name),
            range,
        })
    }

    pub(crate) fn reload_players(&mut self, cx: &mut Context<Self>) {
        let Some(view) = self.databases.view.as_ref() else {
            return;
        };
        let path = view.path.clone();
        let query = match self.database_player_query(cx) {
            Ok(query) => query,
            Err(error) => {
                if let Some(view) = &mut self.databases.view {
                    view.players_loading = false;
                    view.players_error = error;
                }
                cx.notify();
                return;
            }
        };
        let generation = {
            let view = self.databases.view.as_mut().unwrap();
            view.players_generation += 1;
            view.players_loading = true;
            view.players_error.clear();
            view.players_generation
        };
        let service = Arc::clone(&self.databases.service);
        let db = service.db.clone();
        spawn_db_future(
            cx,
            &service,
            async move { db.get_players(path, query).await },
            move |view, result, _cx| {
                let Some(state) = view.databases.view.as_mut() else {
                    return;
                };
                if state.players_generation != generation {
                    return;
                }
                state.players_loading = false;
                match result {
                    Ok(response) => {
                        state.players = response.data;
                        state.players_count = response.count;
                        if let Some(name) = state.selected_player_name.clone() {
                            if let Some(index) = state
                                .players
                                .iter()
                                .position(|player| player.name.as_deref() == Some(name.as_str()))
                            {
                                state.selected_player = Some(index);
                            } else {
                                state.selected_player = None;
                                state.selected_player_name = None;
                                state.player_info = None;
                                state.player_info_loading = false;
                            }
                        } else {
                            state.selected_player = None;
                        }
                    }
                    Err(error) => {
                        state.players_error =
                            format!("{}: {}", t("Database error"), db_error_text(&error));
                    }
                }
            },
        );
    }

    pub(crate) fn database_player_search_changed(&mut self, cx: &mut Context<Self>) {
        if self.page != Page::DatabaseView {
            return;
        }
        let token = {
            let Some(view) = &mut self.databases.view else {
                return;
            };
            if view.tab != DbTab::Players {
                cx.notify();
                return;
            }
            view.players_page = 1;
            view.players_debounce += 1;
            view.players_debounce
        };
        let executor = cx.background_executor().clone();
        cx.spawn(async move |this, cx| {
            executor.timer(Duration::from_millis(160)).await;
            this.update(cx, |view, cx| {
                let matches = view.databases.view.as_ref().is_some_and(|state| {
                    state.players_debounce == token && state.tab == DbTab::Players
                });
                if matches && view.page == Page::DatabaseView {
                    view.reload_players(cx);
                }
            })
            .ok();
        })
        .detach();
        cx.notify();
    }

    pub(crate) fn database_apply_player_filters(&mut self, cx: &mut Context<Self>) {
        if let Some(view) = &mut self.databases.view {
            view.players_page = 1;
        }
        self.reload_players(cx);
        cx.notify();
    }

    pub(crate) fn database_players_page(&mut self, page: i32, cx: &mut Context<Self>) {
        if page < 1 {
            return;
        }
        if let Some(view) = &mut self.databases.view {
            view.players_page = page;
            view.selected_player = None;
            view.selected_player_name = None;
            view.player_info = None;
            view.player_info_loading = false;
            view.player_info_error.clear();
        }
        self.reload_players(cx);
        cx.notify();
    }

    pub(crate) fn database_players_sort(&mut self, sort: PlayerSort, cx: &mut Context<Self>) {
        let Some(view) = &mut self.databases.view else {
            return;
        };
        if view.players_sort == sort {
            view.players_direction = match view.players_direction {
                SortDirection::Asc => SortDirection::Desc,
                SortDirection::Desc => SortDirection::Asc,
            };
        } else {
            view.players_sort = sort;
            view.players_direction = SortDirection::Asc;
        }
        view.players_page = 1;
        self.reload_players(cx);
        cx.notify();
    }

    pub(crate) fn database_select_player(&mut self, index: usize, cx: &mut Context<Self>) {
        let Some(name) = self.databases.view.as_mut().and_then(|view| {
            let player = view.players.get(index).cloned()?;
            view.selected_player = Some(index);
            view.selected_player_name = player.name.clone();
            Some(player.name)
        }) else {
            return;
        };
        if let Some(name) = name {
            self.start_player_info(name, cx);
        }
        cx.notify();
    }

    fn start_player_info(&mut self, name: String, cx: &mut Context<Self>) {
        self.player_card_start_fide_match(
            crate::player_card::PlayerCardSource::Database,
            name.clone(),
            cx,
        );
        let Some(view) = self.databases.view.as_ref() else {
            return;
        };
        let file = view.path.clone();
        let generation = {
            let view = self.databases.view.as_mut().unwrap();
            view.player_info_generation += 1;
            view.player_info_loading = true;
            view.player_info_error.clear();
            view.player_info = None;
            view.player_progress = Some(0.0);
            view.player_info_generation
        };
        let token = CancelToken::new();
        let service = Arc::clone(&self.databases.service);
        let db = service.db.clone();
        let name_task = name.clone();
        let name_event = name.clone();
        spawn_progress_task(
            cx,
            &service,
            token,
            None,
            move |sink, _cancel| async move { db.get_players_game_info(file, name_task, sink).await },
            move |view, event| {
                if let Some(state) = &mut view.databases.view
                    && state.player_info_generation == generation
                    && state.selected_player_name.as_deref() == Some(name_event.as_str())
                    && let DbProgressEvent::Database(progress) = event
                {
                    state.player_progress = Some(progress.progress);
                }
            },
            move |view, result, _cx| {
                let Some(state) = &mut view.databases.view else {
                    return;
                };
                if state.player_info_generation != generation
                    || state.selected_player_name.as_deref() != Some(name.as_str())
                {
                    return;
                }
                state.player_info_loading = false;
                state.player_progress = None;
                match result {
                    Ok(info) => {
                        state.player_info_error.clear();
                        state.player_info = Some(info);
                    }
                    Err(error) => {
                        state.player_info_error = db_error_text(&error);
                    }
                }
            },
        );
        cx.notify();
    }

    fn database_tournament_query(&self, cx: &App) -> Result<TournamentQuery, String> {
        let Some(view) = self.databases.view.as_ref() else {
            return Err(t("No database selected").to_string());
        };
        let name = self
            .databases
            .tournaments_search
            .read(cx)
            .text()
            .trim()
            .to_string();
        Ok(TournamentQuery {
            options: QueryOptions {
                skip_count: false,
                page: Some(view.tournaments_page),
                page_size: Some(view.tournaments_page_size),
                sort: view.tournaments_sort.clone(),
                direction: view.tournaments_direction.clone(),
            },
            name: (!name.is_empty()).then_some(name),
        })
    }

    pub(crate) fn reload_tournaments(&mut self, cx: &mut Context<Self>) {
        let Some(view) = self.databases.view.as_ref() else {
            return;
        };
        let path = view.path.clone();
        let query = match self.database_tournament_query(cx) {
            Ok(query) => query,
            Err(error) => {
                if let Some(view) = &mut self.databases.view {
                    view.tournaments_loading = false;
                    view.tournaments_error = error;
                }
                cx.notify();
                return;
            }
        };
        let generation = {
            let view = self.databases.view.as_mut().unwrap();
            view.tournaments_generation += 1;
            view.tournaments_loading = true;
            view.tournaments_error.clear();
            view.tournaments_generation
        };
        let service = Arc::clone(&self.databases.service);
        let db = service.db.clone();
        spawn_db_future(
            cx,
            &service,
            async move { db.get_tournaments(path, query).await },
            move |view, result, _cx| {
                let Some(state) = view.databases.view.as_mut() else {
                    return;
                };
                if state.tournaments_generation != generation {
                    return;
                }
                state.tournaments_loading = false;
                match result {
                    Ok(response) => {
                        state.tournaments = response.data;
                        state.tournaments_count = response.count;
                        if let Some(name) = state.selected_tournament_name.clone() {
                            if let Some(index) = state
                                .tournaments
                                .iter()
                                .position(|event| event.name.as_deref() == Some(name.as_str()))
                            {
                                state.selected_tournament = Some(index);
                            } else {
                                state.selected_tournament = None;
                                state.selected_tournament_name = None;
                                state.tournament_games.clear();
                            }
                        } else {
                            state.selected_tournament = None;
                        }
                    }
                    Err(error) => {
                        state.tournaments_error =
                            format!("{}: {}", t("Database error"), db_error_text(&error));
                    }
                }
            },
        );
    }

    pub(crate) fn database_tournament_search_changed(&mut self, cx: &mut Context<Self>) {
        if self.page != Page::DatabaseView {
            return;
        }
        let token = {
            let Some(view) = &mut self.databases.view else {
                return;
            };
            if view.tab != DbTab::Tournaments {
                cx.notify();
                return;
            }
            view.tournaments_page = 1;
            view.tournaments_debounce += 1;
            view.tournaments_debounce
        };
        let executor = cx.background_executor().clone();
        cx.spawn(async move |this, cx| {
            executor.timer(Duration::from_millis(160)).await;
            this.update(cx, |view, cx| {
                let matches = view.databases.view.as_ref().is_some_and(|state| {
                    state.tournaments_debounce == token && state.tab == DbTab::Tournaments
                });
                if matches && view.page == Page::DatabaseView {
                    view.reload_tournaments(cx);
                }
            })
            .ok();
        })
        .detach();
        cx.notify();
    }

    pub(crate) fn database_tournaments_page(&mut self, page: i32, cx: &mut Context<Self>) {
        if page < 1 {
            return;
        }
        if let Some(view) = &mut self.databases.view {
            view.tournaments_page = page;
            view.selected_tournament = None;
            view.selected_tournament_name = None;
            view.tournament_games.clear();
        }
        self.reload_tournaments(cx);
        cx.notify();
    }

    pub(crate) fn database_tournaments_sort(
        &mut self,
        sort: TournamentSort,
        cx: &mut Context<Self>,
    ) {
        let Some(view) = &mut self.databases.view else {
            return;
        };
        if view.tournaments_sort == sort {
            view.tournaments_direction = match view.tournaments_direction {
                SortDirection::Asc => SortDirection::Desc,
                SortDirection::Desc => SortDirection::Asc,
            };
        } else {
            view.tournaments_sort = sort;
            view.tournaments_direction = SortDirection::Desc;
        }
        view.tournaments_page = 1;
        self.reload_tournaments(cx);
        cx.notify();
    }

    pub(crate) fn database_select_tournament(&mut self, index: usize, cx: &mut Context<Self>) {
        let Some(name) = self.databases.view.as_mut().and_then(|view| {
            let event = view.tournaments.get(index).cloned()?;
            view.selected_tournament = Some(index);
            view.selected_tournament_name = event.name.clone();
            view.tournament_tab = TournamentTab::Games;
            view.tournament_page = 1;
            Some(event.name)
        }) else {
            return;
        };
        if name.is_some() {
            self.reload_tournament_games(cx);
        }
        cx.notify();
    }

    fn reload_tournament_games(&mut self, cx: &mut Context<Self>) {
        let Some(view) = self.databases.view.as_ref() else {
            return;
        };
        let Some(name) = view.selected_tournament_name.clone() else {
            return;
        };
        let path = view.path.clone();
        let generation = {
            let view = self.databases.view.as_mut().unwrap();
            view.tournament_games_generation += 1;
            view.tournament_games_loading = true;
            view.tournament_games_error.clear();
            view.tournament_games_generation
        };
        let query = GameQuery {
            options: Some(QueryOptions {
                skip_count: true,
                page: None,
                page_size: None,
                sort: GameSort::Date,
                direction: SortDirection::Asc,
            }),
            tournament: Some(name),
            ..Default::default()
        };
        let service = Arc::clone(&self.databases.service);
        let db = service.db.clone();
        spawn_db_future(
            cx,
            &service,
            async move { db.get_games(path, query).await },
            move |view, result, _cx| {
                let Some(state) = view.databases.view.as_mut() else {
                    return;
                };
                if state.tournament_games_generation != generation {
                    return;
                }
                state.tournament_games_loading = false;
                match result {
                    Ok(response) => {
                        state.tournament_games = response.data;
                        sort_tournament_games(
                            &mut state.tournament_games,
                            state.tournament_sort,
                            &state.tournament_direction,
                        );
                    }
                    Err(error) => {
                        state.tournament_games_error = db_error_text(&error);
                    }
                }
            },
        );
    }

    fn database_tournament_tab(&mut self, tab: TournamentTab, cx: &mut Context<Self>) {
        if let Some(view) = &mut self.databases.view {
            view.tournament_tab = tab;
            cx.notify();
        }
    }

    fn database_tournament_game_sort(
        &mut self,
        field: TournamentSortField,
        cx: &mut Context<Self>,
    ) {
        if let Some(view) = &mut self.databases.view {
            if view.tournament_sort == field {
                view.tournament_direction = match view.tournament_direction {
                    SortDirection::Asc => SortDirection::Desc,
                    SortDirection::Desc => SortDirection::Asc,
                };
            } else {
                view.tournament_sort = field;
                view.tournament_direction = SortDirection::Asc;
            }
            view.tournament_page = 1;
            let direction = view.tournament_direction.clone();
            let sort = view.tournament_sort;
            sort_tournament_games(&mut view.tournament_games, sort, &direction);
            cx.notify();
        }
    }

    pub(crate) fn database_tournament_page(&mut self, page: i32, cx: &mut Context<Self>) {
        if let Some(view) = &mut self.databases.view {
            view.tournament_page = page.max(1);
            cx.notify();
        }
    }

    pub(crate) fn database_open_tournament_game(&mut self, id: i32, cx: &mut Context<Self>) {
        let Some((path, managed, title, game)) = self.databases.view.as_ref().and_then(|view| {
            view.tournament_games
                .iter()
                .find(|game| game.id == id)
                .cloned()
                .map(|game| (view.path.clone(), view.managed, view.title.clone(), game))
        }) else {
            return;
        };
        self.open_database_game(&path, &game, managed, &title, cx);
    }

    pub(crate) fn databases_cancel_panel(&mut self) {
        let was_loading_explorer = self.databases.panel.explorer_loading;
        if let Some(token) = self.databases.panel.cancel.take() {
            token.cancel();
        }
        if let Some(token) = self.databases.panel.explorer_cancel.take() {
            token.cancel();
        }
        self.databases.panel.generation += 1;
        self.databases.panel.games_generation += 1;
        self.databases.panel.explorer_generation += 1;
        self.databases.panel.loading_stats = false;
        self.databases.panel.loading_games = false;
        self.databases.panel.explorer_loading = false;
        self.databases.panel.stats_done = None;
        self.databases.panel.games_done = None;
        if was_loading_explorer {
            self.databases.panel.explorer_attempt_key = None;
            self.databases.panel.explorer_done_key = None;
        }
    }

    pub(crate) fn shutdown_databases(&mut self) {
        self.databases_cancel_panel();
        if let Some(job) = &self.databases.job {
            job.cancel.cancel();
        }
    }

    fn reset_local_panel_results(&mut self) {
        if let Some(token) = self.databases.panel.cancel.take() {
            token.cancel();
        }
        let panel = &mut self.databases.panel;
        panel.generation += 1;
        panel.games_generation += 1;
        panel.stats.clear();
        panel.stats_games_len = 0;
        panel.games.clear();
        panel.games_count = None;
        panel.games_page = 1;
        panel.loading_stats = false;
        panel.loading_games = false;
        panel.stats_error = None;
        panel.games_error = None;
        panel.stats_done = None;
        panel.games_done = None;
        panel.selected_game = None;
        panel.selected_game_id = None;
    }

    fn reset_explorer_panel_results(&mut self) {
        if let Some(token) = self.databases.panel.explorer_cancel.take() {
            token.cancel();
        }
        let panel = &mut self.databases.panel;
        panel.explorer_generation += 1;
        panel.explorer_attempt_key = None;
        panel.explorer_done_key = None;
        panel.explorer_openings.clear();
        panel.explorer_games.clear();
        panel.explorer_games_page = 1;
        panel.explorer_loading = false;
        panel.explorer_error = None;
        panel.selected_game = None;
        panel.selected_game_id = None;
    }

    fn load_panel_local_fields(&mut self, cx: &mut Context<Self>) {
        let local = self.databases.panel.local.clone();
        let pairs = [
            (
                self.databases.panel_fields.local_player1.clone(),
                local.player1,
            ),
            (
                self.databases.panel_fields.local_player2.clone(),
                local.player2,
            ),
            (
                self.databases.panel_fields.local_elo1_min.clone(),
                local.elo1_min,
            ),
            (
                self.databases.panel_fields.local_elo1_max.clone(),
                local.elo1_max,
            ),
            (
                self.databases.panel_fields.local_elo2_min.clone(),
                local.elo2_min,
            ),
            (
                self.databases.panel_fields.local_elo2_max.clone(),
                local.elo2_max,
            ),
            (
                self.databases.panel_fields.local_event.clone(),
                local.tournament,
            ),
            (
                self.databases.panel_fields.local_from.clone(),
                local.start_date,
            ),
            (self.databases.panel_fields.local_to.clone(), local.end_date),
        ];
        for (field, value) in pairs {
            if field.read(cx).text() != value {
                field.update(cx, |field, cx| field.set_text(value, cx));
            }
        }
    }

    fn load_panel_option_fields(&mut self, cx: &mut Context<Self>) {
        self.load_panel_local_fields(cx);
        let lichess = self.databases.panel_options.lichess.clone();
        let masters = self.databases.panel_options.masters.clone();
        let pairs = [
            (
                self.databases.panel_fields.lichess_since.clone(),
                format_month_value(lichess.since),
            ),
            (
                self.databases.panel_fields.lichess_until.clone(),
                format_month_value(lichess.until),
            ),
            (
                self.databases.panel_fields.lichess_player.clone(),
                lichess.player.unwrap_or_default(),
            ),
            (
                self.databases.panel_fields.masters_since.clone(),
                format_year_value(masters.since),
            ),
            (
                self.databases.panel_fields.masters_until.clone(),
                format_year_value(masters.until),
            ),
        ];
        for (field, value) in pairs {
            if field.read(cx).text() != value {
                field.update(cx, |field, cx| field.set_text(value, cx));
            }
        }
    }

    pub(crate) fn panel_option_fields(&self) -> Vec<Entity<TextField>> {
        self.databases.panel_fields.all()
    }

    fn load_database_panel_options_from_dir(&mut self, dir: &Path, cx: &mut Context<Self>) {
        let path = dir.join(PANEL_OPTIONS_FILE);
        match std::fs::read(&path) {
            Ok(bytes) => match serde_json::from_slice::<StoredPanelOptions>(&bytes) {
                Ok(mut stored)
                    if stored.version == 0 || stored.version == PANEL_OPTIONS_VERSION =>
                {
                    stored.version = PANEL_OPTIONS_VERSION;
                    if stored.lichess.color.is_none() {
                        stored.lichess.color = Some(PlayerColor::White);
                    }
                    let valid =
                        stored.lichess.validate().is_ok() && stored.masters.validate().is_ok();
                    if valid {
                        self.databases.panel_options = stored;
                    } else {
                        self.databases.error = format!(
                            "{}: invalid explorer options",
                            t("Database settings invalid")
                        );
                        self.databases.panel_options = StoredPanelOptions::default();
                    }
                }
                Ok(_) => {
                    self.databases.error =
                        format!("{}: unsupported version", t("Database settings invalid"));
                    self.databases.panel_options = StoredPanelOptions::default();
                }
                Err(error) => {
                    self.databases.error = format!("{}: {error}", t("Database settings invalid"));
                    self.databases.panel_options = StoredPanelOptions::default();
                }
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                self.databases.panel_options = StoredPanelOptions::default();
            }
            Err(error) => {
                self.databases.error = format!("{}: {error}", t("Database storage error"));
                self.databases.panel_options = StoredPanelOptions::default();
            }
        }
        self.load_panel_option_fields(cx);
    }

    pub(crate) fn persist_database_panel_options(&mut self) {
        let Some(dir) = self.databases.profile_dir.clone() else {
            return;
        };
        let mut stored = self.databases.panel_options.clone();
        stored.version = PANEL_OPTIONS_VERSION;
        let result = (|| -> Result<(), String> {
            std::fs::create_dir_all(&dir)
                .map_err(|error| format!("failed to create profile directory: {error}"))?;
            let mut bytes = serde_json::to_vec_pretty(&stored)
                .map_err(|error| format!("failed to serialize explorer options: {error}"))?;
            bytes.push(b'\n');
            let path = dir.join(PANEL_OPTIONS_FILE);
            let mut temporary = tempfile::Builder::new()
                .prefix(".ec-gpui-database-panel-")
                .suffix(".tmp")
                .tempfile_in(&dir)
                .map_err(|error| format!("failed to create temporary file: {error}"))?;
            std::io::Write::write_all(temporary.as_file_mut(), &bytes)
                .map_err(|error| format!("failed to write explorer options: {error}"))?;
            temporary
                .as_file()
                .sync_all()
                .map_err(|error| format!("failed to flush explorer options: {error}"))?;
            temporary
                .persist(&path)
                .map_err(|error| format!("failed to replace explorer options: {}", error.error))?;
            Ok(())
        })();
        if let Err(error) = result {
            self.databases.error = format!("{}: {error}", t("Database storage error"));
        }
    }

    pub(crate) fn database_panel_option_fields_changed(&mut self, cx: &mut Context<Self>) {
        let (new_local, lichess_since, lichess_until, lichess_player, masters_since, masters_until) = {
            let read = |field: &Entity<TextField>| field.read(cx).text().trim().to_string();
            let fields = &self.databases.panel_fields;
            let local = LocalPanelOptions {
                player1: read(&fields.local_player1),
                player2: read(&fields.local_player2),
                elo1_min: read(&fields.local_elo1_min),
                elo1_max: read(&fields.local_elo1_max),
                elo2_min: read(&fields.local_elo2_min),
                elo2_max: read(&fields.local_elo2_max),
                tournament: read(&fields.local_event),
                start_date: read(&fields.local_from),
                end_date: read(&fields.local_to),
                sides: self.databases.panel.local.sides.clone(),
                outcome: self.databases.panel.local.outcome.clone(),
            };
            (
                local,
                read(&fields.lichess_since),
                read(&fields.lichess_until),
                read(&fields.lichess_player),
                read(&fields.masters_since),
                read(&fields.masters_until),
            )
        };
        let mut local_changed = false;
        if new_local != self.databases.panel.local {
            local_changed = true;
            self.databases.panel.local = new_local.clone();
            let game = self.game;
            if let Some(doc) = self.documents.get(game) {
                doc.update(cx, |doc, _| doc.database_local = new_local);
            }
        }
        let mut lichess_changed = false;
        let mut options = self.databases.panel_options.lichess.clone();
        match parse_month_input(&lichess_since) {
            Some(date) if options.since != Some(date) => {
                options.since = Some(date);
                lichess_changed = true;
            }
            None if lichess_since.is_empty() && options.since.is_some() => {
                options.since = None;
                lichess_changed = true;
            }
            _ => {}
        }
        match parse_month_input(&lichess_until) {
            Some(date) if options.until != Some(date) => {
                options.until = Some(date);
                lichess_changed = true;
            }
            None if lichess_until.is_empty() && options.until.is_some() => {
                options.until = None;
                lichess_changed = true;
            }
            _ => {}
        }
        let player = (!lichess_player.is_empty()).then_some(lichess_player);
        if options.player != player {
            options.player = player;
            lichess_changed = true;
        }
        if lichess_changed {
            self.databases.panel_options.lichess = options;
        }
        let mut masters_changed = false;
        let mut masters = self.databases.panel_options.masters.clone();
        match parse_year_input(&masters_since) {
            Some(date) if masters.since != Some(date) => {
                masters.since = Some(date);
                masters_changed = true;
            }
            None if masters_since.is_empty() && masters.since.is_some() => {
                masters.since = None;
                masters_changed = true;
            }
            _ => {}
        }
        match parse_year_input(&masters_until) {
            Some(date) if masters.until != Some(date) => {
                masters.until = Some(date);
                masters_changed = true;
            }
            None if masters_until.is_empty() && masters.until.is_some() => {
                masters.until = None;
                masters_changed = true;
            }
            _ => {}
        }
        if masters_changed {
            self.databases.panel_options.masters = masters;
        }
        if local_changed {
            self.reset_local_panel_results();
            self.sync_database_panel(cx);
            cx.notify();
        }
        if lichess_changed || masters_changed {
            self.persist_database_panel_options();
            self.reset_explorer_panel_results();
            self.sync_database_panel(cx);
            cx.notify();
        }
    }

    pub(crate) fn set_database_network_enabled(&mut self, enabled: bool, cx: &mut Context<Self>) {
        if self.databases.explorer_network_enabled == enabled {
            return;
        }
        self.databases.explorer_network_enabled = enabled;
        self.databases.explorer = build_explorer_client(
            self.databases.explorer_http.clone(),
            self.databases.explorer_policy.clone(),
            enabled,
        );
        self.reset_explorer_panel_results();
        if !enabled && self.databases.panel.source.is_explorer() {
            let endpoint = self.panel_explorer_endpoint();
            self.databases.panel.explorer_error =
                Some(panel_explorer_error_text(&ExplorerError::NetworkDisabled {
                    endpoint,
                }));
            let key = self.current_explorer_key();
            self.databases.panel.explorer_attempt_key = key.clone();
            self.databases.panel.explorer_done_key = key;
        }
        self.sync_database_panel(cx);
        cx.notify();
    }

    fn panel_explorer_endpoint(&self) -> ExplorerEndpoint {
        match self.databases.panel.source {
            DbPanelSource::LichessMasters => ExplorerEndpoint::Masters,
            _ => {
                let has_player = self
                    .databases
                    .panel_options
                    .lichess
                    .player
                    .as_deref()
                    .is_some_and(|player| !player.is_empty());
                if has_player {
                    ExplorerEndpoint::Player
                } else {
                    ExplorerEndpoint::Lichess
                }
            }
        }
    }

    fn panel_explorer_token(&self) -> Option<AccessToken> {
        if explorer_mock_dir().is_some() {
            return Some(AccessToken::new("mock-token"));
        }
        for session in &self.accounts.sessions {
            let Some(lichess) = &session.lichess else {
                continue;
            };
            if let Ok(Some(token)) = self.accounts.service.lichess_token(&lichess.username)
                && !token.is_empty()
            {
                return Some(token);
            }
        }
        None
    }

    fn current_explorer_key(&self) -> Option<ExplorerKey> {
        let panel = &self.databases.panel;
        let fen = panel.fen.clone();
        if fen.trim().is_empty() {
            return None;
        }
        match panel.source {
            DbPanelSource::Local => None,
            DbPanelSource::LichessAll => Some(ExplorerKey {
                source: panel.source,
                fen,
                lichess: Some(self.databases.panel_options.lichess.clone()),
                masters: None,
            }),
            DbPanelSource::LichessMasters => Some(ExplorerKey {
                source: panel.source,
                fen,
                lichess: None,
                masters: Some(self.databases.panel_options.masters.clone()),
            }),
        }
    }

    pub(crate) fn sync_database_panel(&mut self, cx: &mut Context<Self>) {
        let active = self.page == Page::Board
            && self.panel_tab == PanelTab::Database
            && self
                .documents
                .get(self.game)
                .is_some_and(|doc| !doc.read(cx).is_play());
        if !active {
            if self.databases.panel.cancel.is_some()
                || self.databases.panel.explorer_cancel.is_some()
                || self.databases.panel.loading_stats
                || self.databases.panel.loading_games
                || self.databases.panel.explorer_loading
            {
                self.databases_cancel_panel();
            }
            return;
        }
        let (doc_source, doc_tab, doc_local) = {
            let doc = self.documents[self.game].read(cx);
            (
                doc.database_source,
                doc.database_tab,
                doc.database_local.clone(),
            )
        };
        let mut local_changed = false;
        let mut source_changed = false;
        {
            let panel = &mut self.databases.panel;
            if panel.source != doc_source {
                panel.source = doc_source;
                source_changed = true;
            }
            if panel.tab != doc_tab {
                panel.tab = doc_tab;
            }
            if panel.local != doc_local {
                panel.local = doc_local;
                local_changed = true;
            }
        }
        if local_changed {
            self.load_panel_local_fields(cx);
            self.reset_local_panel_results();
        }
        if source_changed {
            self.reset_local_panel_results();
            self.reset_explorer_panel_results();
        }
        let fen = self.tree(cx).fen();
        let reference = self.databases.reference.clone().filter(|path| {
            self.databases
                .entries
                .iter()
                .any(|entry| entry.path == *path && entry.ready().is_some())
        });
        let fen_changed = self.databases.panel.fen != fen;
        let reference_changed = self.databases.panel.reference != reference;
        if fen_changed {
            self.reset_local_panel_results();
            self.reset_explorer_panel_results();
            {
                let panel = &mut self.databases.panel;
                panel.fen = fen.clone();
                panel.reference = reference;
                panel.debounce_generation += 1;
            }
            let generation = self.databases.panel.debounce_generation;
            let executor = cx.background_executor().clone();
            cx.spawn(async move |this, cx| {
                executor
                    .timer(Duration::from_millis(PANEL_DEBOUNCE_MS))
                    .await;
                this.update(cx, |view, cx| {
                    let active = view.page == Page::Board
                        && view.panel_tab == PanelTab::Database
                        && view.databases.panel.debounce_generation == generation
                        && !view.documents[view.game].read(cx).is_play();
                    if active {
                        view.start_database_panel_requests(cx);
                        cx.notify();
                    }
                })
                .ok();
            })
            .detach();
            return;
        }
        if reference_changed {
            self.reset_local_panel_results();
            self.databases.panel.reference = reference;
        }
        self.start_database_panel_requests(cx);
    }

    fn start_database_panel_requests(&mut self, cx: &mut Context<Self>) {
        if self.page != Page::Board || self.panel_tab != PanelTab::Database {
            return;
        }
        if self.databases.panel.source.is_explorer() {
            if self.databases.panel.tab == DbPanelTab::Options {
                return;
            }
            let Some(_) = self.panel_explorer_token() else {
                return;
            };
            let Some(key) = self.current_explorer_key() else {
                return;
            };
            if self.databases.panel.explorer_attempt_key.as_ref() != Some(&key) {
                self.start_explorer_panel_request(key, cx);
            }
            return;
        }
        let Some(path) = self.databases.panel.reference.clone() else {
            return;
        };
        let fen = self.databases.panel.fen.clone();
        if fen.trim().is_empty() {
            return;
        }
        if self.databases.service.extension.is_none() {
            let message = format!(
                "{} {}",
                t(
                    "Position search needs the AIX extension, which is not available on this platform."
                ),
                self.databases
                    .service
                    .extension_error
                    .clone()
                    .unwrap_or_default()
            );
            let page = self.databases.panel.games_page;
            let panel = &mut self.databases.panel;
            panel.stats_error = Some(message.clone());
            panel.games_error = Some(message);
            panel.loading_stats = false;
            panel.loading_games = false;
            panel.stats_done = Some((path.clone(), fen.clone()));
            panel.games_done = Some((path, fen, page));
            return;
        }
        let tab = self.databases.panel.tab;
        if tab == DbPanelTab::Stats {
            let stats_done =
                self.databases.panel.stats_done.as_ref() == Some(&(path.clone(), fen.clone()));
            if !stats_done && !self.databases.panel.loading_stats {
                self.start_panel_stats(cx);
            }
        }
        if tab == DbPanelTab::Games {
            let page = self.databases.panel.games_page;
            let games_done = self.databases.panel.games_done.as_ref()
                == Some(&(path.clone(), fen.clone(), page));
            if !games_done && !self.databases.panel.loading_games {
                self.start_panel_games(cx);
            }
        }
    }

    fn start_panel_stats(&mut self, cx: &mut Context<Self>) {
        let Some(path) = self.databases.panel.reference.clone() else {
            return;
        };
        let fen = self.databases.panel.fen.clone();
        if fen.trim().is_empty() {
            return;
        }
        let query = match build_local_panel_query(&self.databases.panel.local, &fen, None) {
            Ok(query) => query,
            Err(error) => {
                let panel = &mut self.databases.panel;
                panel.loading_stats = false;
                panel.stats_error = Some(error);
                panel.stats_done = Some((path, fen));
                return;
            }
        };
        if let Some(token) = self.databases.panel.cancel.take() {
            token.cancel();
        }
        let generation = {
            let panel = &mut self.databases.panel;
            panel.generation += 1;
            panel.loading_stats = true;
            panel.stats_error = None;
            panel.stats.clear();
            panel.stats_games_len = 0;
            panel.generation
        };
        let token = CancelToken::new();
        self.databases.panel.cancel = Some(token.clone());
        let service = Arc::clone(&self.databases.service);
        let db = service.db.clone();
        let path_task = path.clone();
        spawn_db_future(
            cx,
            &service,
            async move { db.search_position(path_task, query, token).await },
            move |view, result, _cx| {
                let panel = &mut view.databases.panel;
                if panel.generation != generation {
                    return;
                }
                panel.loading_stats = false;
                panel.cancel = None;
                match result {
                    Ok((mut stats, games)) => {
                        stats.sort_by_key(|stat| std::cmp::Reverse(stat.total));
                        panel.stats = stats;
                        panel.stats_games_len = games.len();
                        panel.stats_error = None;
                    }
                    Err(DbError::Cancelled) => {}
                    Err(error) => {
                        panel.stats_error = Some(db_error_text(&error));
                    }
                }
                panel.stats_done = Some((path, fen));
            },
        );
        cx.notify();
    }

    fn start_panel_games(&mut self, cx: &mut Context<Self>) {
        let Some(path) = self.databases.panel.reference.clone() else {
            return;
        };
        let fen = self.databases.panel.fen.clone();
        if fen.trim().is_empty() {
            return;
        }
        let page = self.databases.panel.games_page;
        let query = match build_local_panel_query(&self.databases.panel.local, &fen, Some(page)) {
            Ok(query) => query,
            Err(error) => {
                let panel = &mut self.databases.panel;
                panel.games_generation += 1;
                panel.loading_games = false;
                panel.games_error = Some(error);
                panel.games_done = Some((path, fen, page));
                return;
            }
        };
        if let Some(token) = self.databases.panel.cancel.take() {
            token.cancel();
        }
        let generation = {
            let panel = &mut self.databases.panel;
            panel.games_generation += 1;
            panel.loading_games = true;
            panel.games_error = None;
            panel.games_done = None;
            panel.games_generation
        };
        let token = CancelToken::new();
        self.databases.panel.cancel = Some(token.clone());
        let service = Arc::clone(&self.databases.service);
        let db = service.db.clone();
        let path_task = path.clone();
        spawn_db_future(
            cx,
            &service,
            async move { db.get_games(path_task, query).await },
            move |view, result, _cx| {
                let panel = &mut view.databases.panel;
                if panel.games_generation != generation {
                    return;
                }
                panel.loading_games = false;
                panel.cancel = None;
                match result {
                    Ok(response) => {
                        panel.games = response.data;
                        panel.games_count = response.count;
                        panel.games_error = None;
                        panel.selected_game = None;
                        panel.selected_game_id = None;
                    }
                    Err(error) => {
                        panel.games_error = Some(db_error_text(&error));
                    }
                }
                panel.games_done = Some((path, fen, page));
            },
        );
        cx.notify();
    }

    fn start_explorer_panel_request(&mut self, key: ExplorerKey, cx: &mut Context<Self>) {
        let Some(token) = self.panel_explorer_token() else {
            return;
        };
        if let Some(cancel) = self.databases.panel.explorer_cancel.take() {
            cancel.cancel();
        }
        let generation = {
            let panel = &mut self.databases.panel;
            panel.explorer_generation += 1;
            panel.explorer_loading = true;
            panel.explorer_error = None;
            panel.explorer_attempt_key = Some(key.clone());
            panel.explorer_done_key = None;
            panel.explorer_openings.clear();
            panel.explorer_games.clear();
            panel.explorer_games_page = 1;
            panel.selected_game = None;
            panel.selected_game_id = None;
            panel.explorer_generation
        };
        let cancel = AccountsCancelToken::new();
        self.databases.panel.explorer_cancel = Some(cancel.clone());
        let explorer = self.databases.explorer.clone();
        let service = self.accounts.service.clone();
        let network_enabled = self.databases.explorer_network_enabled;
        let fen = key.fen.clone();
        let source = key.source;
        let lichess = key.lichess.clone();
        let masters = key.masters.clone();
        let future = async move {
            if !network_enabled {
                let endpoint = match source {
                    DbPanelSource::LichessMasters => ExplorerEndpoint::Masters,
                    _ => {
                        if lichess
                            .as_ref()
                            .and_then(|options| options.player.as_deref())
                            .is_some_and(|player| !player.is_empty())
                        {
                            ExplorerEndpoint::Player
                        } else {
                            ExplorerEndpoint::Lichess
                        }
                    }
                };
                return Err::<(Vec<OpeningRow>, Vec<NormalizedGame>), PanelExplorerError>(
                    PanelExplorerError::Explorer(ExplorerError::NetworkDisabled { endpoint }),
                );
            }
            if cancel.is_cancelled() {
                return Err(PanelExplorerError::Cancelled);
            }
            let data = match source {
                DbPanelSource::LichessAll => {
                    let options = lichess.unwrap_or_default();
                    explorer
                        .get_lichess_games(&fen, &options, Some(&token), &cancel)
                        .await
                }
                DbPanelSource::LichessMasters => {
                    let options = masters.unwrap_or_default();
                    explorer
                        .get_master_games(&fen, &options, Some(&token), &cancel)
                        .await
                }
                DbPanelSource::Local => return Ok((Vec::new(), Vec::new())),
            };
            let data = match data {
                Ok(data) => data,
                Err(ExplorerError::Cancelled) => return Err(PanelExplorerError::Cancelled),
                Err(error) => return Err(PanelExplorerError::Explorer(error)),
            };
            let openings = opening_rows_from_explorer(&data.moves);
            let source_games = data.top_games.or(data.recent_games).unwrap_or_default();
            let mut games = Vec::new();
            for (index, game) in source_games.iter().enumerate() {
                if cancel.is_cancelled() {
                    return Err(PanelExplorerError::Cancelled);
                }
                match service.get_lichess_game(&game.id, &cancel).await {
                    Ok(pgn) => {
                        if let Some(normalized) = normalized_from_pgn(&pgn, game, index as i32) {
                            games.push(normalized);
                        }
                    }
                    Err(AccountsError::Cancelled) => return Err(PanelExplorerError::Cancelled),
                    Err(_) => {}
                }
            }
            Ok((openings, games))
        };
        spawn_panel_runtime_call(
            cx,
            &self.accounts.runtime,
            future,
            move |view, result, cx| {
                view.apply_explorer_panel_result(generation, key, result, cx);
            },
        );
        cx.notify();
    }

    fn apply_explorer_panel_result(
        &mut self,
        generation: u64,
        key: ExplorerKey,
        result: Result<(Vec<OpeningRow>, Vec<NormalizedGame>), PanelExplorerError>,
        cx: &mut Context<Self>,
    ) -> bool {
        let panel = &mut self.databases.panel;
        if panel.explorer_generation != generation {
            return false;
        }
        panel.explorer_loading = false;
        panel.explorer_cancel = None;
        match result {
            Ok((openings, games)) => {
                panel.explorer_openings = openings;
                panel.explorer_games = games;
                panel.explorer_games_page = 1;
                panel.explorer_error = None;
                panel.selected_game = None;
                panel.selected_game_id = None;
            }
            Err(PanelExplorerError::Cancelled) => {
                panel.explorer_attempt_key = None;
                panel.explorer_done_key = None;
                cx.notify();
                return true;
            }
            Err(error) => {
                panel.explorer_error = Some(error.text());
            }
        }
        panel.explorer_done_key = Some(key);
        cx.notify();
        true
    }

    pub(crate) fn database_panel_tab(&mut self, tab: DbPanelTab, cx: &mut Context<Self>) {
        {
            let panel = &mut self.databases.panel;
            if panel.tab == tab {
                return;
            }
            panel.tab = tab;
        }
        let game = self.game;
        if let Some(doc) = self.documents.get(game) {
            doc.update(cx, |doc, _| doc.database_tab = tab);
        }
        self.sync_database_panel(cx);
        cx.notify();
    }

    pub(crate) fn database_panel_set_source(
        &mut self,
        source: DbPanelSource,
        cx: &mut Context<Self>,
    ) {
        if self.databases.panel.source == source {
            return;
        }
        self.databases.panel.source = source;
        self.databases.panel_reference_open = false;
        let game = self.game;
        if let Some(doc) = self.documents.get(game) {
            doc.update(cx, |doc, _| doc.database_source = source);
        }
        self.reset_local_panel_results();
        self.reset_explorer_panel_results();
        self.sync_database_panel(cx);
        cx.notify();
    }

    pub(crate) fn database_panel_set_local_options(
        &mut self,
        update: impl FnOnce(&mut LocalPanelOptions),
        cx: &mut Context<Self>,
    ) {
        let mut local = self.databases.panel.local.clone();
        update(&mut local);
        if local == self.databases.panel.local {
            return;
        }
        self.databases.panel.local = local.clone();
        let game = self.game;
        if let Some(doc) = self.documents.get(game) {
            doc.update(cx, |doc, _| doc.database_local = local);
        }
        self.load_panel_local_fields(cx);
        self.reset_local_panel_results();
        self.sync_database_panel(cx);
        cx.notify();
    }

    pub(crate) fn database_panel_set_outcome(
        &mut self,
        outcome: Option<String>,
        cx: &mut Context<Self>,
    ) {
        self.database_panel_set_local_options(|local| local.outcome = outcome, cx);
    }

    pub(crate) fn database_panel_toggle_speed(
        &mut self,
        speed: LichessGameSpeed,
        cx: &mut Context<Self>,
    ) {
        let mut options = self.databases.panel_options.lichess.clone();
        let mut speeds = options.speeds.clone().unwrap_or_default();
        if let Some(index) = speeds.iter().position(|item| *item == speed) {
            if speeds.len() > 1 {
                speeds.remove(index);
            }
        } else {
            speeds.push(speed);
        }
        options.speeds = Some(speeds);
        self.databases.panel_options.lichess = options;
        self.persist_database_panel_options();
        self.reset_explorer_panel_results();
        self.sync_database_panel(cx);
        cx.notify();
    }

    pub(crate) fn database_panel_toggle_rating(
        &mut self,
        rating: LichessRating,
        cx: &mut Context<Self>,
    ) {
        let mut options = self.databases.panel_options.lichess.clone();
        let mut ratings = options.ratings.clone().unwrap_or_default();
        if let Some(index) = ratings.iter().position(|item| *item == rating) {
            if ratings.len() > 1 {
                ratings.remove(index);
            }
        } else {
            ratings.push(rating);
        }
        options.ratings = Some(ratings);
        self.databases.panel_options.lichess = options;
        self.persist_database_panel_options();
        self.reset_explorer_panel_results();
        self.sync_database_panel(cx);
        cx.notify();
    }

    pub(crate) fn database_panel_set_color(&mut self, color: PlayerColor, cx: &mut Context<Self>) {
        let mut options = self.databases.panel_options.lichess.clone();
        if options.color == Some(color) {
            return;
        }
        options.color = Some(color);
        self.databases.panel_options.lichess = options;
        self.persist_database_panel_options();
        self.reset_explorer_panel_results();
        self.sync_database_panel(cx);
        cx.notify();
    }

    pub(crate) fn database_panel_page(&mut self, page: i32, cx: &mut Context<Self>) {
        let page = page.max(1);
        if self.databases.panel.source.is_explorer() {
            if self.databases.panel.explorer_games_page == page {
                return;
            }
            self.databases.panel.explorer_games_page = page;
            self.databases.panel.selected_game = None;
            cx.notify();
            return;
        }
        if self.databases.panel.games_page == page {
            return;
        }
        self.databases.panel.games_page = page;
        self.databases.panel.games_done = None;
        self.databases.panel.loading_games = false;
        self.databases.panel.games_generation += 1;
        self.sync_database_panel(cx);
        cx.notify();
    }

    pub(crate) fn database_panel_select_game(&mut self, index: usize, cx: &mut Context<Self>) {
        if self.databases.panel.source.is_explorer() {
            let page = self.databases.panel.explorer_games_page.max(1) as usize;
            let absolute = (page - 1) * PANEL_PAGE_SIZE as usize + index;
            if let Some(game) = self.databases.panel.explorer_games.get(absolute).cloned() {
                self.databases.panel.selected_game = Some(index);
                self.databases.panel.selected_game_id = Some(game.id);
            }
        } else if let Some(game) = self.databases.panel.games.get(index).cloned() {
            self.databases.panel.selected_game = Some(index);
            self.databases.panel.selected_game_id = Some(game.id);
        }
        cx.notify();
    }

    pub(crate) fn database_panel_open_game(&mut self, index: usize, cx: &mut Context<Self>) {
        if self.databases.panel.source.is_explorer() {
            self.database_panel_open_explorer_game(index, cx);
            return;
        }
        let Some(game) = self.databases.panel.games.get(index).cloned() else {
            return;
        };
        let Some(path) = self.databases.panel.reference.clone() else {
            return;
        };
        let Some(entry) = self
            .databases
            .entries
            .iter()
            .find(|entry| entry.path == path)
            .cloned()
        else {
            return;
        };
        let title = entry.title();
        self.open_database_game(&path, &game, entry.managed, &title, cx);
    }

    pub(crate) fn database_panel_open_explorer_game(
        &mut self,
        index: usize,
        cx: &mut Context<Self>,
    ) {
        let page = self.databases.panel.explorer_games_page.max(1) as usize;
        let absolute = (page - 1) * PANEL_PAGE_SIZE as usize + index;
        let Some(game) = self.databases.panel.explorer_games.get(absolute).cloned() else {
            return;
        };
        let tree = match Tree::parse(&game.moves) {
            Ok(tree) => tree,
            Err(error) => {
                self.databases.error = format!("{}: {error}", t("Could not load game"));
                cx.notify();
                return;
            }
        };
        let white = if game.white.trim().is_empty() {
            "?"
        } else {
            game.white.trim()
        };
        let black = if game.black.trim().is_empty() {
            "?"
        } else {
            game.black.trim()
        };
        let mut doc = Document::new(tree, None, 0, None);
        doc.custom_title = Some(format!("{white} - {black}"));
        self.add_tab(doc, cx);
    }

    fn database_filtered_entries(&self, cx: &App) -> Vec<DatabaseEntry> {
        let query = self.databases.search.read(cx).text().trim().to_lowercase();
        self.databases
            .entries
            .iter()
            .filter(|entry| {
                if query.is_empty() {
                    return true;
                }
                let title = entry.title().to_lowercase();
                let description = entry.description().to_lowercase();
                let filename = entry.filename().to_lowercase();
                let path = entry.path.to_string_lossy().to_lowercase();
                title.contains(&query)
                    || description.contains(&query)
                    || filename.contains(&query)
                    || path.contains(&query)
            })
            .cloned()
            .collect()
    }

    pub(crate) fn databases_key(&mut self, key: &str, cx: &mut Context<Self>) -> bool {
        if self.databases.add_open
            || self.databases.delete_confirm.is_some()
            || self.databases.delete_game_confirm.is_some()
            || self.databases.collection_dialog.is_some()
        {
            return false;
        }
        match self.page {
            Page::Databases => {
                let filtered = self.database_filtered_entries(cx);
                if filtered.is_empty() {
                    return false;
                }
                let current =
                    self.databases.selected.as_ref().and_then(|selected| {
                        filtered.iter().position(|entry| entry.path == *selected)
                    });
                match key {
                    "down" => {
                        let next = match current {
                            Some(index) => (index + 1).min(filtered.len() - 1),
                            None => 0,
                        };
                        self.database_select_entry(filtered[next].path.clone(), cx);
                        true
                    }
                    "up" => {
                        if let Some(index) = current {
                            self.database_select_entry(
                                filtered[index.saturating_sub(1)].path.clone(),
                                cx,
                            );
                        }
                        true
                    }
                    "enter" => {
                        if let Some(index) = current
                            && let Some(entry) = filtered.get(index)
                            && entry.ready().is_some()
                        {
                            self.database_open_view(entry.path.clone(), cx);
                            true
                        } else {
                            false
                        }
                    }
                    _ => false,
                }
            }
            Page::DatabaseView => {
                let Some(tab) = self.databases.view.as_ref().map(|view| view.tab) else {
                    return false;
                };
                match tab {
                    DbTab::Games => match key {
                        "down" | "up" => {
                            let Some(view) = self.databases.view.as_ref() else {
                                return false;
                            };
                            if view.games.is_empty() {
                                return false;
                            }
                            let next = match (key, view.selected_game) {
                                ("down", None) => Some(0),
                                ("down", Some(index)) => {
                                    Some((index + 1).min(view.games.len() - 1))
                                }
                                ("up", Some(index)) => Some(index.saturating_sub(1)),
                                _ => None,
                            };
                            if let Some(index) = next {
                                self.database_select_game(index, cx);
                            }
                            true
                        }
                        "enter" => {
                            self.database_open_selected_game(cx);
                            true
                        }
                        _ => false,
                    },
                    DbTab::Players => match key {
                        "down" | "up" => {
                            let Some(view) = self.databases.view.as_ref() else {
                                return false;
                            };
                            if view.players.is_empty() {
                                return false;
                            }
                            let next = match (key, view.selected_player) {
                                ("down", None) => Some(0),
                                ("down", Some(index)) => {
                                    Some((index + 1).min(view.players.len() - 1))
                                }
                                ("up", Some(index)) => Some(index.saturating_sub(1)),
                                _ => None,
                            };
                            if let Some(index) = next {
                                self.database_select_player(index, cx);
                            }
                            true
                        }
                        "enter" => true,
                        _ => false,
                    },
                    DbTab::Tournaments => match key {
                        "down" | "up" => {
                            let Some(view) = self.databases.view.as_ref() else {
                                return false;
                            };
                            if view.tournaments.is_empty() {
                                return false;
                            }
                            let next = match (key, view.selected_tournament) {
                                ("down", None) => Some(0),
                                ("down", Some(index)) => {
                                    Some((index + 1).min(view.tournaments.len() - 1))
                                }
                                ("up", Some(index)) => Some(index.saturating_sub(1)),
                                _ => None,
                            };
                            if let Some(index) = next {
                                self.database_select_tournament(index, cx);
                            }
                            true
                        }
                        "enter" => true,
                        _ => false,
                    },
                }
            }
            Page::Board if self.panel_tab == PanelTab::Database => {
                if self.databases.panel.tab != DbPanelTab::Games {
                    return false;
                }
                match key {
                    "down" | "up" => {
                        let panel = &self.databases.panel;
                        if panel.games.is_empty() {
                            return false;
                        }
                        let next = match (key, panel.selected_game) {
                            ("down", None) => Some(0),
                            ("down", Some(index)) => Some((index + 1).min(panel.games.len() - 1)),
                            ("up", Some(index)) => Some(index.saturating_sub(1)),
                            _ => None,
                        };
                        if let Some(index) = next {
                            self.database_panel_select_game(index, cx);
                        }
                        true
                    }
                    "enter" => {
                        if let Some(index) = self.databases.panel.selected_game {
                            self.database_panel_open_game(index, cx);
                            true
                        } else {
                            false
                        }
                    }
                    _ => false,
                }
            }
            _ => false,
        }
    }

    pub(crate) fn databases_escape(&mut self, cx: &mut Context<Self>) -> bool {
        if self.databases.delete_confirm.is_some() {
            self.database_cancel_delete(cx);
            return true;
        }
        if self.databases.delete_game_confirm.is_some() {
            self.database_cancel_delete_game(cx);
            return true;
        }
        if self.databases.collection_dialog.is_some() {
            self.databases.collection_dialog = None;
            cx.notify();
            return true;
        }
        if self.databases.add_open {
            if self.databases.job.is_none() {
                self.database_close_add_dialog(cx);
                return true;
            }
            return false;
        }
        if self.page == Page::DatabaseView {
            self.database_back_to_list(cx);
            return true;
        }
        false
    }
}

fn labeled_field(label: &'static str, field: Entity<TextField>, width: f32) -> Div {
    let scale = theme::font_size_pct() as f32 / 100.0;
    div()
        .flex()
        .flex_col()
        .gap(px(2.))
        .w(px(width * scale))
        .flex_none()
        .child(
            div()
                .whitespace_nowrap()
                .truncate()
                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                .text_color(theme::dimmed())
                .child(t(label)),
        )
        .child(field)
}

fn labeled_field_flex(label: &'static str, field: Entity<TextField>) -> Div {
    let scale = theme::font_size_pct() as f32 / 100.0;
    div()
        .flex()
        .flex_col()
        .gap(px(2.))
        .flex_1()
        .min_w(px(120. * scale))
        .child(
            div()
                .whitespace_nowrap()
                .truncate()
                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                .text_color(theme::dimmed())
                .child(t(label)),
        )
        .child(field)
}

fn divider_label(label: &'static str) -> Div {
    div()
        .flex()
        .items_center()
        .gap(px(8.))
        .child(div().flex_1().h(px(1.)).bg(theme::border()))
        .child(
            div()
                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                .text_color(theme::dimmed())
                .child(t(label)),
        )
        .child(div().flex_1().h(px(1.)).bg(theme::border()))
}

fn stat_tile(label: &'static str, value: String) -> Div {
    div()
        .flex()
        .flex_col()
        .items_center()
        .gap(px(1.))
        .flex_1()
        .min_w_0()
        .px(px(4.))
        .py(px(4.))
        .child(
            div()
                .text_size(px(theme::scaled_font(10.)))
                .font_weight(theme::WEIGHT_BOLD)
                .text_color(theme::dimmed())
                .child(t(label).to_uppercase()),
        )
        .child(
            div()
                .whitespace_nowrap()
                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                .font_weight(theme::WEIGHT_SEMIBOLD)
                .text_color(theme::text_bright())
                .child(value),
        )
}

fn progress_bar(fraction: Option<f32>) -> Div {
    let width = fraction.unwrap_or(0.35).clamp(0.03, 1.);
    div()
        .w_full()
        .h(px(8.))
        .rounded_full()
        .bg(theme::surface_hover())
        .overflow_hidden()
        .child(
            div()
                .h_full()
                .w(relative(width))
                .rounded_full()
                .bg(theme::primary_5()),
        )
}

fn badge(text: String, color: gpui::Rgba) -> Div {
    div()
        .px(px(6.))
        .py(px(1.))
        .rounded(px(theme::RADIUS_SM))
        .border_1()
        .border_color(color.opacity(0.5))
        .bg(color.opacity(0.12))
        .text_size(px(theme::scaled_font(10.)))
        .font_weight(theme::WEIGHT_MEDIUM)
        .text_color(color)
        .child(text)
}

fn panel_field_label(label: &str) -> Div {
    div()
        .whitespace_nowrap()
        .truncate()
        .text_size(px(theme::scaled_font(theme::FONT_XS)))
        .text_color(theme::dimmed())
        .child(label.to_string())
}

fn panel_labeled_field(label: String, field: Entity<TextField>, width: Option<f32>) -> Div {
    let mut column = div().flex().flex_col().gap(px(3.)).min_w_0();
    if let Some(width) = width {
        column = column.w(px(width)).flex_none();
    } else {
        column = column.flex_1().min_w(px(120.));
    }
    column.child(panel_field_label(&label)).child(field)
}

fn panel_toggle_chip(
    id: impl Into<gpui::ElementId>,
    label: String,
    selected: bool,
    icon_name: Option<&'static str>,
    min_width: f32,
) -> Stateful<Div> {
    let mut chip = div()
        .id(id)
        .role(Role::Button)
        .aria_label(label.clone())
        .aria_selected(selected)
        .tab_index(0)
        .focus(|s| s.border_1().border_color(theme::focus_ring()))
        .flex()
        .items_center()
        .justify_center()
        .gap(px(4.))
        .h(px(30.))
        .min_w(px(min_width))
        .px(px(6.))
        .rounded(px(theme::RADIUS_XS))
        .border_1()
        .border_color(if selected {
            theme::primary()
        } else {
            theme::border()
        })
        .bg(if selected {
            theme::primary()
        } else {
            theme::surface()
        })
        .text_size(px(theme::scaled_font(theme::FONT_SM)))
        .text_color(if selected {
            theme::text_bright()
        } else {
            theme::text()
        })
        .cursor_pointer()
        .when(!selected, |d| {
            d.hover(|style| style.bg(theme::surface_hover()))
        });
    if let Some(icon_name) = icon_name {
        chip = chip.child(icon(
            icon_name,
            16.,
            if selected {
                theme::text_bright()
            } else {
                theme::dimmed()
            },
        ));
    }
    chip.child(label)
}

fn panel_results_bar(white: f64, draw: f64, black: f64) -> Div {
    let Some((white_pct, draw_pct, black_pct)) = result_percentages(white, draw, black) else {
        return div()
            .text_size(px(theme::scaled_font(theme::FONT_SM)))
            .text_color(theme::dimmed())
            .child("—");
    };
    let (white_fraction, draw_fraction, black_fraction) = result_bar_fractions(white, draw, black);
    let mut bar = div()
        .flex()
        .items_center()
        .h(px(16.))
        .w_full()
        .rounded(px(theme::RADIUS_SM))
        .overflow_hidden()
        .bg(theme::surface_hover());
    let section =
        |fraction: f32, percent: f64, background: gpui::Rgba, label_color: gpui::Rgba| -> Div {
            let mut section = div()
                .flex()
                .items_center()
                .justify_center()
                .h_full()
                .min_w(px(0.))
                .overflow_hidden()
                .bg(background);
            if fraction > 0.0 {
                section = section.w(relative(fraction));
            }
            if percent > 10.0 {
                section = section.child(
                    div()
                        .text_size(px(theme::scaled_font(10.)))
                        .font_weight(theme::WEIGHT_MEDIUM)
                        .text_color(label_color)
                        .child(format_result_label(percent)),
                );
            }
            section
        };
    if white_fraction > 0.0 {
        bar = bar.child(section(
            white_fraction,
            white_pct,
            gpui::rgb(theme::WHITE),
            gpui::rgb(theme::DARK_9),
        ));
    }
    if draw_fraction > 0.0 {
        bar = bar.child(section(
            draw_fraction,
            draw_pct,
            theme::chart_draw(),
            theme::text_bright(),
        ));
    }
    if black_fraction > 0.0 {
        bar = bar.child(section(
            black_fraction,
            black_pct,
            gpui::rgb(0x000000),
            theme::text_bright(),
        ));
    }
    bar
}

fn panel_empty_state() -> Div {
    div()
        .text_size(px(theme::scaled_font(theme::FONT_SM)))
        .text_color(theme::dimmed())
        .child(t("No games found"))
}

fn alert_box(message: String, color: gpui::Rgba, icon_name: Option<&'static str>) -> Div {
    let mut row = div()
        .flex()
        .items_start()
        .gap(px(8.))
        .p(px(8.))
        .rounded(px(theme::RADIUS_SM))
        .border_1()
        .border_color(color.opacity(0.5))
        .bg(color.opacity(0.1))
        .text_size(px(theme::scaled_font(theme::FONT_XS)))
        .text_color(color);
    if let Some(name) = icon_name {
        row = row.child(icon(name, 16., color));
    }
    row.child(div().flex_1().min_w_0().child(message))
}

fn databases_import_help_note() -> Div {
    div()
        .debug_selector(|| "db-import-help".into())
        .flex()
        .items_start()
        .gap(px(8.))
        .p(px(10.))
        .rounded(px(theme::RADIUS_SM))
        .border_1()
        .border_color(theme::border())
        .bg(theme::surface())
        .child(icon("info-circle", 16., theme::dimmed()))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                .text_color(theme::dimmed())
                .child(t(crate::brand::TAURI_DATABASES_HELP)),
        )
}

fn ellipsis_text(text: impl Into<String>, size: f32, color: gpui::Rgba) -> Div {
    div()
        .min_w_0()
        .truncate()
        .text_size(px(theme::scaled_font(size)))
        .text_color(color)
        .child(text.into())
}

impl Workspace {
    pub(crate) fn databases_page(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        let filtered = self.database_filtered_entries(cx);
        let selected_entry = self.databases.selected.as_ref().and_then(|selected| {
            self.databases
                .entries
                .iter()
                .find(|entry| entry.path == *selected)
                .cloned()
        });
        let query = self.databases.search.read(cx).text().trim().to_string();
        let job_snapshot = self.databases.job.as_ref().map(|job| {
            (
                job.label.clone(),
                job.progress_games,
                job.progress_elapsed,
                job.progress_name.clone(),
                job.cancelling,
                job.started.elapsed().as_millis() as u32,
            )
        });

        let mut page = div()
            .id("databases-page")
            .debug_selector(|| "databases-page".into())
            .relative()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .h_full()
            .px(px(12.))
            .pt(px(8.))
            .gap(px(8.));

        let mut header = div()
            .flex()
            .items_center()
            .justify_between()
            .gap(px(8.))
            .flex_none()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .child(icon("database", 22., theme::text()))
                    .child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_XL)))
                            .font_weight(theme::WEIGHT_BOLD)
                            .text_color(theme::text())
                            .child(t("Databases")),
                    ),
            )
            .child(
                button("Add database…")
                    .debug_selector(|| "db-add".into())
                    .when(self.databases.job.is_some(), |d| d.opacity(0.5))
                    .on_click(cx.listener(|view, _, window, cx| {
                        view.focus.focus(window, cx);
                        if view.databases.job.is_none() {
                            view.database_open_add_dialog(cx);
                        }
                    })),
            );
        if let Some((label, games, elapsed, name, cancelling, _live_elapsed)) = job_snapshot {
            let subject = name.unwrap_or(label);
            let seconds = elapsed as f32 / 1000.;
            let rate = if games > 0 && seconds > 0.5 {
                format!(" · {:.0} games/s", games as f32 / seconds)
            } else {
                String::new()
            };
            let progress_text = if games > 0 {
                format!("{games} {} · {:.1}s{rate}", t("games"), seconds.max(0.1))
            } else {
                t("Working…").to_string()
            };
            header = header.child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .text_color(theme::dimmed())
                            .child(progress_text),
                    )
                    .child(
                        button(if cancelling {
                            "Cancelling…"
                        } else {
                            "Cancel"
                        })
                        .debug_selector(|| "db-job-cancel".into())
                        .when(cancelling, |d| d.opacity(0.5))
                        .on_click(cx.listener(|view, _, window, cx| {
                            view.focus.focus(window, cx);
                            view.database_cancel_job(cx);
                        })),
                    ),
            );
            let _ = subject;
        }
        page = page.child(header);
        if let Some(job) = &self.databases.job {
            page = page.child(
                card()
                    .flex_none()
                    .gap(px(6.))
                    .p(px(10.))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.))
                            .child(icon("database", 16., theme::primary_light_text()))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                    .child(format!(
                                        "{} {}",
                                        t("Importing:"),
                                        job.progress_name
                                            .clone()
                                            .unwrap_or_else(|| job.label.clone())
                                    )),
                            ),
                    )
                    .child(progress_bar(None)),
            );
        }
        if !self.databases.error.is_empty() {
            page = page.child(alert_box(
                self.databases.error.clone(),
                theme::danger(),
                Some("alert-triangle"),
            ));
        } else if !self.databases.message.is_empty() {
            page = page.child(
                div()
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(theme::success())
                    .child(self.databases.message.clone()),
            );
        }

        // Left panel: search and database cards.
        let mut left = card().flex_1().min_w_0().min_h_0().overflow_hidden().child(
            div()
                .flex()
                .items_center()
                .gap(px(8.))
                .p(px(8.))
                .flex_none()
                .border_b_1()
                .border_color(theme::border())
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .child(self.databases.search.clone()),
                )
                .child(
                    icon_button("db-add-plus", "plus", "Add database", false, 32.)
                        .debug_selector(|| "db-add-plus".into())
                        .on_click(cx.listener(|view, _, window, cx| {
                            view.focus.focus(window, cx);
                            view.database_open_add_dialog(cx);
                        })),
                ),
        );
        if self.databases.list_loading && self.databases.entries.is_empty() {
            left = left.child(
                div()
                    .flex()
                    .flex_1()
                    .items_center()
                    .justify_center()
                    .gap(px(8.))
                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                    .text_color(theme::dimmed())
                    .child(t("Loading databases…")),
            );
        } else if filtered.is_empty() {
            let has_search = !query.is_empty();
            left = left.child(
                div()
                    .flex()
                    .flex_1()
                    .flex_col()
                    .items_center()
                    .justify_center()
                    .gap(px(8.))
                    .p(px(16.))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_center()
                            .size(px(64.))
                            .rounded_full()
                            .bg(theme::surface_hover())
                            .child(icon("database", 32., theme::dimmed())),
                    )
                    .child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_SM)))
                            .font_weight(theme::WEIGHT_MEDIUM)
                            .text_color(theme::dimmed())
                            .child(if has_search {
                                t("No results")
                            } else {
                                t("No databases installed")
                            }),
                    )
                    .when(!has_search, |d| {
                        d.child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                .text_color(theme::dimmed())
                                .child(t("Add a database to get started")),
                        )
                        .child(
                            div()
                                .w_full()
                                .max_w(px(560.))
                                .child(databases_import_help_note()),
                        )
                    }),
            );
        } else {
            let mut list = div()
                .id("databases-list")
                .flex()
                .flex_wrap()
                .content_start()
                .gap(px(8.))
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .p(px(8.));
            for (index, entry) in filtered.iter().enumerate() {
                let path = entry.path.clone();
                let ready = entry.ready().is_some();
                let is_selected = self.databases.selected.as_ref() == Some(&entry.path);
                let is_reference = self.databases.reference.as_ref() == Some(&entry.path);
                let title = entry.title();
                let description = entry.description();
                let info = entry.info.as_ref();
                let title_for_click = path.clone();
                let path_for_star = path.clone();
                let path_dbg = path.clone();
                let games_label = info
                    .filter(|info| !info.needs_conversion)
                    .map(|info| format_number(info.game_count))
                    .unwrap_or_else(|| "???".into());
                let players_label = info
                    .filter(|info| !info.needs_conversion)
                    .map(|info| format_number(info.player_count))
                    .unwrap_or_else(|| "???".into());
                let storage_label = info
                    .map(|info| format_bytes(info.storage_size))
                    .unwrap_or_else(|| "???".into());
                let mut card_div = div()
                    .id(("db-card", index))
                    .debug_selector(move || {
                        format!(
                            "db-card-{}",
                            path_dbg
                                .file_name()
                                .map(|name| name.to_string_lossy().into_owned())
                                .unwrap_or_default()
                        )
                    })
                    .role(Role::Button)
                    .aria_label(format!("{}: {games_label} {}", title, t("games")))
                    .aria_selected(is_selected)
                    .tab_index(0)
                    .focus(|s| s.border_1().border_color(theme::focus_ring()))
                    .flex()
                    .flex_col()
                    .gap(px(6.))
                    .p(px(10.))
                    .w(px(220.))
                    .flex_none()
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
                    .hover(|s| s.bg(theme::surface_hover()))
                    .on_click(
                        cx.listener(move |view, event: &gpui::ClickEvent, window, cx| {
                            view.focus.focus(window, cx);
                            if event.click_count() >= 2 && ready {
                                view.database_select_entry(title_for_click.clone(), cx);
                                view.database_open_view(title_for_click.clone(), cx);
                            } else {
                                view.database_select_entry(title_for_click.clone(), cx);
                            }
                        }),
                    );
                let mut top = div().flex().items_start().justify_between().gap(px(6.));
                let mut title_col = div()
                    .flex()
                    .items_start()
                    .gap(px(8.))
                    .flex_1()
                    .min_w_0()
                    .child(icon(
                        "database",
                        22.,
                        if is_selected {
                            theme::primary_light_text()
                        } else {
                            theme::text()
                        },
                    ))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.))
                            .flex_1()
                            .min_w_0()
                            .child(ellipsis_text(
                                title.clone(),
                                theme::FONT_SM,
                                theme::text_bright(),
                            ))
                            .child(
                                div()
                                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                    .text_color(if entry.is_error() {
                                        theme::danger()
                                    } else {
                                        theme::dimmed()
                                    })
                                    .child(description.clone()),
                            ),
                    );
                title_col = title_col.when(entry.is_error(), |d| {
                    d.child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .text_color(theme::dimmed())
                            .child(t("Check if the file exists and that it is not corrupted.")),
                    )
                });
                top = top.child(title_col);
                if ready {
                    top = top.child(
                        div()
                            .id(("db-ref", index))
                            .role(Role::Button)
                            .aria_label(t("Reference database"))
                            .aria_toggled(if is_reference {
                                gpui::Toggled::True
                            } else {
                                gpui::Toggled::False
                            })
                            .tab_index(0)
                            .flex()
                            .items_center()
                            .justify_center()
                            .size(px(24.))
                            .rounded(px(theme::RADIUS_SM))
                            .cursor_pointer()
                            .hover(|s| s.bg(theme::surface_hover()))
                            .child(icon(
                                "flag",
                                16.,
                                if is_reference {
                                    theme::warning()
                                } else {
                                    theme::dimmed()
                                },
                            ))
                            .on_click(cx.listener(move |view, _, window, cx| {
                                cx.stop_propagation();
                                view.focus.focus(window, cx);
                                let is_ref =
                                    view.databases.reference.as_ref() == Some(&path_for_star);
                                view.database_set_reference(
                                    if is_ref {
                                        None
                                    } else {
                                        Some(path_for_star.clone())
                                    },
                                    cx,
                                );
                            })),
                    );
                }
                card_div = card_div.child(top);
                if entry.is_legacy() || !entry.managed && !entry.is_error() {
                    let mut badges = div().flex().flex_wrap().content_start().gap(px(4.));
                    if entry.is_legacy() {
                        badges = badges.child(badge(
                            t("Conversion required").to_string(),
                            theme::warning(),
                        ));
                    }
                    if is_reference {
                        badges = badges.child(badge(t("Reference").to_string(), theme::warning()));
                    }
                    if !entry.managed && !entry.is_legacy() {
                        badges = badges.child(badge(t("Read-only").to_string(), theme::dimmed()));
                    }
                    card_div = card_div.child(badges);
                }
                card_div = card_div.child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(4.))
                        .child(stat_tile("Storage", storage_label))
                        .child(stat_tile("Games", games_label))
                        .child(stat_tile("Players", players_label)),
                );
                list = list.child(card_div);
            }
            left = left.child(list);
        }
        if !self.databases.error.is_empty() || !self.databases.message.is_empty() {
            // Messages are also shown above the panels; keep the list clean.
        }

        // Right panel: selected database settings and actions.
        let mut right = card().w(px(360.)).flex_none().min_h_0().overflow_hidden();
        if selected_entry.is_none() {
            right = right.child(
                div()
                    .flex()
                    .flex_1()
                    .flex_col()
                    .items_center()
                    .justify_center()
                    .gap(px(8.))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_center()
                            .size(px(80.))
                            .rounded_full()
                            .bg(theme::surface_hover())
                            .child(icon("database", 40., theme::dimmed())),
                    )
                    .child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_MD)))
                            .font_weight(theme::WEIGHT_MEDIUM)
                            .text_color(theme::dimmed())
                            .child(t("No database selected")),
                    ),
            );
        }
        if let Some(entry) = selected_entry {
            let path = entry.path.clone();
            let mut body = div()
                .id("db-selected-panel")
                .flex()
                .flex_col()
                .gap(px(10.))
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .p(px(14.));
            body = body.child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(8.))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.))
                            .flex_1()
                            .min_w_0()
                            .child(icon("database", 20., theme::text()))
                            .child(ellipsis_text(
                                entry.title(),
                                theme::FONT_MD,
                                theme::text_bright(),
                            )),
                    )
                    .children(if !entry.managed && entry.ready().is_some() {
                        Some(badge(t("Read-only").to_string(), theme::dimmed()))
                    } else {
                        None
                    }),
            );
            body = body.child(
                div()
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(theme::dimmed())
                    .child(entry.path.display().to_string()),
            );
            if entry.is_error() {
                body = body
                    .child(divider_label("General settings"))
                    .child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_MD)))
                            .font_weight(theme::WEIGHT_BOLD)
                            .child(t("There was an error loading this database")),
                    )
                    .child(alert_box(
                        format!("{}: {}", t("Reason"), entry.error),
                        theme::danger(),
                        Some("alert-triangle"),
                    ))
                    .child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .text_color(theme::dimmed())
                            .child(t("Check if the file exists and that it is not corrupted.")),
                    );
            } else if entry.is_legacy() {
                body = body
                    .child(
                        alert_box(
                            t(crate::brand::LEGACY_DATABASE_FORMAT_MESSAGE)
                                .to_string(),
                            theme::warning(),
                            Some("alert-triangle"),
                        ),
                    )
                    .child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_SM)))
                            .font_weight(theme::WEIGHT_MEDIUM)
                            .child(t("Conversion required")),
                    )
                    .child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .text_color(theme::dimmed())
                            .child(t(
                                "The source is copied first and never modified; the converted database is created in the GPUI profile.",
                            )),
                    )
                    .child(
                        button("Convert database")
                            .debug_selector(|| "db-convert-legacy".into())
                            .when(self.databases.job.is_some(), |d| d.opacity(0.5))
                            .on_click(cx.listener(move |view, _, window, cx| {
                                view.focus.focus(window, cx);
                                if view.databases.job.is_none() {
                                    view.database_convert_legacy(path.clone(), cx);
                                }
                            })),
                    );
            } else if entry.ready().is_some() {
                let info = entry.info.as_ref().unwrap();
                body = body.child(divider_label("General settings"));
                if entry.managed {
                    body = body
                        .child(labeled_field_flex(
                            "Name",
                            self.databases.edit_title.clone(),
                        ))
                        .child(labeled_field_flex(
                            "Description",
                            self.databases.edit_description.clone(),
                        ))
                        .child(
                            div().flex().child(
                                button("Save changes")
                                    .debug_selector(|| "db-save-info".into())
                                    .on_click(cx.listener(|view, _, window, cx| {
                                        view.focus.focus(window, cx);
                                        view.database_save_info(cx);
                                    })),
                            ),
                        );
                } else {
                    let title = entry.title();
                    let description = info.description.clone();
                    body = body
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .gap(px(2.))
                                .child(
                                    div()
                                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                        .text_color(theme::dimmed())
                                        .child(t("Name")),
                                )
                                .child(
                                    div()
                                        .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                        .text_color(theme::text_bright())
                                        .child(title),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .gap(px(2.))
                                .child(
                                    div()
                                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                        .text_color(theme::dimmed())
                                        .child(t("Description")),
                                )
                                .child(
                                    div()
                                        .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                        .text_color(theme::text())
                                        .child(if description.is_empty() {
                                            "—".to_string()
                                        } else {
                                            description
                                        }),
                                ),
                        )
                        .child(alert_box(
                            format!(
                                "{} {}",
                                t("Read-only:"),
                                t("opened outside the GPUI profile. Writing to shared libraries is disabled until the migration gate.")
                            ),
                            theme::warning(),
                            Some("info-circle"),
                        ));
                }
                let is_reference = self.databases.reference.as_ref() == Some(&entry.path);
                let toggle_path = entry.path.clone();
                body = body.child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(8.))
                        .child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                .text_color(theme::text())
                                .child(t("Reference database")),
                        )
                        .child(
                            crate::ui::switch(
                                "db-reference-toggle",
                                "Reference database",
                                is_reference,
                            )
                            .debug_selector(|| "db-reference".into())
                            .on_click(cx.listener(
                                move |view, _, window, cx| {
                                    view.focus.focus(window, cx);
                                    view.database_set_reference(
                                        if is_reference {
                                            None
                                        } else {
                                            Some(toggle_path.clone())
                                        },
                                        cx,
                                    );
                                },
                            )),
                        ),
                );
                body = body
                    .child(divider_label("Data"))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(4.))
                            .child(stat_tile("Games", format_number(info.game_count)))
                            .child(stat_tile("Players", format_number(info.player_count)))
                            .child(stat_tile("Events", format_number(info.event_count))),
                    )
                    .child(
                        light_button("db-explore", "Explore", "Explore database")
                            .debug_selector(|| "db-explore".into())
                            .on_click(cx.listener(move |view, _, window, cx| {
                                view.focus.focus(window, cx);
                                view.database_open_view(path.clone(), cx);
                            })),
                    );
                body = body.child(divider_label("Advanced tools"));
                if entry.managed {
                    let merge_path = entry.path.clone();
                    body = body
                        .child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                .font_weight(theme::WEIGHT_MEDIUM)
                                .child(t("Merge Players")),
                        )
                        .child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                .text_color(theme::dimmed())
                                .child(t(
                                    "Replace all occurrences of the first player with the second player in the database.",
                                )),
                        )
                        .child(
                            div()
                                .flex()
                                .items_end()
                                .gap(px(6.))
                                .child(labeled_field_flex(
                                    "Player 1",
                                    self.databases.merge_player1.clone(),
                                ))
                                .child(
                                    button("Merge")
                                        .debug_selector(|| "db-merge".into())
                                        .on_click(cx.listener(move |view, _, window, cx| {
                                            view.focus.focus(window, cx);
                                            view.database_merge_players(merge_path.clone(), cx);
                                        })),
                                )
                                .child(labeled_field_flex(
                                    "Player 2",
                                    self.databases.merge_player2.clone(),
                                )),
                        );
                    let dup_path = entry.path.clone();
                    let empty_path = entry.path.clone();
                    body = body
                        .child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                .font_weight(theme::WEIGHT_MEDIUM)
                                .child(t("Batch Delete")),
                        )
                        .child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                .text_color(theme::dimmed())
                                .child(t(
                                    "These actions will irreversibly remove games from the database. Use with caution.",
                                )),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_wrap()
                                .content_start()
                                .gap(px(6.))
                                .child(
                                    button("Remove Duplicates")
                                        .debug_selector(|| "db-remove-dups".into())
                                        .on_click(cx.listener(move |view, _, window, cx| {
                                            view.focus.focus(window, cx);
                                            view.database_remove_duplicates(dup_path.clone(), cx);
                                        })),
                                )
                                .child(
                                    button("Remove Empty Games")
                                        .debug_selector(|| "db-remove-empty".into())
                                        .on_click(cx.listener(move |view, _, window, cx| {
                                            view.focus.focus(window, cx);
                                            view.database_remove_empty(empty_path.clone(), cx);
                                        })),
                                ),
                        )
                        .child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                .font_weight(theme::WEIGHT_MEDIUM)
                                .child(t("Compact database")),
                        )
                        .child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                .text_color(theme::dimmed())
                                .child(t("Compact the database to save disk space.")),
                        );
                    let compact_path = entry.path.clone();
                    let open_games = self.documents.iter().any(|doc| {
                        doc.read(cx)
                            .database
                            .as_ref()
                            .is_some_and(|origin| origin.path == compact_path)
                    });
                    if open_games {
                        body = body.child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                .text_color(theme::dimmed())
                                .child(t(
                                    "Close games opened from this database before compacting it.",
                                )),
                        );
                    }
                    body = body.child(
                        div().flex().child(
                            button("Compact database")
                                .debug_selector(|| "db-compact".into())
                                .when(open_games, |d| d.opacity(0.5))
                                .on_click(cx.listener(move |view, _, window, cx| {
                                    view.focus.focus(window, cx);
                                    view.database_compact(compact_path.clone(), cx);
                                })),
                        ),
                    );
                } else {
                    body = body.child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .text_color(theme::dimmed())
                            .child(t(
                                "Advanced tools and editing are disabled for databases opened outside the GPUI profile.",
                            )),
                    );
                }
                body = body.child(divider_label("Actions"));
                let add_games_path = entry.path.clone();
                let export_path = entry.path.clone();
                let delete_path = entry.path.clone();
                body = body.child(
                    div()
                        .flex()
                        .flex_wrap()
                        .content_start()
                        .items_center()
                        .gap(px(6.))
                        .child(
                            button("Add Games")
                                .debug_selector(|| "db-add-games".into())
                                .when(!entry.managed || self.databases.job.is_some(), |d| {
                                    d.opacity(0.45)
                                })
                                .on_click(cx.listener(move |view, _, window, cx| {
                                    view.focus.focus(window, cx);
                                    view.database_add_games_picker(add_games_path.clone(), cx);
                                })),
                        )
                        .child(
                            button("Export to PGN")
                                .debug_selector(|| "db-export".into())
                                .on_click(cx.listener(move |view, _, window, cx| {
                                    view.focus.focus(window, cx);
                                    view.database_export_picker(export_path.clone(), cx);
                                })),
                        )
                        .child(
                            button("Delete")
                                .debug_selector(|| "db-delete".into())
                                .text_color(theme::danger())
                                .border_color(theme::danger().opacity(0.6))
                                .when(!entry.managed || self.databases.job.is_some(), |d| {
                                    d.opacity(0.45)
                                })
                                .on_click(cx.listener(move |view, _, window, cx| {
                                    view.focus.focus(window, cx);
                                    view.database_request_delete(delete_path.clone(), cx);
                                })),
                        ),
                );
            }
            right = right.child(body);
        }

        page = page.child(
            div()
                .flex()
                .flex_1()
                .min_h_0()
                .min_w_0()
                .gap(px(12.))
                .child(left)
                .child(right),
        );

        // Add database dialog.
        if self.databases.add_open {
            let job_snapshot = self.databases.job.as_ref().map(|job| {
                (
                    job.progress_games,
                    job.progress_elapsed,
                    job.progress_name
                        .clone()
                        .unwrap_or_else(|| job.label.clone()),
                    job.cancelling,
                )
            });
            let mut dialog_card = crate::ui::dialog_card(880.)
                .max_h(px(640.))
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
                                .child(t("Add Database")),
                        )
                        .child(
                            icon_button("db-add-close", "x", "Close", false, 28.)
                                .debug_selector(|| "db-add-close".into())
                                .on_click(cx.listener(|view, _, window, cx| {
                                    view.focus.focus(window, cx);
                                    view.database_close_add_dialog(cx);
                                })),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(2.))
                        .px(px(theme::SPACE_MD))
                        .pt(px(8.))
                        .flex_none()
                        .child(
                            div()
                                .id("db-add-tab-web")
                                .debug_selector(|| "db-add-tab-web".into())
                                .role(Role::Tab)
                                .aria_label(t("Web"))
                                .aria_selected(self.databases.add_tab == AddTab::Web)
                                .tab_index(0)
                                .px(px(12.))
                                .py(px(6.))
                                .rounded(px(theme::RADIUS_SM))
                                .border_b_2()
                                .border_color(if self.databases.add_tab == AddTab::Web {
                                    theme::primary()
                                } else {
                                    theme::border().opacity(0.0)
                                })
                                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                .text_color(if self.databases.add_tab == AddTab::Web {
                                    theme::text_bright()
                                } else {
                                    theme::dimmed()
                                })
                                .cursor_pointer()
                                .hover(|s| s.bg(theme::surface_hover()))
                                .child(t("Web"))
                                .on_click(cx.listener(|view, _, _, cx| {
                                    cx.stop_propagation();
                                    view.database_add_dialog_tab(AddTab::Web, cx);
                                })),
                        )
                        .child(
                            div()
                                .id("db-add-tab-import")
                                .debug_selector(|| "db-add-tab-import".into())
                                .role(Role::Tab)
                                .aria_label(t("Import PGN"))
                                .aria_selected(self.databases.add_tab == AddTab::Import)
                                .tab_index(0)
                                .px(px(12.))
                                .py(px(6.))
                                .rounded(px(theme::RADIUS_SM))
                                .border_b_2()
                                .border_color(if self.databases.add_tab == AddTab::Import {
                                    theme::primary()
                                } else {
                                    theme::border().opacity(0.0)
                                })
                                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                .text_color(if self.databases.add_tab == AddTab::Import {
                                    theme::text_bright()
                                } else {
                                    theme::dimmed()
                                })
                                .cursor_pointer()
                                .hover(|s| s.bg(theme::surface_hover()))
                                .child(t("Import PGN"))
                                .on_click(cx.listener(|view, _, _, cx| {
                                    cx.stop_propagation();
                                    view.database_add_dialog_tab(AddTab::Import, cx);
                                })),
                        )
                        .child(
                            div()
                                .id("db-add-tab-open")
                                .debug_selector(|| "db-add-tab-open".into())
                                .role(Role::Tab)
                                .aria_label(t("Open database"))
                                .aria_selected(self.databases.add_tab == AddTab::Open)
                                .tab_index(0)
                                .px(px(12.))
                                .py(px(6.))
                                .rounded(px(theme::RADIUS_SM))
                                .border_b_2()
                                .border_color(if self.databases.add_tab == AddTab::Open {
                                    theme::primary()
                                } else {
                                    theme::border().opacity(0.0)
                                })
                                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                .text_color(if self.databases.add_tab == AddTab::Open {
                                    theme::text_bright()
                                } else {
                                    theme::dimmed()
                                })
                                .cursor_pointer()
                                .hover(|s| s.bg(theme::surface_hover()))
                                .child(t("Open database"))
                                .on_click(cx.listener(|view, _, _, cx| {
                                    cx.stop_propagation();
                                    view.database_add_dialog_tab(AddTab::Open, cx);
                                })),
                        ),
                );
            let mut dialog = div()
                .id("db-add-dialog")
                .debug_selector(|| "db-add-dialog".into())
                .absolute()
                .inset_0()
                .flex()
                .items_center()
                .justify_center()
                .bg(theme::dim_black());
            let mut content = div()
                .id("db-add-dialog-content")
                .flex()
                .flex_col()
                .flex_1()
                .min_h_0()
                .min_w_0()
                .gap(px(10.))
                .p(px(theme::SPACE_MD))
                .overflow_y_scroll()
                .content_start();
            if let Some((games, elapsed, subject, cancelling)) = job_snapshot {
                content = content
                    .child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_SM)))
                            .child(format!("{} {subject}", t("Importing:"))),
                    )
                    .child(progress_bar(None))
                    .child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .text_color(theme::dimmed())
                            .child(format!(
                                "{games} {} · {:.1}s",
                                t("games"),
                                elapsed as f32 / 1000.
                            )),
                    )
                    .child(
                        div().flex().justify_end().child(
                            button(if cancelling {
                                "Cancelling…"
                            } else {
                                "Cancel"
                            })
                            .debug_selector(|| "db-dialog-cancel-job".into())
                            .on_click(cx.listener(
                                |view, _, window, cx| {
                                    view.focus.focus(window, cx);
                                    view.database_cancel_job(cx);
                                },
                            )),
                        ),
                    );
            } else {
                match self.databases.add_tab {
                    AddTab::Web => {
                        if self.databases.catalog_loading
                            && self.databases.catalog_entries.is_empty()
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
                        if !self.databases.catalog_error.is_empty() {
                            content = content.child(catalog::catalog_error_alert(
                                cx,
                                "db-add",
                                self.databases.catalog_error.clone(),
                                |view, _, cx| view.database_catalog_retry(cx),
                            ));
                        }
                        let mut grid = div()
                            .grid()
                            .grid_cols(2)
                            .gap(px(10.))
                            .min_w_0()
                            .content_start();
                        for (index, entry) in self.databases.catalog_entries.iter().enumerate() {
                            let installed = self.database_catalog_installed(entry);
                            let job = self.databases.downloads.get(&index);
                            let error = self.databases.download_errors.get(&index).cloned();
                            let stat = |label: &'static str, value: String| {
                                div()
                                    .flex()
                                    .flex_col()
                                    .items_center()
                                    .gap(px(1.))
                                    .flex_1()
                                    .min_w_0()
                                    .child(
                                        div()
                                            .text_size(px(theme::scaled_font(10.)))
                                            .font_weight(theme::WEIGHT_BOLD)
                                            .text_color(theme::dimmed())
                                            .child(t(label).to_uppercase()),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                            .text_color(theme::text_bright())
                                            .child(value),
                                    )
                            };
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
                                        .child(t("Database").to_uppercase()),
                                )
                                .child(
                                    div()
                                        .min_w_0()
                                        .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                        .font_weight(theme::WEIGHT_BOLD)
                                        .text_color(theme::text_bright())
                                        .child(entry.title.clone()),
                                );
                            if !entry.description.is_empty() {
                                card = card.child(
                                    div()
                                        .min_w_0()
                                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                        .text_color(theme::dimmed())
                                        .child(entry.description.clone()),
                                );
                            }
                            card = card
                                .child(div().h(px(1.)).w_full().bg(theme::border()))
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap(px(6.))
                                        .min_w_0()
                                        .child(stat(
                                            "Size",
                                            catalog::format_bytes(entry.storage_size),
                                        ))
                                        .child(stat(
                                            "Games",
                                            catalog::format_count(entry.game_count),
                                        ))
                                        .child(stat(
                                            "Players",
                                            catalog::format_count(entry.player_count),
                                        )),
                                )
                                .child(catalog::install_control(
                                    cx,
                                    format!("db-install-{index}"),
                                    format!("db-install-{index}"),
                                    installed,
                                    job,
                                    entry.download_link.is_none(),
                                    move |view, _, cx| view.database_install_catalog(index, cx),
                                    move |view, _, cx| {
                                        view.database_cancel_catalog_install(index, cx)
                                    },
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
                    AddTab::Import => {
                        let files_label = if self.databases.add_files.is_empty() {
                            t("Click to select the PGN file").to_string()
                        } else {
                            let names: Vec<String> = self
                                .databases
                                .add_files
                                .iter()
                                .map(|path| {
                                    path.file_name()
                                        .map(|name| name.to_string_lossy().into_owned())
                                        .unwrap_or_else(|| path.display().to_string())
                                })
                                .collect();
                            if names.len() > 1 {
                                format!("{} (+{})", names[0], names.len() - 1)
                            } else {
                                names[0].clone()
                            }
                        };
                        content = content
                            .child(labeled_field_flex("Name", self.databases.add_title.clone()))
                            .child(labeled_field_flex(
                                "Description",
                                self.databases.add_description.clone(),
                            ))
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(px(4.))
                                    .child(
                                        div()
                                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                            .text_color(theme::dimmed())
                                            .child(t("PGN file")),
                                    )
                                    .child(
                                        div()
                                            .id("db-add-files")
                                            .debug_selector(|| "db-add-files".into())
                                            .role(Role::Button)
                                            .aria_label(files_label.clone())
                                            .tab_index(0)
                                            .flex()
                                            .items_center()
                                            .gap(px(8.))
                                            .px(px(10.))
                                            .h(px(theme::CONTROL_HEIGHT))
                                            .rounded(px(theme::RADIUS_SM))
                                            .border_1()
                                            .border_color(theme::border())
                                            .bg(theme::background())
                                            .cursor_pointer()
                                            .hover(|s| s.bg(theme::surface_hover()))
                                            .child(icon("folder-open", 16., theme::dimmed()))
                                            .child(ellipsis_text(
                                                files_label,
                                                theme::FONT_SM,
                                                if self.databases.add_files.is_empty() {
                                                    theme::placeholder()
                                                } else {
                                                    theme::text()
                                                },
                                            ))
                                            .on_click(cx.listener(|view, _, window, cx| {
                                                view.focus.focus(window, cx);
                                                view.database_pick_pgn_files(cx);
                                            })),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                            .text_color(theme::dimmed())
                                            .child(t("Click to select the PGN file")),
                                    ),
                            )
                            .child(
                                div()
                                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                    .text_color(theme::dimmed())
                                    .child(t(
                                        "New databases are created in the GPUI profile's databases directory.",
                                    )),
                            );
                        if !self.databases.add_error.is_empty() {
                            content = content.child(alert_box(
                                self.databases.add_error.clone(),
                                theme::danger(),
                                Some("alert-triangle"),
                            ));
                        }
                        content = content.child(
                            crate::ui::dialog_buttons()
                                .child(
                                    button("Cancel")
                                        .debug_selector(|| "db-add-cancel".into())
                                        .on_click(cx.listener(|view, _, window, cx| {
                                            view.focus.focus(window, cx);
                                            view.database_close_add_dialog(cx);
                                        })),
                                )
                                .child(
                                    button("Convert")
                                        .debug_selector(|| "db-convert".into())
                                        .on_click(cx.listener(|view, _, window, cx| {
                                            view.focus.focus(window, cx);
                                            view.database_start_import(cx);
                                        })),
                                ),
                        );
                    }
                    AddTab::Open => {
                        content = content
                            .child(
                                div()
                                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                    .text_color(theme::text())
                                    .child(t(
                                        "Open an existing DuckDB or legacy .db3 database read-only. The file is not modified.",
                                    )),
                            )
                            .child(
                                div()
                                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                    .text_color(theme::dimmed())
                                    .child(t(
                                        "Opened files are remembered in the GPUI profile and can be converted from copies if they use the legacy format.",
                                    )),
                            )
                            .child(databases_import_help_note());
                        if !self.databases.add_error.is_empty() {
                            content = content.child(alert_box(
                                self.databases.add_error.clone(),
                                theme::danger(),
                                Some("alert-triangle"),
                            ));
                        }
                        content = content.child(
                            crate::ui::dialog_buttons()
                                .justify_start()
                                .child(
                                    button("Choose database file…")
                                        .debug_selector(|| "db-open-file".into())
                                        .on_click(cx.listener(|view, _, window, cx| {
                                            view.focus.focus(window, cx);
                                            view.database_pick_existing(cx);
                                        })),
                                )
                                .child(
                                    button("Cancel")
                                        .debug_selector(|| "db-open-cancel".into())
                                        .on_click(cx.listener(|view, _, window, cx| {
                                            view.focus.focus(window, cx);
                                            view.database_close_add_dialog(cx);
                                        })),
                                ),
                        );
                    }
                }
            }
            dialog_card = dialog_card.child(content);
            dialog = dialog.child(dialog_card);
            page = page.child(dialog);
        }

        if let Some(path) = self.databases.delete_confirm.clone() {
            let name = path
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_else(|| path.display().to_string());
            let dialog = div()
                .id("db-delete-dialog")
                .debug_selector(|| "db-delete-dialog".into())
                .absolute()
                .inset_0()
                .flex()
                .items_center()
                .justify_center()
                .bg(theme::dim_black())
                .child(
                    crate::ui::dialog_card(400.)
                        .gap(px(theme::SPACE_SM))
                        .p(px(theme::SPACE_LG))
                        .child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_LG)))
                                .font_weight(theme::WEIGHT_BOLD)
                                .text_color(theme::text_bright())
                                .child(t("Delete Database")),
                        )
                        .child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                .text_color(theme::text())
                                .child(t("Are you sure you want to delete this database?")),
                        )
                        .child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                .text_color(theme::dimmed())
                                .child(name),
                        )
                        .child(
                            crate::ui::dialog_buttons()
                                .child(
                                    button("Cancel")
                                        .debug_selector(|| "db-cancel-delete".into())
                                        .on_click(cx.listener(|view, _, window, cx| {
                                            view.focus.focus(window, cx);
                                            view.database_cancel_delete(cx);
                                        })),
                                )
                                .child(
                                    button("Delete")
                                        .text_color(theme::danger())
                                        .border_color(theme::danger().opacity(0.6))
                                        .debug_selector(|| "db-confirm-delete".into())
                                        .on_click(cx.listener(|view, _, window, cx| {
                                            view.focus.focus(window, cx);
                                            view.database_confirm_delete(cx);
                                        })),
                                ),
                        ),
                );
            page = page.child(dialog);
        }
        page
    }
}

fn chip_button(id: &'static str, label: String, active: bool) -> Stateful<Div> {
    div()
        .id(id)
        .role(Role::Button)
        .aria_label(label.clone())
        .aria_selected(active)
        .tab_index(0)
        .flex()
        .items_center()
        .justify_center()
        .gap(px(4.))
        .h(px(30.))
        .px(px(9.))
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
        .cursor_pointer()
        .focus(|s| s.border_color(theme::focus_ring()))
        .hover(|s| s.bg(theme::surface_hover()))
        .text_size(px(theme::scaled_font(theme::FONT_XS)))
        .text_color(if active {
            theme::primary_light_text()
        } else {
            theme::text()
        })
        .child(label)
}

fn scaled_layout(value: f32) -> f32 {
    value * theme::font_size_pct() as f32 / 100.0
}

fn mini_button(label: String, debug: String, active: bool, danger: bool) -> Stateful<Div> {
    let id = debug.clone();
    let selector = debug;
    div()
        .id(id)
        .debug_selector(move || selector.clone())
        .role(Role::Button)
        .aria_label(label.clone())
        .aria_selected(active)
        .tab_index(0)
        .flex()
        .items_center()
        .justify_center()
        .gap(px(4.))
        .h(px(26.))
        .px(px(7.))
        .rounded(px(theme::RADIUS_SM))
        .border_1()
        .border_color(if active {
            theme::primary()
        } else if danger {
            theme::danger().opacity(0.6)
        } else {
            theme::border()
        })
        .bg(if active {
            theme::primary_light()
        } else {
            theme::surface()
        })
        .cursor_pointer()
        .focus(|s| s.border_color(theme::focus_ring()))
        .hover(|s| s.bg(theme::surface_hover()))
        .text_size(px(theme::scaled_font(theme::FONT_XS)))
        .text_color(if active {
            theme::primary_light_text()
        } else if danger {
            theme::danger()
        } else {
            theme::text_bright()
        })
        .child(label)
}

fn icon_mini_button(
    icon_name: &'static str,
    label: String,
    debug: String,
    active: bool,
    danger: bool,
    icon_only: bool,
) -> Stateful<Div> {
    let id = debug.clone();
    let selector = debug;
    let color = if active {
        theme::primary_light_text()
    } else if danger {
        theme::danger()
    } else {
        theme::text_bright()
    };
    let mut button = div()
        .id(id)
        .debug_selector(move || selector.clone())
        .role(Role::Button)
        .aria_label(label.clone())
        .aria_selected(active)
        .tab_index(0)
        .flex()
        .items_center()
        .justify_center()
        .gap(px(4.))
        .h(px(26.))
        .px(px(if icon_only { 0. } else { 7. }))
        .when(icon_only, |b| b.w(px(24.)))
        .rounded(px(theme::RADIUS_SM))
        .border_1()
        .border_color(if active {
            theme::primary()
        } else if danger {
            theme::danger().opacity(0.6)
        } else {
            theme::border()
        })
        .bg(if active {
            theme::primary_light()
        } else {
            theme::surface()
        })
        .cursor_pointer()
        .focus(|s| s.border_color(theme::focus_ring()))
        .hover(|s| s.bg(theme::surface_hover()))
        .text_size(px(theme::scaled_font(theme::FONT_XS)))
        .text_color(color)
        .symbol_fallback()
        .child(icon(icon_name, 14., color));
    if !icon_only {
        button = button.child(label);
    }
    button
}

#[allow(clippy::too_many_arguments)]
fn fen_editor_widget(
    piece_set: theme::PieceSet,
    light: u32,
    dark: u32,
    board_image: Option<&'static str>,
    fen: &str,
    selected: Option<char>,
    prefix: &'static str,
    square_action: impl Fn(&mut Workspace, usize, &mut Context<Workspace>) + Clone + 'static,
    select_action: impl Fn(&mut Workspace, Option<char>, &mut Context<Workspace>) + Clone + 'static,
    start_action: impl Fn(&mut Workspace, &mut Context<Workspace>) + Clone + 'static,
    empty_action: impl Fn(&mut Workspace, &mut Context<Workspace>) + Clone + 'static,
    cx: &mut Context<Workspace>,
) -> Div {
    let board = fen_editor::board_from_fen(fen);
    let mut board_view = div()
        .relative()
        .flex()
        .flex_col()
        .rounded(px(theme::RADIUS_SM))
        .border_1()
        .border_color(theme::border())
        .overflow_hidden()
        .flex_none();
    if let Some(path) = board_image {
        board_view = board_view.child(img(path).absolute().inset_0().size_full());
    }
    for rank in 0..8usize {
        let mut row = div().flex();
        for file in 0..8usize {
            let square = rank * 8 + file;
            let piece = board[square];
            let is_light = (rank + file) % 2 == 0;
            let base = if is_light { light } else { dark };
            let debug = format!("{prefix}-square-{square}");
            let action = square_action.clone();
            let mut cell = div()
                .id(format!("{prefix}-square-{square}"))
                .debug_selector(move || debug.clone())
                .role(Role::Button)
                .aria_label(crate::board::square(square))
                .tab_index(0)
                .relative()
                .flex()
                .items_center()
                .justify_center()
                .size(px(30.))
                .cursor_pointer()
                .when(board_image.is_none(), |c| c.bg(gpui::rgb(base)))
                .hover(|s| {
                    let s = s.border_1().border_color(theme::primary_5());
                    if board_image.is_some() {
                        s.bg(gpui::rgb(theme::BLUE_5).opacity(0.25))
                    } else {
                        s
                    }
                })
                .on_click(cx.listener(move |view, _, _, cx| action(view, square, cx)));
            if let Some(piece) = piece {
                cell = cell.child(
                    img(piece_path(
                        piece_set,
                        if piece.is_ascii_uppercase() {
                            piece.to_ascii_uppercase()
                        } else {
                            piece.to_ascii_lowercase()
                        },
                    ))
                    .size(px(26.)),
                );
            }
            row = row.child(cell);
        }
        board_view = board_view.child(row);
    }

    let mut palette = div().flex().flex_col().gap(px(4.));
    for white in [false, true] {
        let mut row = div().flex().items_center().gap(px(3.));
        for piece in PIECES {
            let ch = if white {
                piece.role.to_ascii_uppercase()
            } else {
                piece.role.to_ascii_lowercase()
            };
            let active = selected == Some(ch);
            let debug = format!("{prefix}-piece-{ch}");
            let select = select_action.clone();
            row = row.child(
                div()
                    .id(format!("{prefix}-piece-{ch}"))
                    .debug_selector(move || debug.clone())
                    .role(Role::Button)
                    .aria_label(piece.label)
                    .aria_selected(active)
                    .tab_index(0)
                    .flex()
                    .items_center()
                    .justify_center()
                    .size(px(30.))
                    .rounded(px(theme::RADIUS_SM))
                    .border(px(if active { 2. } else { 1. }))
                    .border_color(if active {
                        theme::primary()
                    } else {
                        theme::border_subtle()
                    })
                    .bg(if active {
                        theme::primary_light()
                    } else {
                        theme::surface()
                    })
                    .cursor_pointer()
                    .hover(|s| s.bg(theme::surface_hover()))
                    .child(img(piece_path(piece_set, ch)).size(px(24.)))
                    .on_click(cx.listener(move |view, _, _, cx| select(view, Some(ch), cx))),
            );
        }
        palette = palette.child(row);
    }
    let erase_active = selected.is_none();
    let select_erase = select_action.clone();
    let controls = div()
        .flex()
        .items_center()
        .gap(px(4.))
        .child(
            div()
                .id(format!("{prefix}-erase"))
                .debug_selector({
                    let debug = format!("{prefix}-erase");
                    move || debug.clone()
                })
                .role(Role::Button)
                .aria_label(t("Erase"))
                .aria_selected(erase_active)
                .tab_index(0)
                .flex()
                .items_center()
                .justify_center()
                .h(px(26.))
                .px(px(7.))
                .rounded(px(theme::RADIUS_SM))
                .border(px(if erase_active { 2. } else { 1. }))
                .border_color(if erase_active {
                    theme::primary()
                } else {
                    theme::border_subtle()
                })
                .bg(if erase_active {
                    theme::primary_light()
                } else {
                    theme::surface()
                })
                .cursor_pointer()
                .hover(|s| s.bg(theme::surface_hover()))
                .child(icon("eraser", 14., theme::text()))
                .child(
                    div()
                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                        .text_color(theme::text_bright())
                        .child(t("Erase")),
                )
                .on_click(cx.listener(move |view, _, _, cx| select_erase(view, None, cx))),
        )
        .child(
            mini_button(
                t("Start").to_string(),
                format!("{prefix}-start"),
                false,
                false,
            )
            .on_click(cx.listener(move |view, _, _, cx| start_action(view, cx))),
        )
        .child(
            mini_button(
                t("Empty").to_string(),
                format!("{prefix}-empty"),
                false,
                false,
            )
            .on_click(cx.listener(move |view, _, _, cx| empty_action(view, cx))),
        );

    let invalid = {
        let candidate = fen.split_whitespace().next().unwrap_or("");
        !candidate.is_empty() && !fen_editor::placement_is_valid(candidate)
    };
    let mut column = div()
        .flex()
        .flex_col()
        .gap(px(6.))
        .child(palette)
        .child(controls);
    if invalid {
        column = column.child(
            div()
                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                .text_color(theme::danger())
                .child(t(
                    "Invalid board pattern. Editing starts from an empty board.",
                )),
        );
    }
    div()
        .flex()
        .items_start()
        .gap(px(10.))
        .child(board_view)
        .child(column)
}

impl Workspace {
    pub(crate) fn database_view_page(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        let mut page = div()
            .id("database-view-page")
            .debug_selector(|| "database-view-page".into())
            .relative()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .h_full()
            .px(px(12.))
            .pt(px(8.))
            .gap(px(8.));
        let Some(view) = self.databases.view.as_ref() else {
            return page.child(
                div()
                    .flex()
                    .flex_1()
                    .items_center()
                    .justify_center()
                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                    .text_color(theme::dimmed())
                    .child(t("No database selected")),
            );
        };
        let entry_info = self
            .databases
            .entries
            .iter()
            .find(|entry| entry.path == view.path)
            .and_then(|entry| entry.info.clone());
        let mut header = div()
            .flex()
            .items_center()
            .justify_between()
            .gap(px(10.))
            .flex_none()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .flex_1()
                    .min_w_0()
                    .child(
                        icon_button("db-back", "arrow-back-up", "Back to databases", false, 32.)
                            .debug_selector(|| "db-back".into())
                            .on_click(cx.listener(|view, _, window, cx| {
                                view.focus.focus(window, cx);
                                view.database_back_to_list(cx);
                            })),
                    )
                    .child(icon("database", 20., theme::text()))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .text_size(px(theme::scaled_font(theme::FONT_XL)))
                            .font_weight(theme::WEIGHT_BOLD)
                            .text_color(theme::text())
                            .child(view.title.clone()),
                    )
                    .when(!view.managed, |d| {
                        d.child(badge(t("Read-only").to_string(), theme::dimmed()))
                    }),
            );
        if let Some(info) = &entry_info {
            header = header.child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .flex_none()
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(theme::dimmed())
                    .child(format!(
                        "{} {} · {} {} · {} {}",
                        format_number(info.game_count),
                        t("games"),
                        format_number(info.player_count),
                        t("players"),
                        format_number(info.event_count),
                        t("events")
                    )),
            );
        }
        page = page.child(header);
        if !self.databases.error.is_empty() {
            page = page.child(alert_box(
                self.databases.error.clone(),
                theme::danger(),
                Some("alert-triangle"),
            ));
        } else if !self.databases.message.is_empty() {
            page = page.child(
                div()
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(theme::success())
                    .child(self.databases.message.clone()),
            );
        }
        let mut tabs = div()
            .flex()
            .items_center()
            .gap(px(2.))
            .flex_none()
            .border_b_1()
            .border_color(theme::border());
        for (tab, label, icon_name, debug) in [
            (DbTab::Games, "Games", "chess", "db-tab-games"),
            (DbTab::Players, "Players", "user", "db-tab-players"),
            (DbTab::Tournaments, "Events", "flag", "db-tab-tournaments"),
        ] {
            let active = view.tab == tab;
            tabs = tabs.child(
                div()
                    .id(debug)
                    .debug_selector(move || debug.into())
                    .role(Role::Tab)
                    .aria_label(t(label))
                    .aria_selected(active)
                    .tab_index(0)
                    .focus(|s| s.border_1().border_color(theme::focus_ring()))
                    .flex()
                    .items_center()
                    .gap(px(6.))
                    .h(px(38.))
                    .px(px(theme::SPACE_MD))
                    .cursor_pointer()
                    .text_color(if active {
                        theme::text_bright()
                    } else {
                        theme::text()
                    })
                    .border_b_2()
                    .border_color(if active {
                        theme::primary()
                    } else {
                        theme::border().opacity(0.0)
                    })
                    .hover(|s| s.bg(theme::surface_hover()))
                    .child(icon(
                        icon_name,
                        16.,
                        if active {
                            theme::text_bright()
                        } else {
                            theme::dimmed()
                        },
                    ))
                    .child(t(label))
                    .on_click(cx.listener(move |view, _, window, cx| {
                        view.focus.focus(window, cx);
                        view.database_select_view_tab(tab, cx);
                    })),
            );
        }
        page = page.child(tabs);

        let left = match view.tab {
            DbTab::Games => self.database_games_pane(view, cx),
            DbTab::Players => self.database_players_pane(view, cx),
            DbTab::Tournaments => self.database_tournaments_pane(view, cx),
        };
        let preview = match view.tab {
            DbTab::Games => self.database_game_preview(view, cx),
            DbTab::Players => self.database_player_preview(view, cx),
            DbTab::Tournaments => self.database_tournament_preview(view, cx),
        };
        page = page.child(
            div()
                .flex()
                .flex_1()
                .min_h_0()
                .min_w_0()
                .gap(px(12.))
                .child(left)
                .child(
                    div()
                        .w(px(
                            360.0 * (theme::font_size_pct() as f32 / 100.0).clamp(1.0, 1.2)
                        ))
                        .flex_none()
                        .min_h_0()
                        .flex()
                        .flex_col()
                        .child(preview),
                ),
        );

        if let Some(dialog) = &self.databases.collection_dialog {
            let is_delete = matches!(dialog.kind, CollectionDialogKind::Delete);
            let title = if is_delete {
                t("Delete games")
            } else {
                t("Copy games")
            };
            let mut body = div()
                .flex()
                .flex_col()
                .gap(px(10.))
                .p(px(theme::SPACE_MD))
                .child(
                    div()
                        .text_size(px(theme::scaled_font(theme::FONT_LG)))
                        .font_weight(theme::WEIGHT_BOLD)
                        .text_color(theme::text_bright())
                        .child(title),
                );
            if is_delete {
                body = body
                    .child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_SM)))
                            .text_color(theme::text())
                            .child(format!(
                                "{} {} {} “{}”? {}",
                                t("Delete exactly"),
                                dialog.ids.len(),
                                t("games from"),
                                dialog.title,
                                t("This cannot be undone.")
                            )),
                    )
                    .child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .text_color(theme::dimmed())
                            .child(dialog.file.display().to_string()),
                    );
            } else {
                body = body
                    .child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_SM)))
                            .text_color(theme::text())
                            .child(format!(
                                "{} {} {}",
                                t("Choose where to copy"),
                                dialog.ids.len(),
                                t("selected games.")
                            )),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.))
                            .child(
                                chip_button(
                                    "db-copy-mode-existing",
                                    t("Existing database").to_string(),
                                    !dialog.create_new,
                                )
                                .on_click(cx.listener(
                                    |view, _, _, cx| {
                                        view.database_copy_dialog_mode(false, cx);
                                    },
                                )),
                            )
                            .child(
                                chip_button(
                                    "db-copy-mode-new",
                                    t("New database").to_string(),
                                    dialog.create_new,
                                )
                                .on_click(cx.listener(
                                    |view, _, _, cx| {
                                        view.database_copy_dialog_mode(true, cx);
                                    },
                                )),
                            ),
                    );
                if dialog.create_new {
                    body = body
                        .child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                .text_color(theme::dimmed())
                                .child(t(
                                    "Choose a name and location for the new database in the GPUI profile.",
                                )),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(8.))
                                .child(
                                    button("Choose database path…")
                                        .debug_selector(|| "db-copy-new-path".into())
                                        .on_click(cx.listener(|view, _, window, cx| {
                                            view.focus.focus(window, cx);
                                            view.database_copy_dialog_pick_new(cx);
                                        })),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .truncate()
                                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                        .text_color(theme::dimmed())
                                        .child(
                                            dialog
                                                .destination
                                                .as_ref()
                                                .map(|path| path.display().to_string())
                                                .unwrap_or_default(),
                                        ),
                                ),
                        );
                } else {
                    let destinations: Vec<DatabaseEntry> = self
                        .databases
                        .entries
                        .iter()
                        .filter(|entry| {
                            entry.managed && entry.ready().is_some() && entry.path != dialog.file
                        })
                        .cloned()
                        .collect();
                    if destinations.is_empty() {
                        body = body.child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                .text_color(theme::dimmed())
                                .child(t(
                                    "No other databases available. Choose New database to create one.",
                                )),
                        );
                    } else {
                        let mut list = div()
                            .id("db-copy-destinations")
                            .flex()
                            .flex_col()
                            .gap(px(4.))
                            .max_h(px(160.))
                            .overflow_y_scroll();
                        for entry in destinations {
                            let active = !dialog.create_new
                                && dialog.destination.as_ref() == Some(&entry.path);
                            let path = entry.path.clone();
                            let debug_path = path.clone();
                            list = list.child(
                                chip_button("db-copy-destination", entry.title(), active)
                                    .debug_selector(move || {
                                        format!("db-copy-dest-{}", debug_path.display())
                                    })
                                    .on_click(cx.listener(move |view, _, _, cx| {
                                        view.database_copy_dialog_destination(path.clone(), cx);
                                    })),
                            );
                        }
                        body = body.child(list);
                    }
                }
            }
            if !dialog.error.is_empty() {
                body = body.child(alert_box(
                    dialog.error.clone(),
                    theme::danger(),
                    Some("alert-triangle"),
                ));
            }
            body = body.child(
                crate::ui::dialog_buttons()
                    .child(
                        button("Cancel")
                            .debug_selector(|| "db-collection-cancel".into())
                            .on_click(cx.listener(|view, _, window, cx| {
                                view.focus.focus(window, cx);
                                view.database_collection_dialog_cancel(cx);
                            })),
                    )
                    .child(if is_delete {
                        button("Delete")
                            .text_color(theme::danger())
                            .border_color(theme::danger().opacity(0.6))
                            .debug_selector(|| "db-collection-confirm".into())
                            .on_click(cx.listener(|view, _, window, cx| {
                                view.focus.focus(window, cx);
                                view.database_confirm_collection_dialog(cx);
                            }))
                    } else {
                        button("Copy games")
                            .debug_selector(|| "db-collection-confirm".into())
                            .on_click(cx.listener(|view, _, window, cx| {
                                view.focus.focus(window, cx);
                                view.database_confirm_collection_dialog(cx);
                            }))
                    }),
            );
            page = page.child(
                div()
                    .id("db-collection-dialog")
                    .debug_selector(|| "db-collection-dialog".into())
                    .absolute()
                    .inset_0()
                    .flex()
                    .items_center()
                    .justify_center()
                    .bg(theme::dim_black())
                    .child(crate::ui::dialog_card(460.).child(body)),
            );
        }
        if let Some((path, _id, title)) = &self.databases.delete_game_confirm {
            let dialog = div()
                .id("db-delete-game-dialog")
                .debug_selector(|| "db-delete-game-dialog".into())
                .absolute()
                .inset_0()
                .flex()
                .items_center()
                .justify_center()
                .bg(theme::dim_black())
                .child(
                    crate::ui::dialog_card(420.)
                        .gap(px(theme::SPACE_SM))
                        .p(px(theme::SPACE_LG))
                        .child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_LG)))
                                .font_weight(theme::WEIGHT_BOLD)
                                .text_color(theme::text_bright())
                                .child(t("Delete game")),
                        )
                        .child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                .text_color(theme::text())
                                .child(format!(
                                    "{} “{}”? {}",
                                    t("Delete exactly 1 game from"),
                                    title,
                                    t("This cannot be undone.")
                                )),
                        )
                        .child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                .text_color(theme::dimmed())
                                .child(path.display().to_string()),
                        )
                        .child(
                            crate::ui::dialog_buttons()
                                .child(
                                    button("Cancel")
                                        .debug_selector(|| "db-cancel-delete-game".into())
                                        .on_click(cx.listener(|view, _, window, cx| {
                                            view.focus.focus(window, cx);
                                            view.database_cancel_delete_game(cx);
                                        })),
                                )
                                .child(
                                    button("Delete")
                                        .text_color(theme::danger())
                                        .border_color(theme::danger().opacity(0.6))
                                        .debug_selector(|| "db-confirm-delete-game".into())
                                        .on_click(cx.listener(|view, _, window, cx| {
                                            view.focus.focus(window, cx);
                                            view.database_confirm_delete_game(cx);
                                        })),
                                ),
                        ),
                );
            page = page.child(dialog);
        }
        if let Some(overlay) =
            self.player_card_overlay(crate::player_card::PlayerCardSource::Database, cx)
        {
            page = page.child(overlay);
        }
        if let Some(overlay) = self.scoutfish_modal_overlay(cx) {
            page = page.child(overlay);
        }
        page
    }

    fn position_editor_panel(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        let fen = self.databases.game_filter_fields.position.read(cx).text();
        let selected = self.databases.position_editor.selected_piece;
        let (light, dark) = self.theme.colors();
        let board_image = crate::board_images::background_path(&self.preferences.board_image);
        let widget = fen_editor_widget(
            self.piece_set(),
            light,
            dark,
            board_image,
            &fen,
            selected,
            "db-position",
            |view, square, cx| view.database_position_square(square, cx),
            |view, piece, cx| view.database_position_select_piece(piece, cx),
            |view, cx| view.database_position_set_fen(fen_editor::set_start(), cx),
            |view, cx| view.database_position_set_fen(fen_editor::clear_board(), cx),
            cx,
        );
        div()
            .id("db-position-editor")
            .debug_selector(|| "db-position-editor".into())
            .flex()
            .flex_col()
            .gap(px(6.))
            .p(px(8.))
            .rounded(px(theme::RADIUS_SM))
            .border_1()
            .border_color(theme::border())
            .bg(theme::surface())
            .child(
                div()
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .font_weight(theme::WEIGHT_SEMIBOLD)
                    .text_color(theme::dimmed())
                    .child(t("Position")),
            )
            .child(widget)
    }

    #[allow(clippy::too_many_arguments)]
    fn scoutfish_rule_editor(
        &self,
        condition_index: usize,
        rule_index: usize,
        condition: &ScoutfishCondition,
        rule: &ConditionRule,
        duplicate: bool,
        available: &[ConditionRuleType],
        can_remove: bool,
        cx: &mut Context<Self>,
    ) -> Div {
        let modal = self.databases.scoutfish.as_ref().expect("scoutfish modal");
        let key = format!("{}:{}", condition.id, rule_index);
        let debug_type = format!("scoutfish-rule-type-{condition_index}-{rule_index}");
        let mut type_button =
            mini_button(rule.rule_type.label().to_string(), debug_type, false, false)
                .border_color(if duplicate {
                    theme::danger()
                } else {
                    theme::border()
                })
                .child(icon("chevron-down", 12., theme::dimmed()))
                .on_click(cx.listener({
                    let condition_id = condition.id.clone();
                    move |view, _, _, cx| {
                        view.scoutfish_toggle_rule_type_menu(&condition_id, rule_index, cx);
                    }
                }));
        if duplicate {
            type_button = type_button.text_color(theme::danger());
        }
        let mut row = div()
            .flex()
            .flex_col()
            .gap(px(4.))
            .p(px(6.))
            .border_b_1()
            .border_color(theme::border_subtle())
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(6.))
                    .child(type_button)
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.))
                            .flex_1()
                            .min_w_0()
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .text_color(if duplicate {
                                theme::danger()
                            } else {
                                theme::dimmed()
                            })
                            .when(duplicate, |d| d.child(t("Duplicate rule type"))),
                    )
                    .when(can_remove, |d| {
                        d.child(
                            icon_button(
                                format!("scoutfish-remove-rule-{condition_index}-{rule_index}"),
                                "trash",
                                "Remove rule",
                                false,
                                24.,
                            )
                            .debug_selector({
                                let debug =
                                    format!("scoutfish-remove-rule-{condition_index}-{rule_index}");
                                move || debug.clone()
                            })
                            .on_click(cx.listener(
                                move |view, _, _, cx| {
                                    view.scoutfish_remove_rule(condition_index, rule_index, cx);
                                },
                            )),
                        )
                    }),
            );
        let menu_key = (condition.id.clone(), rule_index);
        if modal.rule_type_open.as_ref() == Some(&menu_key) {
            let mut menu = div()
                .flex()
                .flex_col()
                .gap(px(2.))
                .p(px(4.))
                .rounded(px(theme::RADIUS_SM))
                .border_1()
                .border_color(theme::border())
                .bg(theme::surface_deep());
            for (type_index, rule_type) in ConditionRuleType::ALL.into_iter().enumerate() {
                let allowed = rule_type == rule.rule_type || available.contains(&rule_type);
                let active = rule_type == rule.rule_type;
                let debug = format!(
                    "scoutfish-type-option-{condition_index}-{rule_index}-{}",
                    rule_type.as_str()
                );
                let id =
                    format!("scoutfish-type-option-{condition_index}-{rule_index}-{type_index}");
                let option = div()
                    .id(id)
                    .debug_selector({
                        let debug = debug.clone();
                        move || debug.clone()
                    })
                    .role(Role::Button)
                    .aria_label(rule_type.label())
                    .aria_selected(active)
                    .flex()
                    .items_center()
                    .gap(px(6.))
                    .px(px(8.))
                    .py(px(4.))
                    .rounded(px(theme::RADIUS_XS))
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(if allowed {
                        theme::text_bright()
                    } else {
                        theme::placeholder()
                    })
                    .when(active, |d| d.bg(theme::primary_light()))
                    .when(allowed, |d| {
                        d.cursor_pointer().hover(|s| s.bg(theme::surface_hover()))
                    })
                    .child(rule_type.label());
                menu = menu.child(if allowed {
                    option
                        .on_click(cx.listener(move |view, _, _, cx| {
                            view.scoutfish_set_rule_type(
                                condition_index,
                                rule_index,
                                rule_type,
                                cx,
                            );
                        }))
                        .into_any_element()
                } else {
                    option.into_any_element()
                });
            }
            row = row.child(menu);
        }

        let value_editor: AnyElement = match rule.rule_type {
            ConditionRuleType::Pass => div()
                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                .text_color(theme::dimmed())
                .italic()
                .child(t("Matches any position"))
                .into_any_element(),
            ConditionRuleType::SubFen => {
                let field = self.scoutfish_rule_field(
                    cx,
                    key.clone(),
                    "Type a sub-FEN pattern and press Enter",
                    rule.values.join(", "),
                );
                let board_open = modal
                    .open_boards
                    .contains(&(condition.id.clone(), rule_index));
                let mut wrapper = div().flex().flex_col().gap(px(4.)).child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(6.))
                        .child(div().flex_1().min_w_0().child(field))
                        .child(
                            mini_button(
                                if board_open {
                                    t("Hide board").to_string()
                                } else {
                                    t("Edit board").to_string()
                                },
                                format!("scoutfish-board-toggle-{condition_index}-{rule_index}"),
                                board_open,
                                false,
                            )
                            .on_click(cx.listener({
                                let condition_id = condition.id.clone();
                                move |view, _, _, cx| {
                                    view.scoutfish_toggle_board(&condition_id, rule_index, cx);
                                }
                            })),
                        ),
                );
                if board_open {
                    let fen = rule.values.first().cloned().unwrap_or_default();
                    let selected = modal.selected_piece;
                    let (light, dark) = self.theme.colors();
                    let board_image =
                        crate::board_images::background_path(&self.preferences.board_image);
                    let widget = fen_editor_widget(
                        self.piece_set(),
                        light,
                        dark,
                        board_image,
                        &fen,
                        selected,
                        "scoutfish-subfen",
                        move |view, square, cx| {
                            view.scoutfish_board_square(condition_index, rule_index, square, cx);
                        },
                        |view, piece, cx| view.scoutfish_select_piece(piece, cx),
                        move |view, cx| {
                            let mut values = vec![fen_editor::set_start()];
                            values.extend(
                                view.databases
                                    .scoutfish
                                    .as_ref()
                                    .and_then(|modal| {
                                        modal
                                            .state
                                            .conditions
                                            .get(condition_index)
                                            .and_then(|c| c.rules.get(rule_index))
                                            .map(|r| {
                                                r.values.iter().skip(1).cloned().collect::<Vec<_>>()
                                            })
                                    })
                                    .unwrap_or_default(),
                            );
                            view.scoutfish_set_values(condition_index, rule_index, values, cx);
                        },
                        move |view, cx| {
                            let mut values = vec![fen_editor::clear_board()];
                            values.extend(
                                view.databases
                                    .scoutfish
                                    .as_ref()
                                    .and_then(|modal| {
                                        modal
                                            .state
                                            .conditions
                                            .get(condition_index)
                                            .and_then(|c| c.rules.get(rule_index))
                                            .map(|r| {
                                                r.values.iter().skip(1).cloned().collect::<Vec<_>>()
                                            })
                                    })
                                    .unwrap_or_default(),
                            );
                            view.scoutfish_set_values(condition_index, rule_index, values, cx);
                        },
                        cx,
                    );
                    wrapper = wrapper.child(widget);
                }
                wrapper.into_any_element()
            }
            ConditionRuleType::Material | ConditionRuleType::Imbalance => {
                let value = rule.values.first().cloned().unwrap_or_default();
                let (white_counts, black_counts) = if rule.rule_type == ConditionRuleType::Material
                {
                    parse_material(&value)
                } else {
                    parse_imbalance(&value)
                };
                let mut editor = div().flex().flex_col().gap(px(4.));
                for (white, counts) in [(true, white_counts), (false, black_counts)] {
                    let side_label = if white { t("White") } else { t("Black") };
                    let mut side = div().flex().items_center().gap(px(6.)).child(
                        div()
                            .w(px(42.))
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .font_weight(theme::WEIGHT_SEMIBOLD)
                            .text_color(theme::text())
                            .child(side_label),
                    );
                    for (piece_index, piece) in PIECES.iter().enumerate() {
                        if piece.role == 'K' {
                            continue;
                        }
                        let count = counts[piece_index];
                        let side_key = if white { "white" } else { "black" };
                        let minus_debug = format!(
                            "scoutfish-count-{condition_index}-{rule_index}-{side_key}-{}-minus",
                            piece.role
                        );
                        let plus_debug = format!(
                            "scoutfish-count-{condition_index}-{rule_index}-{side_key}-{}-plus",
                            piece.role
                        );
                        let role = piece.role;
                        side = side.child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(2.))
                                .child(
                                    div()
                                        .w(px(theme::scaled_font(30.)))
                                        .text_size(px(theme::scaled_font(10.)))
                                        .text_color(theme::dimmed())
                                        .child(piece.label),
                                )
                                .child(
                                    icon_mini_button(
                                        "minus",
                                        t("Decrease").to_string(),
                                        minus_debug,
                                        false,
                                        false,
                                        true,
                                    )
                                    .h(px(22.))
                                    .on_click(cx.listener(
                                        move |view, _, _, cx| {
                                            view.scoutfish_adjust_piece_count(
                                                condition_index,
                                                rule_index,
                                                white,
                                                role,
                                                -1,
                                                cx,
                                            );
                                        },
                                    )),
                                )
                                .child(
                                    div()
                                        .w(px(theme::scaled_font(18.)))
                                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                        .text_color(if count > 0 {
                                            theme::text_bright()
                                        } else {
                                            theme::dimmed()
                                        })
                                        .text_align(gpui::TextAlign::Center)
                                        .child(count.to_string()),
                                )
                                .child(
                                    icon_mini_button(
                                        "plus",
                                        t("Increase").to_string(),
                                        plus_debug,
                                        false,
                                        false,
                                        true,
                                    )
                                    .h(px(22.))
                                    .on_click(cx.listener(
                                        move |view, _, _, cx| {
                                            view.scoutfish_adjust_piece_count(
                                                condition_index,
                                                rule_index,
                                                white,
                                                role,
                                                1,
                                                cx,
                                            );
                                        },
                                    )),
                                )
                                .child(
                                    div()
                                        .text_size(px(theme::scaled_font(14.)))
                                        .text_color(theme::dimmed())
                                        .symbol_fallback()
                                        .child(piece.symbol),
                                ),
                        );
                    }
                    editor = editor.child(side);
                }
                editor
                    .child(
                        div().flex().justify_end().child(
                            mini_button(
                                t("Clear").to_string(),
                                format!("scoutfish-count-clear-{condition_index}-{rule_index}"),
                                false,
                                false,
                            )
                            .when(value.is_empty(), |d| d.opacity(0.4))
                            .on_click(cx.listener(
                                move |view, _, _, cx| {
                                    view.scoutfish_set_values(
                                        condition_index,
                                        rule_index,
                                        Vec::new(),
                                        cx,
                                    );
                                },
                            )),
                        ),
                    )
                    .into_any_element()
            }
            ConditionRuleType::Moved | ConditionRuleType::Captured => {
                let exclude_king = rule.rule_type == ConditionRuleType::Captured;
                let value = rule.values.first().cloned().unwrap_or_default();
                let counts = parse_piece_counts(&value);
                let mut toggles = div().flex().items_center().gap(px(4.)).flex_wrap();
                for (piece_index, piece) in PIECES.iter().enumerate() {
                    if exclude_king && piece.role == 'K' {
                        continue;
                    }
                    let selected = counts[piece_index] > 0;
                    let role = piece.role;
                    toggles = toggles.child(
                        mini_button(
                            format!("{} {}", piece.symbol, piece.label),
                            format!("scoutfish-toggle-{condition_index}-{rule_index}-{}", role),
                            selected,
                            false,
                        )
                        .on_click(cx.listener(move |view, _, _, cx| {
                            view.scoutfish_toggle_moved_piece(
                                condition_index,
                                rule_index,
                                role,
                                cx,
                            );
                        })),
                    );
                }
                toggles = toggles.child(
                    mini_button(
                        t("Clear").to_string(),
                        format!("scoutfish-toggle-clear-{condition_index}-{rule_index}"),
                        false,
                        false,
                    )
                    .when(value.is_empty(), |d| d.opacity(0.4))
                    .on_click(cx.listener(move |view, _, _, cx| {
                        view.scoutfish_set_values(
                            condition_index,
                            rule_index,
                            vec![String::new()],
                            cx,
                        );
                    })),
                );
                let mut column = div().flex().flex_col().gap(px(4.)).child(toggles);
                if exclude_king && value.is_empty() {
                    column = column.child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .text_color(theme::dimmed())
                            .child(t("Quiet move")),
                    );
                }
                column.into_any_element()
            }
            ConditionRuleType::WhiteMove | ConditionRuleType::BlackMove => {
                let placeholder = if rule.rule_type == ConditionRuleType::WhiteMove {
                    "e.g. e8=Q, O-O — press Enter to add"
                } else {
                    "e.g. O-O-O, Rac1 — press Enter to add"
                };
                let field =
                    self.scoutfish_rule_field(cx, key.clone(), placeholder, rule.values.join(", "));
                div().child(field).into_any_element()
            }
            ConditionRuleType::Stm => {
                let current = rule.values.first().cloned().unwrap_or_default();
                let mut row = div().flex().items_center().gap(px(6.));
                for (value, label) in STM_OPTIONS {
                    let active = current == value;
                    row = row.child(
                        mini_button(
                            t(label).to_string(),
                            format!("scoutfish-stm-{condition_index}-{rule_index}-{value}"),
                            active,
                            false,
                        )
                        .on_click(cx.listener(move |view, _, _, cx| {
                            view.scoutfish_set_values(
                                condition_index,
                                rule_index,
                                vec![value.to_string()],
                                cx,
                            );
                        })),
                    );
                }
                row = row.child(
                    mini_button(
                        t("Clear").to_string(),
                        format!("scoutfish-stm-clear-{condition_index}-{rule_index}"),
                        false,
                        false,
                    )
                    .when(current.is_empty(), |d| d.opacity(0.4))
                    .on_click(cx.listener(move |view, _, _, cx| {
                        view.scoutfish_set_values(condition_index, rule_index, Vec::new(), cx);
                    })),
                );
                row.into_any_element()
            }
        };
        row.child(value_editor)
    }

    fn scoutfish_condition_card(
        &self,
        condition_index: usize,
        condition: &ScoutfishCondition,
        step: Option<usize>,
        is_only: bool,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let modal = self.databases.scoutfish.as_ref().expect("scoutfish modal");
        let is_step = step.is_some();
        let collapsed = is_step && modal.collapsed.contains(&condition.id);
        let available = get_available_rule_types(&condition.rules);
        let duplicates = get_duplicate_rule_types(&condition.rules);
        let summary = condition
            .rules
            .iter()
            .map(|rule| {
                let value = if rule.rule_type == ConditionRuleType::Captured
                    && rule.values.first().is_none_or(|v| v.is_empty())
                {
                    t("Quiet move").to_string()
                } else {
                    rule.values.join(" / ")
                };
                if value.is_empty() {
                    rule.rule_type.label().to_string()
                } else {
                    format!("{}: {value}", rule.rule_type.label())
                }
            })
            .collect::<Vec<_>>()
            .join(" · ");
        let mut header = div()
            .flex()
            .items_center()
            .justify_between()
            .gap(px(6.))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(6.))
                    .min_w_0()
                    .when_some(step, |d, step| {
                        d.child(
                            div()
                                .px(px(6.))
                                .py(px(2.))
                                .rounded(px(theme::RADIUS_SM))
                                .bg(theme::primary_light())
                                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                .font_weight(theme::WEIGHT_BOLD)
                                .text_color(theme::primary_light_text())
                                .child(format!("{} {}", t("Step"), step + 1)),
                        )
                    })
                    .child(
                        div()
                            .min_w_0()
                            .truncate()
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .text_color(theme::dimmed())
                            .child(if collapsed {
                                summary.clone()
                            } else {
                                let count = condition.rules.len();
                                format!(
                                    "{count} {}",
                                    if count == 1 { t("rule") } else { t("rules") }
                                )
                            }),
                    ),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(4.))
                    .when(!collapsed, |d| {
                        let add_disabled = available.is_empty();
                        d.child(
                            mini_button(
                                format!("+ {}", t("Add rule")),
                                format!("scoutfish-add-rule-{condition_index}"),
                                false,
                                false,
                            )
                            .when(add_disabled, |b| b.opacity(0.4))
                            .when(!add_disabled, |b| {
                                b.on_click(cx.listener(move |view, _, _, cx| {
                                    view.scoutfish_add_rule(condition_index, cx);
                                }))
                            }),
                        )
                    })
                    .when(is_step, |d| {
                        let condition_id = condition.id.clone();
                        let collapsed_icon = if collapsed {
                            "chevron-right"
                        } else {
                            "chevron-down"
                        };
                        d.child(
                            icon_button(
                                format!("scoutfish-collapse-{condition_index}"),
                                collapsed_icon,
                                if collapsed { "Expand" } else { "Collapse" },
                                false,
                                24.,
                            )
                            .debug_selector({
                                let debug = format!("scoutfish-collapse-{condition_index}");
                                move || debug.clone()
                            })
                            .on_click(cx.listener(
                                move |view, _, _, cx| {
                                    view.scoutfish_toggle_collapse(&condition_id, cx);
                                },
                            )),
                        )
                    })
                    .when(!is_only, |d| {
                        d.child(
                            icon_button(
                                format!("scoutfish-remove-condition-{condition_index}"),
                                "trash",
                                "Remove condition",
                                false,
                                24.,
                            )
                            .debug_selector({
                                let debug = format!("scoutfish-remove-condition-{condition_index}");
                                move || debug.clone()
                            })
                            .on_click(cx.listener(
                                move |view, _, _, cx| {
                                    view.scoutfish_remove_condition(condition_index, cx);
                                },
                            )),
                        )
                    }),
            );
        if let Some(step) = step {
            header = header.child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(2.))
                    .child(
                        icon_mini_button(
                            "arrow-up-right",
                            t("Move step up").to_string(),
                            format!("scoutfish-step-up-{condition_index}"),
                            false,
                            false,
                            true,
                        )
                        .when(step == 0, |b| b.opacity(0.4))
                        .when(step > 0, |b| {
                            b.on_click(cx.listener(move |view, _, _, cx| {
                                view.scoutfish_move_condition(condition_index, -1, cx);
                            }))
                        }),
                    )
                    .child(
                        icon_mini_button(
                            "arrow-down-right",
                            t("Move step down").to_string(),
                            format!("scoutfish-step-down-{condition_index}"),
                            false,
                            false,
                            true,
                        )
                        .on_click(cx.listener(move |view, _, _, cx| {
                            view.scoutfish_move_condition(condition_index, 1, cx);
                        })),
                    ),
            );
        }
        let mut card_div = div()
            .id(format!("scoutfish-condition-{condition_index}"))
            .debug_selector({
                let debug = format!("scoutfish-condition-{condition_index}");
                move || debug.clone()
            })
            .flex()
            .flex_col()
            .gap(px(4.))
            .p(px(8.))
            .rounded(px(theme::RADIUS_SM))
            .border_1()
            .border_color(if is_step {
                theme::primary_5()
            } else {
                theme::success()
            })
            .bg(theme::surface())
            .child(header);
        if !collapsed {
            for (rule_index, rule) in condition.rules.iter().enumerate() {
                card_div = card_div.child(self.scoutfish_rule_editor(
                    condition_index,
                    rule_index,
                    condition,
                    rule,
                    duplicates.contains(&rule.rule_type),
                    &available,
                    condition.rules.len() > 1,
                    cx,
                ));
            }
        }
        card_div
    }

    fn scoutfish_modal_overlay(&self, cx: &mut Context<Self>) -> Option<Stateful<Div>> {
        let modal = self.databases.scoutfish.as_ref()?;
        let json = build_scoutfish_json(&modal.state);
        let valid = json.is_some();
        let duplicates = has_duplicate_rules(&modal.state);
        let ordered = modal.state.mode != ScoutfishMode::Simple;
        let mut content = div()
            .id("scoutfish-content")
            .flex()
            .flex_col()
            .gap(px(8.))
            .p(px(theme::SPACE_MD));

        let mut mode_row = div().flex().items_center().gap(px(10.)).flex_wrap().child(
            div()
                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                .font_weight(theme::WEIGHT_MEDIUM)
                .text_color(theme::text())
                .child(t("Query Mode")),
        );
        let mut segments = Vec::new();
        for mode in [
            ScoutfishMode::Simple,
            ScoutfishMode::Sequence,
            ScoutfishMode::Streak,
        ] {
            segments.push(
                segment(
                    format!("scoutfish-mode-{}", mode.as_str()),
                    t(mode.label()),
                    modal.state.mode == mode,
                )
                .debug_selector({
                    let debug = format!("scoutfish-mode-{}", mode.as_str());
                    move || debug.clone()
                })
                .on_click(cx.listener(move |view, _, _, cx| {
                    view.scoutfish_set_mode(mode, cx);
                })),
            );
        }
        mode_row = mode_row.child(segment_group(segments));
        content = content
            .child(mode_row)
            .child(
                div()
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(theme::dimmed())
                    .child(t(modal.state.mode.description())),
            )
            .child(div().h(px(1.)).w_full().bg(theme::border()));

        if duplicates {
            content = content.child(
                div()
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(theme::danger())
                    .child(format!(
                        "{} {}",
                        t("Each rule type can appear only once."),
                        if ordered {
                            t("Per step, remove or change the highlighted duplicates.")
                        } else {
                            t("In Simple mode, remove or change the highlighted duplicates.")
                        }
                    )),
            );
        }

        if ordered {
            let total = modal.state.conditions.len();
            for (index, condition) in modal.state.conditions.iter().enumerate() {
                content = content.child(self.scoutfish_condition_card(
                    index,
                    condition,
                    Some(index),
                    total == 1,
                    cx,
                ));
            }
            content = content.child(
                mini_button(
                    format!("+ {}", t("Add Step")),
                    "scoutfish-add-step".into(),
                    false,
                    false,
                )
                .on_click(cx.listener(|view, _, _, cx| view.scoutfish_add_condition(cx))),
            );
        } else if let Some(condition) = modal.state.conditions.first() {
            content = content.child(self.scoutfish_condition_card(0, condition, None, true, cx));
        }

        content = content.child(div().h(px(1.)).w_full().bg(theme::border()));
        if modal.show_json {
            let title = if valid {
                t("Valid")
            } else if duplicates {
                t("Duplicates")
            } else {
                t("Empty")
            };
            let badge_color = if valid {
                theme::success()
            } else if duplicates {
                theme::danger()
            } else {
                theme::dimmed()
            };
            let json_text = match &json {
                Some(value) => serde_json::to_string_pretty(value).unwrap_or_default(),
                None if duplicates => t("// Resolve duplicate rule types above").to_string(),
                None => t("// Empty query — add rules above").to_string(),
            };
            content = content
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.))
                        .child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                .font_weight(theme::WEIGHT_MEDIUM)
                                .child(t("Query Preview")),
                        )
                        .child(
                            div()
                                .px(px(6.))
                                .py(px(1.))
                                .rounded(px(theme::RADIUS_SM))
                                .bg(badge_color.opacity(0.15))
                                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                .text_color(badge_color)
                                .child(title),
                        ),
                )
                .child(
                    div()
                        .id("scoutfish-json")
                        .debug_selector(|| "scoutfish-json".into())
                        .p(px(8.))
                        .rounded(px(theme::RADIUS_SM))
                        .bg(theme::background())
                        .border_1()
                        .border_color(theme::border())
                        .font_family("monospace")
                        .text_size(px(theme::scaled_font(11.)))
                        .text_color(theme::text())
                        .child(json_text),
                );
        }

        let mut footer = div().flex().flex_col().gap(px(8.));
        let mut left = div().flex().items_center().gap(px(6.));
        left = left
            .child(
                icon_mini_button(
                    "trash",
                    t("Clear All").to_string(),
                    "scoutfish-clear-all".into(),
                    false,
                    false,
                    false,
                )
                .on_click(cx.listener(|view, _, _, cx| view.scoutfish_clear_all(cx))),
            )
            .child(
                mini_button(
                    if modal.show_json {
                        t("Hide Query").to_string()
                    } else {
                        t("Show Query").to_string()
                    },
                    "scoutfish-toggle-json".into(),
                    false,
                    false,
                )
                .on_click(cx.listener(|view, _, _, cx| view.scoutfish_toggle_json(cx))),
            );
        let mut right = div().flex().flex_wrap().items_center().gap(px(6.));
        right = right
            .child(
                mini_button(
                    t("Cancel").to_string(),
                    "scoutfish-cancel".into(),
                    false,
                    false,
                )
                .on_click(cx.listener(|view, _, _, cx| {
                    view.database_close_scoutfish_modal(cx);
                })),
            )
            .child(
                primary_button("scoutfish-apply", "Apply Search", "Apply Search")
                    .debug_selector(|| "scoutfish-apply".into())
                    .h(px(30.))
                    .px(px(10.))
                    .when(!valid, |b| b.opacity(0.5))
                    .when(valid, |b| {
                        b.on_click(cx.listener(|view, _, _, cx| view.scoutfish_apply(cx)))
                    }),
            );
        footer = footer
            .flex_none()
            .p(px(theme::SPACE_MD))
            .border_t_1()
            .border_color(theme::border())
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .justify_between()
                    .gap(px(8.))
                    .child(left)
                    .child(right),
            );

        let header = div()
            .flex()
            .items_center()
            .justify_between()
            .gap(px(8.))
            .p(px(theme::SPACE_MD))
            .border_b_1()
            .border_color(theme::border())
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .child(icon("search", 18., theme::text()))
                    .child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_LG)))
                            .font_weight(theme::WEIGHT_BOLD)
                            .text_color(theme::text_bright())
                            .child(t("Advanced Search")),
                    ),
            )
            .child(
                icon_button("scoutfish-close", "x", "Close", false, 26.)
                    .debug_selector(|| "scoutfish-close".into())
                    .on_click(cx.listener(|view, _, _, cx| {
                        view.database_close_scoutfish_modal(cx);
                    })),
            );
        Some(
            div()
                .id("scoutfish-modal")
                .debug_selector(|| "scoutfish-modal".into())
                .absolute()
                .inset_0()
                .flex()
                .items_center()
                .justify_center()
                .bg(theme::dim_black())
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|view, _, _, cx| view.database_close_scoutfish_modal(cx)),
                )
                .child(
                    crate::ui::dialog_card(900.)
                        .max_h(px(760.))
                        .flex()
                        .flex_col()
                        .overflow_hidden()
                        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                        .child(header)
                        .child(
                            div()
                                .id("scoutfish-scroll")
                                .flex()
                                .flex_col()
                                .flex_1()
                                .min_h_0()
                                .overflow_y_scroll()
                                .child(content),
                        )
                        .child(footer),
                ),
        )
    }

    fn database_games_pane(&self, view: &DatabaseViewState, cx: &mut Context<Self>) -> Div {
        let fields = &self.databases.game_filter_fields;
        let sides_active = view.filter_sides != Sides::WhiteBlack;
        let outcome_active = view.filter_outcome.is_some();
        let scoutfish_active = matches!(
            self.databases.filter_position,
            Some(PositionFilter::Scoutfish(_))
        );
        let position_active = self.databases.filter_position.is_some();
        let editor_open = self.databases.position_editor.open;
        let text_of = |field: &Entity<TextField>| field.read(cx).text().trim().to_string();
        let player1 = text_of(&fields.player1);
        let player2 = text_of(&fields.player2);
        let elo1_min = text_of(&fields.elo1_min);
        let elo1_max = text_of(&fields.elo1_max);
        let elo2_min = text_of(&fields.elo2_min);
        let elo2_max = text_of(&fields.elo2_max);
        let event = text_of(&fields.event);
        let from = text_of(&fields.from);
        let to = text_of(&fields.to);
        let mut active_summary: Vec<String> = Vec::new();
        if !player1.is_empty() {
            active_summary.push(format!("{}: {player1}", t("Player 1")));
        }
        if !player2.is_empty() {
            active_summary.push(format!("{}: {player2}", t("Player 2")));
        }
        if !elo1_min.is_empty() || !elo1_max.is_empty() {
            active_summary.push(format!("Elo 1: {elo1_min}–{elo1_max}"));
        }
        if !elo2_min.is_empty() || !elo2_max.is_empty() {
            active_summary.push(format!("Elo 2: {elo2_min}–{elo2_max}"));
        }
        if !event.is_empty() {
            active_summary.push(format!("{}: {event}", t("Event")));
        }
        if !from.is_empty() || !to.is_empty() {
            active_summary.push(format!("{}: {from}–{to}", t("Date")));
        }
        if sides_active {
            active_summary.push(format!(
                "{}: {}",
                t("Sides"),
                t(sides_label(&view.filter_sides))
            ));
        }
        if outcome_active {
            active_summary.push(format!(
                "{}: {}",
                t("Result"),
                outcome_cycle_label(&view.filter_outcome)
            ));
        }
        if position_active {
            active_summary.push(t("Position FEN").to_string());
        }
        let filters_active = !active_summary.is_empty();
        let toggle_color = if view.filters_open {
            theme::primary_light_text()
        } else {
            theme::text()
        };
        let toggle_label = if view.filters_open {
            t("Hide filters")
        } else {
            t("More filters")
        };
        let toggle_icon = if view.filters_open {
            "chevron-down"
        } else {
            "chevron-right"
        };
        let toggle = div()
            .id("db-filters-toggle")
            .debug_selector(|| "db-filters-toggle".into())
            .role(Role::Button)
            .aria_label(t(toggle_label))
            .aria_expanded(view.filters_open)
            .tab_index(0)
            .focus(|s| s.border_color(theme::focus_ring()))
            .flex()
            .items_center()
            .gap(px(6.))
            .h(px(30.))
            .px(px(9.))
            .rounded(px(theme::RADIUS_SM))
            .border_1()
            .border_color(if view.filters_open {
                theme::primary()
            } else {
                theme::border()
            })
            .bg(if view.filters_open {
                theme::primary_light()
            } else {
                theme::surface()
            })
            .cursor_pointer()
            .hover(|s| s.bg(theme::surface_hover()))
            .text_size(px(theme::scaled_font(theme::FONT_XS)))
            .text_color(toggle_color)
            .child(icon("filter", 14., toggle_color))
            .child(t(toggle_label))
            .child(icon(toggle_icon, 14., theme::dimmed()))
            .on_click(cx.listener(|view, _, window, cx| {
                view.focus.focus(window, cx);
                view.database_toggle_filters(cx);
            }));
        let mut header_row = div()
            .flex()
            .items_center()
            .flex_wrap()
            .content_start()
            .gap(px(6.))
            .w_full()
            .min_w_0()
            .child(toggle);
        if filters_active {
            let summary = format!("{}: {}", t("Active filters"), active_summary.join(" · "));
            header_row = header_row.child(
                div()
                    .id("db-filter-summary")
                    .debug_selector(|| "db-filter-summary".into())
                    .flex_1()
                    .min_w(px(80.))
                    .truncate()
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(theme::dimmed())
                    .tooltip(tooltip_owned(summary.clone()))
                    .child(summary),
            );
        } else {
            header_row = header_row.child(div().flex_1());
        }
        header_row = header_row
            .child(
                button("Apply")
                    .debug_selector(|| "db-apply-filters".into())
                    .on_click(cx.listener(|view, _, window, cx| {
                        view.focus.focus(window, cx);
                        view.database_apply_filters(cx);
                    })),
            )
            .child(
                button("Clear filters")
                    .debug_selector(|| "db-clear-filters".into())
                    .on_click(cx.listener(|view, _, window, cx| {
                        view.focus.focus(window, cx);
                        view.database_clear_filters(cx);
                    })),
            );
        let filter_row = div()
            .flex()
            .flex_wrap()
            .content_start()
            .items_end()
            .gap(px(6.))
            .child(labeled_field("Player 1", fields.player1.clone(), 132.))
            .child(labeled_field("Player 2", fields.player2.clone(), 132.))
            .child(labeled_field("Elo 1 min", fields.elo1_min.clone(), 72.))
            .child(labeled_field("Elo 1 max", fields.elo1_max.clone(), 72.))
            .child(labeled_field("Elo 2 min", fields.elo2_min.clone(), 72.))
            .child(labeled_field("Elo 2 max", fields.elo2_max.clone(), 72.))
            .child(labeled_field("Event", fields.event.clone(), 136.))
            .child(labeled_field("From", fields.from.clone(), 86.))
            .child(labeled_field("To", fields.to.clone(), 86.))
            .child(
                chip_button(
                    "db-filter-sides",
                    format!("{}: {}", t("Sides"), t(sides_label(&view.filter_sides))),
                    sides_active,
                )
                .debug_selector(|| "db-filter-sides".into())
                .on_click(cx.listener(|view, _, window, cx| {
                    view.focus.focus(window, cx);
                    view.database_cycle_sides(cx);
                })),
            )
            .child(
                chip_button(
                    "db-filter-result",
                    format!(
                        "{}: {}",
                        t("Result"),
                        outcome_cycle_label(&view.filter_outcome)
                    ),
                    outcome_active,
                )
                .debug_selector(|| "db-filter-result".into())
                .on_click(cx.listener(|view, _, window, cx| {
                    view.focus.focus(window, cx);
                    view.database_cycle_outcome(cx);
                })),
            );
        let position_row = div()
            .flex()
            .flex_none()
            .items_end()
            .gap(px(6.))
            .flex_wrap()
            .content_start()
            .child(labeled_field("Position FEN", fields.position.clone(), 490.))
            .child(
                chip_button(
                    "db-position-editor-toggle",
                    if editor_open {
                        t("Hide board").to_string()
                    } else {
                        t("Edit board").to_string()
                    },
                    editor_open,
                )
                .debug_selector(|| "db-position-editor-toggle".into())
                .on_click(cx.listener(|view, _, window, cx| {
                    view.focus.focus(window, cx);
                    view.database_toggle_position_editor(cx);
                })),
            )
            .child(
                chip_button(
                    if scoutfish_active {
                        "db-scoutfish-active"
                    } else {
                        "db-advanced-search"
                    },
                    if scoutfish_active {
                        t("Advanced search active").to_string()
                    } else {
                        t("Advanced Search").to_string()
                    },
                    scoutfish_active,
                )
                .debug_selector(|| {
                    if scoutfish_active {
                        "db-scoutfish-active".into()
                    } else {
                        "db-advanced-search".into()
                    }
                })
                .on_click(cx.listener(|view, _, window, cx| {
                    view.focus.focus(window, cx);
                    view.database_open_scoutfish_modal(cx);
                })),
            )
            .when(position_active, |d| {
                d.child(
                    mini_button(
                        t("Clear position").to_string(),
                        "db-clear-position".into(),
                        false,
                        true,
                    )
                    .on_click(cx.listener(|view, _, _, cx| {
                        view.database_clear_position_filter(cx);
                    })),
                )
            });
        let mut filters = card()
            .id("db-games-filters")
            .debug_selector(|| "db-games-filters".into())
            .flex_none()
            .gap(px(6.))
            .p(px(8.))
            .child(header_row);
        if view.filters_open {
            filters = filters.max_h(px(480.)).overflow_y_scroll().child(
                div()
                    .id("db-games-filters-body")
                    .debug_selector(|| "db-games-filters-body".into())
                    .flex()
                    .flex_col()
                    .gap(px(6.))
                    .child(filter_row)
                    .child(position_row),
            );
            if editor_open {
                filters = filters.child(self.position_editor_panel(cx));
            }
        }
        let count = view.games_count.unwrap_or(view.games.len() as i32);
        let selected_count = view.games_selection.ids.len();
        let mut count_row = div()
            .flex()
            .items_center()
            .justify_between()
            .gap(px(8.))
            .flex_wrap()
            .content_start()
            .px(px(2.))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(6.))
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(theme::dimmed())
                    .child(format!("{} {}", format_number(count), t("games")))
                    .when(view.games_loading, |d| d.child(t("Loading…"))),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(4.))
                    .flex_wrap()
                    .content_start()
                    .when(selected_count > 0, |d| {
                        d.child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                .text_color(theme::text())
                                .child(format!("{} {}", selected_count, t("selected"))),
                        )
                        .child(
                            icon_button("db-clear-selection", "x", "Clear selection", false, 24.)
                                .debug_selector(|| "db-clear-selection".into())
                                .on_click(cx.listener(|view, _, _, cx| {
                                    view.database_clear_selection(cx);
                                })),
                        )
                        .child(
                            button("Export to PGN")
                                .h(px(26.))
                                .px(px(8.))
                                .debug_selector(|| "db-export-selection".into())
                                .on_click(cx.listener(|view, _, window, cx| {
                                    view.focus.focus(window, cx);
                                    view.database_export_selection_picker(cx);
                                })),
                        )
                        .child(
                            button("Copy to database…")
                                .h(px(26.))
                                .px(px(8.))
                                .debug_selector(|| "db-copy-selection".into())
                                .on_click(cx.listener(|view, _, window, cx| {
                                    view.focus.focus(window, cx);
                                    view.database_copy_selection_dialog(cx);
                                })),
                        )
                        .child(
                            button("Delete selected")
                                .h(px(26.))
                                .px(px(8.))
                                .text_color(theme::danger())
                                .border_color(theme::danger().opacity(0.6))
                                .debug_selector(|| "db-delete-selection".into())
                                .on_click(cx.listener(|view, _, window, cx| {
                                    view.focus.focus(window, cx);
                                    view.database_delete_selection_dialog(cx);
                                })),
                        )
                    })
                    .child(
                        button("Select all matching")
                            .h(px(26.))
                            .px(px(8.))
                            .debug_selector(|| "db-select-all".into())
                            .on_click(cx.listener(|view, _, window, cx| {
                                view.focus.focus(window, cx);
                                view.database_select_all_matching(cx);
                            })),
                    ),
            );
        if !view.games_error.is_empty() {
            count_row = count_row.child(alert_box(
                view.games_error.clone(),
                theme::danger(),
                Some("alert-triangle"),
            ));
        }
        let active_sort = view.games_sort.clone();
        let active_dir = view.games_direction.clone();
        let header = div()
            .flex()
            .items_center()
            .h(px(scaled_layout(32.)))
            .px(px(6.))
            .gap(px(4.))
            .flex_none()
            .border_b_1()
            .border_color(theme::border())
            .bg(theme::background())
            .child(div().w(px(scaled_layout(24.))).flex_none())
            .child(self.sort_header_cell(
                "db-sort-white",
                "White",
                active_sort == GameSort::WhiteElo,
                &active_dir,
                true,
                None,
                false,
                cx,
                |view, cx| view.database_sort_games(GameSort::WhiteElo, cx),
            ))
            .child(self.sort_header_cell(
                "db-sort-black",
                "Black",
                active_sort == GameSort::BlackElo,
                &active_dir,
                true,
                None,
                false,
                cx,
                |view, cx| view.database_sort_games(GameSort::BlackElo, cx),
            ))
            .child(self.sort_header_cell(
                "db-sort-date",
                "Date",
                active_sort == GameSort::Date,
                &active_dir,
                false,
                Some(78.),
                false,
                cx,
                |view, cx| view.database_sort_games(GameSort::Date, cx),
            ))
            .child(self.header_cell(t("Result").to_string(), false, Some(48.), false))
            .child(self.header_cell(t("Event").to_string(), true, None, false))
            .child(self.sort_header_cell(
                "db-sort-plies",
                "Plies",
                active_sort == GameSort::PlyCount,
                &active_dir,
                false,
                Some(42.),
                false,
                cx,
                |view, cx| view.database_sort_games(GameSort::PlyCount, cx),
            ))
            .child(self.header_cell(t("Site").to_string(), true, None, false));
        let table_body: Div = if view.games.is_empty() {
            div()
                .flex()
                .flex_1()
                .items_center()
                .justify_center()
                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                .text_color(theme::dimmed())
                .child(if view.games_loading {
                    t("Loading…")
                } else {
                    t("No games found")
                })
        } else {
            let rows = cx.processor(move |this, range: std::ops::Range<usize>, _window, cx| {
                let snapshot: Vec<(usize, NormalizedGame, bool, bool)> = {
                    let Some(view) = this.databases.view.as_ref() else {
                        return Vec::new();
                    };
                    range
                        .filter_map(|index| {
                            view.games.get(index).map(|game| {
                                (
                                    index,
                                    game.clone(),
                                    view.selected_game == Some(index),
                                    view.games_selection.ids.contains(&game.id),
                                )
                            })
                        })
                        .collect()
                };
                snapshot
                    .into_iter()
                    .map(|(index, game, selected, checked)| {
                        this.database_game_row(index, &game, selected, checked, cx)
                    })
                    .collect()
            });
            let list = div().relative().flex().flex_1().min_h_0().min_w_0().child(
                uniform_list("db-games-list", view.games.len(), rows)
                    .size_full()
                    .track_scroll(&self.databases.game_scroll),
            );
            if crate::perf::enabled() {
                list.child(crate::perf::scroll_bounds_probe())
            } else {
                list
            }
        };
        let total = view.games_count.unwrap_or(view.games.len() as i32).max(0);
        let page_size = view.games_page_size.max(1);
        let pages = ((total + page_size - 1) / page_size).max(1);
        let pagination =
            self.pagination_bar(view.games_page, pages, total, page_size, view.tab, cx);
        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_w_0()
            .min_h_0()
            .gap(px(6.))
            .child(filters)
            .child(count_row)
            .child(
                card()
                    .flex_1()
                    .min_h_0()
                    .flex_col()
                    .overflow_hidden()
                    .child(header)
                    .child(table_body)
                    .child(pagination),
            )
    }

    fn pagination_bar(
        &self,
        page: i32,
        pages: i32,
        total: i32,
        page_size: i32,
        tab: DbTab,
        cx: &mut Context<Self>,
    ) -> Div {
        let mut row = div()
            .flex()
            .items_center()
            .justify_between()
            .gap(px(8.))
            .flex_wrap()
            .content_start()
            .px(px(8.))
            .py(px(6.))
            .flex_none()
            .border_t_1()
            .border_color(theme::border())
            .text_size(px(theme::scaled_font(theme::FONT_XS)))
            .text_color(theme::dimmed());
        let mut sizes = div().flex().items_center().gap(px(4.));
        for size in [10, 25, 50] {
            let active = page_size == size;
            sizes = sizes.child(
                chip_button(
                    match size {
                        10 => "db-page-size-10",
                        25 => "db-page-size-25",
                        _ => "db-page-size-50",
                    },
                    size.to_string(),
                    active,
                )
                .debug_selector(move || format!("db-page-size-{size}"))
                .on_click(cx.listener(move |view, _, _, cx| {
                    if view.databases.view.is_none() {
                        return;
                    }
                    match tab {
                        DbTab::Games => view.database_games_page_size(size, cx),
                        DbTab::Players => view.database_players_page_size(size, cx),
                        DbTab::Tournaments => view.database_tournaments_page_size(size, cx),
                    }
                })),
            );
        }
        row = row
            .child(sizes)
            .child(div().child(format!(
                "{} {} / {} · {} {}",
                t("Page"),
                page,
                pages,
                format_number(total),
                t("games")
            )))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(4.))
                    .child(
                        icon_button("db-page-prev", "chevron-left", "Previous page", false, 26.)
                            .debug_selector(|| "db-page-prev".into())
                            .when(page <= 1, |d| d.opacity(0.35))
                            .on_click(cx.listener(move |view, _, _, cx| {
                                if page <= 1 {
                                    return;
                                }
                                match tab {
                                    DbTab::Games => view.database_games_page(page - 1, cx),
                                    DbTab::Players => view.database_players_page(page - 1, cx),
                                    DbTab::Tournaments => {
                                        view.database_tournaments_page(page - 1, cx)
                                    }
                                }
                            })),
                    )
                    .child(
                        icon_button("db-page-next", "chevron-right", "Next page", false, 26.)
                            .debug_selector(|| "db-page-next".into())
                            .when(page >= pages, |d| d.opacity(0.35))
                            .on_click(cx.listener(move |view, _, _, cx| {
                                if page >= pages {
                                    return;
                                }
                                match tab {
                                    DbTab::Games => view.database_games_page(page + 1, cx),
                                    DbTab::Players => view.database_players_page(page + 1, cx),
                                    DbTab::Tournaments => {
                                        view.database_tournaments_page(page + 1, cx)
                                    }
                                }
                            })),
                    ),
            );
        row
    }

    pub(crate) fn database_players_page_size(&mut self, size: i32, cx: &mut Context<Self>) {
        if let Some(view) = &mut self.databases.view {
            view.players_page_size = size.max(1);
            view.players_page = 1;
        }
        self.reload_players(cx);
        cx.notify();
    }

    pub(crate) fn database_tournaments_page_size(&mut self, size: i32, cx: &mut Context<Self>) {
        if let Some(view) = &mut self.databases.view {
            view.tournaments_page_size = size.max(1);
            view.tournaments_page = 1;
        }
        self.reload_tournaments(cx);
        cx.notify();
    }

    fn database_players_pane(&self, view: &DatabaseViewState, cx: &mut Context<Self>) -> Div {
        let filters = card().flex_none().p(px(8.)).gap(px(6.)).child(
            div()
                .flex()
                .flex_wrap()
                .content_start()
                .items_end()
                .gap(px(6.))
                .child(labeled_field_flex(
                    "Search",
                    self.databases.players_search.clone(),
                ))
                .child(labeled_field(
                    "Min ELO",
                    self.databases.player_filter_fields.min_elo.clone(),
                    96.,
                ))
                .child(labeled_field(
                    "Max ELO",
                    self.databases.player_filter_fields.max_elo.clone(),
                    96.,
                ))
                .child(
                    button("Apply")
                        .debug_selector(|| "db-players-apply".into())
                        .on_click(cx.listener(|view, _, window, cx| {
                            view.focus.focus(window, cx);
                            view.database_apply_player_filters(cx);
                        })),
                ),
        );
        let active_sort = view.players_sort.clone();
        let active_dir = view.players_direction.clone();
        let header = div()
            .flex()
            .items_center()
            .h(px(scaled_layout(32.)))
            .px(px(6.))
            .gap(px(4.))
            .flex_none()
            .border_b_1()
            .border_color(theme::border())
            .bg(theme::background())
            .child(self.sort_header_cell(
                "db-sort-player-name",
                "Name",
                active_sort == PlayerSort::Name,
                &active_dir,
                true,
                None,
                false,
                cx,
                |view, cx| view.database_players_sort(PlayerSort::Name, cx),
            ))
            .child(self.sort_header_cell(
                "db-sort-player-elo",
                "Elo",
                active_sort == PlayerSort::Elo,
                &active_dir,
                false,
                Some(80.),
                false,
                cx,
                |view, cx| view.database_players_sort(PlayerSort::Elo, cx),
            ));
        let body: Div = if view.players.is_empty() {
            div()
                .flex()
                .flex_1()
                .items_center()
                .justify_center()
                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                .text_color(theme::dimmed())
                .child(if view.players_loading {
                    t("Loading…").to_string()
                } else if !view.players_error.is_empty() {
                    view.players_error.clone()
                } else {
                    t("No players found").to_string()
                })
        } else {
            let rows = cx.processor(move |this, range: std::ops::Range<usize>, _window, cx| {
                let snapshot: Vec<(usize, Player, bool)> = {
                    let Some(view) = this.databases.view.as_ref() else {
                        return Vec::new();
                    };
                    range
                        .filter_map(|index| {
                            view.players.get(index).map(|player| {
                                (index, player.clone(), view.selected_player == Some(index))
                            })
                        })
                        .collect()
                };
                snapshot
                    .into_iter()
                    .map(|(index, player, selected)| {
                        this.database_player_row(index, &player, selected, cx)
                    })
                    .collect()
            });
            div().flex().flex_1().min_h_0().min_w_0().child(
                uniform_list("db-players-list", view.players.len(), rows)
                    .size_full()
                    .track_scroll(&self.databases.player_scroll),
            )
        };
        let total = view
            .players_count
            .unwrap_or(view.players.len() as i32)
            .max(0);
        let page_size = view.players_page_size.max(1);
        let pages = ((total + page_size - 1) / page_size).max(1);
        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_w_0()
            .min_h_0()
            .gap(px(6.))
            .child(filters)
            .when(!view.players_error.is_empty(), |d| {
                d.child(alert_box(
                    view.players_error.clone(),
                    theme::danger(),
                    Some("alert-triangle"),
                ))
            })
            .child(
                card()
                    .flex_1()
                    .min_h_0()
                    .flex_col()
                    .overflow_hidden()
                    .child(header)
                    .child(body)
                    .child(self.pagination_bar(
                        view.players_page,
                        pages,
                        total,
                        page_size,
                        DbTab::Players,
                        cx,
                    )),
            )
    }

    fn database_tournaments_pane(&self, view: &DatabaseViewState, cx: &mut Context<Self>) -> Div {
        let filters = card().flex_none().p(px(8.)).gap(px(6.)).child(
            div()
                .flex()
                .flex_wrap()
                .content_start()
                .items_end()
                .gap(px(6.))
                .child(labeled_field_flex(
                    "Search",
                    self.databases.tournaments_search.clone(),
                )),
        );
        let active_sort = view.tournaments_sort.clone();
        let active_dir = view.tournaments_direction.clone();
        let header = div()
            .flex()
            .items_center()
            .h(px(scaled_layout(32.)))
            .px(px(6.))
            .gap(px(4.))
            .flex_none()
            .border_b_1()
            .border_color(theme::border())
            .bg(theme::background())
            .child(self.sort_header_cell(
                "db-sort-event-name",
                "Name",
                active_sort == TournamentSort::Name,
                &active_dir,
                true,
                None,
                false,
                cx,
                |view, cx| view.database_tournaments_sort(TournamentSort::Name, cx),
            ))
            .child(self.sort_header_cell(
                "db-sort-event-games",
                "Games",
                active_sort == TournamentSort::GamesCount,
                &active_dir,
                false,
                Some(80.),
                false,
                cx,
                |view, cx| view.database_tournaments_sort(TournamentSort::GamesCount, cx),
            ));
        let body: Div = if view.tournaments.is_empty() {
            div()
                .flex()
                .flex_1()
                .items_center()
                .justify_center()
                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                .text_color(theme::dimmed())
                .child(if view.tournaments_loading {
                    t("Loading…").to_string()
                } else if !view.tournaments_error.is_empty() {
                    view.tournaments_error.clone()
                } else {
                    t("No tournaments found").to_string()
                })
        } else {
            let rows = cx.processor(move |this, range: std::ops::Range<usize>, _window, cx| {
                let snapshot: Vec<(usize, Event, bool)> = {
                    let Some(view) = this.databases.view.as_ref() else {
                        return Vec::new();
                    };
                    range
                        .filter_map(|index| {
                            view.tournaments.get(index).map(|event| {
                                (
                                    index,
                                    event.clone(),
                                    view.selected_tournament == Some(index),
                                )
                            })
                        })
                        .collect()
                };
                snapshot
                    .into_iter()
                    .map(|(index, event, selected)| {
                        this.database_tournament_row(index, &event, selected, cx)
                    })
                    .collect()
            });
            div().flex().flex_1().min_h_0().min_w_0().child(
                uniform_list("db-tournaments-list", view.tournaments.len(), rows)
                    .size_full()
                    .track_scroll(&self.databases.tournament_scroll),
            )
        };
        let total = view
            .tournaments_count
            .unwrap_or(view.tournaments.len() as i32)
            .max(0);
        let page_size = view.tournaments_page_size.max(1);
        let pages = ((total + page_size - 1) / page_size).max(1);
        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_w_0()
            .min_h_0()
            .gap(px(6.))
            .child(filters)
            .when(!view.tournaments_error.is_empty(), |d| {
                d.child(alert_box(
                    view.tournaments_error.clone(),
                    theme::danger(),
                    Some("alert-triangle"),
                ))
            })
            .child(
                card()
                    .flex_1()
                    .min_h_0()
                    .flex_col()
                    .overflow_hidden()
                    .child(header)
                    .child(body)
                    .child(self.pagination_bar(
                        view.tournaments_page,
                        pages,
                        total,
                        page_size,
                        DbTab::Tournaments,
                        cx,
                    )),
            )
    }

    fn database_game_preview(&self, view: &DatabaseViewState, cx: &mut Context<Self>) -> Div {
        let container = card().flex_1().min_h_0().overflow_hidden();
        let Some(index) = view.selected_game else {
            return container.child(
                div()
                    .flex()
                    .flex_1()
                    .items_center()
                    .justify_center()
                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                    .text_color(theme::dimmed())
                    .child(t("No game selected")),
            );
        };
        let Some(game) = view.games.get(index).cloned() else {
            return container.child(
                div()
                    .flex()
                    .flex_1()
                    .items_center()
                    .justify_center()
                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                    .text_color(theme::dimmed())
                    .child(t("No game selected")),
            );
        };
        let symbols = self.notation_symbols();
        let mut body = div()
            .id("db-game-preview-body")
            .flex()
            .flex_col()
            .gap(px(8.))
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .p(px(theme::SPACE_SM));
        body = body
            .child(self.database_game_header(&game))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(8.))
                    .child(
                        button("Analyze game")
                            .debug_selector(|| "db-analyze-game".into())
                            .on_click(cx.listener(move |view, _, window, cx| {
                                view.focus.focus(window, cx);
                                view.database_open_game_index(index, cx);
                            })),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.))
                            .when(!view.managed, |d| {
                                d.child(badge(t("Read-only").to_string(), theme::dimmed()))
                            })
                            .when(view.managed, |d| {
                                let file = view.path.clone();
                                let title = view.title.clone();
                                d.child(
                                    icon_button(
                                        "db-delete-game",
                                        "trash",
                                        "Delete game",
                                        false,
                                        28.,
                                    )
                                    .debug_selector(|| "db-delete-game".into())
                                    .on_click(cx.listener(
                                        move |view, _, window, cx| {
                                            view.focus.focus(window, cx);
                                            view.database_request_delete_game(
                                                file.clone(),
                                                game.id,
                                                title.clone(),
                                                cx,
                                            );
                                        },
                                    )),
                                )
                            }),
                    ),
            )
            .child(div().h(px(1.)).bg(theme::border()));
        if let Some(tree) = &view.preview_tree {
            body = body
                .child(
                    div()
                        .flex()
                        .justify_center()
                        .child(self.database_preview_board(tree, 220.)),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(6.))
                        .child(
                            icon_button(
                                "db-preview-prev",
                                "chevron-left",
                                "Previous move",
                                false,
                                26.,
                            )
                            .debug_selector(|| "db-preview-prev".into())
                            .on_click(cx.listener(|view, _, _, cx| {
                                view.database_preview_nav(true, cx);
                            })),
                        )
                        .child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                .text_color(theme::dimmed())
                                .child(t("Moves")),
                        )
                        .child(
                            icon_button(
                                "db-preview-next",
                                "chevron-right",
                                "Next move",
                                false,
                                26.,
                            )
                            .debug_selector(|| "db-preview-next".into())
                            .on_click(cx.listener(|view, _, _, cx| {
                                view.database_preview_nav(false, cx);
                            })),
                        ),
                );
            let tokens = crate::pages::board::inline_moves_with(tree, symbols);
            let current = tree.current();
            let mut moves = div()
                .id("db-preview-moves")
                .flex()
                .flex_wrap()
                .content_start()
                .items_center()
                .gap(px(2.))
                .max_h(px(160.))
                .overflow_y_scroll()
                .p(px(6.))
                .rounded(px(theme::RADIUS_SM))
                .border_1()
                .border_color(theme::border())
                .bg(theme::background())
                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                .text_color(theme::text());
            for token in tokens {
                match token.id {
                    None => {
                        moves = moves.child(
                            div()
                                .px(px(2.))
                                .text_color(theme::dimmed())
                                .child(token.text),
                        );
                    }
                    Some(id) => {
                        let selected = id == current;
                        moves = moves.child(
                            div()
                                .id(("db-preview-move", id))
                                .role(Role::Button)
                                .aria_label(token.aria)
                                .aria_selected(selected)
                                .tab_index(0)
                                .px(px(4.))
                                .py(px(2.))
                                .rounded(px(theme::RADIUS_SM))
                                .cursor_pointer()
                                .when(selected, |d| d.bg(theme::surface_hover()))
                                .hover(|d| d.bg(theme::surface_hover()))
                                .child(token.text)
                                .on_click(cx.listener(move |view, _, _, cx| {
                                    view.database_preview_move(id, cx);
                                })),
                        );
                    }
                }
            }
            body = body.child(moves);
        }
        container.child(body)
    }

    fn database_player_preview(&self, view: &DatabaseViewState, cx: &mut Context<Self>) -> Div {
        let container = card().flex_1().min_h_0().overflow_hidden();
        let Some(name) = view.selected_player_name.clone() else {
            return container.child(
                div()
                    .flex()
                    .flex_1()
                    .items_center()
                    .justify_center()
                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                    .text_color(theme::dimmed())
                    .child(t("No player selected")),
            );
        };
        let mut body = div()
            .id("db-player-preview-body")
            .flex()
            .flex_col()
            .gap(px(8.))
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .p(px(theme::SPACE_SM));
        if view.player_info_loading {
            let fraction = view.player_progress.unwrap_or(0.) as f32 / 100.;
            body = body
                .child(
                    div()
                        .text_size(px(theme::scaled_font(theme::FONT_SM)))
                        .text_color(theme::text())
                        .child(t("Processing player data...")),
                )
                .child(progress_bar(Some(fraction)));
        } else if !view.player_info_error.is_empty() {
            body = body.child(alert_box(
                view.player_info_error.clone(),
                theme::danger(),
                Some("alert-triangle"),
            ));
        } else if let Some(info) = &view.player_info {
            if info.site_stats_data.is_empty() {
                body = body
                    .child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_LG)))
                            .font_weight(theme::WEIGHT_BOLD)
                            .text_color(theme::text_bright())
                            .child(name.clone()),
                    )
                    .child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_SM)))
                            .text_color(theme::dimmed())
                            .child(t("No games found")),
                    );
            } else {
                body = body.child(self.player_card_panel(
                    crate::player_card::PlayerCardSource::Database,
                    crate::player_card::PlayerCardData {
                        name: &name,
                        sites: &info.site_stats_data,
                        is_database: true,
                        websites: Vec::new(),
                        opening_file: Some(view.path.clone()),
                    },
                    cx,
                ));
            }
        }
        container.child(body)
    }

    fn database_tournament_preview(&self, view: &DatabaseViewState, cx: &mut Context<Self>) -> Div {
        let container = card().flex_1().min_h_0().overflow_hidden();
        let Some(name) = view.selected_tournament_name.clone() else {
            return container.child(
                div()
                    .flex()
                    .flex_1()
                    .items_center()
                    .justify_center()
                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                    .text_color(theme::dimmed())
                    .child(t("No tournament selected")),
            );
        };
        let mut body = div()
            .flex()
            .flex_col()
            .gap(px(6.))
            .flex_1()
            .min_h_0()
            .p(px(theme::SPACE_SM))
            .child(
                div()
                    .text_size(px(theme::scaled_font(theme::FONT_LG)))
                    .font_weight(theme::WEIGHT_BOLD)
                    .text_color(theme::text_bright())
                    .child(if name.trim().is_empty() {
                        "—".to_string()
                    } else {
                        name
                    }),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(4.))
                    .child(
                        chip_button(
                            "db-tournament-tab-games",
                            t("Games").to_string(),
                            view.tournament_tab == TournamentTab::Games,
                        )
                        .on_click(cx.listener(|view, _, _, cx| {
                            view.database_tournament_tab(TournamentTab::Games, cx);
                        })),
                    )
                    .child(
                        chip_button(
                            "db-tournament-tab-leaderboard",
                            t("Leaderboard").to_string(),
                            view.tournament_tab == TournamentTab::Leaderboard,
                        )
                        .on_click(cx.listener(|view, _, _, cx| {
                            view.database_tournament_tab(TournamentTab::Leaderboard, cx);
                        })),
                    ),
            );
        if view.tournament_games_loading {
            body = body.child(
                div()
                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                    .text_color(theme::dimmed())
                    .child(t("Loading…")),
            );
        } else if !view.tournament_games_error.is_empty() {
            body = body.child(alert_box(
                view.tournament_games_error.clone(),
                theme::danger(),
                Some("alert-triangle"),
            ));
        } else {
            match view.tournament_tab {
                TournamentTab::Games => {
                    let header = div()
                        .flex()
                        .items_center()
                        .h(px(28.))
                        .gap(px(4.))
                        .child(div().w(px(18.)).flex_none())
                        .child(self.header_cell(t("Players").to_string(), true, None, false))
                        .child(self.sort_header_cell(
                            "db-tournament-sort-date",
                            "Date",
                            view.tournament_sort == TournamentSortField::Date,
                            &view.tournament_direction,
                            false,
                            Some(72.),
                            false,
                            cx,
                            |view, cx| {
                                view.database_tournament_game_sort(TournamentSortField::Date, cx);
                            },
                        ))
                        .child(self.header_cell(t("Result").to_string(), false, Some(34.), false))
                        .child(self.sort_header_cell(
                            "db-tournament-sort-plies",
                            "Plies",
                            view.tournament_sort == TournamentSortField::PlyCount,
                            &view.tournament_direction,
                            false,
                            Some(38.),
                            false,
                            cx,
                            |view, cx| {
                                view.database_tournament_game_sort(
                                    TournamentSortField::PlyCount,
                                    cx,
                                );
                            },
                        ));
                    let page_size = view.tournament_page_size.max(1) as usize;
                    let total = view.tournament_games.len();
                    let pages = total.div_ceil(page_size).max(1);
                    let page = view.tournament_page.clamp(1, pages as i32) as usize;
                    let start = (page - 1) * page_size;
                    let end = (start + page_size).min(total);
                    let mut list = div()
                        .id("db-tournament-games")
                        .flex()
                        .flex_col()
                        .flex_1()
                        .min_h_0()
                        .overflow_y_scroll();
                    for game in view.tournament_games.iter().skip(start).take(end - start) {
                        list = list.child(self.database_tournament_game_row(game.id, game, cx));
                    }
                    if total == 0 {
                        list = list.child(
                            div()
                                .p(px(8.))
                                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                .text_color(theme::dimmed())
                                .child(t("No games found")),
                        );
                    }
                    body =
                        body.child(header)
                            .child(div().h(px(1.)).bg(theme::border()))
                            .child(list)
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .gap(px(6.))
                                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                    .text_color(theme::dimmed())
                                    .child(format!("{} / {}", page, pages))
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap(px(4.))
                                            .child(
                                                icon_button(
                                                    "db-tournament-prev",
                                                    "chevron-left",
                                                    "Previous page",
                                                    false,
                                                    24.,
                                                )
                                                .when(page <= 1, |d| d.opacity(0.35))
                                                .on_click(cx.listener(move |view, _, _, cx| {
                                                    if page > 1 {
                                                        view.database_tournament_page(
                                                            page as i32 - 1,
                                                            cx,
                                                        );
                                                    }
                                                })),
                                            )
                                            .child(
                                                icon_button(
                                                    "db-tournament-next",
                                                    "chevron-right",
                                                    "Next page",
                                                    false,
                                                    24.,
                                                )
                                                .when(page >= pages, |d| d.opacity(0.35))
                                                .on_click(cx.listener(move |view, _, _, cx| {
                                                    if page < pages {
                                                        view.database_tournament_page(
                                                            page as i32 + 1,
                                                            cx,
                                                        );
                                                    }
                                                })),
                                            ),
                                    ),
                            );
                }
                TournamentTab::Leaderboard => {
                    let rows = tournament_leaderboard(&view.tournament_games);
                    let mut list = div()
                        .id("db-tournament-leaderboard")
                        .flex()
                        .flex_col()
                        .gap(px(2.))
                        .flex_1()
                        .min_h_0()
                        .overflow_y_scroll();
                    if rows.is_empty() {
                        list = list.child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                .text_color(theme::dimmed())
                                .child(t("No players found")),
                        );
                    }
                    for (index, (player, points)) in rows.into_iter().enumerate() {
                        list = list.child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(8.))
                                .px(px(6.))
                                .py(px(4.))
                                .rounded(px(theme::RADIUS_SM))
                                .bg(if index % 2 == 0 {
                                    theme::background()
                                } else {
                                    theme::surface()
                                })
                                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                .child(
                                    div()
                                        .w(px(22.))
                                        .text_color(theme::dimmed())
                                        .child(format!("{}", index + 1)),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .truncate()
                                        .text_color(theme::text())
                                        .child(player),
                                )
                                .child(
                                    div()
                                        .text_color(theme::text_bright())
                                        .font_weight(theme::WEIGHT_MEDIUM)
                                        .child(format_points(points)),
                                ),
                        );
                    }
                    body = body.child(list);
                }
            }
        }
        container.child(body)
    }
}

fn format_points(points: f64) -> String {
    if (points - points.round()).abs() < f64::EPSILON {
        format!("{:.0}", points)
    } else {
        format!("{points:.1}")
    }
}

impl Workspace {
    fn panel_header_match_count(&self) -> f64 {
        let panel = &self.databases.panel;
        match panel.source {
            DbPanelSource::Local => match panel.tab {
                DbPanelTab::Games => panel
                    .games_count
                    .map(|count| count.max(0) as f64)
                    .unwrap_or(panel.games.len() as f64),
                _ => {
                    let stats_total = panel
                        .stats
                        .iter()
                        .map(|stat| stat.total.max(0) as f64)
                        .sum::<f64>();
                    stats_total.max(panel.stats_games_len as f64)
                }
            },
            _ => {
                let openings_total = openings_totals(&panel.explorer_openings).0;
                openings_total.max(panel.explorer_games.len() as f64)
            }
        }
    }

    fn panel_no_database_warning(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        div()
            .id("db-panel-no-database")
            .debug_selector(|| "db-panel-no-database".into())
            .flex()
            .flex_col()
            .gap(px(8.))
            .child(
                div()
                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                    .text_color(theme::text())
                    .child(t("No reference database selected.")),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(px(4.))
                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                    .text_color(theme::text())
                    .child(t("Please"))
                    .child(
                        div()
                            .id("db-panel-add")
                            .debug_selector(|| "db-panel-add".into())
                            .role(Role::Button)
                            .aria_label(t("add a database"))
                            .tab_index(0)
                            .cursor_pointer()
                            .text_color(theme::primary_light_text())
                            .hover(|s| s.text_color(theme::text_bright()))
                            .child(t("add a database"))
                            .on_click(cx.listener(|view, _, window, cx| {
                                view.focus.focus(window, cx);
                                view.navigate_sidebar(Page::Databases, cx);
                            })),
                    )
                    .child(t("first and mark it as the reference.")),
            )
    }

    fn panel_auth_warning(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        let color = theme::warning();
        div()
            .id("db-panel-auth-warning")
            .debug_selector(|| "db-panel-auth-warning".into())
            .flex()
            .items_start()
            .gap(px(8.))
            .p(px(8.))
            .rounded(px(theme::RADIUS_SM))
            .border_1()
            .border_color(color.opacity(0.5))
            .bg(color.opacity(0.1))
            .text_size(px(theme::scaled_font(theme::FONT_XS)))
            .text_color(color)
            .child(icon("alert-triangle", 16., color))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(px(4.))
                    .child(t(
                        "Lichess Explorer now requires authentication. Add a Lichess account with OAuth in the",
                    ))
                    .child(
                        div()
                            .id("db-panel-auth-link")
                            .debug_selector(|| "db-panel-auth-link".into())
                            .role(Role::Link)
                            .tab_index(0)
                            .cursor_pointer()
                            .text_color(theme::primary_light_text())
                            .hover(|s| s.text_color(theme::text_bright()))
                            .child(t("Users"))
                            .on_click(cx.listener(|view, _, window, cx| {
                                view.focus.focus(window, cx);
                                view.navigate_sidebar(Page::Accounts, cx);
                            })),
                    )
                    .child(t("page to continue.")),
            )
    }

    fn panel_stats_table(&self, rows: &[OpeningRow], cx: &mut Context<Self>) -> Stateful<Div> {
        let (grand_total, white_total, draw_total, black_total) = openings_totals(rows);
        let total_row = OpeningRow {
            move_: "Total".into(),
            total: grand_total,
            white: white_total,
            draw: draw_total,
            black: black_total,
        };
        let mut table = div()
            .id("db-panel-stats")
            .debug_selector(|| "db-panel-stats".into())
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .rounded(px(theme::RADIUS_SM))
            .border_1()
            .border_color(theme::border())
            .bg(theme::surface())
            .overflow_hidden();
        let header_width = 92.;
        let total_width = 132.;
        table = table.child(
            div()
                .flex()
                .items_center()
                .h(px(32.))
                .px(px(6.))
                .gap(px(6.))
                .flex_none()
                .border_b_1()
                .border_color(theme::border())
                .bg(theme::background())
                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                .font_weight(theme::WEIGHT_MEDIUM)
                .text_color(theme::dimmed())
                .child(div().w(px(header_width)).flex_none().child(t("Move")))
                .child(div().w(px(total_width)).flex_none().child(t("Games")))
                .child(div().flex_1().min_w_0().child(t("Results"))),
        );
        let mut list = div()
            .id("db-panel-stats-rows")
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .overflow_y_scroll();
        let move_text = |row: &OpeningRow| -> String {
            if row.move_ == "*" {
                t("Game end").to_string()
            } else if row.move_ == "Total" {
                t("Total").to_string()
            } else if self.notation_symbols() {
                crate::pages::board::add_piece_symbol(&row.move_)
            } else {
                row.move_.clone()
            }
        };
        for (index, row) in rows.iter().enumerate() {
            let percentage = opening_percentage(row.total, grand_total);
            let is_game_end = row.move_ == "*";
            let playable = !is_game_end;
            let mv = row.move_.clone();
            let shown = move_text(row);
            let mut row_view = div()
                .id(("db-panel-opening", index))
                .debug_selector(move || format!("db-panel-opening-{index}"))
                .role(Role::Row)
                .aria_label(format!("{} {}", shown, format_count(row.total)))
                .tab_index(0)
                .focus(|s| s.border_1().border_color(theme::focus_ring()))
                .flex()
                .items_center()
                .h(px(34.))
                .px(px(6.))
                .gap(px(6.))
                .border_b_1()
                .border_color(theme::border_subtle())
                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                .text_color(theme::text())
                .when(playable, |d| {
                    d.cursor_pointer().hover(|s| s.bg(theme::surface_hover()))
                });
            let mut move_cell = div()
                .w(px(header_width))
                .flex_none()
                .min_w_0()
                .truncate()
                .child(shown);
            if is_game_end {
                move_cell = move_cell.italic();
            }
            row_view = row_view
                .child(move_cell)
                .child(
                    div()
                        .w(px(total_width))
                        .flex_none()
                        .flex()
                        .items_center()
                        .gap(px(4.))
                        .child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                .text_color(theme::dimmed())
                                .child(format_opening_percentage(percentage)),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_right()
                                .child(format_count(row.total)),
                        ),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .child(panel_results_bar(row.white, row.draw, row.black)),
                );
            if playable {
                row_view = row_view.on_click(cx.listener(move |view, _, window, cx| {
                    view.focus.focus(window, cx);
                    view.play(&mv, cx);
                }));
            }
            list = list.child(row_view);
        }
        table = table.child(list);
        let total_shown = move_text(&total_row);
        table = table.child(
            div()
                .id("db-panel-stats-total")
                .debug_selector(|| "db-panel-stats-total".into())
                .flex()
                .items_center()
                .h(px(36.))
                .px(px(6.))
                .gap(px(6.))
                .flex_none()
                .border_t_1()
                .border_color(theme::border())
                .bg(theme::surface())
                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                .font_weight(theme::WEIGHT_BOLD)
                .text_color(theme::text_bright())
                .child(div().w(px(header_width)).flex_none().child(total_shown))
                .child(
                    div()
                        .w(px(total_width))
                        .flex_none()
                        .flex()
                        .justify_end()
                        .child(format_count(total_row.total)),
                )
                .child(div().flex_1().min_w_0().child(panel_results_bar(
                    total_row.white,
                    total_row.draw,
                    total_row.black,
                ))),
        );
        table
    }

    fn panel_games_table(
        &self,
        games: &[NormalizedGame],
        page: i32,
        total_records: usize,
        loading: bool,
        explorer: bool,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let pages = ((total_records as i32 + PANEL_PAGE_SIZE - 1) / PANEL_PAGE_SIZE).max(1);
        let page_clamped = page.clamp(1, pages);
        let mut table = div()
            .id("db-panel-games")
            .debug_selector(|| "db-panel-games".into())
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .rounded(px(theme::RADIUS_SM))
            .border_1()
            .border_color(theme::border())
            .bg(theme::surface())
            .overflow_hidden();
        let header = |label: String, width: Option<f32>, flex: bool| -> Div {
            let mut cell = div()
                .h_full()
                .flex()
                .items_center()
                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                .font_weight(theme::WEIGHT_MEDIUM)
                .text_color(theme::dimmed())
                .child(label);
            if let Some(width) = width {
                cell = cell.w(px(width)).flex_none();
            }
            if flex {
                cell = cell.flex_1().min_w_0();
            }
            cell
        };
        table = table.child(
            div()
                .flex()
                .items_center()
                .h(px(32.))
                .px(px(6.))
                .gap(px(4.))
                .flex_none()
                .border_b_1()
                .border_color(theme::border())
                .bg(theme::background())
                .child(header(t("White").to_string(), None, true))
                .child(header(t("Black").to_string(), None, true))
                .child(header(t("Date").to_string(), Some(70.), false))
                .child(header(t("Result").to_string(), Some(44.), false))
                .child(header(t("Plies").to_string(), Some(38.), false)),
        );
        if games.is_empty() {
            table = table.child(
                div()
                    .flex()
                    .items_center()
                    .justify_center()
                    .flex_1()
                    .min_h(px(80.))
                    .child(if loading {
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_SM)))
                            .text_color(theme::dimmed())
                            .child(t("Searching…"))
                    } else {
                        panel_empty_state()
                    }),
            );
        } else {
            let mut list = div()
                .id("db-panel-games-rows")
                .flex()
                .flex_col()
                .flex_1()
                .min_h_0()
                .overflow_y_scroll();
            for (index, game) in games.iter().enumerate() {
                let white = if game.white.trim().is_empty() {
                    "?"
                } else {
                    game.white.trim()
                };
                let black = if game.black.trim().is_empty() {
                    "?"
                } else {
                    game.black.trim()
                };
                let white_elo = game
                    .white_elo
                    .map(|elo| {
                        if elo == 0 {
                            t("Unrated").to_string()
                        } else {
                            elo.to_string()
                        }
                    })
                    .unwrap_or_default();
                let black_elo = game
                    .black_elo
                    .map(|elo| {
                        if elo == 0 {
                            t("Unrated").to_string()
                        } else {
                            elo.to_string()
                        }
                    })
                    .unwrap_or_default();
                let selected = self.databases.panel.selected_game == Some(index);
                let row = div()
                    .id(("db-panel-game", index))
                    .debug_selector(move || format!("db-panel-game-{index}"))
                    .role(Role::Row)
                    .aria_label(format!("{white} vs {black}"))
                    .aria_selected(selected)
                    .tab_index(0)
                    .focus(|s| s.border_1().border_color(theme::focus_ring()))
                    .flex()
                    .items_center()
                    .w_full()
                    .h(px(46.))
                    .px(px(6.))
                    .gap(px(4.))
                    .border_b_1()
                    .border_color(theme::border_subtle())
                    .cursor_pointer()
                    .when(selected, |d| d.bg(theme::primary_light()))
                    .when(!selected, |d| d.hover(|s| s.bg(theme::surface_hover())))
                    .on_click(cx.listener(move |view, _, window, cx| {
                        view.focus.focus(window, cx);
                        view.database_panel_select_game(index, cx);
                        view.database_panel_open_game(index, cx);
                    }))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .justify_center()
                            .flex_1()
                            .min_w_0()
                            .gap(px(1.))
                            .child(
                                div()
                                    .truncate()
                                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                    .font_weight(theme::WEIGHT_MEDIUM)
                                    .text_color(theme::text_bright())
                                    .child(white.to_string()),
                            )
                            .child(
                                div()
                                    .truncate()
                                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                    .text_color(theme::dimmed())
                                    .child(white_elo),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .justify_center()
                            .flex_1()
                            .min_w_0()
                            .gap(px(1.))
                            .child(
                                div()
                                    .truncate()
                                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                    .font_weight(theme::WEIGHT_MEDIUM)
                                    .text_color(theme::text_bright())
                                    .child(black.to_string()),
                            )
                            .child(
                                div()
                                    .truncate()
                                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                    .text_color(theme::dimmed())
                                    .child(black_elo),
                            ),
                    )
                    .child(
                        div()
                            .w(px(70.))
                            .flex_none()
                            .truncate()
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .text_color(theme::dimmed())
                            .child(game.date.clone().unwrap_or_default()),
                    )
                    .child(
                        div()
                            .w(px(44.))
                            .flex_none()
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .text_color(theme::text())
                            .child(outcome_text(&game.result).to_string()),
                    )
                    .child(
                        div()
                            .w(px(38.))
                            .flex_none()
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .text_color(theme::dimmed())
                            .child(
                                game.ply_count
                                    .map(|plies| plies.to_string())
                                    .unwrap_or_else(|| "—".into()),
                            ),
                    );
                list = list.child(row);
            }
            table = table.child(list);
        }
        let prev = icon_button("db-panel-prev", "chevron-left", "Previous page", false, 24.)
            .debug_selector(|| "db-panel-prev".into())
            .when(page_clamped <= 1, |d| d.opacity(0.35))
            .on_click(cx.listener(move |view, _, _, cx| {
                if page_clamped > 1 {
                    view.database_panel_page(page_clamped - 1, cx);
                }
            }));
        let next = icon_button("db-panel-next", "chevron-right", "Next page", false, 24.)
            .debug_selector(|| "db-panel-next".into())
            .when(page_clamped >= pages, |d| d.opacity(0.35))
            .on_click(cx.listener(move |view, _, _, cx| {
                if page_clamped < pages {
                    view.database_panel_page(page_clamped + 1, cx);
                }
            }));
        let _ = explorer;
        table = table.child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap(px(6.))
                .flex_none()
                .px(px(6.))
                .py(px(4.))
                .border_t_1()
                .border_color(theme::border())
                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                .text_color(theme::dimmed())
                .child(format!("{} / {}", page_clamped, pages))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(4.))
                        .child(prev)
                        .child(next),
                ),
        );
        table
    }

    fn panel_local_options(&self, cx: &mut Context<Self>) -> Div {
        let fields = &self.databases.panel_fields;
        let local = &self.databases.panel.local;
        let text_field = |label: &'static str, field: Entity<TextField>| {
            panel_labeled_field(t(label).to_string(), field, None)
        };
        let elo_group =
            |label: &'static str, min: Entity<TextField>, max: Entity<TextField>| -> Div {
                div()
                    .flex()
                    .flex_col()
                    .gap(px(3.))
                    .flex_1()
                    .min_w(px(200.))
                    .child(panel_field_label(t(label)))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.))
                            .child(div().flex_1().min_w_0().child(min))
                            .child(div().flex_1().min_w_0().child(max)),
                    )
            };
        let sides_chip =
            |id: &'static str, label: &'static str, sides: Sides, cx: &mut Context<Self>| {
                option_chip(id, t(label), local.sides == sides)
                    .debug_selector(move || id.into())
                    .on_click(cx.listener(move |view, _, _, cx| {
                        view.database_panel_set_local_options(
                            |options| options.sides = sides.clone(),
                            cx,
                        );
                    }))
            };
        let result_chip = |id: &'static str,
                           label: &'static str,
                           value: Option<&'static str>,
                           cx: &mut Context<Self>| {
            let selected = local.outcome.as_deref() == value;
            option_chip(id, t(label), selected)
                .debug_selector(move || id.into())
                .on_click(cx.listener(move |view, _, _, cx| {
                    view.database_panel_set_outcome(value.map(str::to_string), cx);
                }))
        };
        div()
            .flex()
            .flex_col()
            .gap(px(12.))
            .w_full()
            .min_w_0()
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .content_start()
                    .items_end()
                    .gap(px(8.))
                    .child(text_field("Player 1", fields.local_player1.clone()))
                    .child(text_field("Player 2", fields.local_player2.clone())),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .content_start()
                    .items_end()
                    .gap(px(8.))
                    .child(elo_group(
                        "Player 1 ELO",
                        fields.local_elo1_min.clone(),
                        fields.local_elo1_max.clone(),
                    ))
                    .child(elo_group(
                        "Player 2 ELO",
                        fields.local_elo2_min.clone(),
                        fields.local_elo2_max.clone(),
                    )),
            )
            .child(text_field("Tournament / Event", fields.local_event.clone()))
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .content_start()
                    .items_end()
                    .gap(px(8.))
                    .child(text_field("From", fields.local_from.clone()))
                    .child(text_field("To", fields.local_to.clone())),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(4.))
                    .child(panel_field_label(t("Sides")))
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .content_start()
                            .items_center()
                            .gap(px(4.))
                            .child(sides_chip(
                                "db-panel-local-sides-white",
                                "White",
                                Sides::WhiteBlack,
                                cx,
                            ))
                            .child(sides_chip(
                                "db-panel-local-sides-black",
                                "Black",
                                Sides::BlackWhite,
                                cx,
                            ))
                            .child(sides_chip(
                                "db-panel-local-sides-any",
                                "Any",
                                Sides::Any,
                                cx,
                            )),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(4.))
                    .child(panel_field_label(t("Result")))
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .content_start()
                            .items_center()
                            .gap(px(4.))
                            .child(result_chip("db-panel-local-result-any", "Any", None, cx))
                            .child(result_chip(
                                "db-panel-local-result-white",
                                "White wins",
                                Some("1-0"),
                                cx,
                            ))
                            .child(result_chip(
                                "db-panel-local-result-black",
                                "Black wins",
                                Some("0-1"),
                                cx,
                            ))
                            .child(result_chip(
                                "db-panel-local-result-draw",
                                "Draw",
                                Some("1/2-1/2"),
                                cx,
                            )),
                    ),
            )
    }

    fn panel_lichess_options(&self, cx: &mut Context<Self>) -> Div {
        let options = &self.databases.panel_options.lichess;
        let fields = &self.databases.panel_fields;
        let mut speeds_row = div()
            .flex()
            .flex_wrap()
            .content_start()
            .items_center()
            .gap(px(4.));
        for (index, speed) in LichessGameSpeed::ALL.into_iter().enumerate() {
            let selected = options
                .speeds
                .as_ref()
                .is_some_and(|speeds| speeds.contains(&speed));
            let (label, icon_name) = match speed {
                LichessGameSpeed::UltraBullet => (t("UltraBullet"), Some("chevrons-right")),
                LichessGameSpeed::Bullet => (t("Bullet"), Some("chevron-right")),
                LichessGameSpeed::Blitz => (t("Blitz"), Some("flame")),
                LichessGameSpeed::Rapid => (t("Rapid"), Some("hourglass-high")),
                LichessGameSpeed::Classical => (t("Classical"), Some("clock-hour-4")),
                LichessGameSpeed::Correspondence => (t("Correspondence"), Some("send")),
            };
            let key = speed.as_str();
            speeds_row = speeds_row.child(
                panel_toggle_chip(
                    ("db-panel-speed", index),
                    label.to_string(),
                    selected,
                    icon_name,
                    78.,
                )
                .debug_selector(move || format!("db-panel-speed-{key}"))
                .on_click(cx.listener(move |view, _, _, cx| {
                    view.database_panel_toggle_speed(speed, cx);
                })),
            );
        }
        let mut ratings_row = div()
            .flex()
            .flex_wrap()
            .content_start()
            .items_center()
            .gap(px(4.));
        for rating in LichessRating::ALL {
            let selected = options
                .ratings
                .as_ref()
                .is_some_and(|ratings| ratings.contains(&rating));
            let value = rating.as_u32();
            let label = if value == 0 {
                "400".to_string()
            } else {
                value.to_string()
            };
            let key = value;
            ratings_row = ratings_row.child(
                panel_toggle_chip(
                    ("db-panel-rating", value as usize),
                    label,
                    selected,
                    None,
                    46.,
                )
                .debug_selector(move || format!("db-panel-rating-{key}"))
                .on_click(cx.listener(move |view, _, _, cx| {
                    view.database_panel_toggle_rating(rating, cx);
                })),
            );
        }
        let color = options.color.unwrap_or(PlayerColor::White);
        let color_control = segment_group([
            segment("db-panel-color-white", "White", color == PlayerColor::White)
                .debug_selector(|| "db-panel-color-white".into())
                .on_click(cx.listener(|view, _, _, cx| {
                    view.database_panel_set_color(PlayerColor::White, cx);
                })),
            segment("db-panel-color-black", "Black", color == PlayerColor::Black)
                .debug_selector(|| "db-panel-color-black".into())
                .on_click(cx.listener(|view, _, _, cx| {
                    view.database_panel_set_color(PlayerColor::Black, cx);
                })),
        ]);
        div()
            .flex()
            .flex_col()
            .gap(px(14.))
            .w_full()
            .min_w_0()
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(6.))
                    .child(panel_field_label(t("Time control")))
                    .child(speeds_row),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(6.))
                    .child(panel_field_label(t("Average rating")))
                    .child(ratings_row),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .content_start()
                    .items_end()
                    .gap(px(8.))
                    .child(panel_labeled_field(
                        t("Since").to_string(),
                        fields.lichess_since.clone(),
                        None,
                    ))
                    .child(panel_labeled_field(
                        t("Until").to_string(),
                        fields.lichess_until.clone(),
                        None,
                    )),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .content_start()
                    .items_end()
                    .gap(px(8.))
                    .child(panel_labeled_field(
                        t("Player").to_string(),
                        fields.lichess_player.clone(),
                        None,
                    ))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(3.))
                            .w(px(170.))
                            .flex_none()
                            .child(panel_field_label(t("Color")))
                            .child(color_control),
                    ),
            )
    }

    fn panel_masters_options(&self) -> Div {
        let fields = &self.databases.panel_fields;
        div()
            .flex()
            .flex_col()
            .gap(px(14.))
            .w_full()
            .min_w_0()
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .content_start()
                    .items_end()
                    .gap(px(8.))
                    .child(panel_labeled_field(
                        t("Since").to_string(),
                        fields.masters_since.clone(),
                        None,
                    ))
                    .child(panel_labeled_field(
                        t("Until").to_string(),
                        fields.masters_until.clone(),
                        None,
                    )),
            )
    }

    pub(crate) fn database_panel(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        let panel = &self.databases.panel;
        let source = panel.source;
        let tab = panel.tab;
        let ready: Vec<DatabaseEntry> = self
            .databases
            .entries
            .iter()
            .filter(|entry| entry.ready().is_some())
            .cloned()
            .collect();
        let token_missing = source.is_explorer() && self.panel_explorer_token().is_none();
        let missing_reference = source == DbPanelSource::Local && panel.reference.is_none();
        let loading = match source {
            DbPanelSource::Local => match tab {
                DbPanelTab::Stats => panel.loading_stats,
                DbPanelTab::Games => panel.loading_games,
                DbPanelTab::Options => false,
            },
            _ => panel.explorer_loading && tab != DbPanelTab::Options,
        };
        let mut root = div()
            .id("db-panel")
            .debug_selector(|| "db-panel".into())
            .flex()
            .flex_col()
            .gap(px(8.))
            .flex_1()
            .min_h_0()
            .min_w_0()
            .w_full();

        let mut source_segments = Vec::new();
        for (index, option) in [
            DbPanelSource::Local,
            DbPanelSource::LichessAll,
            DbPanelSource::LichessMasters,
        ]
        .into_iter()
        .enumerate()
        {
            let active = source == option;
            let key = option.key();
            source_segments.push(
                segment(("db-panel-source", index), option.label(), active)
                    .debug_selector(move || format!("db-panel-source-{key}"))
                    .on_click(cx.listener(move |view, _, _, cx| {
                        view.database_panel_set_source(option, cx);
                    })),
            );
        }
        let mut left = div()
            .flex()
            .items_center()
            .flex_wrap()
            .content_start()
            .gap(px(8.))
            .min_w_0()
            .child(segment_group(source_segments));
        if source == DbPanelSource::Local {
            let selected_title = panel
                .reference
                .as_ref()
                .and_then(|path| ready.iter().find(|entry| entry.path == *path))
                .map(DatabaseEntry::title)
                .unwrap_or_else(|| t("add a database").to_string());
            let open = self.databases.panel_reference_open;
            let trigger = select_trigger(
                "db-panel-reference-select",
                t("Reference database"),
                selected_title,
                open,
            )
            .debug_selector(|| "db-panel-reference-select".into())
            .w(px(190.))
            .on_click(cx.listener(|view, _, _, cx| {
                view.databases.panel_reference_open = !view.databases.panel_reference_open;
                cx.notify();
            }));
            left = left.child(div().w(px(190.)).flex_none().child(trigger));
        }
        let mut header = div()
            .flex()
            .items_center()
            .justify_between()
            .flex_wrap()
            .content_start()
            .gap(px(8.))
            .w_full()
            .min_w_0()
            .child(left);
        if tab != DbPanelTab::Options {
            let matches = self.panel_header_match_count();
            header = header.child(
                div()
                    .whitespace_nowrap()
                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                    .text_color(theme::text())
                    .child(format!("{} {}", format_count(matches), t("matches"))),
            );
        }
        root = root.child(header);
        if source == DbPanelSource::Local && self.databases.panel_reference_open {
            let mut list = div()
                .id("db-panel-reference-list")
                .debug_selector(|| "db-panel-reference-list".into())
                .flex()
                .flex_col()
                .gap(px(2.))
                .p(px(4.))
                .rounded(px(theme::RADIUS_SM))
                .border_1()
                .border_color(theme::border())
                .bg(theme::overlay());
            if ready.is_empty() {
                list = list.child(
                    div()
                        .px(px(6.))
                        .py(px(4.))
                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                        .text_color(theme::dimmed())
                        .child(t("No games found")),
                );
            }
            for (index, entry) in ready.iter().enumerate() {
                let active = panel.reference.as_ref() == Some(&entry.path);
                let path = entry.path.clone();
                list = list.child(
                    select_option(("db-panel-ref-option", index), entry.title(), active)
                        .debug_selector(move || format!("db-panel-ref-{index}"))
                        .on_click(cx.listener(move |view, _, _, cx| {
                            cx.stop_propagation();
                            view.databases.panel_reference_open = false;
                            view.database_set_reference(Some(path.clone()), cx);
                        })),
                );
            }
            root = root.child(list);
        }
        root = root.child(
            div()
                .id("db-panel-loader")
                .debug_selector(|| "db-panel-loader".into())
                .h(px(4.))
                .w_full()
                .flex_none()
                .rounded_full()
                .overflow_hidden()
                .bg(if loading {
                    theme::surface_hover()
                } else {
                    theme::surface_hover().opacity(0.0)
                })
                .when(loading, |d| {
                    d.child(
                        div()
                            .h_full()
                            .w(relative(0.4))
                            .rounded_full()
                            .bg(theme::primary()),
                    )
                }),
        );
        let mut tabs_row = div().flex().items_center().gap(px(4.)).flex_none();
        for option in [DbPanelTab::Stats, DbPanelTab::Games, DbPanelTab::Options] {
            let active = tab == option;
            let key = option.key();
            tabs_row = tabs_row.child(
                chip_button(
                    match option {
                        DbPanelTab::Stats => "db-panel-tab-stats",
                        DbPanelTab::Games => "db-panel-tab-games",
                        DbPanelTab::Options => "db-panel-tab-options",
                    },
                    t(option.label()).to_string(),
                    active,
                )
                .debug_selector(move || format!("db-panel-tab-{key}"))
                .on_click(cx.listener(move |view, _, window, cx| {
                    view.focus.focus(window, cx);
                    view.database_panel_tab(option, cx);
                })),
            );
        }
        root = root.child(tabs_row);

        let mut body = div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .gap(px(8.))
            .w_full();
        if missing_reference {
            body = body.child(self.panel_no_database_warning(cx));
        } else if token_missing {
            body = body.child(self.panel_auth_warning(cx));
        } else {
            match tab {
                DbPanelTab::Options => {
                    let mut options = div()
                        .id("db-panel-options")
                        .debug_selector(|| "db-panel-options".into())
                        .flex()
                        .flex_col()
                        .flex_1()
                        .min_h_0()
                        .min_w_0()
                        .overflow_y_scroll()
                        .pr(px(4.));
                    options = match source {
                        DbPanelSource::Local => options.child(self.panel_local_options(cx)),
                        DbPanelSource::LichessAll => options.child(self.panel_lichess_options(cx)),
                        DbPanelSource::LichessMasters => {
                            options.child(self.panel_masters_options())
                        }
                    };
                    body = body.child(options);
                }
                DbPanelTab::Stats => {
                    let error = if source == DbPanelSource::Local {
                        panel.stats_error.clone()
                    } else {
                        panel.explorer_error.clone()
                    };
                    if let Some(error) = error {
                        body =
                            body.child(alert_box(error, theme::danger(), Some("alert-triangle")));
                    } else {
                        let rows = if source == DbPanelSource::Local {
                            opening_rows_from_positions(&panel.stats)
                        } else {
                            panel.explorer_openings.clone()
                        };
                        if loading {
                            body = body.child(
                                div()
                                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                    .text_color(theme::dimmed())
                                    .child(t("Searching…")),
                            );
                        }
                        if rows.is_empty() {
                            if !loading {
                                body = body.child(panel_empty_state());
                            }
                        } else {
                            body = body.child(self.panel_stats_table(&rows, cx));
                        }
                    }
                }
                DbPanelTab::Games => {
                    let error = if source == DbPanelSource::Local {
                        panel.games_error.clone()
                    } else {
                        panel.explorer_error.clone()
                    };
                    if let Some(error) = error {
                        body =
                            body.child(alert_box(error, theme::danger(), Some("alert-triangle")));
                    } else if source == DbPanelSource::Local {
                        let games = &panel.games;
                        let total = panel
                            .games_count
                            .map(|count| count.max(0) as usize)
                            .unwrap_or(games.len());
                        body = body.child(self.panel_games_table(
                            games,
                            panel.games_page,
                            total,
                            panel.loading_games,
                            false,
                            cx,
                        ));
                    } else {
                        let all = &panel.explorer_games;
                        let total = all.len();
                        let pages = ((total as i32 + PANEL_PAGE_SIZE - 1) / PANEL_PAGE_SIZE).max(1);
                        let page = panel.explorer_games_page.clamp(1, pages);
                        let start = ((page - 1) * PANEL_PAGE_SIZE) as usize;
                        let end = (start + PANEL_PAGE_SIZE as usize).min(total);
                        let visible = if start < total {
                            &all[start..end]
                        } else {
                            &[][..]
                        };
                        body = body.child(self.panel_games_table(
                            visible,
                            page,
                            total,
                            panel.explorer_loading,
                            true,
                            cx,
                        ));
                    }
                }
            }
        }
        root.child(body)
    }

    fn header_cell(
        &self,
        label: String,
        flex_1: bool,
        width: Option<f32>,
        align_right: bool,
    ) -> Div {
        let mut cell = div()
            .flex()
            .items_center()
            .h_full()
            .px(px(4.))
            .text_size(px(theme::scaled_font(theme::FONT_XS)))
            .font_weight(theme::WEIGHT_MEDIUM)
            .text_color(theme::dimmed())
            .child(label);
        if flex_1 {
            cell = cell.flex_1().min_w_0();
        }
        if let Some(width) = width {
            cell = cell.w(px(scaled_layout(width))).flex_none();
        }
        if align_right {
            cell = cell.justify_end();
        }
        cell
    }

    #[allow(clippy::too_many_arguments)]
    fn sort_header_cell(
        &self,
        id: &'static str,
        label: &'static str,
        active: bool,
        direction: &SortDirection,
        flex_1: bool,
        width: Option<f32>,
        align_right: bool,
        cx: &mut Context<Self>,
        action: impl Fn(&mut Workspace, &mut Context<Workspace>) + 'static,
    ) -> Stateful<Div> {
        let arrow = if active {
            Some(match direction {
                SortDirection::Asc => "arrow-up-right",
                SortDirection::Desc => "arrow-down-right",
            })
        } else {
            None
        };
        let color = if active {
            theme::text_bright()
        } else {
            theme::dimmed()
        };
        let mut cell = div()
            .id(id)
            .role(Role::ColumnHeader)
            .aria_label(t(label))
            .tab_index(0)
            .focus(|s| s.border_1().border_color(theme::focus_ring()))
            .flex()
            .items_center()
            .gap(px(3.))
            .h_full()
            .px(px(4.))
            .cursor_pointer()
            .rounded(px(theme::RADIUS_XS))
            .hover(|s| s.bg(theme::surface_hover()))
            .text_size(px(theme::scaled_font(theme::FONT_XS)))
            .font_weight(theme::WEIGHT_MEDIUM)
            .text_color(color)
            .child(t(label))
            .when_some(arrow, |d, arrow| d.child(icon(arrow, 12., color)))
            .on_click(cx.listener(move |view, _, window, cx| {
                view.focus.focus(window, cx);
                action(view, cx);
            }));
        if flex_1 {
            cell = cell.flex_1().min_w_0();
        }
        if let Some(width) = width {
            cell = cell.w(px(scaled_layout(width))).flex_none();
        }
        if align_right {
            cell = cell.justify_end();
        }
        cell
    }

    fn database_game_row(
        &self,
        index: usize,
        game: &NormalizedGame,
        selected: bool,
        checked: bool,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let id = game.id;
        let label = format!(
            "{} {} vs {} {}, {} {}",
            game.white,
            game.white_elo.unwrap_or_default(),
            game.black,
            game.black_elo.unwrap_or_default(),
            outcome_text(&game.result),
            game.date.clone().unwrap_or_default()
        );
        let mut row = div()
            .id(("db-game-row", index))
            .debug_selector(move || format!("db-game-row-{index}"))
            .role(Role::Row)
            .aria_label(label)
            .aria_selected(selected)
            .tab_index(0)
            .focus(|s| s.border_1().border_color(theme::focus_ring()))
            .flex()
            .items_center()
            .w_full()
            .h(px(scaled_layout(GAME_ROW_HEIGHT)))
            .px(px(6.))
            .gap(px(4.))
            .border_b_1()
            .border_color(theme::border_subtle())
            .cursor_pointer()
            .when(selected, |d| d.bg(theme::primary_light()))
            .when(!selected, |d| d.hover(|s| s.bg(theme::surface_hover())))
            .on_click(
                cx.listener(move |view, event: &gpui::ClickEvent, window, cx| {
                    view.focus.focus(window, cx);
                    if event.click_count() >= 2 {
                        view.database_open_game_index(index, cx);
                    } else {
                        view.database_select_game(index, cx);
                    }
                }),
            );
        let checkbox = div()
            .id(("db-game-check", id as usize))
            .debug_selector(move || format!("db-game-check-{id}"))
            .role(Role::CheckBox)
            .aria_label(format!(
                "{} {} {}",
                t("Select game"),
                game.white,
                game.black
            ))
            .aria_toggled(if checked {
                gpui::Toggled::True
            } else {
                gpui::Toggled::False
            })
            .tab_index(0)
            .flex()
            .items_center()
            .justify_center()
            .size(px(scaled_layout(16.)))
            .flex_none()
            .rounded(px(theme::RADIUS_XS))
            .border_1()
            .border_color(if checked {
                theme::primary()
            } else {
                theme::border()
            })
            .bg(if checked {
                theme::primary()
            } else {
                theme::background()
            })
            .cursor_pointer()
            .when(checked, |d| {
                d.child(div().size(px(8.)).rounded(px(1.)).bg(theme::text_bright()))
            })
            .on_click(cx.listener(move |view, _, window, cx| {
                cx.stop_propagation();
                view.focus.focus(window, cx);
                view.database_toggle_game_selected(id, cx);
            }));
        row = row.child(
            div()
                .w(px(scaled_layout(24.)))
                .flex_none()
                .flex()
                .items_center()
                .justify_center()
                .child(checkbox),
        );
        let white_elo = game
            .white_elo
            .map(|elo| {
                if elo == 0 {
                    t("Unrated").to_string()
                } else {
                    elo.to_string()
                }
            })
            .unwrap_or_else(|| t("Unrated").to_string());
        let black_elo = game
            .black_elo
            .map(|elo| {
                if elo == 0 {
                    t("Unrated").to_string()
                } else {
                    elo.to_string()
                }
            })
            .unwrap_or_else(|| t("Unrated").to_string());
        row = row
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_w_0()
                    .px(px(4.))
                    .child(ellipsis_text(
                        if game.white.trim().is_empty() {
                            "?"
                        } else {
                            game.white.trim()
                        },
                        theme::FONT_SM,
                        theme::text_bright(),
                    ))
                    .child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .text_color(theme::dimmed())
                            .child(white_elo),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_w_0()
                    .px(px(4.))
                    .child(ellipsis_text(
                        if game.black.trim().is_empty() {
                            "?"
                        } else {
                            game.black.trim()
                        },
                        theme::FONT_SM,
                        theme::text_bright(),
                    ))
                    .child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .text_color(theme::dimmed())
                            .child(black_elo),
                    ),
            )
            .child(
                div()
                    .w(px(scaled_layout(78.)))
                    .flex_none()
                    .px(px(4.))
                    .truncate()
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(theme::text())
                    .child(game.date.clone().unwrap_or_else(|| "—".into())),
            )
            .child(
                div()
                    .w(px(scaled_layout(48.)))
                    .flex_none()
                    .px(px(4.))
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(theme::text_bright())
                    .child(result_display(&game.result)),
            )
            .child(div().flex_1().min_w_0().px(px(4.)).child(ellipsis_text(
                if game.event.trim().is_empty() {
                    "—"
                } else {
                    game.event.trim()
                },
                theme::FONT_XS,
                theme::text(),
            )))
            .child(
                div()
                    .w(px(scaled_layout(42.)))
                    .flex_none()
                    .px(px(4.))
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(theme::text())
                    .child(
                        game.ply_count
                            .map(|count| count.to_string())
                            .unwrap_or_else(|| "—".into()),
                    ),
            )
            .child(div().flex_1().min_w_0().px(px(4.)).child(ellipsis_text(
                if game.site.trim().is_empty() {
                    "—"
                } else {
                    game.site.trim()
                },
                theme::FONT_XS,
                theme::dimmed(),
            )));
        row
    }

    fn database_player_row(
        &self,
        index: usize,
        player: &Player,
        selected: bool,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let name = player.name.clone().unwrap_or_default();
        div()
            .id(("db-player-row", index))
            .debug_selector(move || format!("db-player-row-{index}"))
            .role(Role::Row)
            .aria_label(name.clone())
            .aria_selected(selected)
            .tab_index(0)
            .focus(|s| s.border_1().border_color(theme::focus_ring()))
            .flex()
            .items_center()
            .w_full()
            .h(px(scaled_layout(PLAYER_ROW_HEIGHT)))
            .px(px(6.))
            .gap(px(4.))
            .border_b_1()
            .border_color(theme::border_subtle())
            .cursor_pointer()
            .when(selected, |d| d.bg(theme::primary_light()))
            .when(!selected, |d| d.hover(|s| s.bg(theme::surface_hover())))
            .on_click(cx.listener(move |view, _, window, cx| {
                view.focus.focus(window, cx);
                view.database_select_player(index, cx);
            }))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .px(px(4.))
                    .truncate()
                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                    .text_color(theme::text_bright())
                    .child(name),
            )
            .child(
                div()
                    .w(px(scaled_layout(80.)))
                    .flex_none()
                    .px(px(4.))
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(theme::text())
                    .child(
                        player
                            .elo
                            .map(|elo| elo.to_string())
                            .unwrap_or_else(|| "—".into()),
                    ),
            )
    }

    fn database_tournament_row(
        &self,
        index: usize,
        event: &Event,
        selected: bool,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let name = event.name.clone().unwrap_or_default();
        div()
            .id(("db-tournament-row", index))
            .debug_selector(move || format!("db-tournament-row-{index}"))
            .role(Role::Row)
            .aria_label(name.clone())
            .aria_selected(selected)
            .tab_index(0)
            .focus(|s| s.border_1().border_color(theme::focus_ring()))
            .flex()
            .items_center()
            .w_full()
            .h(px(scaled_layout(TOURNAMENT_ROW_HEIGHT)))
            .px(px(6.))
            .gap(px(4.))
            .border_b_1()
            .border_color(theme::border_subtle())
            .cursor_pointer()
            .when(selected, |d| d.bg(theme::primary_light()))
            .when(!selected, |d| d.hover(|s| s.bg(theme::surface_hover())))
            .on_click(cx.listener(move |view, _, window, cx| {
                view.focus.focus(window, cx);
                view.database_select_tournament(index, cx);
            }))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .px(px(4.))
                    .truncate()
                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                    .text_color(theme::text_bright())
                    .child(if name.trim().is_empty() {
                        "—".to_string()
                    } else {
                        name
                    }),
            )
            .child(
                div()
                    .w(px(scaled_layout(80.)))
                    .flex_none()
                    .px(px(4.))
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(theme::text())
                    .child(format_number(event.games_count)),
            )
    }

    fn database_tournament_game_row(
        &self,
        id: i32,
        game: &NormalizedGame,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let white = if game.white.trim().is_empty() {
            "?"
        } else {
            game.white.trim()
        };
        let black = if game.black.trim().is_empty() {
            "?"
        } else {
            game.black.trim()
        };
        div()
            .id(("db-tournament-game", id as usize))
            .debug_selector(move || format!("db-tournament-game-{id}"))
            .role(Role::Row)
            .aria_label(format!("{white} vs {black}"))
            .tab_index(0)
            .focus(|s| s.border_1().border_color(theme::focus_ring()))
            .flex()
            .items_center()
            .w_full()
            .gap(px(4.))
            .h(px(scaled_layout(34.)))
            .px(px(6.))
            .border_b_1()
            .border_color(theme::border_subtle())
            .cursor_pointer()
            .hover(|s| s.bg(theme::surface_hover()))
            .on_click(cx.listener(move |view, _, window, cx| {
                view.focus.focus(window, cx);
                view.database_open_tournament_game(id, cx);
            }))
            .child(icon("eye", 14., theme::primary_light_text()))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(theme::text_bright())
                    .child(format!("{white} – {black}")),
            )
            .child(
                div()
                    .w(px(scaled_layout(72.)))
                    .flex_none()
                    .truncate()
                    .text_size(px(theme::scaled_font(10.)))
                    .text_color(theme::dimmed())
                    .child(game.date.clone().unwrap_or_default()),
            )
            .child(
                div()
                    .w(px(scaled_layout(34.)))
                    .flex_none()
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(theme::text())
                    .child(result_display(&game.result)),
            )
    }

    fn database_preview_board(&self, tree: &Tree, width: f32) -> Div {
        let (light, dark) = self.theme.colors();
        let piece_set = self.piece_set();
        let board_image = crate::board_images::background_path(&self.preferences.board_image);
        let pieces = position(&tree.fen());
        let last = crate::pages::board::last_move_squares(tree);
        let side = px(width / 8.);
        let side_px = f32::from(side);
        let mut board = div()
            .relative()
            .flex()
            .flex_col()
            .size(px(width))
            .flex_none()
            .rounded(px(theme::RADIUS_SM))
            .overflow_hidden()
            .border_1()
            .border_color(theme::border());
        if let Some(path) = board_image {
            board = board.child(gpui::img(path).absolute().inset_0().size_full());
        }
        for rank in 0..8 {
            let mut row = div().flex().h(side);
            for file in 0..8 {
                let i = index(rank * 8 + file, false);
                let piece = pieces[i];
                let base = if (rank + file) % 2 == 0 { light } else { dark };
                let is_last = last.is_some_and(|(from, to)| from == i || to == i);
                let color = if is_last {
                    theme::mix(base, theme::BLUE_5, theme::LAST_MOVE_ALPHA)
                } else {
                    base
                };
                let mut tile = div()
                    .relative()
                    .flex()
                    .items_center()
                    .justify_center()
                    .size(side)
                    .when(board_image.is_none() || is_last, |t| {
                        t.bg(if board_image.is_some() {
                            gpui::rgb(color).opacity(0.55)
                        } else {
                            gpui::rgb(color)
                        })
                    });
                if piece != ' ' {
                    tile = tile.child(gpui::img(piece_path(piece_set, piece)).size(px(side_px)));
                }
                row = row.child(tile);
            }
            board = board.child(row);
        }
        board
    }

    fn database_game_header(&self, game: &NormalizedGame) -> Div {
        let white_elo = game
            .white_elo
            .filter(|elo| *elo > 0)
            .map(|elo| format!(" ({elo})"))
            .unwrap_or_else(|| format!(" ({})", t("Unrated")));
        let black_elo = game
            .black_elo
            .filter(|elo| *elo > 0)
            .map(|elo| format!(" ({elo})"))
            .unwrap_or_else(|| format!(" ({})", t("Unrated")));
        let mut details = Vec::new();
        if !game.event.trim().is_empty() {
            details.push(game.event.trim().to_string());
        }
        if !game.site.trim().is_empty() {
            details.push(game.site.trim().to_string());
        }
        if let Some(date) = &game.date
            && !date.trim().is_empty()
        {
            details.push(date.clone());
        }
        if let Some(round) = &game.round
            && !round.trim().is_empty()
        {
            details.push(format!("{} {round}", t("Round")));
        }
        div()
            .flex()
            .flex_col()
            .gap(px(4.))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(6.))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.))
                            .flex_1()
                            .min_w_0()
                            .child(
                                div()
                                    .size(px(12.))
                                    .rounded(px(2.))
                                    .border_1()
                                    .border_color(theme::border())
                                    .bg(gpui::rgb(theme::DARK_0)),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                    .font_weight(theme::WEIGHT_SEMIBOLD)
                                    .text_color(theme::text_bright())
                                    .child(format!(
                                        "{}{white_elo}",
                                        if game.white.trim().is_empty() {
                                            "?"
                                        } else {
                                            game.white.trim()
                                        }
                                    )),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_SM)))
                            .font_weight(theme::WEIGHT_SEMIBOLD)
                            .text_color(theme::text_bright())
                            .child(result_display(&game.result)),
                    ),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(6.))
                    .child(
                        div()
                            .size(px(12.))
                            .rounded(px(2.))
                            .border_1()
                            .border_color(theme::border())
                            .bg(gpui::rgb(theme::DARK_9)),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .text_size(px(theme::scaled_font(theme::FONT_SM)))
                            .font_weight(theme::WEIGHT_SEMIBOLD)
                            .text_color(theme::text_bright())
                            .child(format!(
                                "{}{black_elo}",
                                if game.black.trim().is_empty() {
                                    "?"
                                } else {
                                    game.black.trim()
                                }
                            )),
                    ),
            )
            .child(
                div()
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(theme::dimmed())
                    .child(details.join(" · ")),
            )
    }
}

fn sort_tournament_games(
    games: &mut [NormalizedGame],
    sort: TournamentSortField,
    direction: &SortDirection,
) {
    games.sort_by(|a, b| {
        let ordering = match sort {
            TournamentSortField::Date => match (&a.date, &b.date) {
                (Some(left), Some(right)) => left.cmp(right),
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (None, None) => a.id.cmp(&b.id),
            },
            TournamentSortField::PlyCount => a
                .ply_count
                .unwrap_or_default()
                .cmp(&b.ply_count.unwrap_or_default()),
        }
        .then_with(|| a.id.cmp(&b.id));
        match direction {
            SortDirection::Asc => ordering,
            SortDirection::Desc => ordering.reverse(),
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bind_keys;
    use crate::catalog::test_support::{MockReply, TestHttp};
    use crate::player_card::PlayerCardSource;
    use async_trait::async_trait;
    use ec_accounts::{HttpError, HttpRequest, HttpResponse};
    use gpui::{Entity, TestAppContext, VisualTestContext};
    use std::path::Path;

    struct FideHttp;

    #[async_trait]
    impl ec_accounts::HttpClient for FideHttp {
        async fn send(
            &self,
            _request: HttpRequest,
            _cancel: &ec_accounts::CancelToken,
        ) -> Result<HttpResponse, HttpError> {
            Ok(HttpResponse {
                status: 200,
                status_text: "OK".into(),
                url: "https://lichess.org/api/fide/player".into(),
                headers: Default::default(),
                body: br#"[{"id":123,"name":"Carlsen","federation":"NOR","title":"GM","year":1990,"standard":2837,"rapid":2818,"blitz":2854}]"#.to_vec(),
            })
        }
    }

    struct FideOffline;

    #[async_trait]
    impl ec_accounts::HttpClient for FideOffline {
        async fn send(
            &self,
            _request: HttpRequest,
            _cancel: &ec_accounts::CancelToken,
        ) -> Result<HttpResponse, HttpError> {
            Err(HttpError::Transport("fide lookup disabled in tests".into()))
        }
    }

    const FIXTURE_PGN: &str = r#"[Event "Alpha"]
[Site "Lisboa"]
[White "Carlsen"]
[Black "Kasparov"]
[Date "2026.01.10"]
[WhiteElo "2800"]
[BlackElo "2851"]
[Result "1-0"]

1. e4 e5 1-0

[Event "Alpha"]
[Site "https://lichess.org/abcdefgh"]
[White "Nakamura"]
[Black "Carlsen"]
[Date "2026.02.10"]
[WhiteElo "3100"]
[BlackElo "2800"]
[Result "0-1"]

1. e4 e5 0-1

[Event "Beta"]
[Site "Chess.com"]
[White "Carlsen"]
[Black "Caruana"]
[Date "2026.03.10"]
[WhiteElo "2800"]
[BlackElo "2750"]
[Result "1/2-1/2"]

1. e4 e5 1/2-1/2
"#;

    fn write_fixture(dir: &Path) -> PathBuf {
        let path = dir.join("fixture.pgn");
        std::fs::write(&path, FIXTURE_PGN).unwrap();
        path
    }

    fn open_workspace<'a>(
        cx: &'a mut TestAppContext,
        profile: &Path,
    ) -> (Entity<Workspace>, &'a mut VisualTestContext) {
        cx.update(bind_keys);
        cx.add_window_view(|window, cx| {
            let mut view = Workspace::new(cx);
            view.load_database_state_from_dir(profile.to_path_buf(), cx);
            view.fide_http = Arc::new(FideOffline);
            view.focus.focus(window, cx);
            view
        })
    }

    #[track_caller]
    fn wait_until(
        cx: &mut VisualTestContext,
        workspace: &Entity<Workspace>,
        mut check: impl FnMut(&Workspace, &App) -> bool,
    ) {
        let caller = std::panic::Location::caller();
        let deadline = Instant::now() + Duration::from_secs(40);
        loop {
            cx.executor().advance_clock(Duration::from_millis(25));
            cx.run_until_parked();
            if workspace.read_with(cx, |view, app| check(view, app)) {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for database state (line {})",
                caller.line()
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[track_caller]
    fn click_id(cx: &mut VisualTestContext, id: &'static str) {
        let Some(bounds) = cx.debug_bounds(id) else {
            panic!("missing debug bounds for {id}");
        };
        cx.simulate_click(bounds.center(), Default::default());
        cx.run_until_parked();
    }

    fn start_import_and_wait(
        workspace: &Entity<Workspace>,
        cx: &mut VisualTestContext,
        pgn: &Path,
        title: &str,
        description: &str,
    ) -> PathBuf {
        workspace.update(cx, |view, cx| {
            view.database_start_import_files(
                vec![pgn.to_path_buf()],
                title.to_string(),
                description.to_string(),
                cx,
            );
        });
        wait_until(cx, workspace, |view, _| {
            view.databases.job.is_none()
                && !view.databases.list_loading
                && view.databases.entries.iter().any(|entry| {
                    entry
                        .info
                        .as_ref()
                        .is_some_and(|info| !info.needs_conversion && info.title == title)
                })
        });
        workspace.read_with(cx, |view, _| {
            view.databases
                .entries
                .iter()
                .find(|entry| {
                    entry
                        .info
                        .as_ref()
                        .is_some_and(|info| !info.needs_conversion && info.title == title)
                })
                .unwrap()
                .path
                .clone()
        })
    }

    fn all_games_query() -> GameQuery {
        GameQuery {
            options: Some(QueryOptions {
                skip_count: true,
                page: None,
                page_size: None,
                sort: GameSort::Id,
                direction: SortDirection::Asc,
            }),
            ..Default::default()
        }
    }

    fn blocking_games(
        workspace: &Entity<Workspace>,
        cx: &VisualTestContext,
        path: &Path,
        query: GameQuery,
    ) -> Vec<NormalizedGame> {
        let service = workspace.read_with(cx, |view, _| Arc::clone(&view.databases.service));
        service
            .runtime
            .block_on(service.db.get_games(path.to_path_buf(), query))
            .unwrap()
            .data
    }

    fn blocking_info(
        workspace: &Entity<Workspace>,
        cx: &VisualTestContext,
        path: &Path,
    ) -> DatabaseInfo {
        let service = workspace.read_with(cx, |view, _| Arc::clone(&view.databases.service));
        service
            .runtime
            .block_on(service.db.get_db_info(path.to_path_buf()))
            .unwrap()
    }

    fn set_game_field(
        workspace: &Entity<Workspace>,
        cx: &mut VisualTestContext,
        which: &str,
        value: &str,
    ) {
        workspace.update(cx, |view, cx| {
            let field = match which {
                "player1" => &view.databases.game_filter_fields.player1,
                "player2" => &view.databases.game_filter_fields.player2,
                "elo1_min" => &view.databases.game_filter_fields.elo1_min,
                "elo1_max" => &view.databases.game_filter_fields.elo1_max,
                "elo2_min" => &view.databases.game_filter_fields.elo2_min,
                "elo2_max" => &view.databases.game_filter_fields.elo2_max,
                "event" => &view.databases.game_filter_fields.event,
                "from" => &view.databases.game_filter_fields.from,
                "to" => &view.databases.game_filter_fields.to,
                _ => panic!("unknown field"),
            };
            field.update(cx, |field, cx| field.set_text(value.to_string(), cx));
            view.database_apply_filters(cx);
        });
    }

    #[gpui::test]
    fn database_player_profile_tabs_openings_and_fide_dialog(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let pgn = write_fixture(scratch.path());
        let (workspace, cx) = open_workspace(cx, profile.path());
        let db_path = start_import_and_wait(&workspace, cx, &pgn, "Profile DB", "");
        workspace.update(cx, |view, cx| {
            view.fide_http = Arc::new(FideHttp);
            view.database_open_view(db_path.clone(), cx)
        });
        wait_until(cx, &workspace, |view, _| {
            view.databases
                .view
                .as_ref()
                .is_some_and(|view| !view.games_loading && view.games.len() == 3)
        });
        click_id(cx, "db-tab-players");
        wait_until(cx, &workspace, |view, _| {
            view.databases.view.as_ref().is_some_and(|view| {
                view.tab == DbTab::Players && !view.players_loading && !view.players.is_empty()
            })
        });
        click_id(cx, "db-player-row-0");
        wait_until(cx, &workspace, |view, _| {
            view.databases.view.as_ref().is_some_and(|view| {
                view.player_info
                    .as_ref()
                    .is_some_and(|info| !info.site_stats_data.is_empty())
                    && !view.player_info_loading
            }) && view
                .player_card_state(PlayerCardSource::Database)
                .fide_match
                .is_some()
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("db-player-card").is_some());
        assert!(cx.debug_bounds("db-player-fide-info").is_some());
        assert!(cx.debug_bounds("db-player-tab-overview").is_some());
        assert!(cx.debug_bounds("db-player-tab-ratings").is_some());
        assert!(cx.debug_bounds("db-player-tab-openings").is_some());
        workspace.read_with(cx, |view, _| {
            let state = view.player_card_state(PlayerCardSource::Database);
            let fide = state.fide_match.as_ref().unwrap();
            assert_eq!(fide.name, "Carlsen");
            assert_eq!(fide.title.as_deref(), Some("GM"));
            assert_eq!(fide.year, Some(1990));
        });

        // Shared FIDE info dialog opens via the header button.
        click_id(cx, "db-player-fide-info");
        wait_until(cx, &workspace, |view, _| {
            matches!(
                view.player_card_state(PlayerCardSource::Database)
                    .fide_dialog
                    .as_ref()
                    .map(|dialog| &dialog.lookup),
                Some(crate::fide::FideLookup::Loaded(_))
            )
        });
        assert!(cx.debug_bounds("fide-dialog").is_some());
        assert!(cx.debug_bounds("fide-loaded").is_some());
        click_id(cx, "fide-close");
        assert!(cx.debug_bounds("fide-dialog").is_none());

        // Ratings tab date-range and time-control controls update state.
        click_id(cx, "db-player-tab-ratings");
        assert!(cx.debug_bounds("db-player-date-30d").is_some());
        click_id(cx, "db-player-date-30d");
        click_id(cx, "db-player-ratings-tc-blitz");
        workspace.read_with(cx, |view, _| {
            let state = view.player_card_state(PlayerCardSource::Database);
            assert_eq!(state.tab, crate::player_card::PlayerTab::Ratings);
            assert_eq!(
                state.date_range,
                crate::player_card::RatingDateRange::Days30
            );
            assert_eq!(state.ratings_time_control, "blitz");
        });

        // Openings tab opens an analysis tab with the Database panel filtered
        // to the player's Black games.
        click_id(cx, "db-player-tab-openings");
        click_id(cx, "db-player-openings-color-black");
        click_id(cx, "db-player-open-in-analysis");
        workspace.read_with(cx, |view, cx| {
            assert_eq!(view.page, Page::Board);
            assert_eq!(view.panel_tab, PanelTab::Database);
            assert_eq!(view.databases.panel.source, DbPanelSource::Local);
            assert_eq!(view.databases.panel.local.player2, "Carlsen");
            assert_eq!(view.databases.panel.local.player1, "");
            assert!(
                view.documents[view.game]
                    .read(cx)
                    .title(cx)
                    .contains("Black Database")
            );
            assert!(view.databases.reference.as_ref() == Some(&db_path));
        });
    }

    #[gpui::test]
    fn database_position_filter_piece_editor_and_scoutfish_modal(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let pgn = write_fixture(scratch.path());
        let (workspace, cx) = open_workspace(cx, profile.path());
        let db_path = start_import_and_wait(&workspace, cx, &pgn, "Filter DB", "");
        workspace.update(cx, |view, cx| view.database_open_view(db_path.clone(), cx));
        wait_until(cx, &workspace, |view, _| {
            view.databases
                .view
                .as_ref()
                .is_some_and(|view| !view.games_loading && view.games.len() == 3)
        });
        // Filters start collapsed to leave room for the game table.
        assert!(cx.debug_bounds("db-filters-toggle").is_some());
        assert!(cx.debug_bounds("db-games-filters-body").is_none());
        assert!(cx.debug_bounds("db-filter-sides").is_none());
        click_id(cx, "db-filters-toggle");
        assert!(cx.debug_bounds("db-games-filters-body").is_some());
        assert!(cx.debug_bounds("db-filter-sides").is_some());

        // Invalid FEN is rejected with an error and leaves the filter clear.
        workspace.update(cx, |view, cx| {
            view.databases
                .game_filter_fields
                .position
                .update(cx, |field, cx| {
                    field.set_text("not a fen".into(), cx);
                });
        });
        cx.run_until_parked();
        click_id(cx, "db-apply-filters");
        workspace.read_with(cx, |view, _| {
            assert!(view.databases.filter_position.is_none());
            assert!(
                view.databases
                    .view
                    .as_ref()
                    .unwrap()
                    .games_error
                    .contains("Invalid FEN")
            );
        });

        // The piece editor writes a FEN into the field and applying stores an
        // exact position query.
        click_id(cx, "db-position-editor-toggle");
        assert!(cx.debug_bounds("db-position-editor").is_some());
        click_id(cx, "db-position-empty");
        workspace.read_with(cx, |view, app| {
            assert_eq!(
                view.databases.game_filter_fields.position.read(app).text(),
                "8/8/8/8/8/8/8/8"
            );
        });
        click_id(cx, "db-position-piece-K");
        click_id(cx, "db-position-square-60");
        click_id(cx, "db-position-piece-k");
        click_id(cx, "db-position-square-62");
        click_id(cx, "db-position-piece-Q");
        click_id(cx, "db-position-square-0");
        let edited_fen = workspace.read_with(cx, |view, app| {
            view.databases.game_filter_fields.position.read(app).text()
        });
        assert_eq!(edited_fen, "Q7/8/8/8/8/8/8/4K1k1 w - - 0 1");
        click_id(cx, "db-apply-filters");
        workspace.read_with(cx, |view, app| {
            assert_eq!(
                view.databases.filter_position,
                Some(PositionFilter::Fen("Q7/8/8/8/8/8/8/4K1k1 w - - 0 1".into()))
            );
            let query = view.database_game_query(app).unwrap();
            let position = query.position.unwrap();
            assert_eq!(position.type_, "exact");
            assert_eq!(position.fen, "Q7/8/8/8/8/8/8/4K1k1 w - - 0 1");
        });
        // The DB query itself may fail without the AIX extension, but the
        // filter state and the query sent are correct.
        assert!(cx.debug_bounds("db-clear-position").is_some());
        click_id(cx, "db-clear-position");
        workspace.read_with(cx, |view, app| {
            assert!(view.databases.filter_position.is_none());
            assert!(
                view.databases
                    .game_filter_fields
                    .position
                    .read(app)
                    .text()
                    .is_empty()
            );
        });

        // Scoutfish Advanced Search modal builds and applies a JSON query.
        click_id(cx, "db-advanced-search");
        assert!(cx.debug_bounds("scoutfish-modal").is_some());
        assert!(cx.debug_bounds("scoutfish-mode-simple").is_some());
        assert!(cx.debug_bounds("scoutfish-json").is_none());
        click_id(cx, "scoutfish-rule-type-0-0");
        click_id(cx, "scoutfish-type-option-0-0-stm");
        click_id(cx, "scoutfish-stm-0-0-white");
        click_id(cx, "scoutfish-toggle-json");
        assert!(cx.debug_bounds("scoutfish-json").is_some());
        click_id(cx, "scoutfish-apply");
        assert!(cx.debug_bounds("scoutfish-modal").is_none());
        workspace.read_with(cx, |view, app| {
            assert_eq!(
                view.databases.filter_position,
                Some(PositionFilter::Scoutfish(r#"{"stm":"white"}"#.into()))
            );
            let query = view.database_game_query(app).unwrap();
            let position = query.position.unwrap();
            assert_eq!(position.type_, "scoutfish");
            assert_eq!(position.fen, r#"{"stm":"white"}"#);
        });
        assert!(cx.debug_bounds("db-scoutfish-active").is_some());
        assert!(cx.debug_bounds("db-clear-position").is_some());

        // Sequence mode adds steps, duplicates block applying, and sub-FEN
        // board editing writes the placement.
        click_id(cx, "db-scoutfish-active");
        click_id(cx, "scoutfish-mode-sequence");
        assert!(cx.debug_bounds("scoutfish-add-step").is_some());
        click_id(cx, "scoutfish-add-step");
        assert!(cx.debug_bounds("scoutfish-condition-1").is_some());
        // Second step: change its material rule to sub-fen and edit the board.
        click_id(cx, "scoutfish-rule-type-1-0");
        click_id(cx, "scoutfish-type-option-1-0-sub-fen");
        click_id(cx, "scoutfish-board-toggle-1-0");
        assert!(cx.debug_bounds("scoutfish-subfen-square-0").is_some());
        click_id(cx, "scoutfish-subfen-piece-K");
        click_id(cx, "scoutfish-subfen-square-0");
        workspace.read_with(cx, |view, _| {
            let modal = view.databases.scoutfish.as_ref().unwrap();
            let rule = &modal.state.conditions[1].rules[0];
            assert_eq!(rule.rule_type, ConditionRuleType::SubFen);
            assert_eq!(rule.values[0], "K7/8/8/8/8/8/8/8 w - - 0 1");
        });
        click_id(cx, "scoutfish-apply");
        workspace.read_with(cx, |view, _| match &view.databases.filter_position {
            Some(PositionFilter::Scoutfish(json)) => {
                let value: serde_json::Value = serde_json::from_str(json).unwrap();
                assert_eq!(
                    value,
                    serde_json::json!({"sequence": [{"sub-fen": "K7/8/8/8/8/8/8/8 w - - 0 1"}]})
                );
            }
            other => panic!("unexpected filter: {other:?}"),
        });

        // Clear filters removes the position filter and resets the editor.
        click_id(cx, "db-clear-filters");
        workspace.read_with(cx, |view, app| {
            assert!(view.databases.filter_position.is_none());
            assert!(
                view.databases
                    .game_filter_fields
                    .position
                    .read(app)
                    .text()
                    .is_empty()
            );
            assert!(!view.databases.position_editor.open);
        });
        wait_until(cx, &workspace, |view, _| {
            view.databases
                .view
                .as_ref()
                .is_some_and(|view| !view.games_loading && view.games.len() == 3)
        });
    }

    #[gpui::test]
    fn database_games_filters_collapse_persists_per_view(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let pgn = write_fixture(scratch.path());
        let (workspace, cx) = open_workspace(cx, profile.path());
        let db_path = start_import_and_wait(&workspace, cx, &pgn, "Collapse DB", "");
        workspace.update(cx, |view, cx| view.database_open_view(db_path.clone(), cx));
        wait_until(cx, &workspace, |view, _| {
            view.databases
                .view
                .as_ref()
                .is_some_and(|view| !view.games_loading && view.games.len() == 3)
        });
        let collapsed_height = cx.debug_bounds("db-games-filters").unwrap().size.height;
        assert!(cx.debug_bounds("db-games-filters-body").is_none());
        workspace.read_with(cx, |view, _| {
            assert!(!view.databases.view.as_ref().unwrap().filters_open);
        });

        // Expanding gives the filter body and makes the card taller.
        click_id(cx, "db-filters-toggle");
        let expanded_height = cx.debug_bounds("db-games-filters").unwrap().size.height;
        assert!(
            expanded_height > collapsed_height,
            "expanded {expanded_height:?} vs collapsed {collapsed_height:?}"
        );
        assert!(cx.debug_bounds("db-games-filters-body").is_some());
        workspace.read_with(cx, |view, _| {
            assert!(view.databases.view.as_ref().unwrap().filters_open);
        });

        // Switching database tabs and back preserves the open state.
        click_id(cx, "db-tab-players");
        wait_until(cx, &workspace, |view, _| {
            view.databases.view.as_ref().is_some_and(|view| {
                view.tab == DbTab::Players && !view.players_loading && !view.players.is_empty()
            })
        });
        click_id(cx, "db-tab-games");
        wait_until(cx, &workspace, |view, _| {
            view.databases.view.as_ref().is_some_and(|view| {
                view.tab == DbTab::Games && !view.games_loading && view.games.len() == 3
            })
        });
        assert!(cx.debug_bounds("db-games-filters-body").is_some());

        // Collapse and reopen the database view: the closed state persists.
        click_id(cx, "db-filters-toggle");
        assert!(cx.debug_bounds("db-games-filters-body").is_none());
        workspace.update(cx, |view, cx| view.database_back_to_list(cx));
        cx.run_until_parked();
        workspace.update(cx, |view, cx| view.database_open_view(db_path.clone(), cx));
        wait_until(cx, &workspace, |view, _| {
            view.databases
                .view
                .as_ref()
                .is_some_and(|view| !view.games_loading && view.games.len() == 3)
        });
        assert!(cx.debug_bounds("db-games-filters-body").is_none());
        workspace.update(cx, |view, cx| view.database_toggle_filters(cx));
        workspace.update(cx, |view, cx| view.database_back_to_list(cx));
        cx.run_until_parked();
        workspace.update(cx, |view, cx| view.database_open_view(db_path, cx));
        wait_until(cx, &workspace, |view, _| {
            view.databases
                .view
                .as_ref()
                .is_some_and(|view| !view.games_loading && view.games.len() == 3)
        });
        assert!(cx.debug_bounds("db-games-filters-body").is_some());
        workspace.read_with(cx, |view, _| {
            assert!(view.databases.state.filters_open.values().any(|open| *open));
        });
    }

    #[gpui::test]
    fn import_browse_sort_filter_open_edit_export_and_delete(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let pgn = write_fixture(scratch.path());
        let (workspace, cx) = open_workspace(cx, profile.path());
        let db_path = start_import_and_wait(&workspace, cx, &pgn, "Imported DB", "Test database");
        assert!(db_path.starts_with(profile.path().join("databases")));
        let info = blocking_info(&workspace, cx, &db_path);
        assert_eq!(info.title, "Imported DB");
        assert_eq!(info.description, "Test database");
        assert_eq!(info.game_count, 3);
        assert_eq!(info.player_count, 4);
        assert_eq!(info.event_count, 2);
        assert!(info.storage_size > 0);

        // Open the database view and check default sort (date descending).
        workspace.update(cx, |view, cx| view.database_open_view(db_path.clone(), cx));
        wait_until(cx, &workspace, |view, _| {
            view.databases
                .view
                .as_ref()
                .is_some_and(|view| !view.games_loading && view.games.len() == 3)
        });
        let order = workspace.read_with(cx, |view, _| {
            view.databases
                .view
                .as_ref()
                .unwrap()
                .games
                .iter()
                .map(|game| (game.white.clone(), game.black.clone()))
                .collect::<Vec<_>>()
        });
        assert_eq!(order[0], ("Carlsen".into(), "Caruana".into()));
        assert_eq!(order[2], ("Carlsen".into(), "Kasparov".into()));

        // Sort by white Elo and toggle the direction.
        workspace.update(cx, |view, cx| {
            view.database_sort_games(GameSort::WhiteElo, cx)
        });
        wait_until(cx, &workspace, |view, _| {
            view.databases
                .view
                .as_ref()
                .is_some_and(|view| !view.games_loading && view.games[0].white == "Nakamura")
        });
        workspace.update(cx, |view, cx| {
            view.database_sort_games(GameSort::WhiteElo, cx)
        });
        wait_until(cx, &workspace, |view, _| {
            view.databases.view.as_ref().is_some_and(|view| {
                !view.games_loading
                    && view.games_sort == GameSort::WhiteElo
                    && view.games_direction == SortDirection::Asc
            })
        });

        // Filters: player name, event + date range, Elo range and result cycle.
        set_game_field(&workspace, cx, "player1", "Carlsen");
        wait_until(cx, &workspace, |view, _| {
            view.databases
                .view
                .as_ref()
                .is_some_and(|view| !view.games_loading && view.games.len() == 2)
        });
        workspace.update(cx, |view, cx| {
            view.databases
                .game_filter_fields
                .player1
                .update(cx, |field, cx| field.set_text(String::new(), cx));
        });
        set_game_field(&workspace, cx, "event", "Alpha");
        wait_until(cx, &workspace, |view, _| {
            view.databases
                .view
                .as_ref()
                .is_some_and(|view| !view.games_loading && view.games.len() == 2)
        });
        set_game_field(&workspace, cx, "from", "2026-02-01");
        set_game_field(&workspace, cx, "to", "2026-02-28");
        wait_until(cx, &workspace, |view, _| {
            view.databases
                .view
                .as_ref()
                .is_some_and(|view| !view.games_loading && view.games.len() == 1)
        });
        let filtered = workspace.read_with(cx, |view, _| {
            view.databases.view.as_ref().unwrap().games[0].white.clone()
        });
        assert_eq!(filtered, "Nakamura");
        workspace.update(cx, |view, cx| {
            view.database_clear_filters(cx);
        });
        wait_until(cx, &workspace, |view, _| {
            view.databases
                .view
                .as_ref()
                .is_some_and(|view| !view.games_loading && view.games.len() == 3)
        });
        set_game_field(&workspace, cx, "elo1_min", "3000");
        set_game_field(&workspace, cx, "elo1_max", "3200");
        wait_until(cx, &workspace, |view, _| {
            view.databases
                .view
                .as_ref()
                .is_some_and(|view| !view.games_loading && view.games.len() == 1)
        });
        workspace.update(cx, |view, cx| {
            view.database_clear_filters(cx);
        });
        wait_until(cx, &workspace, |view, _| {
            view.databases
                .view
                .as_ref()
                .is_some_and(|view| !view.games_loading && view.games.len() == 3)
        });
        workspace.update(cx, |view, cx| view.database_cycle_outcome(cx));
        wait_until(cx, &workspace, |view, _| {
            view.databases
                .view
                .as_ref()
                .is_some_and(|view| !view.games_loading && view.games.len() == 1)
        });
        workspace.update(cx, |view, cx| view.database_cycle_outcome(cx));
        wait_until(cx, &workspace, |view, _| {
            view.databases.view.as_ref().is_some_and(|view| {
                !view.games_loading
                    && view.filter_outcome.as_deref() == Some("0-1")
                    && view.games.len() == 1
            })
        });
        workspace.update(cx, |view, cx| view.database_clear_filters(cx));
        wait_until(cx, &workspace, |view, _| {
            view.databases
                .view
                .as_ref()
                .is_some_and(|view| !view.games_loading && view.games.len() == 3)
        });
        set_game_field(&workspace, cx, "elo1_min", "500");
        set_game_field(&workspace, cx, "elo1_max", "100");
        wait_until(cx, &workspace, |view, _| {
            view.databases.view.as_ref().is_some_and(|view| {
                !view.games_loading && view.games_error.contains("Invalid ELO range")
            })
        });
        workspace.update(cx, |view, cx| view.database_clear_filters(cx));
        wait_until(cx, &workspace, |view, _| {
            view.databases
                .view
                .as_ref()
                .is_some_and(|view| !view.games_loading && view.games.len() == 3)
        });

        // Players tab and player detail.
        workspace.update(cx, |view, cx| {
            view.database_select_view_tab(DbTab::Players, cx)
        });
        wait_until(cx, &workspace, |view, _| {
            view.databases
                .view
                .as_ref()
                .is_some_and(|view| !view.players_loading && view.players.len() == 4)
        });
        workspace.update(cx, |view, cx| view.database_select_player(0, cx));
        wait_until(cx, &workspace, |view, _| {
            view.databases.view.as_ref().is_some_and(|view| {
                !view.player_info_loading
                    && view.player_info.is_some()
                    && view.selected_player_name.as_deref() == view.players[0].name.as_deref()
            })
        });

        // Tournaments tab and tournament game list.
        workspace.update(cx, |view, cx| {
            view.database_select_view_tab(DbTab::Tournaments, cx)
        });
        wait_until(cx, &workspace, |view, _| {
            view.databases
                .view
                .as_ref()
                .is_some_and(|view| !view.tournaments_loading && view.tournaments.len() == 2)
        });
        workspace.update(cx, |view, cx| view.database_select_tournament(0, cx));
        wait_until(cx, &workspace, |view, _| {
            view.databases.view.as_ref().is_some_and(|view| {
                !view.tournament_games_loading && !view.tournament_games.is_empty()
            })
        });

        // Back to games for collection selection and export.
        workspace.update(cx, |view, cx| {
            view.database_select_view_tab(DbTab::Games, cx)
        });
        wait_until(cx, &workspace, |view, _| {
            view.databases
                .view
                .as_ref()
                .is_some_and(|view| !view.games_loading && view.games.len() == 3)
        });
        let first_id = workspace.read_with(cx, |view, _| {
            view.databases
                .view
                .as_ref()
                .unwrap()
                .games
                .iter()
                .find(|game| game.event == "Beta")
                .unwrap()
                .id
        });
        workspace.update(cx, |view, cx| {
            view.database_toggle_game_selected(first_id, cx)
        });
        let export_dir = tempfile::tempdir().unwrap();
        let collection_path = export_dir.path().join("collection.pgn");
        workspace.update(cx, |view, cx| {
            view.export_collection_to_pgn(
                db_path.clone(),
                vec![first_id],
                collection_path.clone(),
                cx,
            )
        });
        let deadline = Instant::now() + Duration::from_secs(10);
        while !collection_path.exists() && Instant::now() < deadline {
            cx.executor().advance_clock(Duration::from_millis(25));
            cx.run_until_parked();
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(collection_path.exists());
        let exported_collection = std::fs::read_to_string(&collection_path).unwrap();
        assert!(exported_collection.contains("[Event \"Beta\"]"));
        assert!(exported_collection.contains("1. e4 e5"));
        workspace.update(cx, |view, cx| {
            view.databases.error.clear();
            view.export_collection_to_pgn(
                db_path.clone(),
                vec![first_id],
                collection_path.clone(),
                cx,
            );
        });
        the_error_contains(&workspace, cx, "not overwritten");

        // Open a game into an analysis tab, edit it and save back to DuckDB.
        let target_index = workspace.read_with(cx, |view, _| {
            view.databases
                .view
                .as_ref()
                .unwrap()
                .games
                .iter()
                .position(|game| game.white == "Carlsen" && game.black == "Kasparov")
                .unwrap()
        });
        workspace.update(cx, |view, cx| {
            view.database_open_game_index(target_index, cx)
        });
        wait_until(cx, &workspace, |view, app| {
            view.page == Page::Board
                && view.documents.len() == 2
                && view.documents.last().unwrap().read(app).database.is_some()
        });
        let game_id = workspace.read_with(cx, |view, cx| {
            let doc = view.documents[view.game].read(cx);
            assert!(!doc.database.is_none(), "database origin missing");
            doc.database.as_ref().unwrap().game_id
        });
        workspace.update(cx, |view, cx| {
            let doc = view.documents[view.game].clone();
            let mut tree = doc.read(cx).tree.clone();
            while let Some(&child) = tree.nodes()[tree.current()].children.first() {
                tree.select(child);
            }
            doc.update(cx, |doc, _| doc.tree = tree);
            view.play("Nf3", cx);
            view.save_document_to_database(cx);
        });
        wait_until(cx, &workspace, |view, cx| {
            let doc = view.documents[view.game].read(cx);
            !doc.saving && !doc.dirty()
        });
        let saved_games = blocking_games(&workspace, cx, &db_path, all_games_query());
        let saved = saved_games
            .iter()
            .find(|game| game.id == game_id)
            .expect("saved game");
        assert!(saved.moves.contains("Nf3"), "moves: {}", saved.moves);

        // Ctrl/Cmd+S on a database-origin tab routes through write_db_game
        // (the existing "Save to database" path) instead of Save As.
        workspace.update(cx, |view, cx| {
            let doc = view.documents[view.game].clone();
            doc.update(cx, |doc, _| {
                let mut tree = doc.tree.clone();
                while let Some(&child) = tree.nodes()[tree.current()].children.first() {
                    tree.select(child);
                }
                doc.tree = tree;
            });
            view.play("Nc6", cx);
        });
        cx.update(|window, cx| {
            workspace.update(cx, |view, cx| view.focus.focus(window, cx));
        });
        cx.simulate_keystrokes(shortcut!("s"));
        wait_until(cx, &workspace, |view, cx| {
            let doc = view.documents[view.game].read(cx);
            !doc.saving && !doc.dirty() && view.file_dialog.is_none()
        });
        let saved_games = blocking_games(&workspace, cx, &db_path, all_games_query());
        let saved = saved_games
            .iter()
            .find(|game| game.id == game_id)
            .expect("saved game");
        assert!(saved.moves.contains("Nc6"), "moves: {}", saved.moves);

        // Export the whole database to a new PGN file only.
        let database_export = export_dir.path().join("database.pgn");
        workspace.update(cx, |view, cx| {
            view.databases.message.clear();
            view.export_database_to_pgn(db_path.clone(), database_export.clone(), cx)
        });
        wait_until(cx, &workspace, |view, _| {
            view.databases.message.starts_with("Exported to")
        });
        assert!(database_export.exists());
        let exported = std::fs::read_to_string(&database_export).unwrap();
        assert_eq!(exported.matches("[Event ").count(), 3);
        assert!(exported.contains("Nf3"));

        // Edit database info.
        workspace.update(cx, |view, cx| {
            view.databases.selected = Some(db_path.clone());
            view.database_select_entry(db_path.clone(), cx);
            view.databases
                .edit_title
                .update(cx, |field, cx| field.set_text("Renamed DB".into(), cx));
            view.databases.edit_description.update(cx, |field, cx| {
                field.set_text("Edited description".into(), cx)
            });
            view.database_save_info(cx);
        });
        wait_until(cx, &workspace, |view, _| {
            view.databases.entries.iter().any(|entry| {
                entry.path == db_path
                    && entry
                        .info
                        .as_ref()
                        .is_some_and(|info| info.title == "Renamed DB")
            })
        });
        let renamed = blocking_info(&workspace, cx, &db_path);
        assert_eq!(renamed.description, "Edited description");

        // Compact (the open database tab no longer pins the file).
        workspace.update(cx, |view, cx| {
            let doc = view.documents[view.game].clone();
            doc.update(cx, |doc, _| doc.database = None);
            view.databases.message.clear();
            view.database_compact(db_path.clone(), cx);
        });
        wait_until(cx, &workspace, |view, _| {
            view.databases.message == "Database compacted"
        });
        assert_eq!(blocking_info(&workspace, cx, &db_path).game_count, 3);

        // Delete confirmation: cancel keeps the file, confirm removes it.
        workspace.update(cx, |view, cx| {
            view.database_request_delete(db_path.clone(), cx)
        });
        assert!(workspace.read_with(cx, |view, _| view.databases.delete_confirm.is_some()));
        workspace.update(cx, |view, cx| view.database_cancel_delete(cx));
        assert!(db_path.exists());
        workspace.update(cx, |view, cx| {
            view.database_request_delete(db_path.clone(), cx);
            view.database_confirm_delete(cx);
        });
        wait_until(cx, &workspace, |view, _| {
            !db_path.exists()
                && !view.databases.list_loading
                && !view
                    .databases
                    .entries
                    .iter()
                    .any(|entry| entry.path == db_path)
        });
    }

    fn the_error_contains(workspace: &Entity<Workspace>, cx: &VisualTestContext, needle: &str) {
        let error = workspace.read_with(cx, |view, _| view.databases.error.clone());
        assert!(error.contains(needle), "error was: {error}");
    }

    #[gpui::test]
    fn database_origin_auto_save_writes_through_write_db_game(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let pgn = write_fixture(scratch.path());
        let (workspace, cx) = open_workspace(cx, profile.path());
        let db_path = start_import_and_wait(&workspace, cx, &pgn, "Auto-save DB", "");
        workspace.update(cx, |view, cx| view.database_open_view(db_path.clone(), cx));
        wait_until(cx, &workspace, |view, _| {
            view.databases
                .view
                .as_ref()
                .is_some_and(|view| !view.games_loading && view.games.len() == 3)
        });
        let target_index = workspace.read_with(cx, |view, _| {
            view.databases
                .view
                .as_ref()
                .unwrap()
                .games
                .iter()
                .position(|game| game.white == "Carlsen" && game.black == "Kasparov")
                .unwrap()
        });
        workspace.update(cx, |view, cx| {
            view.database_open_game_index(target_index, cx)
        });
        wait_until(cx, &workspace, |view, app| {
            view.page == Page::Board
                && view.documents.len() == 2
                && view.documents.last().unwrap().read(app).database.is_some()
        });
        assert!(workspace.read_with(cx, |view, _| view.preferences.auto_save));
        let game_id = workspace.read_with(cx, |view, cx| {
            view.documents[view.game]
                .read(cx)
                .database
                .as_ref()
                .unwrap()
                .game_id
        });
        workspace.update(cx, |view, cx| {
            let doc = view.documents[view.game].clone();
            let mut tree = doc.read(cx).tree.clone();
            while let Some(&child) = tree.nodes()[tree.current()].children.first() {
                tree.select(child);
            }
            doc.update(cx, |doc, _| doc.tree = tree);
            view.play("Nf3", cx);
        });
        // No Ctrl/Cmd+S: the debounce writes the edited game to DuckDB.
        wait_until(cx, &workspace, |view, cx| {
            let doc = view.documents[view.game].read(cx);
            !doc.saving
                && !doc.dirty()
                && doc.auto_save_paused.is_none()
                && view
                    .databases
                    .view
                    .as_ref()
                    .is_some_and(|view| !view.games_loading)
        });
        let saved_games = blocking_games(&workspace, cx, &db_path, all_games_query());
        let saved = saved_games
            .iter()
            .find(|game| game.id == game_id)
            .expect("saved game");
        assert!(saved.moves.contains("Nf3"), "moves: {}", saved.moves);
        assert!(cx.debug_bounds("auto-save-notice").is_none());
        assert!(cx.debug_bounds("file-dialog").is_none());
    }

    #[gpui::test]
    fn restored_database_tab_keeps_auto_saving_to_its_database(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let pgn = write_fixture(scratch.path());
        let (workspace, cx) = open_workspace(cx, profile.path());
        let db_path = start_import_and_wait(&workspace, cx, &pgn, "Restart DB", "");
        let game = blocking_games(&workspace, cx, &db_path, all_games_query())
            .into_iter()
            .find(|game| game.white == "Carlsen" && game.black == "Kasparov")
            .unwrap();
        workspace.update(cx, |view, cx| {
            view.open_database_game(&db_path, &game, true, "Restart DB", cx);
            let tabs = view.session_snapshot(cx);
            crate::session_store::write_saved_tabs(profile.path(), &tabs).unwrap();
            view.databases.service.db.clear_all_caches();
        });

        let profile_dir = profile.path().to_path_buf();
        let (restarted, cx) = cx.add_window_view(|window, cx| {
            let view = Workspace::new_with_profile_dir(cx, profile_dir);
            view.focus.focus(window, cx);
            view
        });
        cx.run_until_parked();
        restarted.update(cx, |view, cx| {
            let doc = view.documents[view.game].clone();
            doc.update(cx, |doc, _| {
                while !doc.tree.nodes()[doc.tree.current()].children.is_empty() {
                    doc.tree.forward();
                }
            });
            view.play("Nf3", cx);
            assert!(view.dirty(view.game, cx));
        });
        wait_until(cx, &restarted, |view, cx| {
            let doc = view.documents[view.game].read(cx);
            !doc.saving && !doc.dirty()
        });
        let saved = blocking_games(&restarted, cx, &db_path, all_games_query())
            .into_iter()
            .find(|saved| saved.id == game.id)
            .unwrap();
        assert!(saved.moves.contains("Nf3"), "moves: {}", saved.moves);
    }

    #[gpui::test]
    fn cancel_import_mid_way_and_reopen(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let pgn_path = scratch.path().join("many.pgn");
        let mut pgn = String::new();
        for _ in 0..10_050 {
            pgn.push_str("[White \"A\"]\n[Black \"B\"]\n[Result \"*\"]\n\n1. e4 *\n\n");
        }
        std::fs::write(&pgn_path, pgn).unwrap();
        let (workspace, cx) = open_workspace(cx, profile.path());
        workspace.update(cx, |view, cx| {
            view.databases.cancel_after_games = Some(10_000);
            view.database_start_import_files(
                vec![pgn_path],
                "Cancelled DB".into(),
                String::new(),
                cx,
            );
        });
        wait_until(cx, &workspace, |view, _| {
            view.databases.job.is_none()
                && !view.databases.list_loading
                && view.databases.entries.iter().any(|entry| {
                    entry.info.as_ref().is_some_and(|info| {
                        info.title == "Cancelled DB" && info.game_count == 10_000
                    })
                })
        });
        let db_path = workspace.read_with(cx, |view, _| {
            view.databases
                .entries
                .iter()
                .find(|entry| {
                    entry
                        .info
                        .as_ref()
                        .is_some_and(|info| info.title == "Cancelled DB")
                })
                .unwrap()
                .path
                .clone()
        });
        assert!(db_path.exists());
        workspace.update(cx, |view, cx| view.database_open_view(db_path.clone(), cx));
        wait_until(cx, &workspace, |view, _| {
            view.databases.view.as_ref().is_some_and(|view| {
                !view.games_loading && view.games_count == Some(10_000) && view.games.len() == 25
            })
        });
    }

    fn create_legacy_sqlite(path: &Path) {
        let db = rusqlite::Connection::open(path).unwrap();
        db.execute_batch(
            "CREATE TABLE Info (Name TEXT, Value TEXT);
             INSERT INTO Info VALUES ('Title', 'Legacy title'), ('Description', 'Old games');
             CREATE TABLE Players (ID INTEGER, Name TEXT);
             INSERT INTO Players VALUES (1, 'White'), (2, 'Black');
             CREATE TABLE Events (ID INTEGER, Name TEXT);
             INSERT INTO Events VALUES (1, 'Test');
             CREATE TABLE Sites (ID INTEGER, Name TEXT);
             INSERT INTO Sites VALUES (1, 'Lisboa');
             CREATE TABLE Games (ID INTEGER, EventID INTEGER, SiteID INTEGER, Date TEXT,
                UTCTime TEXT, Round INTEGER, WhiteID INTEGER, BlackID INTEGER, WhiteElo INTEGER,
                BlackElo INTEGER, Result TEXT, TimeControl TEXT, ECO TEXT, FEN TEXT, Moves BLOB);
             INSERT INTO Games VALUES (42, 1, 1, '2020.??.??', '12:34:56', 3, 1, 2,
                2400, 2300, '1-0', '300+3', 'C20', NULL, X'0C');",
        )
        .unwrap();
    }

    #[gpui::test]
    fn legacy_conversion_works_on_a_copy(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let original = scratch.path().join("original.db3");
        let copy = scratch.path().join("copy.db3");
        create_legacy_sqlite(&original);
        std::fs::copy(&original, &copy).unwrap();
        let original_bytes = std::fs::read(&original).unwrap();
        let copy_bytes = std::fs::read(&copy).unwrap();
        let (workspace, cx) = open_workspace(cx, profile.path());
        workspace.update(cx, |view, cx| view.database_add_existing(copy.clone(), cx));
        wait_until(cx, &workspace, |view, _| {
            !view.databases.list_loading
                && view.databases.entries.iter().any(|entry| {
                    entry.path == copy && entry.is_legacy() && entry.title() == "Legacy title"
                })
        });
        workspace.update(cx, |view, cx| {
            view.database_select_entry(copy.clone(), cx);
            view.databases.error.clear();
            view.database_save_info(cx);
        });
        wait_until(cx, &workspace, |view, _| {
            view.databases.error.contains("read-only")
        });
        assert_eq!(std::fs::read(&original).unwrap(), original_bytes);
        assert_eq!(std::fs::read(&copy).unwrap(), copy_bytes);

        workspace.update(cx, |view, cx| {
            view.database_convert_legacy(copy.clone(), cx)
        });
        wait_until(cx, &workspace, |view, _| {
            view.databases.job.is_none()
                && !view.databases.list_loading
                && view.databases.entries.iter().any(|entry| {
                    entry.managed
                        && entry.path != copy
                        && entry
                            .info
                            .as_ref()
                            .is_some_and(|info| !info.needs_conversion && info.game_count == 1)
                })
        });
        let converted = workspace.read_with(cx, |view, _| {
            view.databases
                .entries
                .iter()
                .find(|entry| entry.managed && entry.path != copy)
                .unwrap()
                .path
                .clone()
        });
        assert!(converted.starts_with(profile.path().join("databases")));
        assert_eq!(std::fs::read(&original).unwrap(), original_bytes);
        assert_eq!(std::fs::read(&copy).unwrap(), copy_bytes);
        let games = blocking_games(&workspace, cx, &converted, all_games_query());
        assert_eq!(games.len(), 1);
        assert!(games[0].moves.contains("e4"));
    }

    #[gpui::test]
    fn external_database_stays_read_only(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let pgn = write_fixture(scratch.path());
        let external = scratch.path().join("external.duckdb");
        let service = ec_db::DbService::default();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        runtime
            .block_on(service.convert_pgn(
                vec![pgn],
                external.clone(),
                None,
                "External DB".into(),
                Some("Shared library".into()),
                Arc::new(ec_db::NoopProgressSink),
                CancelToken::new(),
            ))
            .unwrap();
        drop(runtime);
        // Windows locks the file while the service has it open.
        drop(service);
        let before = std::fs::read(&external).unwrap();
        let (workspace, cx) = open_workspace(cx, profile.path());
        workspace.update(cx, |view, cx| {
            view.database_add_existing(external.clone(), cx)
        });
        wait_until(cx, &workspace, |view, _| {
            !view.databases.list_loading
                && view
                    .databases
                    .entries
                    .iter()
                    .any(|entry| entry.path == external && entry.ready().is_some())
        });
        assert!(workspace.read_with(cx, |view, _| {
            !view
                .databases
                .entries
                .iter()
                .find(|entry| entry.path == external)
                .unwrap()
                .managed
        }));
        workspace.update(cx, |view, cx| {
            view.database_select_entry(external.clone(), cx);
            view.databases
                .edit_title
                .update(cx, |field, cx| field.set_text("Changed".into(), cx));
            view.databases.error.clear();
            view.database_save_info(cx);
        });
        wait_until(cx, &workspace, |view, _| {
            view.databases.error.contains("read-only")
        });
        workspace.update(cx, |view, cx| {
            view.databases.error.clear();
            view.database_request_delete(external.clone(), cx);
        });
        assert!(workspace.read_with(cx, |view, _| view.databases.delete_confirm.is_none()));
        assert!(workspace.read_with(cx, |view, _| { view.databases.error.contains("read-only") }));
        workspace.update(cx, |view, cx| view.database_open_view(external.clone(), cx));
        wait_until(cx, &workspace, |view, _| {
            view.databases
                .view
                .as_ref()
                .is_some_and(|view| !view.games_loading && view.games.len() == 3)
        });
        workspace.update(cx, |view, cx| {
            view.database_open_game_index(0, cx);
            view.play("Nf3", cx);
            view.save_document_to_database(cx);
        });
        assert!(workspace.read_with(cx, |view, _| { view.message.contains("read-only") }));
        let export_path = scratch.path().join("external-export.pgn");
        workspace.update(cx, |view, cx| {
            view.export_database_to_pgn(external.clone(), export_path.clone(), cx)
        });
        let deadline = Instant::now() + Duration::from_secs(10);
        while !export_path.exists() && Instant::now() < deadline {
            cx.executor().advance_clock(Duration::from_millis(25));
            cx.run_until_parked();
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(export_path.exists());
        // Below the UI checks, DuckDB itself holds the file read-only.
        let db = workspace.read_with(cx, |view, _| view.databases.service.db.clone());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        assert!(
            runtime
                .block_on(db.edit_db_info(external.clone(), Some("Bypass".into()), None))
                .is_err()
        );
        db.clear_all_caches();
        assert_eq!(std::fs::read(&external).unwrap(), before);
    }

    #[test]
    fn service_level_ec_db_import_query_export() {
        let scratch = tempfile::tempdir().unwrap();
        let pgn = write_fixture(scratch.path());
        let db_path = scratch.path().join("service.duckdb");
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let service = ec_db::DbService::default();
        runtime.block_on(async {
            service
                .convert_pgn(
                    vec![pgn],
                    db_path.clone(),
                    None,
                    "Service DB".into(),
                    Some("Round trip".into()),
                    Arc::new(ec_db::NoopProgressSink),
                    CancelToken::new(),
                )
                .await
                .unwrap();
            let info = service.get_db_info(db_path.clone()).await.unwrap();
            assert_eq!(info.game_count, 3);
            assert_eq!(info.player_count, 4);
            let query = GameQuery {
                options: Some(QueryOptions {
                    skip_count: false,
                    page: Some(1),
                    page_size: Some(2),
                    sort: GameSort::Date,
                    direction: SortDirection::Desc,
                }),
                sides: Some(Sides::WhiteBlack),
                player1: Some("Carlsen".into()),
                outcome: Some("1/2-1/2".into()),
                ..Default::default()
            };
            let response = service.get_games(db_path.clone(), query).await.unwrap();
            assert_eq!(response.count, Some(1));
            assert_eq!(response.data[0].black, "Caruana");
            let ids = service
                .collection_ids(db_path.clone(), all_games_query())
                .await
                .unwrap();
            assert_eq!(ids.len(), 3);
            let collection = scratch.path().join("service-collection.pgn");
            service
                .export_collection(db_path.clone(), vec![ids[0]], collection.clone())
                .await
                .unwrap();
            assert!(std::fs::read_to_string(&collection).unwrap().contains("e4"));
            let full = scratch.path().join("service-full.pgn");
            service
                .export_to_pgn(db_path.clone(), full.clone())
                .await
                .unwrap();
            assert_eq!(
                std::fs::read_to_string(&full)
                    .unwrap()
                    .matches("[Event ")
                    .count(),
                3
            );
        });
    }

    #[gpui::test]
    fn position_search_without_extension_shows_message(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let pgn = write_fixture(scratch.path());
        let (workspace, cx) = open_workspace(cx, profile.path());
        let db_path = start_import_and_wait(&workspace, cx, &pgn, "Search DB", "");
        let has_extension =
            workspace.read_with(cx, |view, _| view.databases.service.extension.is_some());
        if has_extension {
            eprintln!("SKIP position_search_without_extension_shows_message: host can load AIX");
            return;
        }
        workspace.update(cx, |view, cx| {
            view.database_set_reference(Some(db_path), cx);
            if view.active_is_new_tab(cx) {
                view.convert_new_tab_to_analysis(None, cx);
            }
            view.page = Page::Board;
            view.panel_tab = PanelTab::Database;
            view.refresh(false, cx);
        });
        wait_until(cx, &workspace, |view, _| {
            view.databases.panel.stats_error.is_some()
        });
        let error = workspace.read_with(cx, |view, _| {
            view.databases.panel.stats_error.clone().unwrap()
        });
        assert!(error.contains("AIX extension"), "{error}");
    }

    #[gpui::test]
    fn position_search_stats_and_games(cx: &mut TestAppContext) {
        let extension = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .map(|root| root.join("aixchess.duckdb_extension"))
            .unwrap();
        if let Err(error) = DatabaseService::probe(&extension) {
            eprintln!(
                "SKIP position_search_stats_and_games: AIX extension at {} cannot be loaded on this target ({error})",
                extension.display()
            );
            return;
        }
        let profile = tempfile::tempdir().unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let pgn = write_fixture(scratch.path());
        let (workspace, cx) = open_workspace(cx, profile.path());
        let db_path = start_import_and_wait(&workspace, cx, &pgn, "Search DB", "");
        workspace.update(cx, |view, cx| {
            view.configure_database_extension(extension);
            view.database_set_reference(Some(db_path), cx);
            let doc = view.documents[view.game].clone();
            let mut tree = Tree::parse("1. e4 e5 *").unwrap();
            let child = tree.nodes()[0].children[0];
            tree.select(child);
            doc.update(cx, |doc, _| doc.tree = tree);
            view.page = Page::Board;
            view.panel_tab = PanelTab::Database;
            view.refresh(false, cx);
        });
        wait_until(cx, &workspace, |view, _| {
            view.databases.panel.stats_done.is_some() && !view.databases.panel.loading_stats
        });
        let stats = workspace.read_with(cx, |view, _| view.databases.panel.stats.clone());
        assert!(!stats.is_empty(), "expected position stats");
        assert!(
            stats
                .iter()
                .any(|stat| stat.move_ == "e5" && stat.total >= 1)
        );
        workspace.update(cx, |view, cx| {
            view.database_panel_tab(DbPanelTab::Games, cx)
        });
        wait_until(cx, &workspace, |view, _| {
            view.databases.panel.games_done.is_some() && !view.databases.panel.loading_games
        });
        let count = workspace.read_with(cx, |view, _| view.databases.panel.games.len());
        assert!(count > 0);
        workspace.update(cx, |view, cx| view.database_panel_open_game(0, cx));
        wait_until(cx, &workspace, |view, app| {
            view.page == Page::Board
                && view
                    .documents
                    .last()
                    .is_some_and(|doc| doc.read(app).database.is_some())
        });
    }

    #[gpui::test]
    fn sidebar_page_tabs_keyboard_and_panel_open(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let pgn = write_fixture(scratch.path());
        let (workspace, cx) = open_workspace(cx, profile.path());
        let db_path = start_import_and_wait(&workspace, cx, &pgn, "Listed DB", "");
        let sidebar = cx.debug_bounds("sidebar-databases").unwrap().center();
        cx.simulate_click(sidebar, Default::default());
        cx.run_until_parked();
        workspace.read_with(cx, |view, _| assert!(view.page == Page::Databases));
        assert!(cx.debug_bounds("databases-page").is_some());

        workspace.update(cx, |view, cx| {
            view.database_select_entry(db_path.clone(), cx);
        });
        cx.run_until_parked();
        let explore = cx.debug_bounds("db-explore").unwrap().center();
        cx.simulate_click(explore, Default::default());
        cx.run_until_parked();
        workspace.read_with(cx, |view, _| assert!(view.page == Page::DatabaseView));
        wait_until(cx, &workspace, |view, _| {
            view.databases
                .view
                .as_ref()
                .is_some_and(|view| !view.games_loading && view.games.len() == 3)
        });
        assert!(cx.debug_bounds("database-view-page").is_some());

        let players_tab = cx.debug_bounds("db-tab-players").unwrap().center();
        cx.simulate_click(players_tab, Default::default());
        cx.run_until_parked();
        wait_until(cx, &workspace, |view, _| {
            view.databases.view.as_ref().is_some_and(|view| {
                view.tab == DbTab::Players && !view.players_loading && view.players.len() == 4
            })
        });
        let tournaments_tab = cx.debug_bounds("db-tab-tournaments").unwrap().center();
        cx.simulate_click(tournaments_tab, Default::default());
        cx.run_until_parked();
        wait_until(cx, &workspace, |view, _| {
            view.databases.view.as_ref().is_some_and(|view| {
                view.tab == DbTab::Tournaments
                    && !view.tournaments_loading
                    && view.tournaments.len() == 2
            })
        });
        let games_tab = cx.debug_bounds("db-tab-games").unwrap().center();
        cx.simulate_click(games_tab, Default::default());
        cx.run_until_parked();
        wait_until(cx, &workspace, |view, _| {
            view.databases.view.as_ref().is_some_and(|view| {
                view.tab == DbTab::Games && !view.games_loading && view.games.len() == 3
            })
        });

        cx.simulate_keystrokes("down");
        cx.run_until_parked();
        workspace.read_with(cx, |view, _| {
            assert_eq!(view.databases.view.as_ref().unwrap().selected_game, Some(0));
        });
        cx.simulate_keystrokes("down");
        cx.run_until_parked();
        workspace.read_with(cx, |view, _| {
            assert_eq!(view.databases.view.as_ref().unwrap().selected_game, Some(1));
        });
        cx.simulate_keystrokes("enter");
        cx.run_until_parked();
        workspace.read_with(cx, |view, cx| {
            assert!(view.page == Page::Board);
            assert_eq!(view.documents.len(), 2);
            assert!(view.documents.last().unwrap().read(cx).database.is_some());
        });
        let panel_tab = cx.debug_bounds("panel-tab-database").unwrap().center();
        cx.simulate_click(panel_tab, Default::default());
        cx.run_until_parked();
        workspace.read_with(cx, |view, _| {
            assert!(view.panel_tab == PanelTab::Database);
        });
        assert!(cx.debug_bounds("db-panel").is_some());
    }

    fn setup_explorer_backend(
        workspace: &Entity<Workspace>,
        cx: &mut VisualTestContext,
        profile: &Path,
        http: Arc<TestHttp>,
        token: Option<&str>,
    ) {
        workspace.update(cx, |view, cx| {
            let credentials: Arc<dyn ec_accounts::CredentialStore> =
                Arc::new(ec_accounts::InMemoryCredentialStore::new());
            let db = view.databases.service.db.clone();
            view.set_accounts_test_backend(
                http.clone(),
                credentials.clone(),
                db,
                profile.to_path_buf(),
                cx,
            );
            if let Some(token) = token {
                credentials
                    .set_token(
                        ec_accounts::AccountProvider::Lichess,
                        "alice",
                        &ec_accounts::AccessToken::new(token),
                    )
                    .unwrap();
                view.accounts.sessions.push(ec_accounts::Session {
                    lichess: Some(ec_accounts::LichessSession {
                        username: "alice".into(),
                        account: ec_accounts::LichessAccount {
                            id: "alice".into(),
                            username: "alice".into(),
                            ..Default::default()
                        },
                        access_token: None,
                    }),
                    chess_com: None,
                    player: Some("Alice".into()),
                    updated_at: 0,
                });
            }
            view.configure_database_panel_http(http.clone(), NetworkPolicy::none());
        });
    }

    fn explorer_payload() -> serde_json::Value {
        serde_json::json!({
            "white": 100,
            "draws": 50,
            "black": 50,
            "moves": [
                {"uci": "e7e5", "san": "e5", "averageRating": 2500,
                 "white": 60, "draws": 30, "black": 10}
            ],
            "topGames": [
                {
                    "uci": "e7e5", "id": "abcd1234efgh", "winner": "white",
                    "speed": "blitz", "mode": "rated", "year": 2024, "month": "2024-03",
                    "white": {"name": "Alice", "rating": 2800},
                    "black": {"name": "Bob", "rating": 2500}
                },
                {
                    "uci": "e7e5", "id": "wxyz5678ijkl", "winner": null,
                    "speed": "rapid", "mode": "rated", "year": 2023, "month": "2023-11",
                    "white": {"name": "Carol", "rating": 2400},
                    "black": {"name": "Dave", "rating": 2450}
                }
            ]
        })
    }

    fn explorer_pgn_white() -> &'static str {
        "[Event \"Rated Blitz game\"]\n[Site \"https://lichess.org/abcd1234\"]\n[Date \"2024.03.15\"]\n[White \"Alice\"]\n[Black \"Bob\"]\n[Result \"1-0\"]\n[WhiteElo \"2800\"]\n[BlackElo \"2500\"]\n[TimeControl \"180+2\"]\n\n1. e4 e5 2. Nf3 Nc6 1-0\n"
    }

    fn explorer_pgn_draw() -> &'static str {
        "[Event \"Rated Rapid game\"]\n[Site \"https://lichess.org/wxyz5678\"]\n[Date \"2023.11.02\"]\n[White \"Carol\"]\n[Black \"Dave\"]\n[Result \"1/2-1/2\"]\n[WhiteElo \"2400\"]\n[BlackElo \"2450\"]\n[TimeControl \"600+0\"]\n\n1. d4 d5 1/2-1/2\n"
    }

    fn set_database_panel_tree(
        workspace: &Entity<Workspace>,
        cx: &mut VisualTestContext,
        pgn: &str,
    ) {
        workspace.update(cx, |view, cx| {
            if view.active_is_new_tab(cx) {
                view.convert_new_tab_to_analysis(None, cx);
            }
            let doc = view.documents[view.game].clone();
            let tree = Tree::parse(pgn).unwrap();
            doc.update(cx, |doc, _| doc.tree = tree);
            view.page = Page::Board;
            view.panel_tab = PanelTab::Database;
            view.refresh(false, cx);
        });
    }

    #[gpui::test]
    fn database_panel_options_persist_and_reload(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let (workspace, cx) = open_workspace(cx, profile.path());
        assert_eq!(
            workspace.read_with(cx, |view, _| view.databases.panel_options.clone()),
            StoredPanelOptions::default()
        );
        workspace.update(cx, |view, cx| {
            view.database_panel_toggle_speed(LichessGameSpeed::UltraBullet, cx);
            view.database_panel_toggle_speed(LichessGameSpeed::Bullet, cx);
            view.database_panel_toggle_rating(LichessRating::R0, cx);
            view.database_panel_set_color(PlayerColor::Black, cx);
            let fields = &view.databases.panel_fields;
            fields
                .lichess_since
                .update(cx, |field, cx| field.set_text("2024-03".into(), cx));
            fields
                .lichess_until
                .update(cx, |field, cx| field.set_text("2024-06".into(), cx));
            fields
                .lichess_player
                .update(cx, |field, cx| field.set_text("alice".into(), cx));
            fields
                .masters_since
                .update(cx, |field, cx| field.set_text("2020".into(), cx));
            fields
                .masters_until
                .update(cx, |field, cx| field.set_text("2023".into(), cx));
            view.database_panel_option_fields_changed(cx);
        });
        let saved = workspace.read_with(cx, |view, _| view.databases.panel_options.clone());
        assert!(saved.lichess.speeds.as_ref().is_some_and(|speeds| {
            speeds.contains(&LichessGameSpeed::UltraBullet)
                && !speeds.contains(&LichessGameSpeed::Bullet)
        }));
        assert!(
            saved
                .lichess
                .ratings
                .as_ref()
                .is_some_and(|ratings| ratings.contains(&LichessRating::R0))
        );
        assert_eq!(saved.lichess.color, Some(PlayerColor::Black));
        assert_eq!(saved.lichess.since, NaiveDate::from_ymd_opt(2024, 3, 1));
        assert_eq!(saved.lichess.until, NaiveDate::from_ymd_opt(2024, 6, 1));
        assert_eq!(saved.lichess.player.as_deref(), Some("alice"));
        assert_eq!(saved.masters.since, NaiveDate::from_ymd_opt(2020, 1, 1));
        assert_eq!(saved.masters.until, NaiveDate::from_ymd_opt(2023, 1, 1));
        let text = std::fs::read_to_string(profile.path().join(PANEL_OPTIONS_FILE)).unwrap();
        let stored: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(stored["version"], PANEL_OPTIONS_VERSION);
        assert_eq!(stored["lichess"]["color"], "black");
        assert_eq!(stored["lichess"]["since"], "2024-03-01");
        assert_eq!(stored["lichess"]["player"], "alice");
        assert_eq!(stored["masters"]["since"], "2020-01-01");

        // Reloading the profile store restores both persisted option objects and fields.
        workspace.update(cx, |view, cx| {
            view.databases.panel_options = StoredPanelOptions::default();
            view.load_database_state_from_dir(profile.path().to_path_buf(), cx);
        });
        workspace.read_with(cx, |view, cx| {
            assert_eq!(view.databases.panel_options, saved);
            assert_eq!(
                view.databases.panel_fields.lichess_since.read(cx).text(),
                "2024-03"
            );
            assert_eq!(
                view.databases.panel_fields.lichess_until.read(cx).text(),
                "2024-06"
            );
            assert_eq!(
                view.databases.panel_fields.lichess_player.read(cx).text(),
                "alice"
            );
            assert_eq!(
                view.databases.panel_fields.masters_since.read(cx).text(),
                "2020"
            );
            assert_eq!(
                view.databases.panel_fields.masters_until.read(cx).text(),
                "2023"
            );
        });
    }

    #[gpui::test]
    fn database_panel_explorer_request_from_position_and_open_game(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let (workspace, cx) = open_workspace(cx, profile.path());
        let http = TestHttp::new(vec![
            MockReply::json(explorer_payload()),
            MockReply::text(explorer_pgn_white()),
            MockReply::text(explorer_pgn_draw()),
            MockReply::json(
                serde_json::json!({"white":0,"draws":0,"black":0,"moves":[],"topGames":[]}),
            ),
        ]);
        setup_explorer_backend(
            &workspace,
            cx,
            profile.path(),
            http.clone(),
            Some("secret-token"),
        );
        set_database_panel_tree(&workspace, cx, "1. e4 *");
        workspace.update(cx, |view, cx| {
            let doc = view.documents[view.game].clone();
            let mut tree = doc.read(cx).tree.clone();
            let child = tree.nodes()[0].children[0];
            tree.select(child);
            doc.update(cx, |doc, _| doc.tree = tree);
            view.refresh(false, cx);
            view.database_panel_toggle_speed(LichessGameSpeed::UltraBullet, cx);
            view.database_panel_toggle_rating(LichessRating::R0, cx);
            view.database_panel_set_color(PlayerColor::Black, cx);
            let fields = &view.databases.panel_fields;
            fields
                .lichess_since
                .update(cx, |field, cx| field.set_text("2024-03".into(), cx));
            fields
                .lichess_player
                .update(cx, |field, cx| field.set_text("alice".into(), cx));
            view.database_panel_option_fields_changed(cx);
            view.database_panel_set_source(DbPanelSource::LichessAll, cx);
        });
        wait_until(cx, &workspace, |view, _| {
            view.databases.panel.explorer_done_key.is_some()
                && !view.databases.panel.explorer_loading
        });
        let requests = http.requests();
        assert_eq!(requests.len(), 3, "explorer + two exported PGNs");
        let url = &requests[0].url;
        assert!(
            url.starts_with("https://explorer.lichess.org/player?"),
            "{url}"
        );
        assert!(
            url.contains(
                "fen=rnbqkbnr%2Fpppppppp%2F8%2F8%2F4P3%2F8%2FPPPP1PPP%2FRNBQKBNR+b+KQkq+-+0+1"
            ),
            "{url}"
        );
        assert!(url.contains("player=alice"), "{url}");
        assert!(url.contains("color=black"), "{url}");
        assert!(url.contains("since=2024-03"), "{url}");
        assert!(
            url.contains(
                "speeds=bullet%2Cblitz%2Crapid%2Cclassical%2Ccorrespondence%2CultraBullet"
            ),
            "{url}"
        );
        assert!(
            url.contains("ratings=1000%2C1200%2C1400%2C1600%2C1800%2C2000%2C2200%2C2500%2C0"),
            "{url}"
        );
        assert_eq!(
            requests[0].headers.get("Authorization"),
            Some("Bearer secret-token")
        );
        assert_eq!(requests[1].url, "https://lichess.org/game/export/abcd1234");
        assert_eq!(requests[2].url, "https://lichess.org/game/export/wxyz5678");
        let (openings, games) = workspace.read_with(cx, |view, _| {
            (
                view.databases.panel.explorer_openings.clone(),
                view.databases.panel.explorer_games.clone(),
            )
        });
        assert_eq!(openings.len(), 1);
        assert_eq!(openings[0].move_, "e5");
        assert_eq!(openings[0].total, 100.0);
        assert_eq!(games.len(), 2);
        assert_eq!(games[0].white, "Alice");
        assert_eq!(games[0].black, "Bob");
        assert_eq!(games[0].white_elo, Some(2800));
        assert_eq!(games[0].black_elo, Some(2500));
        assert_eq!(games[0].result, Outcome::WhiteWin);
        assert_eq!(games[0].ply_count, Some(4));
        assert_eq!(games[0].date.as_deref(), Some("2024.03.15"));
        assert_eq!(games[0].id, 0);
        assert_eq!(games[1].result, Outcome::Draw);

        // Switching to Games reuses the fetched explorer response.
        workspace.update(cx, |view, cx| {
            view.database_panel_tab(DbPanelTab::Games, cx);
        });
        cx.run_until_parked();
        assert_eq!(
            http.request_count(),
            3,
            "no refetch for switching between Stats and Games"
        );
        workspace.update(cx, |view, cx| {
            view.database_panel_open_game(0, cx);
        });
        workspace.read_with(cx, |view, cx| {
            assert_eq!(view.documents.len(), 2);
            let doc = view.documents.last().unwrap().read(cx);
            assert_eq!(doc.custom_title.as_deref(), Some("Alice - Bob"));
            assert!(doc.tree.to_pgn().contains("1. e4 e5 2. Nf3 Nc6"));
        });
    }

    #[gpui::test]
    fn database_panel_opening_click_plays_move(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let (workspace, cx) = open_workspace(cx, profile.path());
        let mut payload = explorer_payload();
        payload["topGames"] = serde_json::json!([]);
        let http = TestHttp::new(vec![
            MockReply::json(payload.clone()),
            MockReply::json(payload),
        ]);
        setup_explorer_backend(&workspace, cx, profile.path(), http.clone(), Some("token"));
        set_database_panel_tree(&workspace, cx, "1. e4 *");
        workspace.update(cx, |view, cx| {
            let doc = view.documents[view.game].clone();
            let mut tree = doc.read(cx).tree.clone();
            select_mainline_end(&mut tree);
            doc.update(cx, |doc, _| doc.tree = tree);
            view.refresh(false, cx);
            view.database_panel_set_source(DbPanelSource::LichessAll, cx);
        });
        wait_until(cx, &workspace, |view, _| {
            view.databases.panel.explorer_done_key.is_some()
                && !view.databases.panel.explorer_loading
        });
        cx.run_until_parked();
        let row = cx.debug_bounds("db-panel-opening-0").expect("opening row");
        cx.simulate_click(row.center(), Default::default());
        cx.run_until_parked();
        workspace.read_with(cx, |view, cx| {
            let tree = &view.documents[view.game].read(cx).tree;
            assert_eq!(tree.nodes()[tree.current()].san, "e5");
        });
    }

    #[gpui::test]
    fn database_panel_explorer_missing_token_network_disabled_and_rate_limit(
        cx: &mut TestAppContext,
    ) {
        // Missing Lichess token: warning state, never fetch.
        let profile = tempfile::tempdir().unwrap();
        let (workspace, cx) = open_workspace(cx, profile.path());
        let http = TestHttp::new(vec![]);
        setup_explorer_backend(&workspace, cx, profile.path(), http.clone(), None);
        set_database_panel_tree(&workspace, cx, "1. e4 *");
        workspace.update(cx, |view, cx| {
            view.database_panel_set_source(DbPanelSource::LichessAll, cx);
        });
        cx.run_until_parked();
        assert_eq!(http.request_count(), 0);
        workspace.read_with(cx, |view, _| {
            assert!(view.panel_explorer_token().is_none());
            assert!(view.databases.panel.explorer_error.is_none());
            assert!(!view.databases.panel.explorer_loading);
        });
        assert!(cx.debug_bounds("db-panel-auth-warning").is_some());

        // Network disabled by preference: no request, network-disabled error.
        let profile = tempfile::tempdir().unwrap();
        let (workspace, cx) = open_workspace(cx, profile.path());
        let http = TestHttp::new(vec![]);
        setup_explorer_backend(&workspace, cx, profile.path(), http.clone(), Some("token"));
        workspace.update(cx, |view, cx| view.set_database_network_enabled(false, cx));
        set_database_panel_tree(&workspace, cx, "1. e4 *");
        workspace.update(cx, |view, cx| {
            view.database_panel_set_source(DbPanelSource::LichessAll, cx);
        });
        wait_until(cx, &workspace, |view, _| {
            view.databases.panel.explorer_done_key.is_some()
                && !view.databases.panel.explorer_loading
        });
        assert_eq!(http.request_count(), 0);
        let error = workspace.read_with(cx, |view, _| {
            view.databases
                .panel
                .explorer_error
                .clone()
                .unwrap_or_default()
        });
        assert!(error.contains("network disabled by policy"), "{error}");

        // Rate limit response: mapped error includes the retry hint.
        let profile = tempfile::tempdir().unwrap();
        let (workspace, cx) = open_workspace(cx, profile.path());
        let http = TestHttp::new(vec![
            MockReply::status(429).with_header("Retry-After", "12"),
        ]);
        setup_explorer_backend(&workspace, cx, profile.path(), http.clone(), Some("token"));
        set_database_panel_tree(&workspace, cx, "1. e4 *");
        workspace.update(cx, |view, cx| {
            view.database_panel_set_source(DbPanelSource::LichessAll, cx);
        });
        wait_until(cx, &workspace, |view, _| {
            view.databases.panel.explorer_done_key.is_some()
                && !view.databases.panel.explorer_loading
        });
        assert_eq!(http.request_count(), 1);
        let error = workspace.read_with(cx, |view, _| {
            view.databases
                .panel
                .explorer_error
                .clone()
                .unwrap_or_default()
        });
        assert!(error.contains("rate limited"), "{error}");
        assert!(error.contains("retry after 12s"), "{error}");
    }

    #[gpui::test]
    fn database_panel_rapid_position_changes_debounce_and_drop_stale(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let (workspace, cx) = open_workspace(cx, profile.path());
        let mut payload = explorer_payload();
        payload["topGames"] = serde_json::json!([]);
        let http = TestHttp::new(vec![MockReply::json(payload)]);
        setup_explorer_backend(&workspace, cx, profile.path(), http.clone(), Some("token"));
        workspace.update(cx, |view, cx| {
            if view.active_is_new_tab(cx) {
                view.convert_new_tab_to_analysis(None, cx);
            }
            view.page = Page::Board;
            view.panel_tab = PanelTab::Database;
            let doc = view.documents[view.game].clone();
            let mut e4 = Tree::parse("1. e4 *").unwrap();
            select_mainline_end(&mut e4);
            doc.update(cx, |doc, _| {
                doc.database_source = DbPanelSource::LichessAll;
                doc.tree = e4;
            });
            view.refresh(false, cx);
            // Move again before the 50 ms debounce fires: the stale request
            // must be dropped and only the final position requested.
            let doc = view.documents[view.game].clone();
            let mut d4 = Tree::parse("1. d4 *").unwrap();
            select_mainline_end(&mut d4);
            doc.update(cx, |doc, _| {
                doc.tree = d4;
            });
            view.refresh(false, cx);
        });
        wait_until(cx, &workspace, |view, _| {
            view.databases.panel.explorer_done_key.is_some()
                && !view.databases.panel.explorer_loading
        });
        let requests = http.requests();
        assert_eq!(requests.len(), 1);
        assert!(
            requests[0].url.contains(
                "fen=rnbqkbnr%2Fpppppppp%2F8%2F8%2F3P4%2F8%2FPPP1PPPP%2FRNBQKBNR+b+KQkq+-+0+1"
            ),
            "{}",
            requests[0].url
        );
        assert_eq!(
            workspace.read_with(cx, |view, _| view.databases.panel.explorer_openings[0]
                .move_
                .clone()),
            "e5"
        );

        // An already stale generation is ignored by the result handler.
        workspace.update(cx, |view, cx| {
            let before = view.databases.panel.explorer_openings.clone();
            let key = view.current_explorer_key().unwrap();
            let stale_generation = view.databases.panel.explorer_generation.saturating_sub(1);
            let applied = view.apply_explorer_panel_result(
                stale_generation,
                key,
                Ok((
                    vec![OpeningRow {
                        move_: "Nf3".into(),
                        total: 9.0,
                        white: 3.0,
                        draw: 3.0,
                        black: 3.0,
                    }],
                    Vec::new(),
                )),
                cx,
            );
            assert!(!applied);
            assert_eq!(view.databases.panel.explorer_openings, before);
        });
    }

    #[test]
    fn database_panel_table_formatting_and_error_mapping() {
        assert_eq!(format_count(0.0), "0");
        assert_eq!(format_count(1234567.0), "1,234,567");
        assert_eq!(format_count(1234.5), "1,234.5");
        assert_eq!(format_count(150.0), "150");

        assert_eq!(opening_percentage(25.0, 100.0), 25.0);
        assert_eq!(opening_percentage(10.0, 0.0), 0.0);
        assert_eq!(format_opening_percentage(33.333), "33%");
        assert_eq!(format_opening_percentage(100.0), "100%");
        assert_eq!(format_result_label(12.345), "12.3%");
        assert!(format_result_label(10.06).starts_with("10.1"));

        let (white, draw, black) = result_percentages(50.0, 25.0, 25.0).unwrap();
        assert!((white - 50.0).abs() < 1e-9);
        assert!((draw - 25.0).abs() < 1e-9);
        assert!((black - 25.0).abs() < 1e-9);
        let (w, d, b) = result_bar_fractions(50.0, 25.0, 25.0);
        assert!((w - 0.5).abs() < 1e-6);
        assert!((d - 0.25).abs() < 1e-6);
        assert!((b - 0.25).abs() < 1e-6);
        assert!((w + d + b - 1.0).abs() < 1e-6);
        assert!(result_percentages(0.0, 0.0, 0.0).is_none());
        assert_eq!(result_bar_fractions(0.0, 0.0, 0.0), (0.0, 0.0, 0.0));

        let rate_limited = ExplorerError::RateLimited {
            endpoint: ExplorerEndpoint::Lichess,
            status: 429,
            status_text: "Too Many Requests".into(),
            retry_after: Some(Duration::from_secs(7)),
        };
        let text = panel_explorer_error_text(&rate_limited);
        assert!(text.contains("rate limited"), "{text}");
        assert!(text.contains("retry after 7s"), "{text}");
        let no_retry = ExplorerError::RateLimited {
            endpoint: ExplorerEndpoint::Player,
            status: 429,
            status_text: String::new(),
            retry_after: None,
        };
        assert!(panel_explorer_error_text(&no_retry).contains("retry later"));
        let disabled = ExplorerError::NetworkDisabled {
            endpoint: ExplorerEndpoint::Masters,
        };
        let text = panel_explorer_error_text(&disabled);
        assert!(text.contains("network disabled by policy"), "{text}");
        assert!(text.contains("Network access is disabled"), "{text}");
        let unauthorized = ExplorerError::Unauthorized {
            endpoint: ExplorerEndpoint::Lichess,
            status: 401,
            status_text: "Unauthorized".into(),
        };
        assert!(panel_explorer_error_text(&unauthorized).contains("authentication required"));
    }

    #[test]
    fn database_panel_local_query_building_uses_board_position_and_filters() {
        let fen = "rnbqkbnr/pppppppp/8/8/4P3/8/PPPP1PPP/RNBQKBNR b KQkq - 0 1";
        let options = LocalPanelOptions {
            player1: "Carlsen".into(),
            player2: "Caruana".into(),
            elo1_min: "2800".into(),
            elo1_max: "2900".into(),
            elo2_min: String::new(),
            elo2_max: String::new(),
            tournament: "Alpha".into(),
            start_date: "2026-01-01".into(),
            end_date: "2026-01-31".into(),
            sides: Sides::Any,
            outcome: Some("1-0".into()),
        };
        let stats = build_local_panel_query(&options, fen, None).unwrap();
        assert!(stats.options.is_none());
        assert_eq!(stats.player1.as_deref(), Some("Carlsen"));
        assert_eq!(stats.player2.as_deref(), Some("Caruana"));
        assert_eq!(stats.range1, Some((2800, 2900)));
        assert_eq!(stats.range2, None);
        assert_eq!(stats.tournament.as_deref(), Some("Alpha"));
        assert_eq!(stats.start_date.as_deref(), Some("2026.01.01"));
        assert_eq!(stats.end_date.as_deref(), Some("2026.01.31"));
        assert_eq!(stats.sides, Some(Sides::Any));
        assert_eq!(stats.outcome.as_deref(), Some("1-0"));
        let position = stats.position.as_ref().unwrap();
        assert_eq!(position.fen, fen);
        assert_eq!(position.type_, "exact");

        let games = build_local_panel_query(&options, fen, Some(2)).unwrap();
        let page = games.options.as_ref().unwrap();
        assert!(!page.skip_count);
        assert_eq!(page.page, Some(2));
        assert_eq!(page.page_size, Some(20));
        assert_eq!(page.sort, GameSort::AverageElo);
        assert_eq!(page.direction, SortDirection::Desc);
        assert_eq!(
            build_local_panel_query(&options, fen, Some(1))
                .unwrap()
                .position
                .unwrap()
                .fen,
            fen
        );

        let invalid_date = LocalPanelOptions {
            start_date: "01/2026".into(),
            ..options.clone()
        };
        assert!(build_local_panel_query(&invalid_date, fen, None).is_err());
        let invalid_elo = LocalPanelOptions {
            elo1_min: "3000".into(),
            elo1_max: "2000".into(),
            ..options.clone()
        };
        assert!(build_local_panel_query(&invalid_elo, fen, None).is_err());
        let engine_elo = LocalPanelOptions {
            elo1_min: "3200".into(),
            elo1_max: String::new(),
            ..options.clone()
        };
        assert_eq!(
            build_local_panel_query(&engine_elo, fen, None)
                .unwrap()
                .range1,
            Some((3200, 4000))
        );
        assert_eq!(parse_elo_range("3200", ""), Ok(Some((3200, 4000))));
        assert_eq!(parse_elo_range("", "3000"), Ok(Some((0, 3000))));
        assert_eq!(parse_elo_range("", ""), Ok(None));
        let ordered = LocalPanelOptions {
            start_date: "2026-02-01".into(),
            end_date: "2026-01-01".into(),
            ..options
        };
        assert!(build_local_panel_query(&ordered, fen, None).is_err());
    }

    #[gpui::test]
    fn add_dialog_web_catalog_error_retry_and_install_selects(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let pgn = write_fixture(scratch.path());
        let source = scratch.path().join("source.duckdb");
        let service = ec_db::DbService::default();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        runtime
            .block_on(service.convert_pgn(
                vec![pgn],
                source.clone(),
                None,
                "Catalog DB".into(),
                Some("Downloaded catalog database".into()),
                Arc::new(ec_db::NoopProgressSink),
                CancelToken::new(),
            ))
            .unwrap();
        drop(runtime);
        // Windows locks the file while the service has it open.
        drop(service);
        let db_bytes = std::fs::read(&source).unwrap();
        let catalog = serde_json::json!([{
            "title": "Catalog DB",
            "description": "Downloaded catalog database",
            "game_count": 3,
            "player_count": 4,
            "storage_size": db_bytes.len(),
            "downloadLink": "https://example.test/catalog-db.duckdb"
        }]);
        let http = TestHttp::new(vec![
            MockReply::status(503),
            MockReply::json(catalog),
            MockReply::bytes(db_bytes.clone()),
        ]);
        let (workspace, cx) = open_workspace(cx, profile.path());
        workspace.update(cx, |view, _| {
            view.set_catalog_test_backend(http.clone(), ec_accounts::NetworkPolicy::none());
        });
        workspace.update(cx, |view, cx| view.navigate_sidebar(Page::Databases, cx));
        cx.run_until_parked();
        let add = cx.debug_bounds("db-add").unwrap().center();
        cx.simulate_click(add, Default::default());
        cx.run_until_parked();
        assert!(cx.debug_bounds("db-add-tab-web").is_some());
        assert!(cx.debug_bounds("db-add-tab-import").is_some());
        assert!(cx.debug_bounds("db-add-tab-open").is_some());
        wait_until(cx, &workspace, |view, _| {
            view.databases.add_open
                && !view.databases.catalog_loading
                && view.databases.catalog_error == t("Couldn't load the list of downloads")
        });
        assert!(cx.debug_bounds("db-add-retry").is_some());
        let retry = cx.debug_bounds("db-add-retry").unwrap().center();
        cx.simulate_click(retry, Default::default());
        cx.run_until_parked();
        wait_until(cx, &workspace, |view, _| {
            view.databases.catalog_entries.len() == 1
                && !view.databases.catalog_loading
                && view.databases.catalog_error.is_empty()
        });
        assert_eq!(
            http.requests()[0].url,
            "https://www.encroissant.org/databases"
        );
        assert_eq!(
            http.requests()[1].url,
            "https://www.encroissant.org/databases"
        );
        let install = cx.debug_bounds("db-install-0").unwrap().center();
        cx.simulate_click(install, Default::default());
        cx.run_until_parked();
        let target = profile.path().join("databases/Catalog DB.duckdb");
        wait_until(cx, &workspace, |view, _| {
            view.databases.downloads.is_empty()
                && view.databases.selected.as_ref() == Some(&target)
                && view.databases.entries.iter().any(|entry| {
                    entry.path == target
                        && entry
                            .info
                            .as_ref()
                            .is_some_and(|info| info.title == "Catalog DB")
                })
        });
        assert!(target.is_file());
        workspace.read_with(cx, |view, _| view.databases.service.db.clear_all_caches());
        assert_eq!(std::fs::read(&target).unwrap(), db_bytes);
        assert_eq!(
            workspace.read_with(cx, |view, _| view
                .databases
                .entries
                .iter()
                .find(|entry| entry.path == target)
                .map(|entry| entry.managed)),
            Some(true)
        );
        let before = http.request_count();
        workspace.update(cx, |view, cx| view.database_install_catalog(0, cx));
        cx.run_until_parked();
        assert_eq!(http.request_count(), before);
        workspace.update(cx, |view, cx| view.database_close_add_dialog(cx));
        cx.run_until_parked();
        assert!(!workspace.read_with(cx, |view, _| view.databases.add_open));
    }
    #[gpui::test]
    fn existing_preview_databases_json_loads(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let opened = profile.path().join("legacy.duckdb");
        std::fs::write(
            profile.path().join(STATE_FILE),
            serde_json::json!({
                "opened": [opened],
                "reference": opened,
            })
            .to_string(),
        )
        .unwrap();
        let raw = std::fs::read(profile.path().join(STATE_FILE)).unwrap();
        let parsed: DatabaseProfileState = serde_json::from_slice(&raw).unwrap();
        assert_eq!(parsed.opened, vec![opened.clone()]);
        assert_eq!(parsed.reference, Some(opened.clone()));
        let (workspace, cx) = open_workspace(cx, profile.path());
        workspace.read_with(cx, |view, _| {
            assert_eq!(view.databases.state.opened, vec![opened.clone()]);
        });
    }
    #[gpui::test]
    fn databases_help_note_lists_tauri_paths_in_empty_state_and_open_dialog(
        cx: &mut TestAppContext,
    ) {
        let profile = tempfile::tempdir().unwrap();
        let (workspace, cx) = open_workspace(cx, profile.path());
        cx.run_until_parked();
        workspace.update(cx, |view, cx| view.show_databases_page(cx));
        // The list loads on the database runtime, not on the test executor.
        wait_until(cx, &workspace, |view, _| !view.databases.list_loading);
        cx.run_until_parked();
        assert!(cx.debug_bounds("db-import-help").is_some());
        click_id(cx, "db-add-plus");
        click_id(cx, "db-add-tab-open");
        assert!(cx.debug_bounds("db-import-help").is_some());
        crate::i18n::activate("de-DE");
        let de = crate::i18n::text(crate::brand::TAURI_DATABASES_HELP);
        assert!(de.starts_with("En Croissant (Tauri) speicherte"), "{de}");
        assert!(de.contains("org.encroissant.app"));
        crate::i18n::activate("fr-FR");
        let fr = crate::i18n::text(crate::brand::TAURI_DATABASES_HELP);
        assert!(fr.starts_with("En Croissant (Tauri) stockait"), "{fr}");
        assert!(fr.contains("org.encroissant.app"));
        crate::i18n::activate("en");
    }
}
