//! Accounts page: Lichess and Chess.com account cards, OAuth/token sign-in,
//! ratings and activity panels, incremental game downloads into per-account
//! DuckDB databases, sign-out, and the Home "Import game from URL" dialog.

use crate::Workspace;
use crate::document::Document;
use crate::i18n::text as t;
use crate::text_input::TextField;
use crate::theme;
use crate::ui::{button, card, icon, icon_button, light_button, primary_button, switch};
use ec_accounts::{
    AccessToken, AccountProvider, AccountsError, AccountsService, CancelToken, CredentialStore,
    HttpClient, KeyringCredentialStore, LichessAccountInput, LichessSession, NetworkPolicy,
    ReqwestHttpClient, Session, channel_sink,
};
use ec_db::{
    CancelToken as DbCancelToken, DbProgressEvent, DbProgressSink, DbService, GameQuery, GameSort,
    NoopProgressSink, NormalizedGame, QueryOptions, Sides, SiteStatsData, SortDirection, StatsData,
};
use ec_domain::Tree;
use gpui::{Context, Div, Entity, Role, Stateful, div, prelude::*, px, relative};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const SESSIONS_FILE: &str = "accounts.json";
const SCHEMA_VERSION: u32 = 1;
const CLIENT_VERSION: Option<&str> = Some(env!("CARGO_PKG_VERSION"));

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum AccountKind {
    Lichess,
    ChessCom,
}

impl AccountKind {
    pub(crate) fn provider(self) -> AccountProvider {
        match self {
            Self::Lichess => AccountProvider::Lichess,
            Self::ChessCom => AccountProvider::ChessCom,
        }
    }

    pub(crate) fn suffix(self) -> &'static str {
        match self {
            Self::Lichess => "lichess",
            Self::ChessCom => "chesscom",
        }
    }

    fn db_suffix(self) -> &'static str {
        match self {
            Self::Lichess => "Lichess",
            Self::ChessCom => "Chess.com",
        }
    }

    pub(crate) fn key(self, username: &str) -> String {
        format!("{}:{username}", self.suffix())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Website {
    Lichess,
    ChessCom,
}

impl Website {
    fn kind(self) -> AccountKind {
        match self {
            Self::Lichess => AccountKind::Lichess,
            Self::ChessCom => AccountKind::ChessCom,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PersonalTab {
    Overview,
    Ratings,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DownloadPhase {
    Downloading,
    Converting,
}

#[derive(Clone, Debug)]
enum DownloadOutcome {
    Done,
    Cancelled,
    Failed(String),
}

#[derive(Clone)]
struct DownloadStatus {
    phase: DownloadPhase,
    progress: f64,
    done: Option<DownloadOutcome>,
}

pub(crate) struct DownloadJob {
    cancel: CancelToken,
    db_cancel: DbCancelToken,
    status: Arc<Mutex<DownloadStatus>>,
    cancelling: bool,
}

struct PersonalPanel {
    player: Option<String>,
    tab: PersonalTab,
    info: Option<Vec<SiteStatsData>>,
    loading: bool,
    error: String,
    generation: u64,
    overview_time_control: String,
    ratings_time_control: String,
}

impl Default for PersonalPanel {
    fn default() -> Self {
        Self {
            player: None,
            tab: PersonalTab::Overview,
            info: None,
            loading: false,
            error: String::new(),
            generation: 0,
            overview_time_control: "any".into(),
            ratings_time_control: "any".into(),
        }
    }
}

#[derive(Serialize)]
struct StoredAccounts<'a> {
    version: u32,
    sessions: &'a [Session],
}

#[derive(Deserialize)]
struct LoadedAccounts {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    sessions: Vec<Session>,
}

type Opener = Arc<dyn Fn(&str) -> Result<(), String> + Send + Sync>;

/// Owned accounts runtime, service and UI state.
pub(crate) struct AccountsState {
    pub(crate) runtime: tokio::runtime::Runtime,
    pub(crate) service: AccountsService,
    pub(crate) db: DbService,
    pub(crate) profile_dir: Option<PathBuf>,
    pub(crate) databases_dir: PathBuf,
    opener: Opener,
    pub(crate) sessions: Vec<Session>,
    pub(crate) authenticated: BTreeSet<String>,
    pub(crate) db_infos: BTreeMap<String, ec_db::DatabaseInfo>,
    downloads: BTreeMap<String, DownloadJob>,
    pub(crate) download_errors: BTreeMap<String, String>,
    refreshing: BTreeSet<String>,
    pub(crate) error: Option<String>,
    pub(crate) message: String,
    // Add account dialog.
    pub(crate) add_open: bool,
    add_website: Website,
    add_with_login: bool,
    pub(crate) add_busy: bool,
    pub(crate) add_error: String,
    add_player: Entity<TextField>,
    add_username: Entity<TextField>,
    add_token: Entity<TextField>,
    add_generation: u64,
    auth_cancel: Option<CancelToken>,
    // Personal card panel.
    personal: PersonalPanel,
    // Home import-from-URL dialog.
    pub(crate) home_import_open: bool,
    pub(crate) home_import_loading: bool,
    pub(crate) home_import_error: String,
    home_import_url: Entity<TextField>,
    home_import_generation: u64,
}

fn field(
    cx: &mut Context<Workspace>,
    debug: &'static str,
    aria: &'static str,
    placeholder: &'static str,
) -> Entity<TextField> {
    cx.new(|cx| {
        TextField::new(cx, placeholder)
            .with_identity(debug, aria)
            .without_icon()
    })
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

impl AccountsState {
    pub(crate) fn new(
        profile_dir: Option<PathBuf>,
        db: DbService,
        cx: &mut Context<Workspace>,
    ) -> Self {
        let databases_dir = profile_dir
            .as_ref()
            .map(|dir| dir.join("databases"))
            .unwrap_or_default();
        let http: Arc<dyn HttpClient> = match crate::pages::databases::explorer_mock_http() {
            Some(http) => http,
            None => Arc::new(ReqwestHttpClient::new()),
        };
        let credentials: Arc<dyn CredentialStore> = Arc::new(KeyringCredentialStore::new());
        Self::construct(
            http,
            credentials,
            db,
            profile_dir,
            databases_dir,
            NetworkPolicy::default(),
            Arc::new(open_external_url),
            cx,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn construct(
        http: Arc<dyn HttpClient>,
        credentials: Arc<dyn CredentialStore>,
        db: DbService,
        profile_dir: Option<PathBuf>,
        databases_dir: PathBuf,
        policy: NetworkPolicy,
        opener: Opener,
        cx: &mut Context<Workspace>,
    ) -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("ec-accounts")
            .enable_all()
            .build()
            .expect("failed to create accounts runtime");
        let service = AccountsService::new(http, credentials.clone(), databases_dir.clone())
            .with_user_agent_version(CLIENT_VERSION)
            .with_network_policy(policy);
        Self {
            runtime,
            service,
            db,
            profile_dir,
            databases_dir,
            opener,
            sessions: Vec::new(),
            authenticated: BTreeSet::new(),
            db_infos: BTreeMap::new(),
            downloads: BTreeMap::new(),
            download_errors: BTreeMap::new(),
            refreshing: BTreeSet::new(),
            error: None,
            message: String::new(),
            add_open: false,
            add_website: Website::Lichess,
            add_with_login: false,
            add_busy: false,
            add_error: String::new(),
            add_player: field(cx, "account-add-player", "Player name", "Select player"),
            add_username: field(
                cx,
                "account-add-username",
                "Username",
                "Enter your username",
            ),
            add_token: field(
                cx,
                "account-add-token",
                "Personal access token",
                "Personal access token (optional)",
            ),
            add_generation: 0,
            auth_cancel: None,
            personal: PersonalPanel::default(),
            home_import_open: false,
            home_import_loading: false,
            home_import_error: String::new(),
            home_import_url: field(
                cx,
                "home-import-url",
                "Game URL",
                "https://lichess.org/… or https://chess.com/game/…",
            ),
            home_import_generation: 0,
        }
    }

    pub(crate) fn shutdown(&mut self) {
        for (_, job) in std::mem::take(&mut self.downloads) {
            job.cancel.cancel();
            job.db_cancel.cancel();
        }
        if let Some(cancel) = self.auth_cancel.take() {
            cancel.cancel();
        }
    }
}

/// Opens a URL with the platform's default browser.
pub(crate) fn open_external_url(url: &str) -> Result<(), String> {
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        return Err(format!("invalid URL: {url}"));
    }
    #[cfg(target_os = "windows")]
    {
        return Command::new("cmd")
            .args(["/C", "start", "", url])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map(|_| ())
            .map_err(|error| format!("failed to open browser: {error}"));
    }
    #[cfg(target_os = "macos")]
    let mut command = Command::new("open");
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    let mut command = Command::new("xdg-open");
    command
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(|_| ())
        .map_err(|error| format!("failed to open browser: {error}"))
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

// ---------------------------------------------------------------------------
// Date and time helpers
// ---------------------------------------------------------------------------

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = year - era * 400;
    let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (if month <= 2 { year + 1 } else { year }, month, day)
}

fn format_date_ms(ms: i64) -> String {
    if ms <= 0 {
        return "—".to_string();
    }
    let days = ms.div_euclid(86_400_000);
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}")
}

fn parse_game_date_ms(date: &str, time: Option<&str>) -> Option<i64> {
    let normalized = date.replace('.', "-");
    let mut parts = normalized.split('-');
    let year: i64 = parts.next()?.parse().ok()?;
    let month: i64 = parts.next()?.parse().ok()?;
    let day: i64 = parts.next()?.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let mut seconds = 0i64;
    if let Some(time) = time {
        let mut pieces = time.split(':');
        let hour: i64 = pieces.next().unwrap_or("0").parse().unwrap_or(0);
        let minute: i64 = pieces.next().unwrap_or("0").parse().unwrap_or(0);
        let second: i64 = pieces.next().unwrap_or("0").parse().unwrap_or(0);
        seconds = hour * 3600 + minute * 60 + second;
    }
    Some((days_from_civil(year, month, day) * 86_400 + seconds) * 1000)
}

fn parse_date_days(date: &str) -> Option<i64> {
    let normalized = date.replace('.', "-");
    let mut parts = normalized.split('-');
    let year: i64 = parts.next()?.parse().ok()?;
    let month: i64 = parts.next()?.parse().ok()?;
    let day: i64 = parts.next()?.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    Some(days_from_civil(year, month, day))
}

fn get_time_control(website: &str, time_control: &str) -> &'static str {
    if time_control.starts_with("1/") {
        return "daily";
    }
    if time_control == "-" {
        return "correspondence";
    }
    let mut pieces = time_control.split('+');
    let initial: f64 = pieces.next().unwrap_or("0").trim().parse().unwrap_or(0.0);
    let increment: f64 = pieces.next().unwrap_or("0").trim().parse().unwrap_or(0.0);
    let total = initial + increment * 40.0;
    if website == "Chess.com" {
        if total < 180.0 {
            "bullet"
        } else if total <= 500.0 {
            "blitz"
        } else {
            "rapid"
        }
    } else if total < 30.0 {
        "ultra_bullet"
    } else if total < 180.0 {
        "bullet"
    } else if total < 480.0 {
        "blitz"
    } else if total < 1500.0 {
        "rapid"
    } else {
        "classical"
    }
}

fn format_rating(value: f64) -> String {
    if (value - value.round()).abs() < 0.05 {
        format!("{value:.0}")
    } else {
        format!("{value:.1}")
    }
}

fn capitalize(label: &str) -> String {
    let mut chars = label.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    }
}

fn time_control_label(key: &str) -> &'static str {
    match key {
        "any" => "All",
        "ultra_bullet" => "UltraBullet",
        "bullet" => "Bullet",
        "blitz" => "Blitz",
        "rapid" => "Rapid",
        "classical" => "Classical",
        "daily" => "Daily",
        "correspondence" => "Correspondence",
        _ => "All",
    }
}

fn session_kind(session: &Session) -> Option<(AccountKind, String)> {
    if let Some(lichess) = &session.lichess {
        Some((AccountKind::Lichess, lichess.username.clone()))
    } else {
        session
            .chess_com
            .as_ref()
            .map(|chess_com| (AccountKind::ChessCom, chess_com.username.clone()))
    }
}

fn session_display_name(session: &Session) -> String {
    if let Some(player) = session
        .player
        .as_ref()
        .filter(|player| !player.trim().is_empty())
    {
        return player.clone();
    }
    session_kind(session)
        .map(|(_, username)| username)
        .unwrap_or_default()
}

fn session_player_name(session: &Session) -> String {
    session
        .player
        .clone()
        .filter(|player| !player.trim().is_empty())
        .unwrap_or_else(|| session_display_name(session))
}

fn lichess_total_games(session: &LichessSession) -> i64 {
    let perfs = session.account.perfs.as_ref();
    let count = |perf: Option<&ec_accounts::LichessPerf>| perf.map(|p| p.games).unwrap_or(0) as i64;
    if let Some(perfs) = perfs {
        count(perfs.ultra_bullet.as_ref())
            + count(perfs.bullet.as_ref())
            + count(perfs.blitz.as_ref())
            + count(perfs.rapid.as_ref())
            + count(perfs.classical.as_ref())
            + count(perfs.correspondence.as_ref())
    } else {
        0
    }
}

fn chesscom_total_games(stats: &ec_accounts::ChessComStats) -> i64 {
    let mut total = 0.0;
    for perf in [
        stats.chess_bullet.as_ref(),
        stats.chess_blitz.as_ref(),
        stats.chess_rapid.as_ref(),
        stats.chess_daily.as_ref(),
    ]
    .into_iter()
    .flatten()
    {
        total += perf.record.win + perf.record.loss + perf.record.draw;
    }
    total.round() as i64
}

fn lichess_stats(session: &LichessSession) -> Vec<(String, String, Option<f64>)> {
    let mut rows = Vec::new();
    let Some(perfs) = &session.account.perfs else {
        return rows;
    };
    for (label, perf) in [
        ("bullet", perfs.bullet.as_ref()),
        ("blitz", perfs.blitz.as_ref()),
        ("rapid", perfs.rapid.as_ref()),
        ("classical", perfs.classical.as_ref()),
    ] {
        if let Some(perf) = perf {
            rows.push((
                capitalize(label),
                format_rating(perf.rating),
                Some(perf.prog),
            ));
        }
    }
    rows
}

fn chesscom_stats(stats: &ec_accounts::ChessComStats) -> Vec<(String, String, Option<f64>)> {
    ec_accounts::get_stats(stats)
        .into_iter()
        .map(|entry| (entry.label, format_rating(entry.value), None))
        .collect()
}

// ---------------------------------------------------------------------------
// Downloads
// ---------------------------------------------------------------------------

struct JobDbSink {
    status: Arc<Mutex<DownloadStatus>>,
}

impl DbProgressSink for JobDbSink {
    fn emit(&self, event: DbProgressEvent) {
        if let Ok(mut status) = self.status.lock() {
            status.phase = DownloadPhase::Converting;
            match event {
                DbProgressEvent::Progress(event) => {
                    status.progress = event.progress.clamp(0.0, 100.0) as f64;
                }
                DbProgressEvent::Database(event) => {
                    status.progress = event.progress.clamp(0.0, 100.0);
                }
                DbProgressEvent::Convert { games, .. } => {
                    if games > 0 {
                        status.progress = 100.0;
                    }
                }
            }
        }
    }
}

async fn last_game_timestamp_ms(db: &DbService, db_path: &Path) -> Option<i64> {
    if !db_path.is_file() {
        return None;
    }
    let query = GameQuery {
        options: Some(QueryOptions {
            skip_count: false,
            page: Some(1),
            page_size: Some(1),
            sort: GameSort::Date,
            direction: SortDirection::Desc,
        }),
        sides: Some(Sides::Any),
        ..Default::default()
    };
    let response = db.get_games(db_path.to_path_buf(), query).await.ok()?;
    let game: &NormalizedGame = response.data.first()?;
    let date = game.date.as_deref()?;
    if date.trim().is_empty() {
        return None;
    }
    parse_game_date_ms(date, game.time.as_deref())
}

#[allow(clippy::too_many_arguments)]
async fn run_download(
    service: AccountsService,
    db: DbService,
    databases_dir: PathBuf,
    kind: AccountKind,
    username: String,
    remaining_games: i64,
    cancel: CancelToken,
    db_cancel: DbCancelToken,
    status: Arc<Mutex<DownloadStatus>>,
) -> DownloadOutcome {
    let (mut progress_rx, progress_sink) = channel_sink(128);
    let service = service.with_progress(progress_sink);
    let drain_status = Arc::clone(&status);
    let drain = tokio::spawn(async move {
        while let Some(event) = progress_rx.recv().await {
            if let Ok(mut status) = drain_status.lock()
                && matches!(status.phase, DownloadPhase::Downloading)
            {
                status.progress = event.progress.clamp(0.0, 100.0);
            }
        }
    });

    let outcome = async {
        if let Err(error) = tokio::fs::create_dir_all(&databases_dir).await {
            return DownloadOutcome::Failed(error.to_string());
        }
        let suffix = kind.suffix();
        let pgn_default = databases_dir.join(format!("{username}_{suffix}.pgn"));
        let db_path = databases_dir.join(format!("{username}_{suffix}.duckdb"));
        let title = format!("{username} {}", kind.db_suffix());
        let timestamp_ms = last_game_timestamp_ms(&db, &db_path).await;
        let token = match kind {
            // Public games download without a token, so a missing keychain
            // only means an unauthenticated download.
            AccountKind::Lichess => service.lichess_token(&username).unwrap_or_else(|error| {
                eprintln!("keychain lookup failed: {error}");
                None
            }),
            AccountKind::ChessCom => None,
        };
        let pgn_path = match kind {
            AccountKind::ChessCom => {
                match service
                    .download_chess_com_games(&username, timestamp_ms, &cancel)
                    .await
                {
                    Ok(report) => {
                        if report.failed_archive.is_some() && report.games_count == 0 {
                            return DownloadOutcome::Failed(
                                t("Failed to fetch games.").to_string(),
                            );
                        }
                        PathBuf::from(report.path)
                    }
                    Err(AccountsError::Cancelled) => return DownloadOutcome::Cancelled,
                    Err(error) => return DownloadOutcome::Failed(error.to_string()),
                }
            }
            AccountKind::Lichess => {
                match service
                    .download_lichess_games(
                        &username,
                        timestamp_ms,
                        remaining_games,
                        token.as_ref(),
                        &cancel,
                    )
                    .await
                {
                    Ok(report) => report
                        .path
                        .map(PathBuf::from)
                        .unwrap_or_else(|| pgn_default.clone()),
                    Err(AccountsError::Cancelled) => return DownloadOutcome::Cancelled,
                    Err(error) => return DownloadOutcome::Failed(error.to_string()),
                }
            }
        };
        if let Ok(mut status) = status.lock() {
            status.phase = DownloadPhase::Converting;
            status.progress = if status.progress > 0.0 {
                status.progress
            } else {
                100.0
            };
        }
        if !pgn_path.is_file() {
            return DownloadOutcome::Failed(t("Downloaded PGN file was not found.").to_string());
        }
        let empty = tokio::fs::metadata(&pgn_path)
            .await
            .map(|meta| meta.len() == 0)
            .unwrap_or(false);
        if empty {
            return DownloadOutcome::Done;
        }
        match db
            .convert_pgn(
                vec![pgn_path],
                db_path.clone(),
                timestamp_ms.map(|value| (value / 1000) as i32),
                title,
                None,
                Arc::new(JobDbSink {
                    status: Arc::clone(&status),
                }),
                db_cancel,
            )
            .await
        {
            Ok(()) => {}
            Err(ec_db::DbError::Cancelled) => return DownloadOutcome::Cancelled,
            Err(error) => return DownloadOutcome::Failed(error.to_string()),
        }
        if let Err(error) = db.delete_empty_games(db_path).await {
            return DownloadOutcome::Failed(error.to_string());
        }
        DownloadOutcome::Done
    }
    .await;

    drop(service);
    let _ = drain.await;
    if let Ok(mut status) = status.lock() {
        status.done = Some(outcome.clone());
    }
    outcome
}

// ---------------------------------------------------------------------------
// Workspace methods
// ---------------------------------------------------------------------------

impl Workspace {
    pub(crate) fn load_account_state_from_dir(&mut self, dir: PathBuf, cx: &mut Context<Self>) {
        self.accounts.profile_dir = Some(dir.clone());
        self.accounts.databases_dir = dir.join("databases");
        self.accounts.error = None;
        self.accounts.authenticated.clear();
        if let Ok(bytes) = std::fs::read(dir.join(SESSIONS_FILE)) {
            match serde_json::from_slice::<LoadedAccounts>(&bytes) {
                Ok(stored) if stored.version == SCHEMA_VERSION || stored.version == 0 => {
                    self.accounts.sessions = stored.sessions;
                }
                Ok(stored) => {
                    self.accounts.error = Some(format!(
                        "Unsupported accounts file version {}",
                        stored.version
                    ));
                }
                Err(error) => {
                    self.accounts.error = Some(format!("Accounts file invalid: {error}"));
                }
            }
        }
        for session in self.accounts.sessions.clone() {
            if let Some(lichess) = &session.lichess {
                match self.accounts.service.lichess_token(&lichess.username) {
                    Ok(Some(_)) => {
                        self.accounts.authenticated.insert(lichess.username.clone());
                    }
                    Ok(None) => {}
                    // Without a keychain the account still works as a public
                    // one; the error is shown only when a token must be stored.
                    Err(error) => eprintln!("keychain lookup failed: {error}"),
                }
            }
        }
        self.refresh_account_databases(cx);
        self.refresh_accounts_personal(cx);
        cx.notify();
    }

    #[cfg(test)]
    pub(crate) fn set_accounts_test_backend(
        &mut self,
        http: Arc<dyn HttpClient>,
        credentials: Arc<dyn CredentialStore>,
        db: DbService,
        dir: PathBuf,
        cx: &mut Context<Self>,
    ) {
        let state = AccountsState::construct(
            http,
            credentials,
            db,
            Some(dir.clone()),
            dir.join("databases"),
            NetworkPolicy::none(),
            Arc::new(|_| Ok(())),
            cx,
        );
        self.accounts = state;
        self.load_account_state_from_dir(dir, cx);
    }

    fn persist_accounts(&mut self) {
        let Some(dir) = self.accounts.profile_dir.clone() else {
            return;
        };
        let result = (|| -> Result<(), String> {
            std::fs::create_dir_all(&dir)
                .map_err(|error| format!("failed to create profile directory: {error}"))?;
            let stored = StoredAccounts {
                version: SCHEMA_VERSION,
                sessions: &self.accounts.sessions,
            };
            let mut bytes = serde_json::to_vec_pretty(&stored)
                .map_err(|error| format!("failed to serialize accounts: {error}"))?;
            bytes.push(b'\n');
            let path = dir.join(SESSIONS_FILE);
            let temporary = tempfile::Builder::new()
                .prefix(".ec-gpui-accounts-")
                .suffix(".tmp")
                .tempfile_in(&dir)
                .map_err(|error| format!("failed to create temporary file: {error}"))?;
            std::io::Write::write_all(&mut temporary.as_file(), &bytes)
                .map_err(|error| format!("failed to write accounts: {error}"))?;
            temporary
                .persist(&path)
                .map_err(|error| format!("failed to save accounts: {}", error.error))?;
            Ok(())
        })();
        if let Err(error) = result {
            self.accounts.error = Some(error);
        }
    }

    fn account_players(&self) -> Vec<String> {
        let mut players = Vec::new();
        for session in &self.accounts.sessions {
            let name = session_player_name(session);
            if !players.contains(&name) {
                players.push(name);
            }
        }
        players
    }

    fn add_session(&mut self, session: Session) {
        if let Some(lichess) = &session.lichess {
            self.accounts.sessions.retain(|existing| {
                existing
                    .lichess
                    .as_ref()
                    .is_none_or(|value| value.username != lichess.username)
            });
        }
        if let Some(chess_com) = &session.chess_com {
            self.accounts.sessions.retain(|existing| {
                existing
                    .chess_com
                    .as_ref()
                    .is_none_or(|value| value.username != chess_com.username)
            });
        }
        self.accounts.sessions.push(session);
        self.persist_accounts();
    }

    pub(crate) fn refresh_account_databases(&mut self, cx: &mut Context<Self>) {
        let mut tasks: Vec<(String, PathBuf)> = Vec::new();
        for session in &self.accounts.sessions {
            if let Some(lichess) = &session.lichess {
                let key = AccountKind::Lichess.key(&lichess.username);
                let path = self
                    .accounts
                    .databases_dir
                    .join(format!("{}_lichess.duckdb", lichess.username));
                if path.is_file() {
                    tasks.push((key, path));
                } else {
                    self.accounts.db_infos.remove(&key);
                }
            }
            if let Some(chess_com) = &session.chess_com {
                let key = AccountKind::ChessCom.key(&chess_com.username);
                let path = self
                    .accounts
                    .databases_dir
                    .join(format!("{}_chesscom.duckdb", chess_com.username));
                if path.is_file() {
                    tasks.push((key, path));
                } else {
                    self.accounts.db_infos.remove(&key);
                }
            }
        }
        if tasks.is_empty() {
            self.accounts.db_infos.clear();
            return;
        }
        let keys: Vec<String> = tasks.iter().map(|(key, _)| key.clone()).collect();
        let db = self.accounts.db.clone();
        let future = async move {
            let mut found = Vec::new();
            for (key, path) in tasks {
                if let Ok(info) = db.get_db_info(path).await {
                    found.push((key, info));
                }
            }
            (keys, found)
        };
        spawn_runtime_call(
            cx,
            &self.accounts.runtime,
            future,
            |view, (keys, found), _cx| {
                view.accounts.db_infos.retain(|key, _| keys.contains(key));
                for (key, info) in found {
                    view.accounts.db_infos.insert(key, info);
                }
            },
        );
    }

    pub(crate) fn refresh_accounts_personal(&mut self, cx: &mut Context<Self>) {
        let players = self.account_players();
        let selected = self
            .accounts
            .personal
            .player
            .clone()
            .filter(|player| players.contains(player))
            .or_else(|| players.first().cloned());
        self.accounts.personal.player = selected.clone();
        let Some(player) = selected else {
            self.accounts.personal.info = Some(Vec::new());
            self.accounts.personal.loading = false;
            self.accounts.personal.error.clear();
            self.accounts.personal.generation += 1;
            return;
        };
        let mut tasks: Vec<(PathBuf, String)> = Vec::new();
        for session in &self.accounts.sessions {
            if session_player_name(session) != player {
                continue;
            }
            if let Some(lichess) = &session.lichess {
                let path = self
                    .accounts
                    .databases_dir
                    .join(format!("{}_lichess.duckdb", lichess.username));
                if path.is_file() {
                    tasks.push((path, lichess.username.clone()));
                }
            }
            if let Some(chess_com) = &session.chess_com {
                let path = self
                    .accounts
                    .databases_dir
                    .join(format!("{}_chesscom.duckdb", chess_com.username));
                if path.is_file() {
                    tasks.push((path, chess_com.username.clone()));
                }
            }
        }
        self.accounts.personal.generation += 1;
        let generation = self.accounts.personal.generation;
        self.accounts.personal.error.clear();
        if tasks.is_empty() {
            self.accounts.personal.info = Some(Vec::new());
            self.accounts.personal.loading = false;
            cx.notify();
            return;
        }
        self.accounts.personal.loading = true;
        let db = self.accounts.db.clone();
        let future = async move {
            let mut combined = Vec::new();
            let mut errors = Vec::new();
            for (path, player_name) in tasks {
                match db
                    .get_players_game_info(path, player_name, Arc::new(NoopProgressSink))
                    .await
                {
                    Ok(info) => combined.extend(info.site_stats_data),
                    Err(error) => errors.push(error.to_string()),
                }
            }
            if combined.is_empty() && !errors.is_empty() {
                Err(errors.join("; "))
            } else {
                Ok(combined)
            }
        };
        spawn_runtime_call(
            cx,
            &self.accounts.runtime,
            future,
            move |view, result, _cx| {
                if view.accounts.personal.generation != generation {
                    return;
                }
                view.accounts.personal.loading = false;
                match result {
                    Ok(data) => {
                        view.accounts.personal.info = Some(data);
                        view.accounts.personal.error.clear();
                    }
                    Err(error) => {
                        view.accounts.personal.error = error;
                    }
                }
            },
        );
        cx.notify();
    }

    pub(crate) fn account_open_add(&mut self, cx: &mut Context<Self>) {
        self.accounts.add_open = true;
        self.accounts.add_error.clear();
        self.accounts.add_busy = false;
        self.accounts.add_website = Website::Lichess;
        self.accounts.add_with_login = false;
        for field in [
            self.accounts.add_player.clone(),
            self.accounts.add_username.clone(),
            self.accounts.add_token.clone(),
        ] {
            field.update(cx, |field, cx| field.set_text(String::new(), cx));
        }
        cx.notify();
    }

    pub(crate) fn account_close_add(&mut self, cx: &mut Context<Self>) {
        if let Some(cancel) = self.accounts.auth_cancel.take() {
            cancel.cancel();
        }
        self.accounts.add_open = false;
        self.accounts.add_busy = false;
        self.accounts.add_generation += 1;
        cx.notify();
    }

    fn account_set_website(&mut self, website: Website, cx: &mut Context<Self>) {
        self.accounts.add_website = website;
        cx.notify();
    }

    pub(crate) fn account_toggle_login(&mut self, value: bool, cx: &mut Context<Self>) {
        self.accounts.add_with_login = value;
        cx.notify();
    }

    pub(crate) fn account_add_submit(&mut self, cx: &mut Context<Self>) {
        if self.accounts.add_busy {
            return;
        }
        let username = self
            .accounts
            .add_username
            .read(cx)
            .text()
            .trim()
            .to_string();
        let alias = self.accounts.add_player.read(cx).text().trim().to_string();
        let token = self.accounts.add_token.read(cx).text().trim().to_string();
        let website = self.accounts.add_website;
        let with_login = self.accounts.add_with_login;
        if website == Website::Lichess && with_login && username.is_empty() {
            self.accounts.add_error = t("Username is required").to_string();
            cx.notify();
            return;
        }
        if website == Website::Lichess && !with_login && token.is_empty() && username.is_empty() {
            self.accounts.add_error = t("Enter a username or access token").to_string();
            cx.notify();
            return;
        }
        if website == Website::ChessCom && username.is_empty() {
            self.accounts.add_error = t("Username is required").to_string();
            cx.notify();
            return;
        }
        self.accounts.add_error.clear();
        self.accounts.add_busy = true;
        self.accounts.add_generation += 1;
        let generation = self.accounts.add_generation;
        let cancel = CancelToken::new();
        self.accounts.auth_cancel = Some(cancel.clone());
        let service = self.accounts.service.clone();
        let opener = self.accounts.opener.clone();
        let kind = website.kind();
        let player = if alias.is_empty() {
            username.clone()
        } else {
            alias.clone()
        };
        let future = async move {
            match kind {
                AccountKind::ChessCom => {
                    let stats = service.lookup_chess_com_account(&username, &cancel).await?;
                    Ok::<Option<Session>, AccountsError>(stats.map(|stats| Session {
                        lichess: None,
                        chess_com: Some(ec_accounts::ChessComSession {
                            username: username.clone(),
                            stats,
                        }),
                        player: Some(player.clone()),
                        updated_at: now_ms(),
                    }))
                }
                AccountKind::Lichess => {
                    let session = if with_login {
                        let pending = service
                            .start_lichess_auth(&username, cancel.clone())
                            .await?;
                        let url = pending.auth_url().to_string();
                        if let Err(error) = opener(&url) {
                            return Err(AccountsError::OAuth(error));
                        }
                        Some(service.complete_lichess_auth(pending, &cancel).await?)
                    } else if !token.is_empty() {
                        Some(
                            service
                                .sign_in_with_lichess_token(AccessToken::new(token), &cancel)
                                .await?,
                        )
                    } else {
                        let account = service
                            .lookup_lichess_account(
                                &LichessAccountInput::username(username.clone()),
                                &cancel,
                            )
                            .await?;
                        account.map(|account| LichessSession {
                            username: if account.username.is_empty() {
                                username.clone()
                            } else {
                                account.username.clone()
                            },
                            account,
                            access_token: None,
                        })
                    };
                    Ok(session.map(|session| {
                        let username = session.username.clone();
                        Session {
                            lichess: Some(session),
                            chess_com: None,
                            player: Some(if alias.is_empty() {
                                username
                            } else {
                                alias.clone()
                            }),
                            updated_at: now_ms(),
                        }
                    }))
                }
            }
        };
        spawn_runtime_call(
            cx,
            &self.accounts.runtime,
            future,
            move |view, result, cx| {
                if view.accounts.add_generation != generation {
                    return;
                }
                view.accounts.add_busy = false;
                view.accounts.auth_cancel = None;
                match result {
                    Ok(Some(session)) => {
                        let key_username = session_kind(&session)
                            .map(|(_, username)| username)
                            .unwrap_or_default();
                        if let Some(lichess) = &session.lichess
                            && (lichess.access_token.is_some()
                                || matches!(
                                    view.accounts.service.lichess_token(&lichess.username),
                                    Ok(Some(_))
                                ))
                        {
                            view.accounts.authenticated.insert(lichess.username.clone());
                        }
                        view.add_session(session);
                        view.accounts.add_open = false;
                        view.accounts.add_error.clear();
                        view.accounts.message = format!("{} {key_username}", t("Account added"));
                        view.refresh_account_databases(cx);
                        view.refresh_accounts_personal(cx);
                    }
                    Ok(None) => {
                        view.accounts.add_error = t("Account not found").to_string();
                    }
                    Err(AccountsError::Cancelled) => {
                        view.accounts.message = t("Sign-in cancelled").to_string();
                    }
                    Err(AccountsError::Credential(message)) => {
                        view.accounts.add_error = keychain_error(&message);
                    }
                    Err(error) => {
                        view.accounts.add_error = error.to_string();
                    }
                }
            },
        );
        cx.notify();
    }

    pub(crate) fn account_refresh(
        &mut self,
        kind: AccountKind,
        username: String,
        cx: &mut Context<Self>,
    ) {
        let key = kind.key(&username);
        if self.accounts.refreshing.contains(&key) {
            return;
        }
        self.accounts.refreshing.insert(key.clone());
        let service = self.accounts.service.clone();
        let cancel = CancelToken::new();
        let username_task = username.clone();
        let future = async move {
            match kind {
                AccountKind::ChessCom => {
                    let stats = service
                        .lookup_chess_com_account(&username_task, &cancel)
                        .await?;
                    Ok::<Option<RefreshData>, AccountsError>(
                        stats.map(|stats| RefreshData::ChessCom(Box::new(stats))),
                    )
                }
                AccountKind::Lichess => {
                    let session = match service
                        .load_lichess_session(&username_task, &cancel)
                        .await?
                    {
                        Some(session) => Some(session),
                        None => service
                            .lookup_lichess_account(
                                &LichessAccountInput::username(username_task.clone()),
                                &cancel,
                            )
                            .await?
                            .map(|account| LichessSession {
                                username: if account.username.is_empty() {
                                    username_task.clone()
                                } else {
                                    account.username.clone()
                                },
                                account,
                                access_token: None,
                            }),
                    };
                    Ok(session.map(|session| RefreshData::Lichess(Box::new(session))))
                }
            }
        };
        spawn_runtime_call(
            cx,
            &self.accounts.runtime,
            future,
            move |view, result, cx| {
                view.accounts.refreshing.remove(&key);
                match result {
                    Ok(Some(data)) => match data {
                        RefreshData::ChessCom(stats) => {
                            let mut found = false;
                            for session in &mut view.accounts.sessions {
                                if let Some(chess_com) = &mut session.chess_com
                                    && chess_com.username == username
                                {
                                    chess_com.stats = (*stats).clone();
                                    session.updated_at = now_ms();
                                    found = true;
                                }
                            }
                            if found {
                                view.persist_accounts();
                            }
                        }
                        RefreshData::Lichess(session) => {
                            let mut found = false;
                            let mut authenticated = false;
                            for existing in &mut view.accounts.sessions {
                                if let Some(lichess) = &existing.lichess
                                    && lichess.username == username
                                {
                                    authenticated = session.access_token.is_some();
                                    existing.lichess = Some((*session).clone());
                                    existing.updated_at = now_ms();
                                    found = true;
                                }
                            }
                            if authenticated {
                                view.accounts.authenticated.insert(username.clone());
                            }
                            if found {
                                view.persist_accounts();
                            }
                        }
                    },
                    Ok(None) => {
                        view.accounts.message = t("Account not found").to_string();
                    }
                    Err(AccountsError::Credential(message)) => {
                        view.accounts.error = Some(keychain_error(&message));
                    }
                    Err(AccountsError::Cancelled) => {}
                    Err(error) => {
                        view.accounts.error = Some(error.to_string());
                    }
                }
                view.refresh_accounts_personal(cx);
            },
        );
        cx.notify();
    }

    pub(crate) fn account_sign_out(
        &mut self,
        kind: AccountKind,
        username: &str,
        cx: &mut Context<Self>,
    ) {
        let authenticated = self.accounts.authenticated.contains(username);
        if let Err(error) = self.accounts.service.sign_out(kind.provider(), username) {
            // A public account has no token to remove; only a signed-in one
            // must not be dropped while its token may remain stored.
            if authenticated {
                self.accounts.error = Some(keychain_error(&error));
                cx.notify();
                return;
            }
            eprintln!("keychain unavailable while removing a public account: {error}");
        }
        if kind == AccountKind::Lichess {
            match self.accounts.service.lichess_token(username) {
                Ok(None) => {}
                Ok(Some(_)) => {
                    self.accounts.error =
                        Some(t("The stored credential could not be removed.").to_string());
                    cx.notify();
                    return;
                }
                Err(error) if authenticated => {
                    self.accounts.error = Some(keychain_error(&error));
                    cx.notify();
                    return;
                }
                Err(_) => {}
            }
        }
        match kind {
            AccountKind::Lichess => self.accounts.sessions.retain(|session| {
                session
                    .lichess
                    .as_ref()
                    .is_none_or(|lichess| lichess.username != username)
            }),
            AccountKind::ChessCom => self.accounts.sessions.retain(|session| {
                session
                    .chess_com
                    .as_ref()
                    .is_none_or(|chess_com| chess_com.username != username)
            }),
        }
        self.accounts.authenticated.remove(username);
        let key = kind.key(username);
        if let Some(job) = self.accounts.downloads.remove(&key) {
            job.cancel.cancel();
            job.db_cancel.cancel();
        }
        self.accounts.download_errors.remove(&key);
        self.accounts.db_infos.remove(&key);
        self.accounts.message = format!("{} {username}", t("Signed out"));
        self.persist_accounts();
        self.refresh_account_databases(cx);
        self.refresh_accounts_personal(cx);
        cx.notify();
    }

    pub(crate) fn account_sign_out_player(&mut self, player: &str, cx: &mut Context<Self>) {
        let accounts: Vec<(AccountKind, String)> = self
            .accounts
            .sessions
            .iter()
            .filter(|session| session_player_name(session) == player)
            .filter_map(session_kind)
            .collect();
        for (kind, username) in accounts {
            self.account_sign_out(kind, &username, cx);
        }
    }

    pub(crate) fn account_download_games(
        &mut self,
        kind: AccountKind,
        username: String,
        cx: &mut Context<Self>,
    ) {
        let key = kind.key(&username);
        if self.accounts.downloads.contains_key(&key) {
            return;
        }
        if self.accounts.profile_dir.is_none() {
            self.accounts.error = Some(t("Profile directory is unavailable.").to_string());
            cx.notify();
            return;
        }
        let Some(session) = self.accounts.sessions.iter().find(|session| match kind {
            AccountKind::Lichess => session
                .lichess
                .as_ref()
                .is_some_and(|lichess| lichess.username == username),
            AccountKind::ChessCom => session
                .chess_com
                .as_ref()
                .is_some_and(|chess_com| chess_com.username == username),
        }) else {
            return;
        };
        let total = match kind {
            AccountKind::Lichess => session
                .lichess
                .as_ref()
                .map(lichess_total_games)
                .unwrap_or(0),
            AccountKind::ChessCom => session
                .chess_com
                .as_ref()
                .map(|chess_com| chesscom_total_games(&chess_com.stats))
                .unwrap_or(0),
        };
        let downloaded = self
            .accounts
            .db_infos
            .get(&key)
            .map(|info| info.game_count as i64)
            .unwrap_or(0);
        let remaining = (total - downloaded).max(0);
        let status = Arc::new(Mutex::new(DownloadStatus {
            phase: DownloadPhase::Downloading,
            progress: 0.0,
            done: None,
        }));
        let cancel = CancelToken::new();
        let db_cancel = DbCancelToken::new();
        self.accounts.downloads.insert(
            key.clone(),
            DownloadJob {
                cancel: cancel.clone(),
                db_cancel: db_cancel.clone(),
                status: Arc::clone(&status),
                cancelling: false,
            },
        );
        self.accounts.download_errors.remove(&key);
        let service = self.accounts.service.clone();
        let db = self.accounts.db.clone();
        let databases_dir = self.accounts.databases_dir.clone();
        self.accounts.runtime.spawn(run_download(
            service,
            db,
            databases_dir,
            kind,
            username.clone(),
            remaining,
            cancel,
            db_cancel,
            Arc::clone(&status),
        ));

        let executor = cx.background_executor().clone();
        let key_watch = key.clone();
        let username_watch = username.clone();
        cx.spawn(async move |this, cx| {
            loop {
                executor.timer(Duration::from_millis(25)).await;
                let snapshot = status.lock().ok().map(|status| status.clone());
                let Some(snapshot) = snapshot else {
                    return;
                };
                let done = snapshot.done.clone();
                let updated = this.update(cx, |view, cx| {
                    if let Some(job) = view.accounts.downloads.get(&key_watch)
                        && let Ok(mut status) = job.status.lock()
                    {
                        status.phase = snapshot.phase;
                        status.progress = snapshot.progress;
                    }
                    if let Some(outcome) = done.clone() {
                        view.accounts.downloads.remove(&key_watch);
                        match outcome {
                            DownloadOutcome::Done => {
                                view.accounts.message =
                                    format!("{} {username_watch}", t("Games downloaded"));
                            }
                            DownloadOutcome::Cancelled => {
                                view.accounts.message = t("Download cancelled").to_string();
                            }
                            DownloadOutcome::Failed(error) => {
                                view.accounts
                                    .download_errors
                                    .insert(key_watch.clone(), error);
                            }
                        }
                        view.refresh_account_databases(cx);
                        if view.databases.profile_dir.is_some() {
                            view.refresh_database_list(cx);
                        }
                        view.refresh_accounts_personal(cx);
                    }
                    cx.notify();
                });
                if updated.is_err() || done.is_some() {
                    return;
                }
            }
        })
        .detach();
        cx.notify();
    }

    pub(crate) fn account_cancel_download(&mut self, key: &str, cx: &mut Context<Self>) {
        if let Some(job) = self.accounts.downloads.get_mut(key) {
            job.cancel.cancel();
            job.db_cancel.cancel();
            job.cancelling = true;
        }
        cx.notify();
    }

    fn personal_select_player(&mut self, player: String, cx: &mut Context<Self>) {
        if self.accounts.personal.player.as_ref() == Some(&player) {
            return;
        }
        self.accounts.personal.player = Some(player);
        self.refresh_accounts_personal(cx);
    }

    fn personal_set_tab(&mut self, tab: PersonalTab, cx: &mut Context<Self>) {
        self.accounts.personal.tab = tab;
        cx.notify();
    }

    fn personal_set_time_control(&mut self, overview: bool, value: String, cx: &mut Context<Self>) {
        if overview {
            self.accounts.personal.overview_time_control = value;
        } else {
            self.accounts.personal.ratings_time_control = value;
        }
        cx.notify();
    }

    pub(crate) fn home_import_open(&mut self, cx: &mut Context<Self>) {
        self.accounts.home_import_open = true;
        self.accounts.home_import_loading = false;
        self.accounts.home_import_error.clear();
        self.accounts.home_import_generation += 1;
        let field = self.accounts.home_import_url.clone();
        field.update(cx, |field, cx| field.set_text(String::new(), cx));
        cx.notify();
    }

    pub(crate) fn home_import_close(&mut self, cx: &mut Context<Self>) {
        self.accounts.home_import_open = false;
        self.accounts.home_import_loading = false;
        self.accounts.home_import_generation += 1;
        cx.notify();
    }

    pub(crate) fn home_import_from_url(&mut self, url: String, cx: &mut Context<Self>) {
        let url = url.trim().to_string();
        if url.is_empty() {
            self.accounts.home_import_error = t("Enter a game URL").to_string();
            cx.notify();
            return;
        }
        self.accounts.home_import_error.clear();
        self.accounts.home_import_loading = true;
        self.accounts.home_import_generation += 1;
        let generation = self.accounts.home_import_generation;
        let service = self.accounts.service.clone();
        let cancel = CancelToken::new();
        let future = async move {
            let pgn = service.get_game_from_url(&url, &cancel).await?;
            Ok::<String, AccountsError>(pgn)
        };
        spawn_runtime_call(
            cx,
            &self.accounts.runtime,
            future,
            move |view, result, cx| {
                if view.accounts.home_import_generation != generation {
                    return;
                }
                view.accounts.home_import_loading = false;
                match result {
                    Ok(pgn) => match Tree::parse(&pgn) {
                        Ok(tree) => {
                            view.accounts.home_import_open = false;
                            view.add_or_convert_new_tab(Document::new(tree, None, 0, None), cx);
                        }
                        Err(error) => {
                            view.accounts.home_import_error =
                                format!("{}: {error}", t("Invalid PGN"));
                        }
                    },
                    Err(AccountsError::Cancelled) => {
                        view.accounts.home_import_error = t("Import cancelled.").to_string();
                    }
                    Err(error) => {
                        view.accounts.home_import_error = error.to_string();
                    }
                }
            },
        );
        cx.notify();
    }

    pub(crate) fn home_import_submit(&mut self, cx: &mut Context<Self>) {
        let url = self.accounts.home_import_url.read(cx).text();
        self.home_import_from_url(url, cx);
    }

    /// Imports a game from a URL into a new analysis tab (used by
    /// `encroissant-preview://import?url=…` deep links, mirroring Tauri's
    /// `handleDeepLink` → `importGameFromUrl` flow).
    pub(crate) fn import_game_url_to_tab(&mut self, url: String, cx: &mut Context<Self>) {
        let url = url.trim().to_string();
        if url.is_empty() {
            self.message = t("Enter a game URL").to_string();
            cx.notify();
            return;
        }
        self.message = t("Importing game…").to_string();
        let service = self.accounts.service.clone();
        let cancel = CancelToken::new();
        let future = async move { service.get_game_from_url(&url, &cancel).await };
        spawn_runtime_call(cx, &self.accounts.runtime, future, |view, result, cx| {
            match result {
                Ok(pgn) => match Tree::parse(&pgn) {
                    Ok(tree) => {
                        view.message = t("Imported game link.").to_string();
                        view.add_or_convert_new_tab(Document::new(tree, None, 0, None), cx);
                    }
                    Err(error) => {
                        view.message = format!("{}: {error}", t("Invalid PGN"));
                    }
                },
                Err(AccountsError::Cancelled) => {
                    view.message = t("Import cancelled.").to_string();
                }
                Err(error) => {
                    view.message = error.to_string();
                }
            }
            cx.notify();
        });
        cx.notify();
    }
}

enum RefreshData {
    Lichess(Box<LichessSession>),
    ChessCom(Box<ec_accounts::ChessComStats>),
}

// ---------------------------------------------------------------------------
// Rendering helpers
// ---------------------------------------------------------------------------

fn progress_bar(fraction: f32) -> Div {
    let width = fraction.clamp(0.0, 1.0).max(0.02);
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

fn alert_box(message: String, color: gpui::Rgba) -> Div {
    div()
        .flex()
        .items_start()
        .gap(px(8.))
        .p(px(8.))
        .rounded(px(theme::RADIUS_SM))
        .border_1()
        .border_color(color.opacity(0.5))
        .bg(color.opacity(0.1))
        .text_size(px(theme::FONT_XS))
        .text_color(color)
        .child(icon("alert-triangle", 16., color))
        .child(div().flex_1().min_w_0().child(message))
}

fn labeled(label: impl Into<String>, description: Option<String>, child: impl IntoElement) -> Div {
    let mut column = div().flex().flex_col().gap(px(4.)).min_w_0().child(
        div()
            .text_size(px(theme::FONT_SM))
            .font_weight(theme::WEIGHT_MEDIUM)
            .text_color(theme::text())
            .child(label.into()),
    );
    if let Some(description) = description {
        column = column.child(
            div()
                .text_size(px(theme::FONT_XS))
                .text_color(theme::dimmed())
                .child(description),
        );
    }
    column.child(child)
}

fn platform_badge(kind: AccountKind) -> Div {
    let (icon_name, color) = match kind {
        AccountKind::Lichess => ("chess-knight", theme::text_bright()),
        AccountKind::ChessCom => ("horse", theme::success()),
    };
    div()
        .flex()
        .items_center()
        .justify_center()
        .size(px(30.))
        .rounded(px(theme::RADIUS_SM))
        .bg(theme::surface_hover())
        .child(icon(icon_name, 18., color))
}

fn stat_row(label: String, value: String, diff: Option<f64>, is_last: bool) -> Div {
    let mut right = div().flex().items_center().gap(px(6.));
    if let Some(diff) = diff
        && diff.abs() >= 0.5
    {
        let (icon_name, color) = if diff > 0.0 {
            ("arrow-up-right", theme::success())
        } else {
            ("arrow-down-right", theme::danger())
        };
        right = right.child(
            div()
                .flex()
                .items_center()
                .gap(px(2.))
                .px(px(5.))
                .py(px(1.))
                .rounded(px(theme::RADIUS_SM))
                .bg(color.opacity(0.12))
                .text_size(px(10.))
                .font_weight(theme::WEIGHT_MEDIUM)
                .text_color(color)
                .child(icon(icon_name, 12., color))
                .child(format!("{}", diff.abs().round() as i64)),
        );
    }
    right = right.child(
        div()
            .text_size(px(theme::FONT_SM))
            .font_weight(theme::WEIGHT_BOLD)
            .text_color(theme::text_bright())
            .child(value),
    );
    div()
        .flex()
        .items_center()
        .justify_between()
        .gap(px(8.))
        .py(px(4.))
        .when(is_last, |row| {
            row.border_b_1()
                .border_color(theme::border_subtle())
                .pb(px(8.))
        })
        .child(
            div()
                .text_size(px(11.))
                .font_weight(theme::WEIGHT_BOLD)
                .text_color(theme::dimmed())
                .child(label.to_uppercase()),
        )
        .child(right)
}

fn modal_shell(
    id: &'static str,
    title: &'static str,
    close: impl Fn(&gpui::ClickEvent, &mut gpui::Window, &mut gpui::App) + 'static,
    body: impl IntoElement,
    width: f32,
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
            card()
                .w(px(width))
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
                                .text_size(px(theme::FONT_LG))
                                .font_weight(theme::WEIGHT_BOLD)
                                .child(t(title)),
                        )
                        .child(
                            icon_button(format!("{id}-close"), "x", "Close", false, 28.)
                                .on_click(close),
                        ),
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

fn filtered_games<'a>(
    data: &'a [SiteStatsData],
    time_control: &str,
) -> Vec<(&'a str, &'a StatsData)> {
    let mut games = Vec::new();
    for entry in data {
        let site = entry.site.as_str();
        for game in &entry.data {
            if time_control == "any" || get_time_control(site, &game.time_control) == time_control {
                games.push((site, game));
            }
        }
    }
    games
}

// ---------------------------------------------------------------------------
// Page rendering
// ---------------------------------------------------------------------------

impl Workspace {
    pub(crate) fn accounts_page(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        let mut page = div()
            .id("accounts-page")
            .debug_selector(|| "accounts-page".into())
            .relative()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .w_full();
        let authenticated_count =
            self.accounts
                .sessions
                .iter()
                .filter(|session| {
                    session.lichess.as_ref().is_some_and(|lichess| {
                        self.accounts.authenticated.contains(&lichess.username)
                    })
                })
                .count();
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
                        .text_size(px(24.))
                        .font_weight(theme::WEIGHT_BOLD)
                        .text_color(theme::text_bright())
                        .child(t("Accounts")),
                )
                .child(
                    div()
                        .text_size(px(theme::FONT_XS))
                        .text_color(theme::dimmed())
                        .child(format!(
                            "{} {}{}",
                            self.accounts.sessions.len(),
                            t("connected"),
                            if authenticated_count > 0 {
                                format!(" · {} {}", authenticated_count, t("authenticated"))
                            } else {
                                String::new()
                            }
                        )),
                )
                .when(
                    self.accounts.add_open || self.accounts.home_import_open,
                    |row| row.opacity(0.0),
                ),
        );
        if let Some(error) = &self.accounts.error {
            page = page.child(
                div()
                    .px(px(theme::SPACE_MD))
                    .pb(px(8.))
                    .child(alert_box(error.clone(), theme::danger())),
            );
        }
        let has_sessions = !self.accounts.sessions.is_empty();
        let body = if !has_sessions {
            div()
                .flex()
                .flex_1()
                .min_h_0()
                .px(px(theme::SPACE_MD))
                .pb(px(theme::SPACE_MD))
                .child(
                    card()
                        .flex_1()
                        .items_center()
                        .justify_center()
                        .border_2()
                        .border_color(theme::border())
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .items_center()
                                .gap(px(12.))
                                .max_w(px(420.))
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .size(px(80.))
                                        .rounded_full()
                                        .bg(theme::primary_light())
                                        .child(icon(
                                            "user-plus",
                                            40.,
                                            theme::primary_light_text(),
                                        )),
                                )
                                .child(
                                    div()
                                        .text_size(px(20.))
                                        .font_weight(theme::WEIGHT_BOLD)
                                        .text_color(theme::text_bright())
                                        .child(t("No accounts connected")),
                                )
                                .child(
                                    div()
                                        .text_size(px(theme::FONT_SM))
                                        .text_color(theme::dimmed())
                                        .text_align(gpui::TextAlign::Center)
                                        .child(t(
                                            "Connect your Lichess or Chess.com account to analyze your games and track your progress.",
                                        )),
                                )
                                .child(
                                    primary_button(
                                        "accounts-empty-add",
                                        "Add Account",
                                        "Add Account",
                                    )
                                    .debug_selector(|| "accounts-empty-add".into())
                                    .on_click(cx.listener(|view, _, window, cx| {
                                        view.focus.focus(window, cx);
                                        view.account_open_add(cx);
                                    })),
                                ),
                        ),
                )
        } else {
            div()
                .flex()
                .flex_1()
                .min_h_0()
                .min_w_0()
                .gap(px(theme::SPACE_MD))
                .px(px(theme::SPACE_MD))
                .pb(px(theme::SPACE_MD))
                .child(self.accounts_list_panel(cx))
                .child(self.personal_panel(cx))
        };
        page = page.child(body);

        if self.accounts.add_open {
            page = page.child(self.account_add_dialog(cx));
        }
        page
    }

    fn accounts_list_panel(&self, cx: &mut Context<Self>) -> Div {
        let mut groups: Vec<(String, Vec<usize>)> = Vec::new();
        for (index, session) in self.accounts.sessions.iter().enumerate() {
            let name = session_player_name(session);
            if let Some((_, list)) = groups.iter_mut().find(|(existing, _)| *existing == name) {
                list.push(index);
            } else {
                groups.push((name, vec![index]));
            }
        }
        let mut content = div()
            .id("accounts-list")
            .flex()
            .flex_col()
            .gap(px(theme::SPACE_MD))
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .p(px(theme::SPACE_MD));
        for (player, indices) in groups {
            let player_for_remove = player.clone();
            content = content.child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(8.))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(8.))
                            .child(
                                div()
                                    .text_size(px(16.))
                                    .font_weight(theme::WEIGHT_BOLD)
                                    .text_color(theme::text_bright())
                                    .child(player),
                            )
                            .child(
                                icon_button(
                                    format!("account-player-remove-{}", player_for_remove),
                                    "logout",
                                    "Remove player",
                                    false,
                                    26.,
                                )
                                .debug_selector({
                                    let player = player_for_remove.clone();
                                    move || format!("account-player-remove-{player}")
                                })
                                .on_click(cx.listener(
                                    move |view, _, _, cx| {
                                        view.account_sign_out_player(&player_for_remove, cx);
                                    },
                                )),
                            ),
                    )
                    .child(div().h(px(1.)).bg(theme::border()))
                    .children(
                        indices
                            .into_iter()
                            .map(|index| self.account_card(index, cx)),
                    ),
            );
        }
        content = content.child(
            light_button("accounts-add", "Add Account", "Add Account")
                .debug_selector(|| "accounts-add".into())
                .on_click(cx.listener(|view, _, window, cx| {
                    view.focus.focus(window, cx);
                    view.account_open_add(cx);
                })),
        );
        card()
            .w(px(430.))
            .min_w(px(320.))
            .h_full()
            .min_h_0()
            .overflow_hidden()
            .border_2()
            .border_color(theme::border())
            .child(content)
    }

    fn account_card(&self, index: usize, cx: &mut Context<Self>) -> Div {
        let Some(session) = self.accounts.sessions.get(index) else {
            return div();
        };
        let Some((kind, username)) = session_kind(session) else {
            return div();
        };
        let key = kind.key(&username);
        let (stats, total) = match kind {
            AccountKind::Lichess => {
                let lichess = session.lichess.as_ref().unwrap();
                (lichess_stats(lichess), lichess_total_games(lichess))
            }
            AccountKind::ChessCom => {
                let chess_com = session.chess_com.as_ref().unwrap();
                (
                    chesscom_stats(&chess_com.stats),
                    chesscom_total_games(&chess_com.stats),
                )
            }
        };
        let authenticated =
            kind == AccountKind::Lichess && self.accounts.authenticated.contains(&username);
        let refreshing = self.accounts.refreshing.contains(&key);
        let job = self.accounts.downloads.get(&key);
        let job_snapshot = job.map(|job| {
            let status = job.status.lock().ok().map(|status| status.clone());
            (job.cancelling, status)
        });
        let downloading = job_snapshot.is_some();
        let downloaded = self
            .accounts
            .db_infos
            .get(&key)
            .map(|info| info.game_count)
            .unwrap_or(0);
        let effective_total = total.max(downloaded as i64).max(0);
        let fraction = if effective_total > 0 {
            (downloaded as f32 / effective_total as f32).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let error = self.accounts.download_errors.get(&key).cloned();

        let mut card_div = card()
            .w_full()
            .overflow_hidden()
            .border_color(theme::border());
        let mut header = div()
            .flex()
            .items_center()
            .justify_between()
            .gap(px(8.))
            .px(px(theme::SPACE_MD))
            .py(px(10.))
            .border_b_1()
            .border_color(theme::border())
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .min_w_0()
                    .child(platform_badge(kind))
                    .child(
                        div()
                            .min_w_0()
                            .truncate()
                            .text_size(px(theme::FONT_SM))
                            .font_weight(theme::WEIGHT_SEMIBOLD)
                            .text_color(theme::text_bright())
                            .child(username.clone()),
                    )
                    .when(authenticated, |row| {
                        row.child(div().text_color(theme::success()).child(icon(
                            "circle-check",
                            16.,
                            theme::success(),
                        )))
                    }),
            );
        let mut actions = div().flex().items_center().gap(px(4.));
        actions = actions.child(
            icon_button(
                format!("account-refresh-{index}"),
                if refreshing { "loader" } else { "refresh" },
                "Update stats",
                false,
                28.,
            )
            .debug_selector(move || format!("account-refresh-{index}"))
            .when(refreshing, |button| button.opacity(0.5))
            .on_click(cx.listener({
                let username = username.clone();
                move |view, _, _, cx| {
                    view.account_refresh(kind, username.clone(), cx);
                }
            })),
        );
        if downloading {
            let key_cancel = key.clone();
            let cancelling = job_snapshot
                .as_ref()
                .map(|(cancelling, _)| *cancelling)
                .unwrap_or(false);
            actions = actions.child(
                icon_button(
                    format!("account-cancel-{index}"),
                    "x",
                    "Cancel download",
                    false,
                    28.,
                )
                .debug_selector(move || format!("account-cancel-{index}"))
                .when(cancelling, |button| button.opacity(0.5))
                .on_click(cx.listener(move |view, _, _, cx| {
                    view.account_cancel_download(&key_cancel, cx);
                })),
            );
        } else {
            actions = actions.child(
                icon_button(
                    format!("account-download-{index}"),
                    "download",
                    "Download games",
                    false,
                    28.,
                )
                .debug_selector(move || format!("account-download-{index}"))
                .on_click(cx.listener({
                    let username = username.clone();
                    move |view, _, _, cx| {
                        view.account_download_games(kind, username.clone(), cx);
                    }
                })),
            );
        }
        actions = actions.child(
            icon_button(
                format!("account-signout-{index}"),
                "logout",
                "Sign out",
                false,
                28.,
            )
            .debug_selector(move || format!("account-signout-{index}"))
            .on_click(cx.listener({
                let username = username.clone();
                move |view, _, _, cx| {
                    view.account_sign_out(kind, &username, cx);
                }
            })),
        );
        header = header.child(actions);
        card_div = card_div.child(header);

        let stats_count = stats.len();
        let mut stats_column = div().flex().flex_col();
        for (i, (label, value, diff)) in stats.into_iter().enumerate() {
            stats_column = stats_column.child(stat_row(label, value, diff, i + 1 == stats_count));
        }
        if stats_count == 0 {
            stats_column = stats_column.child(
                div()
                    .py(px(4.))
                    .text_size(px(theme::FONT_XS))
                    .text_color(theme::dimmed())
                    .child(t("No ratings available")),
            );
        }
        card_div = card_div.child(
            div()
                .px(px(theme::SPACE_MD))
                .py(px(10.))
                .child(stats_column),
        );

        let mut progress_section = div()
            .flex()
            .flex_col()
            .gap(px(6.))
            .px(px(theme::SPACE_MD))
            .pb(px(12.))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_size(px(theme::FONT_XS))
                            .text_color(theme::dimmed())
                            .child(t("Games")),
                    )
                    .child(
                        div()
                            .text_size(px(theme::FONT_XS))
                            .font_weight(theme::WEIGHT_MEDIUM)
                            .text_color(theme::text_bright())
                            .child(format!("{downloaded} / {effective_total}")),
                    ),
            );
        if let Some((cancelling, status)) = job_snapshot {
            let status = status.unwrap_or(DownloadStatus {
                phase: DownloadPhase::Downloading,
                progress: 0.0,
                done: None,
            });
            let label = match status.phase {
                DownloadPhase::Downloading => {
                    if cancelling {
                        t("Cancelling…").to_string()
                    } else {
                        t("Downloading games…").to_string()
                    }
                }
                DownloadPhase::Converting => t("Importing games…").to_string(),
            };
            progress_section = progress_section.child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(8.))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.))
                            .child(icon("loader", 13., theme::primary_light_text()))
                            .child(
                                div()
                                    .text_size(px(theme::FONT_XS))
                                    .text_color(theme::primary_light_text())
                                    .child(label),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(theme::FONT_XS))
                            .text_color(theme::dimmed())
                            .child(format!("{:.0}%", status.progress)),
                    ),
            );
            progress_section = progress_section.child(progress_bar(status.progress as f32 / 100.0));
        } else {
            progress_section = progress_section.child(progress_bar(fraction));
        }
        progress_section = progress_section.child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap(px(8.))
                .child(div().text_size(px(11.)).text_color(theme::dimmed()).child(
                    t("last update: {date}").replace("{date}", &format_date_ms(session.updated_at)),
                ))
                .when(!authenticated && kind == AccountKind::Lichess, |row| {
                    row.child(
                        div()
                            .text_size(px(11.))
                            .text_color(theme::dimmed())
                            .child(t("Public account")),
                    )
                }),
        );
        if let Some(error) = error {
            progress_section = progress_section.child(
                div()
                    .text_size(px(theme::FONT_XS))
                    .text_color(theme::danger())
                    .child(error),
            );
        }
        card_div = card_div.child(progress_section);
        card_div.debug_selector(move || format!("account-card-{index}"))
    }

    fn personal_panel(&self, cx: &mut Context<Self>) -> Div {
        let players = self.account_players();
        let personal = &self.accounts.personal;
        let player_name = personal.player.clone().unwrap_or_default();
        let header = div()
            .flex()
            .flex_col()
            .gap(px(10.))
            .p(px(theme::SPACE_MD))
            .border_b_1()
            .border_color(theme::border())
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .flex_wrap()
                    .children(players.iter().map(|player| {
                        let active = *player == player_name;
                        let player_click = player.clone();
                        div()
                            .id(format!("personal-player-{player}"))
                            .debug_selector({
                                let player = player.clone();
                                move || format!("personal-player-{player}")
                            })
                            .role(Role::Button)
                            .aria_label(player.clone())
                            .aria_selected(active)
                            .tab_index(0)
                            .focus(|style| style.border_color(theme::focus_ring()))
                            .px(px(10.))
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
                            .text_size(px(theme::FONT_SM))
                            .font_weight(theme::WEIGHT_MEDIUM)
                            .text_color(if active {
                                theme::primary_light_text()
                            } else {
                                theme::text()
                            })
                            .cursor_pointer()
                            .hover(|style| style.bg(theme::surface_hover()))
                            .child(player.clone())
                            .on_click(cx.listener(move |view, _, _, cx| {
                                view.personal_select_player(player_click.clone(), cx);
                            }))
                    })),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(2.))
                    .child(
                        div()
                            .id("personal-tab-overview")
                            .debug_selector(|| "personal-tab-overview".into())
                            .role(Role::Tab)
                            .aria_label(t("Overview"))
                            .aria_selected(personal.tab == PersonalTab::Overview)
                            .tab_index(0)
                            .focus(|style| style.border_color(theme::focus_ring()))
                            .px(px(14.))
                            .py(px(6.))
                            .border_b_2()
                            .border_color(if personal.tab == PersonalTab::Overview {
                                theme::primary()
                            } else {
                                theme::border().opacity(0.0)
                            })
                            .text_size(px(theme::FONT_SM))
                            .font_weight(theme::WEIGHT_MEDIUM)
                            .text_color(if personal.tab == PersonalTab::Overview {
                                theme::text_bright()
                            } else {
                                theme::dimmed()
                            })
                            .cursor_pointer()
                            .hover(|style| style.bg(theme::surface_hover()))
                            .child(t("Overview"))
                            .on_click(cx.listener(|view, _, _, cx| {
                                view.personal_set_tab(PersonalTab::Overview, cx);
                            })),
                    )
                    .child(
                        div()
                            .id("personal-tab-ratings")
                            .debug_selector(|| "personal-tab-ratings".into())
                            .role(Role::Tab)
                            .aria_label(t("Ratings"))
                            .aria_selected(personal.tab == PersonalTab::Ratings)
                            .tab_index(0)
                            .focus(|style| style.border_color(theme::focus_ring()))
                            .px(px(14.))
                            .py(px(6.))
                            .border_b_2()
                            .border_color(if personal.tab == PersonalTab::Ratings {
                                theme::primary()
                            } else {
                                theme::border().opacity(0.0)
                            })
                            .text_size(px(theme::FONT_SM))
                            .font_weight(theme::WEIGHT_MEDIUM)
                            .text_color(if personal.tab == PersonalTab::Ratings {
                                theme::text_bright()
                            } else {
                                theme::dimmed()
                            })
                            .cursor_pointer()
                            .hover(|style| style.bg(theme::surface_hover()))
                            .child(t("Ratings"))
                            .on_click(cx.listener(|view, _, _, cx| {
                                view.personal_set_tab(PersonalTab::Ratings, cx);
                            })),
                    ),
            );
        let mut content = div()
            .id("personal-content")
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .p(px(theme::SPACE_MD))
            .gap(px(12.));
        if !personal.error.is_empty() {
            content = content.child(alert_box(personal.error.clone(), theme::danger()));
        }
        if personal.loading && personal.info.is_none() {
            content = content.child(
                div()
                    .flex()
                    .items_center()
                    .justify_center()
                    .gap(px(8.))
                    .py(px(48.))
                    .text_size(px(theme::FONT_SM))
                    .text_color(theme::dimmed())
                    .child(icon("loader", 18., theme::dimmed()))
                    .child(t("Loading games…")),
            );
        } else if let Some(info) = &personal.info {
            if info.is_empty() {
                content = content.child(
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
                                .bg(theme::primary_light())
                                .child(icon(
                                    "database-off",
                                    40.,
                                    theme::primary_light_text(),
                                )),
                        )
                        .child(
                            div()
                                .text_size(px(20.))
                                .font_weight(theme::WEIGHT_BOLD)
                                .text_color(theme::text_bright())
                                .child(t("No games found")),
                        )
                        .child(
                            div()
                                .text_size(px(theme::FONT_SM))
                                .text_color(theme::dimmed())
                                .text_align(gpui::TextAlign::Center)
                                .child(t(
                                    "It looks like you haven't downloaded any games for this player yet.",
                                )),
                        ),
                );
            } else {
                match personal.tab {
                    PersonalTab::Overview => {
                        content = content.child(self.overview_panel(info, cx));
                    }
                    PersonalTab::Ratings => {
                        content = content.child(self.ratings_panel(info, cx));
                    }
                }
            }
        }
        card()
            .flex_1()
            .min_w_0()
            .h_full()
            .min_h_0()
            .overflow_hidden()
            .border_2()
            .border_color(theme::border())
            .child(header)
            .child(content)
    }

    fn time_control_selector(&self, current: &str, overview: bool, cx: &mut Context<Self>) -> Div {
        let controls = [
            "any",
            "ultra_bullet",
            "bullet",
            "blitz",
            "rapid",
            "classical",
            "daily",
            "correspondence",
        ]
        .into_iter()
        .map(|key| {
            let active = current == key;
            let value = key.to_string();
            let prefix = if overview {
                "overview-tc"
            } else {
                "ratings-tc"
            };
            div()
                .id(format!("{prefix}-{key}"))
                .debug_selector(move || format!("{prefix}-{key}"))
                .role(Role::Button)
                .aria_label(time_control_label(key))
                .aria_selected(active)
                .tab_index(0)
                .focus(|style| style.border_color(theme::focus_ring()))
                .flex()
                .items_center()
                .justify_center()
                .h(px(28.))
                .px(px(10.))
                .rounded(px(theme::RADIUS_SM))
                .border_1()
                .border_color(if active {
                    theme::primary()
                } else {
                    theme::border()
                })
                .bg(if active {
                    theme::primary()
                } else {
                    theme::surface()
                })
                .text_size(px(theme::FONT_XS))
                .font_weight(theme::WEIGHT_MEDIUM)
                .text_color(if active {
                    theme::text_bright()
                } else {
                    theme::text()
                })
                .cursor_pointer()
                .hover(|style| style.bg(theme::surface_hover()))
                .child(t(time_control_label(key)))
                .on_click(cx.listener(move |view, _, _, cx| {
                    view.personal_set_time_control(overview, value.clone(), cx);
                }))
        });
        div()
            .flex()
            .flex_col()
            .gap(px(6.))
            .child(
                div()
                    .text_size(px(theme::FONT_XS))
                    .text_color(theme::dimmed())
                    .child(t("Time control")),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(px(4.))
                    .children(controls),
            )
    }

    fn overview_panel(&self, info: &[SiteStatsData], cx: &mut Context<Self>) -> Div {
        let time_control = self.accounts.personal.overview_time_control.clone();
        let games = filtered_games(info, &time_control);
        let total = games.len();
        let won = games
            .iter()
            .filter(|(_, game)| game.result == ec_db::GameOutcome::Won)
            .count();
        let drawn = games
            .iter()
            .filter(|(_, game)| game.result == ec_db::GameOutcome::Drawn)
            .count();
        let lost = games
            .iter()
            .filter(|(_, game)| game.result == ec_db::GameOutcome::Lost)
            .count();
        let mut panel = div()
            .flex()
            .flex_col()
            .gap(px(12.))
            .child(self.time_control_selector(&time_control, true, cx))
            .child(
                div().flex().items_center().justify_between().child(
                    div()
                        .text_size(px(theme::FONT_SM))
                        .font_weight(theme::WEIGHT_MEDIUM)
                        .text_color(theme::text_bright())
                        .child(format!("{total} {}", t("games"))),
                ),
            );
        if total == 0 {
            panel = panel.child(
                div()
                    .py(px(24.))
                    .text_size(px(theme::FONT_SM))
                    .text_color(theme::dimmed())
                    .child(t("No games for this time control.")),
            );
            return panel;
        }
        let results = div()
            .flex()
            .flex_col()
            .gap(px(8.))
            .child(
                div().flex().items_center().gap(px(6.)).child(
                    div()
                        .text_size(px(11.))
                        .text_color(theme::dimmed())
                        .child(t("Results")),
                ),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .w_full()
                    .h(px(10.))
                    .rounded_full()
                    .bg(theme::surface_hover())
                    .overflow_hidden()
                    .when(won > 0, |row| {
                        row.child(
                            div()
                                .h_full()
                                .w(relative(won as f32 / total as f32))
                                .bg(theme::success()),
                        )
                    })
                    .when(drawn > 0, |row| {
                        row.child(
                            div()
                                .h_full()
                                .w(relative(drawn as f32 / total as f32))
                                .bg(theme::dimmed()),
                        )
                    })
                    .when(lost > 0, |row| {
                        row.child(
                            div()
                                .h_full()
                                .w(relative(lost as f32 / total as f32))
                                .bg(theme::danger()),
                        )
                    }),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(14.))
                    .flex_wrap()
                    .children(
                        [
                            ("Wins", won, theme::success()),
                            ("Draws", drawn, theme::dimmed()),
                            ("Losses", lost, theme::danger()),
                        ]
                        .map(|(label, count, color)| {
                            div()
                                .flex()
                                .items_center()
                                .gap(px(4.))
                                .child(div().size(px(8.)).rounded_full().bg(color))
                                .child(
                                    div()
                                        .text_size(px(theme::FONT_XS))
                                        .text_color(theme::dimmed())
                                        .child(t(label)),
                                )
                                .child(
                                    div()
                                        .text_size(px(theme::FONT_XS))
                                        .font_weight(theme::WEIGHT_MEDIUM)
                                        .text_color(theme::text_bright())
                                        .child(count.to_string()),
                                )
                                .child(
                                    div()
                                        .text_size(px(theme::FONT_XS))
                                        .text_color(theme::dimmed())
                                        .child(format!(
                                            "{:.0}%",
                                            count as f32 / total as f32 * 100.0
                                        )),
                                )
                        }),
                    ),
            );
        panel = panel.child(results);

        // Activity bars grouped by month (or year for long histories).
        let mut months: BTreeMap<String, (u32, u32, u32, u32)> = BTreeMap::new();
        for (_, game) in &games {
            let date = game.date.replace('.', "-");
            if date.len() < 7 || date.as_bytes().get(4) != Some(&b'-') {
                continue;
            }
            let key = date[..7].to_string();
            let entry = months.entry(key).or_default();
            entry.0 += 1;
            match game.result {
                ec_db::GameOutcome::Won => entry.1 += 1,
                ec_db::GameOutcome::Drawn => entry.2 += 1,
                ec_db::GameOutcome::Lost => entry.3 += 1,
            }
        }
        let buckets: Vec<(String, (u32, u32, u32, u32))> = if months.len() > 36 {
            let mut years: BTreeMap<String, (u32, u32, u32, u32)> = BTreeMap::new();
            for (month, counts) in months {
                let year = month[..4].to_string();
                let entry = years.entry(year).or_default();
                entry.0 += counts.0;
                entry.1 += counts.1;
                entry.2 += counts.2;
                entry.3 += counts.3;
            }
            years.into_iter().collect()
        } else {
            months.into_iter().collect()
        };
        if !buckets.is_empty() {
            let max_count = buckets
                .iter()
                .map(|(_, counts)| counts.0)
                .max()
                .unwrap_or(1)
                .max(1);
            let mut chart = div()
                .id("accounts-activity-chart")
                .flex()
                .items_end()
                .gap(px(4.))
                .h(px(150.))
                .overflow_x_scroll()
                .pt(px(6.));
            for (label, (count, won, draw, lost)) in buckets {
                let bar_h = (count as f32 / max_count as f32) * 118.0;
                let won_h = bar_h * won as f32 / count as f32;
                let draw_h = bar_h * draw as f32 / count as f32;
                let lost_h = bar_h * lost as f32 / count as f32;
                chart = chart.child(
                    div()
                        .flex()
                        .flex_col()
                        .items_center()
                        .gap(px(4.))
                        .w(px(34.))
                        .flex_none()
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .justify_end()
                                .w(px(20.))
                                .h(px(118.))
                                .child(
                                    div()
                                        .flex()
                                        .flex_col()
                                        .w_full()
                                        .h(px(bar_h.max(1.0)))
                                        .child(div().w_full().h(px(lost_h)).bg(theme::danger()))
                                        .child(div().w_full().h(px(draw_h)).bg(theme::dimmed()))
                                        .child(div().w_full().h(px(won_h)).bg(theme::success())),
                                ),
                        )
                        .child(div().text_size(px(10.)).text_color(theme::dimmed()).child(
                            if label.len() >= 7 {
                                label[2..].to_string()
                            } else {
                                label
                            },
                        )),
                );
            }
            panel = panel.child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(6.))
                    .pt(px(4.))
                    .border_t_1()
                    .border_color(theme::border())
                    .child(
                        div()
                            .text_size(px(theme::FONT_SM))
                            .font_weight(theme::WEIGHT_MEDIUM)
                            .text_color(theme::text_bright())
                            .child(t("Activity")),
                    )
                    .child(
                        div()
                            .text_size(px(11.))
                            .text_color(theme::dimmed())
                            .child(t("Games per month")),
                    )
                    .child(chart),
            );
        }
        panel
    }

    fn ratings_panel(&self, info: &[SiteStatsData], cx: &mut Context<Self>) -> Div {
        let time_control = self.accounts.personal.ratings_time_control.clone();
        let games = filtered_games(info, &time_control);
        let mut dates: BTreeMap<i64, (String, i32)> = BTreeMap::new();
        for (_, game) in games {
            if game.player_elo <= 0 {
                continue;
            }
            let Some(days) = parse_date_days(&game.date) else {
                continue;
            };
            dates
                .entry(days)
                .and_modify(|(_, elo)| *elo = (*elo).max(game.player_elo))
                .or_insert_with(|| (game.date.replace('.', "-"), game.player_elo));
        }
        let points: Vec<(String, i32)> = dates.into_values().collect();
        let mut panel = div()
            .flex()
            .flex_col()
            .gap(px(12.))
            .child(self.time_control_selector(&time_control, false, cx));
        if points.is_empty() {
            panel = panel.child(
                div()
                    .flex()
                    .items_center()
                    .justify_center()
                    .py(px(48.))
                    .text_size(px(theme::FONT_SM))
                    .text_color(theme::dimmed())
                    .child(t("No games with ratings in this period.")),
            );
            return panel;
        }
        let first = points.first().unwrap().1;
        let last = points.last().unwrap().1;
        let peak = points.iter().map(|(_, elo)| *elo).max().unwrap_or(0);
        let change = last - first;
        let min_elo = points.iter().map(|(_, elo)| *elo).min().unwrap_or(0);
        let max_elo = peak;
        let domain_min = ((min_elo as f32) / 50.0).floor() * 50.0;
        let domain_max = (((max_elo + 1) as f32) / 50.0).ceil() * 50.0;
        let domain_span = (domain_max - domain_min).max(50.0);
        let stride = (points.len() as f32 / 120.0).ceil().max(1.0) as usize;
        let sampled: Vec<&(String, i32)> = points.iter().step_by(stride).collect();

        let mut chart = div()
            .flex()
            .items_end()
            .gap(px(1.))
            .flex_1()
            .min_w_0()
            .h(px(130.))
            .px(px(4.))
            .pt(px(6.));
        for (_, elo) in &sampled {
            let fraction = ((*elo as f32 - domain_min) / domain_span).clamp(0.02, 1.0);
            chart = chart.child(
                div()
                    .flex()
                    .flex_col()
                    .justify_end()
                    .flex_1()
                    .min_w(px(1.))
                    .h_full()
                    .child(
                        div()
                            .w_full()
                            .h(relative(fraction))
                            .rounded_t(px(2.))
                            .bg(theme::primary_5().opacity(0.85)),
                    ),
            );
        }
        let chart_card = div()
            .flex()
            .items_end()
            .gap(px(6.))
            .p(px(8.))
            .rounded(px(theme::RADIUS_SM))
            .border_1()
            .border_color(theme::border())
            .bg(theme::surface_deep())
            .child(
                div()
                    .flex()
                    .flex_col()
                    .justify_between()
                    .h(px(136.))
                    .child(
                        div()
                            .text_size(px(10.))
                            .text_color(theme::dimmed())
                            .child(format!("{domain_max:.0}")),
                    )
                    .child(
                        div()
                            .text_size(px(10.))
                            .text_color(theme::dimmed())
                            .child(format!("{domain_min:.0}")),
                    ),
            )
            .child(chart);
        panel = panel.child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap(px(10.))
                .flex_wrap()
                .child(
                    div()
                        .text_size(px(theme::FONT_SM))
                        .font_weight(theme::WEIGHT_MEDIUM)
                        .text_color(theme::text_bright())
                        .child(t("Rating history")),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(10.))
                        .child(metric(t("Latest"), last.to_string()))
                        .child(metric(t("Highest"), peak.to_string()))
                        .child(metric(
                            t("Change"),
                            format!("{}{change}", if change >= 0 { "+" } else { "" }),
                        )),
                )
                .child(
                    div()
                        .text_size(px(11.))
                        .text_color(theme::dimmed())
                        .child(format!(
                            "{} – {}",
                            points.first().unwrap().0,
                            points.last().unwrap().0
                        )),
                ),
        );
        panel = panel.child(chart_card).child(
            div()
                .text_size(px(11.))
                .text_color(theme::dimmed())
                .child(t("Ratings from games").replace("{count}", &points.len().to_string())),
        );
        panel
    }

    fn account_add_dialog(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        let website = self.accounts.add_website;
        let selectable = |label: &'static str,
                          icon_name: &'static str,
                          target: Website,
                          cx: &mut Context<Self>| {
            let active = website == target;
            div()
                .id(format!("account-website-{label}"))
                .debug_selector(move || format!("account-website-{label}"))
                .role(Role::Button)
                .aria_label(label)
                .aria_selected(active)
                .tab_index(0)
                .focus(|style| style.border_color(theme::focus_ring()))
                .flex()
                .items_center()
                .gap(px(8.))
                .flex_1()
                .h(px(42.))
                .px(px(12.))
                .rounded(px(theme::RADIUS_MD))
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
                .hover(|style| style.bg(theme::surface_hover()))
                .child(icon(
                    icon_name,
                    20.,
                    if active {
                        theme::primary_light_text()
                    } else {
                        theme::text()
                    },
                ))
                .child(
                    div()
                        .text_size(px(theme::FONT_SM))
                        .font_weight(theme::WEIGHT_MEDIUM)
                        .text_color(if active {
                            theme::primary_light_text()
                        } else {
                            theme::text_bright()
                        })
                        .child(label),
                )
                .on_click(cx.listener(move |view, _, _, cx| {
                    view.account_set_website(target, cx);
                }))
        };
        let websites = div()
            .flex()
            .items_center()
            .gap(px(8.))
            .child(selectable("Lichess", "chess-knight", Website::Lichess, cx))
            .child(selectable("Chess.com", "horse", Website::ChessCom, cx));
        let players = self.account_players();
        let mut body = div()
            .id("account-add-body")
            .flex()
            .flex_col()
            .gap(px(12.))
            .p(px(theme::SPACE_MD))
            .overflow_y_scroll();
        body = body.child(labeled(
            t("Player Name"),
            Some(t("Group multiple accounts belonging to one player").to_string()),
            div()
                .flex()
                .flex_col()
                .gap(px(6.))
                .child(self.accounts.add_player.clone())
                .when(!players.is_empty(), |column| {
                    column.child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(4.))
                            .flex_wrap()
                            .children(players.iter().map(|player| {
                                let player_value = player.clone();
                                let add_player = self.accounts.add_player.clone();
                                div()
                                    .id(format!("account-player-suggestion-{player}"))
                                    .role(Role::Button)
                                    .aria_label(player.clone())
                                    .tab_index(0)
                                    .px(px(6.))
                                    .py(px(2.))
                                    .rounded(px(theme::RADIUS_SM))
                                    .border_1()
                                    .border_color(theme::border())
                                    .bg(theme::surface())
                                    .text_size(px(11.))
                                    .text_color(theme::dimmed())
                                    .cursor_pointer()
                                    .hover(|style| style.bg(theme::surface_hover()))
                                    .child(player.clone())
                                    .on_click(cx.listener(move |view, _, window, cx| {
                                        let value = player_value.clone();
                                        add_player.update(cx, |field, cx| {
                                            field.set_text(value, cx);
                                        });
                                        view.focus.focus(window, cx);
                                    }))
                            })),
                    )
                }),
        ));
        body = body.child(
            div()
                .flex()
                .flex_col()
                .gap(px(4.))
                .child(
                    div()
                        .text_size(px(theme::FONT_SM))
                        .font_weight(theme::WEIGHT_MEDIUM)
                        .child(t("Website")),
                )
                .child(websites),
        );
        body = body.child(labeled(
            t("Username"),
            None,
            self.accounts.add_username.clone(),
        ));
        if website == Website::Lichess {
            body = body.child(
                div().flex().flex_col().gap(px(2.)).child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(12.))
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .gap(px(2.))
                                .child(
                                    div()
                                        .text_size(px(theme::FONT_SM))
                                        .font_weight(theme::WEIGHT_MEDIUM)
                                        .child(t("Login with browser")),
                                )
                                .child(
                                    div()
                                        .text_size(px(theme::FONT_XS))
                                        .text_color(theme::dimmed())
                                        .child(t("Allows faster game downloads")),
                                ),
                        )
                        .child(
                            switch(
                                "account-login-browser",
                                "Login with browser",
                                self.accounts.add_with_login,
                            )
                            .debug_selector(|| "account-login-browser".into())
                            .on_click(cx.listener(|view, _, _, cx| {
                                let next = !view.accounts.add_with_login;
                                view.account_toggle_login(next, cx);
                            })),
                        ),
                ),
            );
            if !self.accounts.add_with_login {
                body = body.child(labeled(
                    t("Personal access token"),
                    Some(t("Stored in the system credential store").to_string()),
                    self.accounts.add_token.clone(),
                ));
            }
        }
        if !self.accounts.add_error.is_empty() {
            body = body.child(alert_box(self.accounts.add_error.clone(), theme::danger()));
        }
        body = body.child(
            div()
                .flex()
                .items_center()
                .justify_end()
                .gap(px(8.))
                .pt(px(4.))
                .child(
                    button("Cancel")
                        .debug_selector(|| "account-add-cancel".into())
                        .on_click(cx.listener(|view, _, _, cx| {
                            view.account_close_add(cx);
                        })),
                )
                .when(self.accounts.add_busy, |row| {
                    row.child(
                        button("Cancel sign-in")
                            .debug_selector(|| "account-add-cancel-signin".into())
                            .on_click(cx.listener(|view, _, _, cx| {
                                if let Some(cancel) = view.accounts.auth_cancel.take() {
                                    cancel.cancel();
                                }
                                view.accounts.add_busy = false;
                                view.accounts.add_generation += 1;
                                cx.notify();
                            })),
                    )
                })
                .child(
                    primary_button(
                        "account-add-confirm",
                        if self.accounts.add_busy {
                            "Signing in…"
                        } else {
                            "Add"
                        },
                        "Add account",
                    )
                    .debug_selector(|| "account-add-confirm".into())
                    .when(self.accounts.add_busy, |button| button.opacity(0.6))
                    .on_click(cx.listener(|view, _, _, cx| {
                        view.account_add_submit(cx);
                    })),
                ),
        );
        modal_shell(
            "account-add-dialog",
            "Add Account",
            cx.listener(|view, _, _, cx| view.account_close_add(cx)),
            body,
            500.,
        )
    }

    pub(crate) fn home_import_dialog(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        let mut body = div().flex().flex_col().gap(px(12.)).p(px(theme::SPACE_MD));
        body = body.child(
            div()
                .flex()
                .flex_col()
                .gap(px(6.))
                .child(
                    div()
                        .text_size(px(theme::FONT_SM))
                        .font_weight(theme::WEIGHT_MEDIUM)
                        .child(t("From file")),
                )
                .child(
                    button("Open PGN file…")
                        .debug_selector(|| "home-import-file".into())
                        .on_click(cx.listener(|view, _, window, cx| {
                            view.home_import_close(cx);
                            view.focus.focus(window, cx);
                            view.open(&crate::Open, window, cx);
                        })),
                ),
        );
        body = body.child(
            div()
                .flex()
                .items_center()
                .gap(px(8.))
                .child(div().flex_1().h(px(1.)).bg(theme::border()))
                .child(
                    div()
                        .text_size(px(11.))
                        .text_color(theme::dimmed())
                        .child(t("OR")),
                )
                .child(div().flex_1().h(px(1.)).bg(theme::border())),
        );
        body = body.child(labeled(
            t("Game URL (lichess or chess.com)"),
            None,
            div()
                .flex()
                .items_center()
                .gap(px(8.))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .child(self.accounts.home_import_url.clone()),
                )
                .child(
                    primary_button(
                        "home-import-submit",
                        if self.accounts.home_import_loading {
                            "Importing…"
                        } else {
                            "Import"
                        },
                        "Import game from URL",
                    )
                    .debug_selector(|| "home-import-submit".into())
                    .when(self.accounts.home_import_loading, |button| {
                        button.opacity(0.6)
                    })
                    .on_click(cx.listener(|view, _, _, cx| {
                        view.home_import_submit(cx);
                    })),
                ),
        ));
        if !self.accounts.home_import_error.is_empty() {
            body = body.child(alert_box(
                self.accounts.home_import_error.clone(),
                theme::danger(),
            ));
        }
        body = body.child(
            div().flex().items_center().justify_end().child(
                button("Close")
                    .debug_selector(|| "home-import-close".into())
                    .on_click(cx.listener(|view, _, _, cx| {
                        view.home_import_close(cx);
                    })),
            ),
        );
        modal_shell(
            "home-import-dialog",
            "Import Game",
            cx.listener(|view, _, _, cx| view.home_import_close(cx)),
            body,
            560.,
        )
    }
}

fn metric(label: &'static str, value: String) -> Div {
    div()
        .flex()
        .items_center()
        .gap(px(4.))
        .child(
            div()
                .text_size(px(theme::FONT_XS))
                .text_color(theme::dimmed())
                .child(t(label)),
        )
        .child(
            div()
                .text_size(px(theme::FONT_XS))
                .font_weight(theme::WEIGHT_SEMIBOLD)
                .text_color(theme::text_bright())
                .child(value),
        )
}

/// Message for a failed keychain access: what happened and what to do.
fn keychain_error(detail: &dyn std::fmt::Display) -> String {
    format!(
        "{} ({detail})",
        t(
            "The system keychain is unavailable, so Lichess sign-in can't be saved. On Linux, install and unlock a Secret Service keyring such as GNOME Keyring or KWallet."
        )
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Page;
    use crate::bind_keys;
    use async_trait::async_trait;
    use ec_accounts::{
        HttpError, HttpHeaders, HttpRequest, HttpResponse, HttpStream, InMemoryCredentialStore,
    };
    use gpui::{App, Entity, TestAppContext, VisualTestContext};
    use std::collections::VecDeque;
    use std::path::Path;
    use std::time::Instant;

    struct MockReply {
        status: u16,
        body: Vec<u8>,
        delay: Option<Duration>,
        error: Option<HttpError>,
    }

    impl MockReply {
        fn json(body: serde_json::Value) -> Self {
            Self {
                status: 200,
                body: serde_json::to_vec(&body).unwrap(),
                delay: None,
                error: None,
            }
        }

        fn text(body: &str) -> Self {
            Self {
                status: 200,
                body: body.as_bytes().to_vec(),
                delay: None,
                error: None,
            }
        }

        fn delayed(mut self, delay: Duration) -> Self {
            self.delay = Some(delay);
            self
        }

        #[allow(dead_code)]
        fn error(error: HttpError) -> Self {
            Self {
                status: 0,
                body: Vec::new(),
                delay: None,
                error: Some(error),
            }
        }
    }

    struct MockHttp {
        queue: Mutex<VecDeque<MockReply>>,
        requests: Mutex<Vec<HttpRequest>>,
    }

    impl MockHttp {
        fn new(replies: Vec<MockReply>) -> Arc<Self> {
            Arc::new(Self {
                queue: Mutex::new(replies.into()),
                requests: Mutex::new(Vec::new()),
            })
        }

        fn push(&self, reply: MockReply) {
            self.queue.lock().unwrap().push_back(reply);
        }

        fn requests(&self) -> Vec<HttpRequest> {
            self.requests.lock().unwrap().clone()
        }

        fn request_count(&self) -> usize {
            self.requests.lock().unwrap().len()
        }
    }

    #[async_trait]
    impl HttpClient for MockHttp {
        async fn send(
            &self,
            request: HttpRequest,
            cancel: &CancelToken,
        ) -> Result<HttpResponse, HttpError> {
            if cancel.is_cancelled() {
                return Err(HttpError::Cancelled);
            }
            self.requests.lock().unwrap().push(request.clone());
            let reply = {
                let mut queue = self.queue.lock().unwrap();
                queue.pop_front().expect("MockHttp has no queued reply")
            };
            if let Some(delay) = reply.delay {
                tokio::select! {
                    _ = tokio::time::sleep(delay) => {}
                    _ = cancel.cancelled() => return Err(HttpError::Cancelled),
                }
            }
            if let Some(error) = reply.error {
                return Err(error);
            }
            Ok(HttpResponse {
                status: reply.status,
                status_text: "OK".into(),
                url: request.url,
                headers: HttpHeaders::new().with("Content-Type", "application/json"),
                body: reply.body,
            })
        }

        async fn stream(
            &self,
            _request: HttpRequest,
            _cancel: &CancelToken,
        ) -> Result<HttpStream, HttpError> {
            Err(HttpError::Transport(
                "stream is not used by these tests".into(),
            ))
        }
    }

    fn wait_until(
        cx: &mut VisualTestContext,
        workspace: &Entity<Workspace>,
        mut check: impl FnMut(&Workspace, &App) -> bool,
    ) {
        let deadline = Instant::now() + Duration::from_secs(40);
        loop {
            cx.executor().advance_clock(Duration::from_millis(25));
            cx.run_until_parked();
            if workspace.read_with(cx, |view, app| check(view, app)) {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for accounts state"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn click(cx: &mut VisualTestContext, id: &'static str) {
        let bounds = cx
            .debug_bounds(id)
            .unwrap_or_else(|| panic!("missing debug bounds for {id}"));
        cx.simulate_click(bounds.center(), Default::default());
        cx.run_until_parked();
    }

    fn open_accounts_workspace<'a>(
        cx: &'a mut TestAppContext,
        profile: &Path,
        http: Arc<MockHttp>,
        store: Arc<dyn CredentialStore>,
    ) -> (Entity<Workspace>, &'a mut VisualTestContext) {
        cx.update(bind_keys);
        let profile = profile.to_path_buf();
        cx.add_window_view(|window, cx| {
            let mut view = Workspace::new(cx);
            let db = view.databases.service.db.clone();
            view.set_accounts_test_backend(http, store, db, profile, cx);
            view.focus.focus(window, cx);
            view
        })
    }

    fn chesscom_stats() -> serde_json::Value {
        serde_json::json!({
            "chess_blitz": {
                "last": { "rating": 1800, "date": 1 },
                "record": { "win": 1, "loss": 2, "draw": 3 }
            },
            "chess_rapid": {
                "last": { "rating": 1700, "date": 1 },
                "record": { "win": 4, "loss": 1, "draw": 0 }
            }
        })
    }

    fn chesscom_archive(games: &[&str]) -> serde_json::Value {
        let games: Vec<serde_json::Value> = games
            .iter()
            .map(|pgn| {
                serde_json::json!({
                    "url": "https://chess.com/game/1",
                    "pgn": pgn,
                    "time_control": "180+2",
                    "end_time": 1,
                    "rated": true,
                    "initial_setup": "",
                    "fen": "",
                    "rules": "chess",
                    "white": { "rating": 1800, "result": "win", "username": "player" },
                    "black": { "rating": 1700, "result": "resigned", "username": "opponent" }
                })
            })
            .collect();
        serde_json::json!({ "games": games })
    }

    fn pgn(white: &str, black: &str, date: &str, moves: &str) -> String {
        format!(
            "[Event \"Online Game\"]\n[Site \"Chess.com\"]\n[Date \"{date}\"]\n[UTCDate \"{date}\"]\n[UTCTime \"12:00:00\"]\n[White \"{white}\"]\n[Black \"{black}\"]\n[Result \"1-0\"]\n\n{moves} 1-0\n"
        )
    }

    #[gpui::test]
    fn add_chesscom_download_incremental_and_sign_out(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let http = MockHttp::new(vec![MockReply::json(chesscom_stats())]);
        let store = Arc::new(InMemoryCredentialStore::new());
        let (workspace, cx) =
            open_accounts_workspace(cx, profile.path(), http.clone(), store.clone());
        workspace.update(cx, |view, cx| view.navigate_sidebar(Page::Accounts, cx));
        cx.run_until_parked();
        assert!(cx.debug_bounds("accounts-page").is_some());
        click(cx, "accounts-empty-add");
        assert!(cx.debug_bounds("account-add-dialog").is_some());
        click(cx, "account-website-Chess.com");
        workspace.update(cx, |view, cx| {
            view.accounts
                .add_player
                .update(cx, |field, cx| field.set_text("Player Alias".into(), cx));
            view.accounts
                .add_username
                .update(cx, |field, cx| field.set_text("player".into(), cx));
        });
        click(cx, "account-add-confirm");
        wait_until(cx, &workspace, |view, _| {
            view.accounts.sessions.len() == 1 && !view.accounts.add_busy
        });
        assert_eq!(
            http.requests()[0].url,
            "https://api.chess.com/pub/player/player/stats"
        );
        workspace.read_with(cx, |view, _| {
            let session = &view.accounts.sessions[0];
            assert_eq!(session.player.as_deref(), Some("Player Alias"));
            let chess_com = session.chess_com.as_ref().unwrap();
            assert_eq!(chess_com.username, "player");
            assert_eq!(
                chess_com.stats.chess_blitz.as_ref().unwrap().last.rating,
                1800.0
            );
        });
        assert!(profile.path().join("accounts.json").is_file());
        cx.run_until_parked();
        assert!(cx.debug_bounds("account-card-0").is_some());

        // First download: archive list + one archive with a game.
        http.push(MockReply::json(serde_json::json!({
            "archives": ["https://api.chess.com/pub/player/player/games/2024/02"]
        })));
        http.push(MockReply::json(chesscom_archive(&[&pgn(
            "player",
            "opponent",
            "2024.02.10",
            "1. e4 e5",
        )])));
        click(cx, "account-download-0");
        wait_until(cx, &workspace, |view, _| {
            view.accounts.downloads.is_empty()
                && view
                    .accounts
                    .db_infos
                    .get("chesscom:player")
                    .is_some_and(|info| info.game_count == 1)
        });
        let db_path = profile.path().join("databases/player_chesscom.duckdb");
        assert!(db_path.is_file());
        assert!(
            profile
                .path()
                .join("databases/player_chesscom.pgn")
                .is_file()
        );
        workspace.read_with(cx, |view, _| {
            let info = view.accounts.db_infos.get("chesscom:player").unwrap();
            assert_eq!(info.title, "player Chess.com");
            assert_eq!(info.game_count, 1);
            assert!(
                !view
                    .accounts
                    .download_errors
                    .contains_key("chesscom:player")
            );
        });
        let requests_after_first = http.requests();
        assert_eq!(requests_after_first.len(), 3);
        assert!(requests_after_first[1].url.ends_with("/games/archives"));
        assert!(requests_after_first[2].url.ends_with("/games/2024/02"));

        // Wait for the personal panel to load the downloaded games and render
        // the ratings tab.
        wait_until(cx, &workspace, |view, _| {
            view.accounts
                .personal
                .info
                .as_ref()
                .is_some_and(|info| !info.is_empty())
        });
        click(cx, "personal-tab-ratings");
        workspace.read_with(cx, |view, _| {
            assert!(view.accounts.personal.tab == PersonalTab::Ratings);
        });

        // Second download is incremental: the existing game's date (Feb 2024)
        // filters out the January 2024 archive before it is fetched.
        http.push(MockReply::json(serde_json::json!({
            "archives": [
                "https://api.chess.com/pub/player/player/games/2024/01",
                "https://api.chess.com/pub/player/player/games/2024/02"
            ]
        })));
        http.push(MockReply::json(chesscom_archive(&[&pgn(
            "player",
            "opponent2",
            "2024.02.11",
            "1. d4 d5",
        )])));
        click(cx, "account-download-0");
        wait_until(cx, &workspace, |view, _| {
            view.accounts.downloads.is_empty()
                && view
                    .accounts
                    .db_infos
                    .get("chesscom:player")
                    .is_some_and(|info| info.game_count == 2)
        });
        let requests_after_second = http.requests();
        assert_eq!(requests_after_second.len(), 5);
        assert_eq!(
            requests_after_second[3].url,
            "https://api.chess.com/pub/player/player/games/archives"
        );
        assert_eq!(
            requests_after_second[4].url,
            "https://api.chess.com/pub/player/player/games/2024/02"
        );
        assert!(
            requests_after_second
                .iter()
                .all(|request| !request.url.ends_with("/2024/01"))
        );

        // Sign out removes the account from the page and the persisted file.
        click(cx, "account-signout-0");
        wait_until(cx, &workspace, |view, _| view.accounts.sessions.is_empty());
        assert!(cx.debug_bounds("accounts-empty-add").is_some());
        let saved = std::fs::read_to_string(profile.path().join("accounts.json")).unwrap();
        assert!(saved.contains("\"sessions\": []"), "{saved}");
    }

    #[gpui::test]
    fn lichess_token_sign_in_stores_token_and_sign_out_removes_it(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let http = MockHttp::new(vec![MockReply::json(serde_json::json!({
            "id": "alice",
            "username": "alice",
            "perfs": {
                "bullet": { "games": 10, "rating": 2000, "rd": 50, "prog": 15 },
                "blitz": { "games": 20, "rating": 1900, "rd": 45, "prog": -10 }
            }
        }))]);
        let store = Arc::new(InMemoryCredentialStore::new());
        let (workspace, cx) =
            open_accounts_workspace(cx, profile.path(), http.clone(), store.clone());
        workspace.update(cx, |view, cx| view.navigate_sidebar(Page::Accounts, cx));
        cx.run_until_parked();
        click(cx, "accounts-empty-add");
        workspace.update(cx, |view, cx| {
            view.accounts
                .add_username
                .update(cx, |field, cx| field.set_text("alice".into(), cx));
            view.accounts.add_token.update(cx, |field, cx| {
                field.set_text("secret-token-123".into(), cx)
            });
        });
        click(cx, "account-add-confirm");
        wait_until(cx, &workspace, |view, _| {
            view.accounts.sessions.len() == 1
                && !view.accounts.add_busy
                && view.accounts.authenticated.contains("alice")
        });
        let requests = http.requests();
        assert_eq!(requests[0].url, "https://lichess.org/api/account");
        assert_eq!(
            requests[0].headers.get("Authorization"),
            Some("Bearer secret-token-123")
        );
        let stored = store
            .get_token(AccountProvider::Lichess, "alice")
            .unwrap()
            .expect("token stored in credential store");
        assert_eq!(stored.expose_secret(), "secret-token-123");
        let saved = std::fs::read_to_string(profile.path().join("accounts.json")).unwrap();
        assert!(!saved.contains("secret-token-123"), "{saved}");
        assert!(!saved.contains("accessToken"), "{saved}");
        assert!(saved.contains("alice"));
        cx.run_until_parked();
        assert!(cx.debug_bounds("account-card-0").is_some());

        click(cx, "account-signout-0");
        wait_until(cx, &workspace, |view, _| view.accounts.sessions.is_empty());
        assert!(
            store
                .get_token(AccountProvider::Lichess, "alice")
                .unwrap()
                .is_none(),
            "sign out must delete the token from the credential store"
        );
        assert!(!workspace.read_with(cx, |view, _| view.accounts.authenticated.contains("alice")));
        assert!(cx.debug_bounds("accounts-empty-add").is_some());
    }

    /// A keychain that can't be reached, as on Linux without Secret Service.
    struct UnavailableKeychain;

    impl CredentialStore for UnavailableKeychain {
        fn set_token(
            &self,
            _: AccountProvider,
            _: &str,
            _: &ec_accounts::AccessToken,
        ) -> Result<(), AccountsError> {
            Err(AccountsError::Credential("no default store".into()))
        }
        fn get_token(
            &self,
            _: AccountProvider,
            _: &str,
        ) -> Result<Option<ec_accounts::AccessToken>, AccountsError> {
            Err(AccountsError::Credential("no default store".into()))
        }
        fn delete_token(&self, _: AccountProvider, _: &str) -> Result<(), AccountsError> {
            Err(AccountsError::Credential("no default store".into()))
        }
    }

    fn lichess_profile() -> serde_json::Value {
        serde_json::json!({
            "id": "alice",
            "username": "alice",
            "perfs": { "blitz": { "games": 20, "rating": 1900, "rd": 45, "prog": -10 } }
        })
    }

    #[gpui::test]
    fn public_accounts_work_without_a_keychain(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let http = MockHttp::new(vec![
            MockReply::json(lichess_profile()),
            MockReply::json(lichess_profile()),
        ]);
        let store: Arc<dyn CredentialStore> = Arc::new(UnavailableKeychain);
        let (workspace, cx) = open_accounts_workspace(cx, profile.path(), http.clone(), store);
        workspace.update(cx, |view, cx| view.navigate_sidebar(Page::Accounts, cx));
        cx.run_until_parked();
        click(cx, "accounts-empty-add");
        workspace.update(cx, |view, cx| {
            view.accounts
                .add_username
                .update(cx, |field, cx| field.set_text("alice".into(), cx));
        });
        click(cx, "account-add-confirm");
        wait_until(cx, &workspace, |view, _| {
            view.accounts.sessions.len() == 1 && !view.accounts.add_busy
        });
        workspace.read_with(cx, |view, _| {
            assert_eq!(view.accounts.error, None);
            assert!(
                view.accounts.add_error.is_empty(),
                "{}",
                view.accounts.add_error
            );
        });

        // Reloading the profile looks the token up and must not warn either.
        workspace.update(cx, |view, cx| {
            view.load_account_state_from_dir(profile.path().to_path_buf(), cx)
        });
        workspace.read_with(cx, |view, _| assert_eq!(view.accounts.error, None));

        click(cx, "account-signout-0");
        wait_until(cx, &workspace, |view, _| view.accounts.sessions.is_empty());
        workspace.read_with(cx, |view, _| assert_eq!(view.accounts.error, None));
    }

    #[gpui::test]
    fn token_sign_in_without_a_keychain_explains_the_fix(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let http = MockHttp::new(vec![MockReply::json(lichess_profile())]);
        let store: Arc<dyn CredentialStore> = Arc::new(UnavailableKeychain);
        let (workspace, cx) = open_accounts_workspace(cx, profile.path(), http, store);
        workspace.update(cx, |view, cx| view.navigate_sidebar(Page::Accounts, cx));
        cx.run_until_parked();
        click(cx, "accounts-empty-add");
        workspace.update(cx, |view, cx| {
            view.accounts
                .add_username
                .update(cx, |field, cx| field.set_text("alice".into(), cx));
            view.accounts.add_token.update(cx, |field, cx| {
                field.set_text("secret-token-123".into(), cx)
            });
        });
        click(cx, "account-add-confirm");
        wait_until(cx, &workspace, |view, _| !view.accounts.add_busy);
        workspace.read_with(cx, |view, _| {
            let shown = format!("{} {:?}", view.accounts.add_error, view.accounts.error);
            assert!(shown.contains("Secret Service"), "{shown}");
            assert!(!shown.contains("secret-token-123"), "{shown}");
            assert!(!view.accounts.authenticated.contains("alice"));
        });
    }

    #[gpui::test]
    fn cancelling_a_download_leaves_no_database(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let http = MockHttp::new(vec![MockReply::json(chesscom_stats())]);
        let store = Arc::new(InMemoryCredentialStore::new());
        let (workspace, cx) =
            open_accounts_workspace(cx, profile.path(), http.clone(), store.clone());
        workspace.update(cx, |view, cx| view.navigate_sidebar(Page::Accounts, cx));
        cx.run_until_parked();
        click(cx, "accounts-empty-add");
        click(cx, "account-website-Chess.com");
        workspace.update(cx, |view, cx| {
            view.accounts
                .add_username
                .update(cx, |field, cx| field.set_text("player".into(), cx));
        });
        click(cx, "account-add-confirm");
        wait_until(cx, &workspace, |view, _| {
            view.accounts.sessions.len() == 1 && !view.accounts.add_busy
        });
        http.push(MockReply::json(serde_json::json!({
            "archives": ["https://api.chess.com/pub/player/player/games/2024/02"]
        })));
        http.push(
            MockReply::json(chesscom_archive(&[&pgn(
                "player",
                "opponent",
                "2024.02.10",
                "1. e4 e5",
            )]))
            .delayed(Duration::from_secs(5)),
        );
        click(cx, "account-download-0");
        wait_until(cx, &workspace, |_, _| http.request_count() >= 3);
        assert!(cx.debug_bounds("account-cancel-0").is_some());
        let started = Instant::now();
        click(cx, "account-cancel-0");
        wait_until(cx, &workspace, |view, _| view.accounts.downloads.is_empty());
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "cancel should interrupt the delayed request"
        );
        assert!(
            !profile
                .path()
                .join("databases/player_chesscom.duckdb")
                .exists()
        );
        workspace.read_with(cx, |view, _| {
            assert!(view.accounts.download_errors.is_empty());
            assert!(view.accounts.sessions.len() == 1);
        });
    }

    #[gpui::test]
    fn deep_link_import_opens_game_tab(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let http = MockHttp::new(vec![MockReply::text(&pgn(
            "Alice",
            "Bob",
            "2024.03.01",
            "1. c4 e5",
        ))]);
        let store = Arc::new(InMemoryCredentialStore::new());
        let (workspace, cx) =
            open_accounts_workspace(cx, profile.path(), http.clone(), store.clone());
        workspace.update(cx, |view, cx| {
            view.import_game_url_to_tab("https://lichess.org/game/export/abcdefgh".into(), cx);
        });
        wait_until(cx, &workspace, |view, cx| {
            view.documents.len() == 1
                && !view.documents[0].read(cx).new_tab
                && view.tree(cx).nodes().len() > 1
        });
        assert_eq!(
            http.requests()[0].url,
            "https://lichess.org/game/export/abcdefgh"
        );
        workspace.read_with(cx, |view, cx| {
            assert_eq!(view.documents.len(), 1);
            assert_eq!(view.tree(cx).nodes()[1].san, "c4");
            assert_eq!(view.tree(cx).nodes()[2].san, "e5");
        });
    }

    #[gpui::test]
    fn import_game_from_url_on_home_dialog(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let http = MockHttp::new(vec![MockReply::text(&pgn(
            "Alice",
            "Bob",
            "2024.03.01",
            "1. d4 d5",
        ))]);
        let store = Arc::new(InMemoryCredentialStore::new());
        let (workspace, cx) =
            open_accounts_workspace(cx, profile.path(), http.clone(), store.clone());
        workspace.update(cx, |view, cx| view.navigate_sidebar(Page::Home, cx));
        cx.run_until_parked();
        click(cx, "home-open");
        assert!(cx.debug_bounds("home-import-dialog").is_some());
        workspace.update(cx, |view, cx| {
            view.accounts.home_import_url.update(cx, |field, cx| {
                field.set_text("https://lichess.org/abcdefgh".into(), cx)
            });
        });
        click(cx, "home-import-submit");
        wait_until(cx, &workspace, |view, cx| {
            view.documents.len() == 1
                && !view.documents[0].read(cx).new_tab
                && !view.accounts.home_import_loading
        });
        assert_eq!(
            http.requests()[0].url,
            "https://lichess.org/game/export/abcdefgh"
        );
        workspace.read_with(cx, |view, cx| {
            assert!(view.page == Page::Board);
            assert!(!view.accounts.home_import_open);
            assert_eq!(view.documents.len(), 1);
            assert_eq!(view.tree(cx).nodes()[1].san, "d4");
            assert_eq!(view.tree(cx).nodes()[2].san, "d5");
        });
        assert!(cx.debug_bounds("home-import-dialog").is_none());
    }

    #[test]
    fn date_and_time_control_helpers() {
        let ms = parse_game_date_ms("2024-02-10", Some("12:00:00")).unwrap();
        assert_eq!(format_date_ms(ms), "2024-02-10");
        assert!(parse_game_date_ms("not-a-date", None).is_none());
        assert_eq!(get_time_control("Chess.com", "180+2"), "blitz");
        assert_eq!(get_time_control("Lichess", "60+0"), "bullet");
        assert_eq!(get_time_control("Lichess", "180+2"), "blitz");
        assert_eq!(get_time_control("Lichess", "10+0"), "ultra_bullet");
        assert_eq!(get_time_control("Lichess", "600+5"), "rapid");
        assert_eq!(get_time_control("Lichess", "1/2"), "daily");
        assert_eq!(get_time_control("Lichess", "-"), "correspondence");
    }
}
