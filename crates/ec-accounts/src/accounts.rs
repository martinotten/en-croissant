//! Account lookup and game-download adapters/use cases ported from
//! `src/adapters/network-accounts/*` and `src/application/accounts/*`.

use std::sync::Arc;

use async_trait::async_trait;
use chrono::{Datelike, Local, NaiveDate, TimeZone};
use serde::Deserialize;

use crate::cancel::CancelToken;
use crate::download::download_file;
use crate::error::AccountsError;
use crate::feedback::{
    chess_com_account_invalid_response, chess_com_account_not_found, chess_com_games_not_found,
    lichess_account_not_found, FeedbackSink,
};
use crate::headers::{header_provider, HeadersFn};
use crate::http::{HttpClient, HttpRequest};
use crate::models::{
    AccountLookupResult, ChessComArchiveGame, ChessComArchiveResult, ChessComDownloadReport,
    ChessComStats, LichessAccount, LichessAccountInput, LichessDownloadReport,
};
use crate::ports::{
    AccountDownloadFilePort, LichessDownloadPort, LichessDownloadRequest, LogSink, ProgressEvent,
    ProgressSink,
};
use crate::secret::AccessToken;

// ---------------------------------------------------------------------------
// Ports
// ---------------------------------------------------------------------------

#[async_trait]
pub trait ChessComAccountPort: Send + Sync {
    async fn get_account(
        &self,
        username: &str,
        cancel: &CancelToken,
    ) -> Result<AccountLookupResult<ChessComStats>, AccountsError>;
}

#[async_trait]
pub trait LichessAccountPort: Send + Sync {
    async fn get_account(
        &self,
        input: &LichessAccountInput,
        cancel: &CancelToken,
    ) -> Result<AccountLookupResult<LichessAccount>, AccountsError>;
}

#[async_trait]
pub trait ChessComDownloadPort: Send + Sync {
    async fn get_archives(
        &self,
        username: &str,
        cancel: &CancelToken,
    ) -> Result<Vec<String>, AccountsError>;

    async fn get_games(
        &self,
        archive: &str,
        cancel: &CancelToken,
    ) -> Result<ChessComArchiveResult, AccountsError>;
}

// ---------------------------------------------------------------------------
// Lichess account adapter
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct LichessAccountAdapter {
    http: Arc<dyn HttpClient>,
    headers: HeadersFn,
}

impl LichessAccountAdapter {
    pub fn new<F>(http: Arc<dyn HttpClient>, headers: F) -> Self
    where
        F: Fn(crate::http::HttpHeaders) -> crate::http::HttpHeaders + Send + Sync + 'static,
    {
        Self {
            http,
            headers: Arc::new(headers),
        }
    }

    pub fn with_default_headers(http: Arc<dyn HttpClient>, user_agent: impl Into<String>) -> Self {
        Self {
            http,
            headers: header_provider(user_agent),
        }
    }

    pub fn with_provider(http: Arc<dyn HttpClient>, headers: HeadersFn) -> Self {
        Self { http, headers }
    }
}

#[async_trait]
impl LichessAccountPort for LichessAccountAdapter {
    async fn get_account(
        &self,
        input: &LichessAccountInput,
        cancel: &CancelToken,
    ) -> Result<AccountLookupResult<LichessAccount>, AccountsError> {
        let token = input.token.as_ref().filter(|token| !token.is_empty());
        let url = if token.is_some() {
            "https://lichess.org/api/account".to_string()
        } else {
            format!(
                "https://lichess.org/api/user/{}",
                input.username.as_deref().unwrap_or("undefined")
            )
        };
        let extra = if let Some(token) = token {
            crate::http::HttpHeaders::new()
                .with("Authorization", format!("Bearer {}", token.expose_secret()))
        } else {
            crate::http::HttpHeaders::new()
        };
        let headers = (self.headers)(extra);
        let request = HttpRequest::get(url).with_headers(headers);
        let response = self.http.send(request, cancel).await?;
        if !response.ok() {
            return Ok(AccountLookupResult::NotFound {
                status: response.status,
                url: response.url,
            });
        }
        let account: LichessAccount = response.json()?;
        Ok(AccountLookupResult::Ok { account })
    }
}

// ---------------------------------------------------------------------------
// Chess.com account adapter
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct ChessComAccountAdapter {
    http: Arc<dyn HttpClient>,
    headers: HeadersFn,
}

impl ChessComAccountAdapter {
    pub fn new<F>(http: Arc<dyn HttpClient>, headers: F) -> Self
    where
        F: Fn(crate::http::HttpHeaders) -> crate::http::HttpHeaders + Send + Sync + 'static,
    {
        Self {
            http,
            headers: Arc::new(headers),
        }
    }

    pub fn with_default_headers(http: Arc<dyn HttpClient>, user_agent: impl Into<String>) -> Self {
        Self {
            http,
            headers: header_provider(user_agent),
        }
    }

    pub fn with_provider(http: Arc<dyn HttpClient>, headers: HeadersFn) -> Self {
        Self { http, headers }
    }
}

#[async_trait]
impl ChessComAccountPort for ChessComAccountAdapter {
    async fn get_account(
        &self,
        username: &str,
        cancel: &CancelToken,
    ) -> Result<AccountLookupResult<ChessComStats>, AccountsError> {
        let url = format!(
            "https://api.chess.com/pub/player/{}/stats",
            username.to_lowercase()
        );
        let headers = (self.headers)(crate::http::HttpHeaders::new());
        let response = self
            .http
            .send(HttpRequest::get(url).with_headers(headers), cancel)
            .await?;
        if !response.ok() {
            return Ok(AccountLookupResult::NotFound {
                status: response.status,
                url: response.url,
            });
        }
        let value: serde_json::Value = response.json()?;
        match serde_json::from_value::<ChessComStats>(value) {
            Ok(account) => Ok(AccountLookupResult::Ok { account }),
            Err(error) => Ok(AccountLookupResult::InvalidResponse {
                status: response.status,
                url: response.url,
                details: error.to_string(),
            }),
        }
    }
}

// ---------------------------------------------------------------------------
// Chess.com download adapter
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct ChessComDownloadAdapter {
    http: Arc<dyn HttpClient>,
    headers: HeadersFn,
}

impl ChessComDownloadAdapter {
    pub fn new<F>(http: Arc<dyn HttpClient>, headers: F) -> Self
    where
        F: Fn(crate::http::HttpHeaders) -> crate::http::HttpHeaders + Send + Sync + 'static,
    {
        Self {
            http,
            headers: Arc::new(headers),
        }
    }

    pub fn with_default_headers(http: Arc<dyn HttpClient>, user_agent: impl Into<String>) -> Self {
        Self {
            http,
            headers: header_provider(user_agent),
        }
    }

    pub fn with_provider(http: Arc<dyn HttpClient>, headers: HeadersFn) -> Self {
        Self { http, headers }
    }
}

#[derive(Deserialize)]
struct ArchivesDto {
    archives: Vec<String>,
}

#[derive(Deserialize)]
struct ChessComGamesDto {
    games: Vec<ChessComGameDto>,
}

#[derive(Deserialize)]
struct ChessComGameDto {
    #[allow(dead_code)]
    url: String,
    #[serde(default)]
    pgn: Option<String>,
    #[allow(dead_code)]
    time_control: String,
    #[allow(dead_code)]
    end_time: f64,
    #[allow(dead_code)]
    rated: bool,
    #[allow(dead_code)]
    initial_setup: String,
    #[allow(dead_code)]
    fen: String,
    #[allow(dead_code)]
    rules: String,
    #[allow(dead_code)]
    white: ChessComPlayerDto,
    #[allow(dead_code)]
    black: ChessComPlayerDto,
}

#[derive(Deserialize)]
struct ChessComPlayerDto {
    #[allow(dead_code)]
    rating: f64,
    #[allow(dead_code)]
    result: String,
    #[allow(dead_code)]
    username: String,
}

#[async_trait]
impl ChessComDownloadPort for ChessComDownloadAdapter {
    async fn get_archives(
        &self,
        username: &str,
        cancel: &CancelToken,
    ) -> Result<Vec<String>, AccountsError> {
        let url = format!("https://api.chess.com/pub/player/{username}/games/archives");
        let headers = (self.headers)(crate::http::HttpHeaders::new());
        let response = self
            .http
            .send(HttpRequest::get(url).with_headers(headers), cancel)
            .await?;
        let dto: ArchivesDto = response.json()?;
        Ok(dto.archives)
    }

    async fn get_games(
        &self,
        archive: &str,
        cancel: &CancelToken,
    ) -> Result<ChessComArchiveResult, AccountsError> {
        let headers = (self.headers)(crate::http::HttpHeaders::new());
        let response = self
            .http
            .send(HttpRequest::get(archive).with_headers(headers), cancel)
            .await?;
        let value: serde_json::Value = response.json()?;
        match serde_json::from_value::<ChessComGamesDto>(value) {
            Ok(dto) => Ok(ChessComArchiveResult::Ok {
                games: dto
                    .games
                    .into_iter()
                    .map(|game| ChessComArchiveGame { pgn: game.pgn })
                    .collect(),
                status: response.status,
                url: response.url,
            }),
            Err(_) => Ok(ChessComArchiveResult::InvalidResponse {
                status: response.status,
                url: response.url,
            }),
        }
    }
}

// ---------------------------------------------------------------------------
// Lookup use cases
// ---------------------------------------------------------------------------

pub async fn lookup_chess_com_account(
    username: &str,
    account: &dyn ChessComAccountPort,
    feedback: &dyn FeedbackSink,
    log: &dyn LogSink,
    cancel: &CancelToken,
) -> Result<Option<ChessComStats>, AccountsError> {
    cancel.check()?;
    let result = account.get_account(username, cancel).await?;
    match result {
        AccountLookupResult::Ok { account } => Ok(Some(account)),
        AccountLookupResult::NotFound { status, url } => {
            log.error(&format!(
                "Failed to fetch Chess.com account: {status} {url}"
            ));
            feedback.fail(None, chess_com_account_not_found(username));
            Ok(None)
        }
        AccountLookupResult::InvalidResponse {
            status,
            url,
            details,
        } => {
            log.error(&format!(
                "Invalid response for Chess.com account: {status} {url}\n{details}"
            ));
            feedback.fail(None, chess_com_account_invalid_response(username));
            Ok(None)
        }
    }
}

pub async fn lookup_lichess_account(
    input: &LichessAccountInput,
    account: &dyn LichessAccountPort,
    feedback: &dyn FeedbackSink,
    log: &dyn LogSink,
    cancel: &CancelToken,
) -> Result<Option<LichessAccount>, AccountsError> {
    cancel.check()?;
    let result = account.get_account(input, cancel).await?;
    match result {
        AccountLookupResult::Ok { account } => Ok(Some(account)),
        AccountLookupResult::NotFound { status, url }
        | AccountLookupResult::InvalidResponse { status, url, .. } => {
            log.error(&format!("Failed to fetch Lichess account: {status} {url}"));
            let username = input
                .username
                .clone()
                .unwrap_or_else(|| "undefined".to_string());
            feedback.fail(None, lichess_account_not_found(&username));
            Ok(None)
        }
    }
}

// ---------------------------------------------------------------------------
// Downloads
// ---------------------------------------------------------------------------

pub struct ChessComDownloadDeps<'a> {
    pub provider: &'a dyn ChessComDownloadPort,
    pub files: &'a dyn AccountDownloadFilePort,
    pub progress: &'a dyn ProgressSink,
    pub feedback: &'a dyn FeedbackSink,
    pub log: &'a dyn LogSink,
}

fn emit_account_progress(sink: &dyn ProgressSink, id: &str, progress: f64) {
    sink.emit(ProgressEvent {
        id: id.to_string(),
        progress,
        finished: false,
    });
}

fn approximate_month_start(timestamp_ms: i64) -> NaiveDate {
    let datetime = Local
        .timestamp_millis_opt(timestamp_ms)
        .single()
        .or_else(|| Local.timestamp_millis_opt(0).single())
        .expect("unix epoch is a valid local timestamp");
    NaiveDate::from_ymd_opt(datetime.year(), datetime.month(), 1).expect("month is always valid")
}

fn parse_js_int(value: &str) -> Option<i32> {
    let trimmed = value.trim_start();
    let mut chars = trimmed.chars().peekable();
    let mut sign = 1i32;
    if let Some(&first) = chars.peek() {
        if first == '-' || first == '+' {
            if first == '-' {
                sign = -1;
            }
            chars.next();
        }
    }
    let digits: String = chars.take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse::<i32>().ok().map(|value| value * sign)
}

fn archive_month(archive: &str) -> Option<NaiveDate> {
    let parts: Vec<&str> = archive.split('/').collect();
    if parts.len() < 2 {
        return None;
    }
    let year = parse_js_int(parts[parts.len() - 2])?;
    let month = parse_js_int(parts[parts.len() - 1])?;
    if !(1..=12).contains(&month) {
        return None;
    }
    NaiveDate::from_ymd_opt(year, month as u32, 1)
}

fn filter_chess_com_archives(archives: Vec<String>, timestamp: Option<i64>) -> Vec<String> {
    let approximate = approximate_month_start(timestamp.unwrap_or(0));
    archives
        .into_iter()
        .filter(|archive| archive_month(archive).is_some_and(|date| date >= approximate))
        .collect()
}

pub async fn download_chess_com_games(
    username: &str,
    timestamp: Option<i64>,
    deps: &ChessComDownloadDeps<'_>,
    cancel: &CancelToken,
) -> Result<ChessComDownloadReport, AccountsError> {
    cancel.check()?;
    let archives = deps.provider.get_archives(username, cancel).await?;
    let path = deps
        .files
        .path_for(&format!("{username}_chesscom.pgn"))
        .await?;
    deps.log
        .info(&format!("Found {} archives for {username}", archives.len()));
    deps.files.clear(&path).await?;

    let filtered = filter_chess_com_archives(archives, timestamp);
    let mut report = ChessComDownloadReport {
        username: username.to_string(),
        path: path.clone(),
        filtered_archives: filtered.clone(),
        ..Default::default()
    };
    let progress_id = format!("chesscom_{username}");

    for (position, archive) in filtered.iter().enumerate() {
        cancel.check()?;
        deps.log
            .info(&format!("Fetching games for {username} from {archive}"));
        let result = deps.provider.get_games(archive, cancel).await?;
        match result {
            ChessComArchiveResult::InvalidResponse { status, url } => {
                deps.log
                    .error(&format!("Failed to fetch Chess.com games: {status} {url}"));
                deps.feedback
                    .fail(None, chess_com_games_not_found(username, archive));
                report.failed_archive = Some(archive.clone());
                return Ok(report);
            }
            ChessComArchiveResult::Ok { games, .. } => {
                let text = games
                    .iter()
                    .map(|game| game.pgn.as_deref().unwrap_or(""))
                    .collect::<Vec<_>>()
                    .join("\n");
                deps.files.append(&path, &text).await?;
                report.pgn.push_str(&text);
                report.games_count += games.len();
                report.fetched_archives.push(archive.clone());
                let index = filtered
                    .iter()
                    .position(|candidate| candidate == archive)
                    .unwrap_or(position);
                let progress = (index as f64 / filtered.len() as f64) * 100.0;
                emit_account_progress(deps.progress, &progress_id, progress);
            }
        }
    }
    emit_account_progress(deps.progress, &progress_id, 100.0);
    Ok(report)
}

pub fn build_lichess_games_url(username: &str, timestamp: Option<i64>) -> String {
    let mut url = format!(
        "https://lichess.org/api/games/user/{username}?perfType=ultraBullet,bullet,blitz,rapid,classical,correspondence&rated=true&sort=dateAsc"
    );
    if let Some(timestamp) = timestamp {
        if timestamp != 0 {
            url.push_str(&format!("&since={timestamp}"));
        }
    }
    url
}

pub async fn download_lichess_games(
    username: &str,
    timestamp: Option<i64>,
    games: i64,
    token: Option<&AccessToken>,
    cancel: &CancelToken,
    port: &dyn LichessDownloadPort,
) -> Result<LichessDownloadReport, AccountsError> {
    cancel.check()?;
    let url = build_lichess_games_url(username, timestamp);
    let total_size = if games > 0 {
        Some((games as u64).saturating_mul(900))
    } else {
        None
    };
    let request = LichessDownloadRequest {
        username: username.to_string(),
        url: url.clone(),
        token: token.cloned(),
        total_size,
    };
    port.download(request, cancel).await?;
    Ok(LichessDownloadReport {
        username: username.to_string(),
        url,
        total_size,
        path: None,
        pgn: None,
    })
}

/// Default Lichess download port: writes `${username}_lichess.pgn` through
/// the account file port using [`download_file`].
pub struct FileLichessDownloadPort {
    pub http: Arc<dyn HttpClient>,
    pub files: Arc<dyn AccountDownloadFilePort>,
    pub progress: Arc<dyn ProgressSink>,
    pub log: Arc<dyn LogSink>,
}

impl FileLichessDownloadPort {
    pub fn new(
        http: Arc<dyn HttpClient>,
        files: Arc<dyn AccountDownloadFilePort>,
        progress: Arc<dyn ProgressSink>,
        log: Arc<dyn LogSink>,
    ) -> Self {
        Self {
            http,
            files,
            progress,
            log,
        }
    }

    pub async fn path_for(&self, username: &str) -> Result<String, AccountsError> {
        self.files
            .path_for(&format!("{username}_lichess.pgn"))
            .await
    }
}

#[async_trait]
impl LichessDownloadPort for FileLichessDownloadPort {
    async fn download(
        &self,
        input: LichessDownloadRequest,
        cancel: &CancelToken,
    ) -> Result<(), AccountsError> {
        let path = self
            .files
            .path_for(&format!("{}_lichess.pgn", input.username))
            .await?;
        let id = format!("lichess_{}", input.username);
        download_file(
            &*self.http,
            &id,
            &input.url,
            std::path::Path::new(&path),
            input.token.as_ref(),
            true,
            input.total_size,
            &*self.progress,
            &*self.log,
            cancel,
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lichess_url_includes_since_only_when_truthy() {
        assert_eq!(
            build_lichess_games_url("Player", None),
            "https://lichess.org/api/games/user/Player?perfType=ultraBullet,bullet,blitz,rapid,classical,correspondence&rated=true&sort=dateAsc"
        );
        assert!(build_lichess_games_url("Player", Some(123)).ends_with("&since=123"));
        assert!(!build_lichess_games_url("Player", Some(0)).contains("since="));
    }

    #[test]
    fn archive_filter_uses_month_start_and_ignores_unparseable_archives() {
        let timestamp = Local
            .with_ymd_and_hms(2023, 12, 12, 0, 0, 0)
            .unwrap()
            .timestamp_millis();
        let archives = vec![
            "https://api.chess.com/pub/player/Player/games/2023/11".to_string(),
            "https://api.chess.com/pub/player/Player/games/2023/12".to_string(),
            "not-a-month".to_string(),
        ];
        assert_eq!(
            filter_chess_com_archives(archives, Some(timestamp)),
            vec!["https://api.chess.com/pub/player/Player/games/2023/12".to_string()]
        );
    }

    #[test]
    fn parse_js_int_matches_parse_int_prefixes() {
        assert_eq!(parse_js_int("2023"), Some(2023));
        assert_eq!(parse_js_int("2023abc"), Some(2023));
        assert_eq!(parse_js_int("-2"), Some(-2));
        assert_eq!(parse_js_int("abc"), None);
    }
}
