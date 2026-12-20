//! High-level accounts service wiring the HTTP client, credential store,
//! filesystem ports, OAuth flow and network-import use cases.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::accounts::{
    download_chess_com_games as download_chess_com_use_case,
    download_lichess_games as download_lichess_use_case,
    lookup_chess_com_account as lookup_chess_com_use_case,
    lookup_lichess_account as lookup_lichess_use_case, ChessComAccountAdapter,
    ChessComDownloadAdapter, ChessComDownloadDeps, FileLichessDownloadPort, LichessAccountAdapter,
};
use crate::cancel::CancelToken;
use crate::credentials::{AccountProvider, CredentialStore};
use crate::download::download_file as download_file_impl;
use crate::error::AccountsError;
use crate::feedback::{FeedbackSink, NoopFeedbackSink};
use crate::headers::{api_user_agent, header_provider, HeadersFn};
use crate::http::{HttpClient, NetworkClient, NetworkPolicy};
use crate::lichess::{
    get_cloud_evaluation as lichess_cloud_evaluation, get_fide_player as lichess_fide_player,
    get_lichess_games as lichess_games, get_master_games as lichess_master_games,
    get_tablebase_info as lichess_tablebase_info, CloudEvaluation, FidePlayer, LichessGamesOptions,
    MasterGamesOptions, PositionData, TablebaseData,
};
use crate::models::{
    ChessComDownloadReport, ChessComStats, LichessAccount, LichessAccountInput,
    LichessDownloadReport, LichessSession,
};
use crate::network::{
    get_chess_com_game_from_url as chess_com_game_from_url_use_case,
    get_game_from_url as game_from_url_use_case, ChessComGameAdapter, GetGameFromUrlPorts,
    LichessGameAdapter,
};
use crate::oauth::{AuthState, PendingLichessAuth};
use crate::ports::{
    AccountDownloadFilePort, LocalAccountFiles, LogSink, NoopLogSink, NoopProgressSink,
    ProgressSink,
};
use crate::secret::AccessToken;

#[derive(Clone)]
struct AccountsInner {
    raw_http: Arc<dyn HttpClient>,
    http: Arc<dyn HttpClient>,
    credentials: Arc<dyn CredentialStore>,
    files: Arc<dyn AccountDownloadFilePort>,
    feedback: Arc<dyn FeedbackSink>,
    log: Arc<dyn LogSink>,
    progress: Arc<dyn ProgressSink>,
    user_agent: String,
    oauth: AuthState,
    policy: NetworkPolicy,
}

impl fmt::Debug for AccountsInner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountsService")
            .field("user_agent", &self.user_agent)
            .field("policy", &self.policy)
            .field("oauth", &self.oauth)
            .finish_non_exhaustive()
    }
}

/// Cheap-to-clone facade for every account/OAuth/import operation.
#[derive(Clone)]
pub struct AccountsService {
    inner: Arc<AccountsInner>,
}

impl fmt::Debug for AccountsService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&*self.inner, f)
    }
}

impl AccountsService {
    /// Creates a service with real network retry/rate limiting, the supplied
    /// HTTP client (use [`crate::ReqwestHttpClient`] in production) and
    /// credential store, and a local databases directory for PGN files.
    pub fn new(
        http: Arc<dyn HttpClient>,
        credentials: Arc<dyn CredentialStore>,
        databases_dir: impl Into<PathBuf>,
    ) -> Self {
        let policy = NetworkPolicy::default();
        let network = Arc::new(NetworkClient::with_policy(http.clone(), policy.clone()))
            as Arc<dyn HttpClient>;
        Self {
            inner: Arc::new(AccountsInner {
                raw_http: http,
                http: network,
                credentials,
                files: Arc::new(LocalAccountFiles::new(databases_dir)),
                feedback: Arc::new(NoopFeedbackSink),
                log: Arc::new(NoopLogSink),
                progress: Arc::new(NoopProgressSink),
                user_agent: api_user_agent(None),
                oauth: AuthState::default(),
                policy,
            }),
        }
    }

    fn update(mut self, update: impl FnOnce(&mut AccountsInner)) -> Self {
        let mut inner = (*self.inner).clone();
        update(&mut inner);
        self.inner = Arc::new(inner);
        self
    }

    pub fn with_feedback(self, feedback: Arc<dyn FeedbackSink>) -> Self {
        self.update(|inner| inner.feedback = feedback)
    }

    pub fn with_log(self, log: Arc<dyn LogSink>) -> Self {
        self.update(|inner| inner.log = log)
    }

    pub fn with_progress(self, progress: Arc<dyn ProgressSink>) -> Self {
        self.update(|inner| inner.progress = progress)
    }

    pub fn with_files(self, files: Arc<dyn AccountDownloadFilePort>) -> Self {
        self.update(|inner| inner.files = files)
    }

    pub fn with_user_agent(self, user_agent: impl Into<String>) -> Self {
        self.update(|inner| inner.user_agent = user_agent.into())
    }

    pub fn with_user_agent_version(self, version: Option<&str>) -> Self {
        self.with_user_agent(api_user_agent(version))
    }

    pub fn with_oauth(self, oauth: AuthState) -> Self {
        self.update(|inner| inner.oauth = oauth)
    }

    pub fn with_network_policy(self, policy: NetworkPolicy) -> Self {
        self.update(|inner| {
            inner.policy = policy.clone();
            inner.http = Arc::new(NetworkClient::with_policy(
                inner.raw_http.clone(),
                policy.clone(),
            ));
        })
    }

    pub fn user_agent(&self) -> &str {
        &self.inner.user_agent
    }

    pub fn credentials(&self) -> Arc<dyn CredentialStore> {
        self.inner.credentials.clone()
    }

    fn headers(&self) -> HeadersFn {
        header_provider(self.inner.user_agent.clone())
    }

    // -----------------------------------------------------------------------
    // Account lookup
    // -----------------------------------------------------------------------

    pub async fn lookup_chess_com_account(
        &self,
        username: &str,
        cancel: &CancelToken,
    ) -> Result<Option<ChessComStats>, AccountsError> {
        let adapter =
            ChessComAccountAdapter::with_provider(self.inner.http.clone(), self.headers());
        lookup_chess_com_use_case(
            username,
            &adapter,
            &*self.inner.feedback,
            &*self.inner.log,
            cancel,
        )
        .await
    }

    pub async fn lookup_lichess_account(
        &self,
        input: &LichessAccountInput,
        cancel: &CancelToken,
    ) -> Result<Option<LichessAccount>, AccountsError> {
        let adapter = LichessAccountAdapter::with_provider(self.inner.http.clone(), self.headers());
        lookup_lichess_use_case(
            input,
            &adapter,
            &*self.inner.feedback,
            &*self.inner.log,
            cancel,
        )
        .await
    }

    // -----------------------------------------------------------------------
    // Downloads
    // -----------------------------------------------------------------------

    pub async fn download_chess_com_games(
        &self,
        username: &str,
        timestamp: Option<i64>,
        cancel: &CancelToken,
    ) -> Result<ChessComDownloadReport, AccountsError> {
        let provider =
            ChessComDownloadAdapter::with_provider(self.inner.http.clone(), self.headers());
        let deps = ChessComDownloadDeps {
            provider: &provider,
            files: &*self.inner.files,
            progress: &*self.inner.progress,
            feedback: &*self.inner.feedback,
            log: &*self.inner.log,
        };
        download_chess_com_use_case(username, timestamp, &deps, cancel).await
    }

    pub async fn download_lichess_games(
        &self,
        username: &str,
        timestamp: Option<i64>,
        games: i64,
        token: Option<&AccessToken>,
        cancel: &CancelToken,
    ) -> Result<LichessDownloadReport, AccountsError> {
        let port = FileLichessDownloadPort::new(
            self.inner.http.clone(),
            self.inner.files.clone(),
            self.inner.progress.clone(),
            self.inner.log.clone(),
        );
        let mut report =
            download_lichess_use_case(username, timestamp, games, token, cancel, &port).await?;
        let path = self
            .inner
            .files
            .path_for(&format!("{username}_lichess.pgn"))
            .await?;
        report.pgn = tokio::fs::read_to_string(&path).await.ok();
        report.path = Some(path);
        Ok(report)
    }

    /// Generic streaming download mirroring the Tauri `download_file` command
    /// (optional token/finalize/total_size, archive unpacking).
    #[allow(clippy::too_many_arguments)]
    pub async fn download_file(
        &self,
        id: &str,
        url: &str,
        path: &Path,
        token: Option<&AccessToken>,
        finalize: bool,
        total_size: Option<u64>,
        cancel: &CancelToken,
    ) -> Result<(), AccountsError> {
        download_file_impl(
            &*self.inner.http,
            id,
            url,
            path,
            token,
            finalize,
            total_size,
            &*self.inner.progress,
            &*self.inner.log,
            cancel,
        )
        .await
    }

    // -----------------------------------------------------------------------
    // Single-game network imports
    // -----------------------------------------------------------------------

    pub async fn get_game_from_url(
        &self,
        url: &str,
        cancel: &CancelToken,
    ) -> Result<String, AccountsError> {
        let chess_com = ChessComGameAdapter::with_provider(self.inner.http.clone(), self.headers());
        let lichess = LichessGameAdapter::new(self.inner.http.clone());
        let ports = GetGameFromUrlPorts {
            chess_com: &chess_com,
            lichess: &lichess,
            feedback: &*self.inner.feedback,
            log: &*self.inner.log,
        };
        game_from_url_use_case(url, &ports, cancel).await
    }

    pub async fn get_chess_com_game_from_url(
        &self,
        url: &str,
        cancel: &CancelToken,
    ) -> Result<Option<String>, AccountsError> {
        let chess_com = ChessComGameAdapter::with_provider(self.inner.http.clone(), self.headers());
        chess_com_game_from_url_use_case(
            url,
            &chess_com,
            &*self.inner.feedback,
            &*self.inner.log,
            cancel,
        )
        .await
    }

    pub async fn get_lichess_game(
        &self,
        game_id: &str,
        cancel: &CancelToken,
    ) -> Result<String, AccountsError> {
        let lichess = LichessGameAdapter::new(self.inner.http.clone());
        crate::network::LichessGamePort::get_game(&lichess, game_id, cancel).await
    }

    // -----------------------------------------------------------------------
    // Explorer / tablebase / FIDE / cloud-eval HTTP helpers
    // -----------------------------------------------------------------------

    pub async fn get_lichess_games(
        &self,
        fen: &str,
        options: &LichessGamesOptions,
        token: Option<&AccessToken>,
        cancel: &CancelToken,
    ) -> Result<PositionData, AccountsError> {
        lichess_games(
            &*self.inner.http,
            &self.inner.user_agent,
            fen,
            options,
            token,
            cancel,
        )
        .await
    }

    pub async fn get_master_games(
        &self,
        fen: &str,
        options: &MasterGamesOptions,
        token: Option<&AccessToken>,
        cancel: &CancelToken,
    ) -> Result<PositionData, AccountsError> {
        lichess_master_games(
            &*self.inner.http,
            &self.inner.user_agent,
            fen,
            options,
            token,
            cancel,
        )
        .await
    }

    pub async fn get_tablebase_info(
        &self,
        fen: &str,
        cancel: &CancelToken,
    ) -> Result<TablebaseData, AccountsError> {
        lichess_tablebase_info(&*self.inner.http, &self.inner.user_agent, fen, cancel).await
    }

    pub async fn get_fide_player(
        &self,
        query: &str,
        cancel: &CancelToken,
    ) -> Result<FidePlayer, AccountsError> {
        lichess_fide_player(&*self.inner.http, &self.inner.user_agent, query, cancel).await
    }

    pub async fn get_cloud_evaluation(
        &self,
        fen: &str,
        multipv: u32,
        cancel: &CancelToken,
    ) -> Result<CloudEvaluation, AccountsError> {
        lichess_cloud_evaluation(
            &*self.inner.http,
            &self.inner.user_agent,
            fen,
            multipv,
            cancel,
        )
        .await
    }

    // -----------------------------------------------------------------------
    // OAuth and credential-store session management
    // -----------------------------------------------------------------------

    pub async fn start_lichess_auth(
        &self,
        username: &str,
        cancel: CancelToken,
    ) -> Result<PendingLichessAuth, AccountsError> {
        self.inner
            .oauth
            .start_auth(username, self.inner.http.clone(), cancel)
            .await
    }

    pub async fn complete_lichess_auth(
        &self,
        pending: PendingLichessAuth,
        cancel: &CancelToken,
    ) -> Result<LichessSession, AccountsError> {
        let token = pending.wait().await?;
        self.sign_in_with_lichess_token(token, cancel).await
    }

    /// Looks up the Lichess account with the token, stores the token in the
    /// credential store and returns the active session.
    pub async fn sign_in_with_lichess_token(
        &self,
        token: AccessToken,
        cancel: &CancelToken,
    ) -> Result<LichessSession, AccountsError> {
        let input = LichessAccountInput {
            username: None,
            token: Some(token.clone()),
        };
        let account = self
            .lookup_lichess_account(&input, cancel)
            .await?
            .ok_or_else(|| AccountsError::OAuth("Failed to load Lichess account".to_string()))?;
        self.inner
            .credentials
            .set_token(AccountProvider::Lichess, &account.username, &token)?;
        Ok(LichessSession {
            username: account.username.clone(),
            account,
            access_token: Some(token),
        })
    }

    pub fn lichess_token(&self, username: &str) -> Result<Option<AccessToken>, AccountsError> {
        self.inner
            .credentials
            .get_token(AccountProvider::Lichess, username)
    }

    /// Loads the stored token for `username` and refreshes the account from
    /// `/api/account`. Returns `None` if there is no stored token.
    pub async fn load_lichess_session(
        &self,
        username: &str,
        cancel: &CancelToken,
    ) -> Result<Option<LichessSession>, AccountsError> {
        let Some(token) = self.lichess_token(username)? else {
            return Ok(None);
        };
        let input = LichessAccountInput {
            username: None,
            token: Some(token.clone()),
        };
        let Some(account) = self.lookup_lichess_account(&input, cancel).await? else {
            return Ok(None);
        };
        Ok(Some(LichessSession {
            username: username.to_string(),
            account,
            access_token: Some(token),
        }))
    }

    pub fn sign_out_lichess(&self, username: &str) -> Result<(), AccountsError> {
        self.inner
            .credentials
            .delete_token(AccountProvider::Lichess, username)
    }

    pub fn sign_out(&self, provider: AccountProvider, username: &str) -> Result<(), AccountsError> {
        self.inner.credentials.delete_token(provider, username)
    }
}
