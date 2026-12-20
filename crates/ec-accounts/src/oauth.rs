//! Lichess OAuth2 authorization-code flow with PKCE and a loopback callback
//! server, ported from `src-tauri/src/oauth.rs`.
//!
//! The flow is split into [`AuthState::authorize_url`] / [`AuthState::start_auth`]
//! and [`PendingLichessAuth::wait`] so the UI-free service can hand the auth URL
//! to a shell/browser opener and await the callback result without Tauri events.

use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};

use oauth2::basic::BasicClient;
use oauth2::{
    AuthUrl, ClientId, CsrfToken, EndpointNotSet, EndpointSet, PkceCodeChallenge, RedirectUrl,
    Scope, TokenUrl,
};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use crate::cancel::CancelToken;
use crate::error::{AccountsError, HttpError};
use crate::http::{HttpClient, HttpRequest};
use crate::secret::AccessToken;

pub const LICHESS_CLIENT_ID: &str = crate::brand::LICHESS_OAUTH_CLIENT_ID;
pub const LICHESS_AUTH_URL: &str = "https://lichess.org/oauth";
pub const LICHESS_TOKEN_URL: &str = "https://lichess.org/api/token";
pub const LICHESS_SCOPE: &str = "preference:read";

type LichessClient =
    BasicClient<EndpointSet, EndpointNotSet, EndpointNotSet, EndpointNotSet, EndpointSet>;

/// OAuth endpoints/scope configuration. Defaults to the shipping Lichess app
/// registration; tests can point `token_url`/`auth_url` at a local mock server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LichessOAuthConfig {
    pub client_id: String,
    pub auth_url: String,
    pub token_url: String,
    pub scope: String,
}

impl Default for LichessOAuthConfig {
    fn default() -> Self {
        Self {
            client_id: LICHESS_CLIENT_ID.to_string(),
            auth_url: LICHESS_AUTH_URL.to_string(),
            token_url: LICHESS_TOKEN_URL.to_string(),
            scope: LICHESS_SCOPE.to_string(),
        }
    }
}

impl LichessOAuthConfig {
    fn validate(&self) -> Result<(), AccountsError> {
        for (name, value) in [("auth_url", &self.auth_url), ("token_url", &self.token_url)] {
            url::Url::parse(value)
                .map_err(|error| AccountsError::OAuth(format!("invalid {name}: {error}")))?;
        }
        Ok(())
    }
}

fn get_available_addr() -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")
        .expect("failed to bind a loopback socket for OAuth callback");
    let addr = listener.local_addr().expect("failed to read local address");
    drop(listener);
    addr
}

fn create_client(config: &LichessOAuthConfig, redirect_url: RedirectUrl) -> LichessClient {
    let client_id = ClientId::new(config.client_id.clone());
    let auth_url = AuthUrl::new(config.auth_url.clone()).expect("validated auth URL");
    let token_url = TokenUrl::new(config.token_url.clone()).expect("validated token URL");

    BasicClient::new(client_id)
        .set_auth_uri(auth_url)
        .set_token_uri(token_url)
        .set_redirect_uri(redirect_url)
}

/// The loopback binding the OAuth flow needs: the port the callback server
/// listens on and the client whose redirect URI points at it.
struct AuthContext {
    client: LichessClient,
    socket_addr: SocketAddr,
    redirect_url: String,
}

impl AuthContext {
    /// The only path that binds the callback port. It runs when the OAuth
    /// flow first needs the context, never during [`AuthState`] construction.
    fn bind(config: &LichessOAuthConfig) -> Self {
        let socket_addr = get_available_addr();
        let redirect_url = format!("http://{socket_addr}/callback");
        AuthContext {
            client: create_client(
                config,
                RedirectUrl::new(redirect_url.clone()).expect("loopback redirect is valid"),
            ),
            socket_addr,
            redirect_url,
        }
    }
}

/// Shared OAuth state: CSRF token, PKCE challenge/verifier and the lazily
/// bound loopback callback context.
#[derive(Clone)]
pub struct AuthState {
    csrf_token: CsrfToken,
    pkce: Arc<(PkceCodeChallenge, String)>,
    config: LichessOAuthConfig,
    /// Built on first use by [`AuthState::context`]; cloning shares it.
    context: Arc<OnceLock<AuthContext>>,
}

impl fmt::Debug for AuthState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthState")
            .field("context_bound", &self.context.get().is_some())
            .finish_non_exhaustive()
    }
}

impl Default for AuthState {
    /// Side-effect free: the callback port and the client bound to it are
    /// created by [`AuthContext::bind`] when the OAuth flow starts.
    fn default() -> Self {
        let (pkce_code_challenge, pkce_code_verifier) = PkceCodeChallenge::new_random_sha256();
        Self {
            csrf_token: CsrfToken::new_random(),
            pkce: Arc::new((pkce_code_challenge, pkce_code_verifier.secret().to_string())),
            config: LichessOAuthConfig::default(),
            context: Arc::new(OnceLock::new()),
        }
    }
}

impl AuthState {
    /// Creates state with custom endpoints (validated up front).
    pub fn with_config(config: LichessOAuthConfig) -> Result<Self, AccountsError> {
        config.validate()?;
        let (pkce_code_challenge, pkce_code_verifier) = PkceCodeChallenge::new_random_sha256();
        Ok(Self {
            csrf_token: CsrfToken::new_random(),
            pkce: Arc::new((pkce_code_challenge, pkce_code_verifier.secret().to_string())),
            config,
            context: Arc::new(OnceLock::new()),
        })
    }

    /// The loopback context, binding a free port on the first call.
    fn context(&self) -> &AuthContext {
        self.context.get_or_init(|| AuthContext::bind(&self.config))
    }

    /// Builds the Lichess authorization URL (PKCE S256, `preference:read`
    /// scope, extra `username` parameter).
    pub fn authorize_url(&self, username: &str) -> String {
        let context = self.context();
        let (auth_url, _) = context
            .client
            .authorize_url(|| self.csrf_token.clone())
            .add_scope(Scope::new(self.config.scope.clone()))
            .add_extra_param("username", username)
            .set_pkce_challenge(self.pkce.0.clone())
            .url();
        auth_url.to_string()
    }

    /// Starts the loopback callback server and returns the URL to open plus a
    /// future for the exchanged access token.
    pub async fn start_auth(
        &self,
        username: &str,
        http: Arc<dyn HttpClient>,
        cancel: CancelToken,
    ) -> Result<PendingLichessAuth, AccountsError> {
        let auth_url = self.authorize_url(username);
        let socket_addr = self.context().socket_addr;
        let listener = TcpListener::bind(socket_addr).await.map_err(|error| {
            AccountsError::OAuth(format!(
                "failed to bind OAuth callback port {socket_addr}: {error}"
            ))
        })?;
        let (tx, rx) = oneshot::channel();
        let state = self.clone();
        let server = tokio::spawn(async move {
            let result = run_callback_server(listener, state, http, cancel).await;
            let _ = tx.send(result);
        });
        Ok(PendingLichessAuth {
            auth_url,
            completion: rx,
            server: Some(server),
        })
    }
}

/// Running OAuth flow: authorization URL and callback completion.
pub struct PendingLichessAuth {
    auth_url: String,
    completion: oneshot::Receiver<Result<AccessToken, AccountsError>>,
    server: Option<JoinHandle<()>>,
}

impl fmt::Debug for PendingLichessAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingLichessAuth")
            .field("server_running", &self.server.is_some())
            .finish_non_exhaustive()
    }
}

impl Drop for PendingLichessAuth {
    fn drop(&mut self) {
        if let Some(server) = self.server.take() {
            if !server.is_finished() {
                server.abort();
            }
        }
    }
}

impl PendingLichessAuth {
    pub fn auth_url(&self) -> &str {
        &self.auth_url
    }

    /// Waits for the browser callback and token exchange. Cancelling the
    /// token (or dropping this value) stops the callback server.
    pub async fn wait(mut self) -> Result<AccessToken, AccountsError> {
        let result = (&mut self.completion)
            .await
            .map_err(|_| AccountsError::OAuth("OAuth callback server stopped".to_string()))?;
        if let Some(server) = self.server.take() {
            if !server.is_finished() {
                server.abort();
            }
        }
        result
    }
}

#[derive(Deserialize)]
struct TokenResponse {
    #[serde(rename = "access_token")]
    access_token: String,
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let diff = a
        .iter()
        .zip(b.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y));
    diff == 0
}

fn parse_callback_request(raw: &str) -> Option<(String, String)> {
    let first_line = raw.lines().next()?;
    let mut parts = first_line.split_whitespace();
    let method = parts.next()?;
    let target = parts.next()?;
    if method != "GET" {
        return None;
    }
    let parsed = url::Url::parse(&format!("http://localhost{target}")).ok()?;
    if parsed.path() != "/callback" {
        return None;
    }
    let mut code = None;
    let mut state = None;
    for (key, value) in parsed.query_pairs() {
        match key.as_ref() {
            "code" => code = Some(value.into_owned()),
            "state" => state = Some(value.into_owned()),
            _ => {}
        }
    }
    Some((code?, state?))
}

async fn read_http_request(socket: &mut TcpStream) -> Result<Option<String>, AccountsError> {
    const MAX_HEADER_BYTES: usize = 16 * 1024;
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        let read = socket.read(&mut chunk).await?;
        if read == 0 {
            if buffer.is_empty() {
                return Ok(None);
            }
            break;
        }
        buffer.extend_from_slice(&chunk[..read]);
        if buffer.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
        if buffer.len() > MAX_HEADER_BYTES {
            return Err(AccountsError::OAuth(
                "OAuth callback request headers too large".to_string(),
            ));
        }
    }
    Ok(Some(String::from_utf8_lossy(&buffer).into_owned()))
}

async fn respond(socket: &mut TcpStream, status: u16, body: &str) {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        500 => "Internal Server Error",
        _ => "OK",
    };
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = socket.write_all(response.as_bytes()).await;
    let _ = socket.shutdown().await;
}

async fn exchange_code(
    context: &AuthContext,
    state: &AuthState,
    code: &str,
    http: &dyn HttpClient,
    cancel: &CancelToken,
) -> Result<AccessToken, AccountsError> {
    let form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "authorization_code")
        .append_pair("code", code)
        .append_pair("redirect_uri", &context.redirect_url)
        .append_pair("client_id", &state.config.client_id)
        .append_pair("code_verifier", &state.pkce.1)
        .finish();
    let request = HttpRequest::post(&state.config.token_url)
        .header("Accept", "application/json")
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(form);
    let response = http.send(request, cancel).await?;
    if !response.ok() {
        return Err(AccountsError::Http(HttpError::Status {
            status: response.status,
            url: response.url,
        }));
    }
    let token: TokenResponse = response
        .json()
        .map_err(|error| AccountsError::OAuth(format!("invalid token response: {error}")))?;
    Ok(AccessToken::new(token.access_token))
}

async fn run_callback_server(
    listener: TcpListener,
    state: AuthState,
    http: Arc<dyn HttpClient>,
    cancel: CancelToken,
) -> Result<AccessToken, AccountsError> {
    loop {
        let (mut socket, _) = tokio::select! {
            result = listener.accept() => result.map_err(|error| AccountsError::OAuth(format!("OAuth callback accept failed: {error}")))?,
            _ = cancel.cancelled() => return Err(AccountsError::Cancelled),
        };
        let request = tokio::select! {
            result = read_http_request(&mut socket) => result?,
            _ = cancel.cancelled() => return Err(AccountsError::Cancelled),
        };
        let Some(raw) = request else {
            continue;
        };
        let Some((code, callback_state)) = parse_callback_request(&raw) else {
            respond(&mut socket, 400, "bad request").await;
            continue;
        };
        if !constant_time_eq(
            callback_state.as_bytes(),
            state.csrf_token.secret().as_bytes(),
        ) {
            // Match the shipping app: never let a mismatched state learn
            // anything and never exchange its code.
            respond(&mut socket, 200, "authorized").await;
            continue;
        }
        let context = state.context();
        match exchange_code(context, &state, &code, http.as_ref(), &cancel).await {
            Ok(token) => {
                respond(&mut socket, 200, "authorized").await;
                return Ok(token);
            }
            Err(error) => {
                respond(&mut socket, 500, "authorization failed").await;
                return Err(error);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `AppState::default()` used to bind a loopback socket; the tests and
    /// the app both construct state long before anyone signs in.
    #[test]
    fn default_auth_state_binds_nothing() {
        let auth = AuthState::default();
        assert!(
            auth.context.get().is_none(),
            "the callback port is bound on first use, not at construction"
        );
    }

    /// `AuthState` is cloned into the app state; the clones must share the
    /// one context, or the callback server would listen on a port the client
    /// never used.
    #[test]
    fn cloned_auth_states_share_one_context() {
        let auth = AuthState::default();
        let clone = auth.clone();
        assert!(Arc::ptr_eq(&auth.context, &clone.context));
    }

    /// The port is chosen once: later callers get the same context, so the
    /// client's redirect URI still names the port the server binds.
    #[test]
    fn the_context_is_initialized_once() {
        let auth = AuthState::default();
        let first = auth.context();
        let second = auth.context();
        assert!(std::ptr::eq(first, second));
        assert_eq!(first.socket_addr, second.socket_addr);
    }

    #[test]
    fn debug_does_not_expose_csrf_or_pkce_verifier() {
        let auth = AuthState::default();
        let debug = format!("{auth:?}");
        assert!(!debug.contains(auth.csrf_token.secret()));
        assert!(!debug.contains(&auth.pkce.1));
        let pending_debug = format!("{:?}", auth.authorize_url("alice"));
        assert!(pending_debug.contains("code_challenge="));
    }
}
