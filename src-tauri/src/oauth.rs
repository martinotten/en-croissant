use axum::{extract::Query, response::IntoResponse, routing::get, Extension, Router};
use log::info;
use oauth2::{
    basic::BasicClient, reqwest, AuthUrl, AuthorizationCode, ClientId, CsrfToken, EndpointNotSet,
    EndpointSet, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, Scope, TokenResponse, TokenUrl,
};
use serde::Deserialize;
use std::{
    net::{SocketAddr, TcpListener},
    sync::{Arc, OnceLock},
};
use tauri::{Emitter, Manager};
use tauri_plugin_opener::OpenerExt;

use crate::{error::Error, AppState};

type LichessClient =
    BasicClient<EndpointSet, EndpointNotSet, EndpointNotSet, EndpointNotSet, EndpointSet>;

fn create_client(redirect_url: RedirectUrl) -> LichessClient {
    let client_id = ClientId::new("org.encroissant.app".to_string());
    let auth_url = AuthUrl::new("https://lichess.org/oauth".to_string());
    let token_url = TokenUrl::new("https://lichess.org/api/token".to_string());

    BasicClient::new(client_id)
        .set_auth_uri(auth_url.unwrap())
        .set_token_uri(token_url.unwrap())
        .set_redirect_uri(redirect_url)
}

fn get_available_addr() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);

    addr
}

/// The loopback binding the OAuth flow needs: the port the callback server
/// listens on and the client whose redirect URI points at it.
struct AuthContext {
    client: LichessClient,
    socket_addr: SocketAddr,
}

impl AuthContext {
    /// The only path that binds the callback port. It runs when the OAuth
    /// flow first needs the context, never during `AppState` construction.
    fn bind() -> Self {
        let socket_addr = get_available_addr();
        let redirect_url = format!("http://{socket_addr}/callback");
        AuthContext {
            client: create_client(RedirectUrl::new(redirect_url).unwrap()),
            socket_addr,
        }
    }
}

#[derive(Clone)]
pub struct AuthState {
    pub csrf_token: CsrfToken,
    pub pkce: Arc<(PkceCodeChallenge, String)>,
    /// Built on first use by [`AuthState::context`]; cloning shares it.
    context: Arc<OnceLock<AuthContext>>,
}

impl Default for AuthState {
    /// Side-effect free: the callback port and the client bound to it are
    /// created by [`AuthContext::bind`] when the OAuth flow starts.
    fn default() -> Self {
        let (pkce_code_challenge, pkce_code_verifier) = PkceCodeChallenge::new_random_sha256();
        AuthState {
            csrf_token: CsrfToken::new_random(),
            pkce: Arc::new((
                pkce_code_challenge,
                PkceCodeVerifier::secret(&pkce_code_verifier).to_string(),
            )),
            context: Arc::new(OnceLock::new()),
        }
    }
}

impl AuthState {
    /// The loopback context, binding a free port on the first call.
    fn context(&self) -> &AuthContext {
        self.context.get_or_init(AuthContext::bind)
    }
}

#[tauri::command]
#[specta::specta]
pub async fn authenticate(
    username: String,
    state: tauri::State<'_, AppState>,
    app: tauri::AppHandle,
) -> Result<(), Error> {
    info!("Authenticating user {}", username);
    let auth = &state.auth;
    // Initialize before the browser opens: the callback server must find a
    // ready context, and its redirect URI must be the one we advertise.
    let context = auth.context();
    let (auth_url, _) = context
        .client
        .authorize_url(|| auth.csrf_token.clone())
        .add_scope(Scope::new("preference:read".to_string()))
        .add_extra_param("username", username)
        .set_pkce_challenge(auth.pkce.0.clone())
        .url();
    app.opener().open_url(auth_url.as_str(), None::<&str>)?;
    let _server_handle = tauri::async_runtime::spawn(async move { run_server(app).await });
    Ok(())
}

#[derive(Deserialize)]
struct CallbackQuery {
    code: AuthorizationCode,
    state: CsrfToken,
}

async fn authorize(
    app: Extension<tauri::AppHandle>,
    query: Query<CallbackQuery>,
) -> impl IntoResponse {
    let state = app.state::<AppState>();
    let auth = &state.auth;
    let context = auth.context();

    if query.state.secret() != auth.csrf_token.secret() {
        println!("Suspected Man in the Middle attack!");
        return "authorized".to_string(); // never let them know your next move
    }

    let http_client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("OAuth HTTP client should build");
    let token = context
        .client
        .exchange_code(query.code.clone())
        .set_pkce_verifier(PkceCodeVerifier::new(auth.pkce.1.clone()))
        .request_async(&http_client)
        .await
        .unwrap();

    let access_token = token.access_token().secret();
    app.emit("access_token", access_token).unwrap();

    "authorized".to_string()
}

async fn run_server(handle: tauri::AppHandle) -> Result<(), axum::Error> {
    let app = Router::new()
        .route("/callback", get(authorize))
        .layer(Extension(handle.clone()));

    // `authenticate` initialized the context before spawning this server.
    let socket_addr = handle.state::<AppState>().auth.context().socket_addr;
    let _ = axum::Server::bind(&socket_addr)
        .serve(app.into_make_service())
        .await;

    Ok(())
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
}
