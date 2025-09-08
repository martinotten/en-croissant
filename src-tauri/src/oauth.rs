use crate::{error::Error, AppState};
use axum::{extract::Query, response::IntoResponse, routing::get, Extension, Router};
use log::{error, info, warn};
use oauth2::{
    basic::BasicClient, reqwest as oauth_reqwest, AuthUrl, AuthorizationCode, ClientId, CsrfToken,
    PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, Scope, TokenResponse, TokenUrl,
};
use serde::Deserialize;
use std::{
    net::{SocketAddr, TcpListener},
    sync::Arc,
};
use tauri::{Emitter, Manager};
use tokio::net::TcpListener as TokioTcpListener;

/// Build an OAuth2 `BasicClient` – all URL parsing errors are propagated.
fn create_client(
    redirect_url: RedirectUrl,
) -> Result<
    BasicClient<
        oauth2::EndpointSet,
        oauth2::EndpointNotSet,
        oauth2::EndpointNotSet,
        oauth2::EndpointNotSet,
        oauth2::EndpointSet,
    >,
    Error,
> {
    let client_id = ClientId::new("org.encroissant.app".to_string());

    // Parse the auth & token URLs. Any parsing error is turned into our `Error`.
    let auth_url = AuthUrl::new("https://lichess.org/oauth".to_string()).map_err(Error::from)?;
    let token_url =
        TokenUrl::new("https://lichess.org/api/token".to_string()).map_err(Error::from)?;

    Ok(BasicClient::new(client_id)
        .set_auth_uri(auth_url)
        .set_token_uri(token_url)
        .set_redirect_uri(redirect_url))
}

/// Find a free local address (e.g. 127.0.0.1:0) and return it.
fn get_available_addr() -> Result<SocketAddr, Error> {
    // Binding can fail (e.g. no free port); we forward the error.
    let listener = TcpListener::bind("127.0.0.1:0").map_err(Error::from)?;
    let addr = listener.local_addr().map_err(Error::from)?;
    drop(listener);
    Ok(addr)
}

/// Small container for everything that lives for the duration of a single
/// authentication flow.
#[derive(Clone)]
pub struct AuthState {
    pub csrf_token: CsrfToken,
    pub pkce: Arc<(PkceCodeChallenge, String)>,
    pub client: Arc<
        BasicClient<
            oauth2::EndpointSet,
            oauth2::EndpointNotSet,
            oauth2::EndpointNotSet,
            oauth2::EndpointNotSet,
            oauth2::EndpointSet,
        >,
    >,
    pub socket_addr: SocketAddr,
}

impl Default for AuthState {
    fn default() -> Self {
        // In production you might want to surface the errors instead of panicking.
        // For the sake of a `Default` implementation we unwrap‑here, but the
        // underlying construction (`new`) is panic‑free.
        let (pkce_code_challenge, pkce_code_verifier) = PkceCodeChallenge::new_random_sha256();
        let socket_addr = get_available_addr().expect("failed to reserve a local port");
        let redirect_url = format!("http://{socket_addr}/callback");

        // `create_client` already returns a Result; unwrap only because `Default`
        // cannot return a Result. Any real failure will panic during startup,
        // which is acceptable for a default that runs once at app launch.
        let client = create_client(RedirectUrl::new(redirect_url).expect("invalid redirect URL"))
            .expect("failed to create OAuth client");

        AuthState {
            csrf_token: CsrfToken::new_random(),
            pkce: Arc::new((
                pkce_code_challenge,
                PkceCodeVerifier::secret(&pkce_code_verifier).to_string(),
            )),
            client: Arc::new(client),
            socket_addr,
        }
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

    // Build the authorization URL – any error here bubbles up.
    let (auth_url, _) = state
        .auth
        .client
        .as_ref()
        .authorize_url(|| state.auth.csrf_token.clone())
        .add_scope(Scope::new("preference:read".to_string()))
        .add_extra_param("username", username)
        .set_pkce_challenge(state.auth.pkce.0.clone())
        .url();

    // Open the URL in the user's default browser.
    open::that(auth_url.as_str()).map_err(Error::from)?;

    // Spawn the temporary callback server; any error is logged inside `run_server`.
    let _server_handle = tauri::async_runtime::spawn(async move {
        if let Err(e) = run_server(app).await {
            error!("OAuth callback server failed: {}", e);
        }
    });

    Ok(())
}

#[derive(Deserialize)]
struct CallbackQuery {
    code: AuthorizationCode,
    state: CsrfToken,
}

/// Handles the `/callback` request from the OAuth provider.
async fn authorize(
    app: Extension<tauri::AppHandle>,
    query: Query<CallbackQuery>,
) -> impl IntoResponse {
    let auth = &app.state::<AppState>().auth;

    // ---- CSRF validation ---------------------------------------------------
    if query.state.secret() != auth.csrf_token.secret() {
        warn!("CSRF token mismatch – possible MITM attack");
        // Return a generic error without revealing the cause to the attacker.
        return (
            axum::http::StatusCode::UNAUTHORIZED,
            "unauthorized".to_string(),
        );
    }

    // ---- Build a non‑redirecting HTTP client -------------------------------
    let http_client = match oauth_reqwest::ClientBuilder::new()
        .redirect(reqwest::redirect::Policy::none())
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            error!("Failed to build HTTP client: {}", e);
            return (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "internal error".to_string(),
            );
        }
    };

    // ---- Exchange the authorization code for an access token ----------------
    let token_result = auth
        .client
        .as_ref()
        .exchange_code(query.code.clone())
        .set_pkce_verifier(PkceCodeVerifier::new(auth.pkce.1.clone()))
        .request_async(&http_client)
        .await;

    let token = match token_result {
        Ok(t) => t,
        Err(e) => {
            error!("Token exchange failed: {}", e);
            return (
                axum::http::StatusCode::BAD_GATEWAY,
                "token exchange failed".to_string(),
            );
        }
    };

    // ---- Emit the token to the front‑end -----------------------------------
    let access_token = token.access_token().secret().to_string();
    if let Err(e) = app.emit("access_token", access_token) {
        error!("Failed to emit access token event: {}", e);
        // Not fatal for the OAuth flow – the front‑end simply won’t receive the token.
    }

    (axum::http::StatusCode::OK, "authorized".to_string())
}

/// Starts a tiny Axum server that only serves the `/callback` endpoint.
async fn run_server(
    handle: tauri::AppHandle,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let app = Router::new()
        .route("/callback", get(authorize))
        .layer(Extension(handle.clone()));

    let addr = handle.state::<AppState>().auth.socket_addr;
    let listener = TokioTcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}
