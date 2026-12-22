mod common;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use common::{
    fixture, form_param, http_response, MockFiles, MockHttpClient, MockHttpServer, MockReply,
    RecordingFeedback, RecordingLog, RecordingProgress,
};
use ec_accounts::{
    download_file, AccessToken, AccountProvider, AccountsError, AccountsService, AuthState,
    CancelToken, CredentialStore, HttpClient, HttpError, HttpHeaders, HttpRequest,
    InMemoryCredentialStore, LichessOAuthConfig, NetworkClient, NetworkPolicy, RateLimitPolicy,
    ReqwestHttpClient, RetryPolicy,
};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn query_map(url: &str) -> BTreeMap<String, String> {
    let parsed = url::Url::parse(url).unwrap();
    parsed.query_pairs().into_owned().collect()
}

async fn send_callback(redirect_uri: &str, state: &str, code: &str) -> String {
    let parsed = url::Url::parse(redirect_uri).unwrap();
    let host = parsed.host_str().unwrap().to_string();
    let port = parsed.port().unwrap();
    let mut stream = TcpStream::connect((host.as_str(), port)).await.unwrap();
    let request = format!(
        "GET /callback?code={code}&state={state} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    String::from_utf8_lossy(&response).into_owned()
}

#[tokio::test]
async fn reqwest_http_client_fetches_url_with_headers() {
    let server =
        MockHttpServer::start(|_| http_response("200 OK", "application/json", r#"{"ok":true}"#));
    let client = ReqwestHttpClient::new();
    let request = HttpRequest::get(format!("{}/test", server.base_url())).header("X-Test", "a");
    let response = client.send(request, &CancelToken::new()).await.unwrap();
    assert!(response.ok());
    assert_eq!(response.status, 200);
    assert_eq!(response.status_text, "OK");
    let body: serde_json::Value = response.json().unwrap();
    assert_eq!(body["ok"], true);
    let requests = server.requests();
    assert_eq!(requests.len(), 1);
    let raw = requests[0].to_ascii_lowercase();
    assert!(raw.starts_with("get /test http/1.1"));
    assert!(raw.contains("x-test: a"));
}

#[tokio::test]
async fn oauth_authorize_url_contains_pkce_scopes_and_username() {
    let auth = AuthState::default();
    let auth_url = auth.authorize_url("alice");
    let params = query_map(&auth_url);
    assert!(auth_url.starts_with("https://lichess.org/oauth?"));
    assert_eq!(
        params.get("response_type").map(String::as_str),
        Some("code")
    );
    assert_eq!(
        params.get("client_id").map(String::as_str),
        Some("io.github.martinotten.kingfisher-chess")
    );
    assert_eq!(
        params.get("scope").map(String::as_str),
        Some("preference:read")
    );
    assert_eq!(params.get("username").map(String::as_str), Some("alice"));
    assert_eq!(
        params.get("code_challenge_method").map(String::as_str),
        Some("S256")
    );
    assert!(params.contains_key("code_challenge"));
    assert!(params.contains_key("state"));
    let redirect = params.get("redirect_uri").unwrap();
    assert!(redirect.starts_with("http://127.0.0.1:"));
    assert!(redirect.ends_with("/callback"));
    assert!(!format!("{auth:?}").contains(params.get("state").unwrap()));
}

#[tokio::test]
async fn oauth_callback_flow_against_local_tcp_token_server() {
    let token_server = MockHttpServer::start(|_| {
        http_response("200 OK", "application/json", &fixture("oauth_token.json"))
    });
    let config = LichessOAuthConfig {
        client_id: "io.github.martinotten.kingfisher-chess".into(),
        auth_url: "https://lichess.org/oauth".into(),
        token_url: format!("{}/api/token", token_server.base_url()),
        scope: "preference:read".into(),
    };
    let auth = AuthState::with_config(config).unwrap();
    let http = Arc::new(ReqwestHttpClient::new());
    let pending = auth
        .start_auth("alice", http, CancelToken::new())
        .await
        .unwrap();
    let auth_url = pending.auth_url().to_string();
    let params = query_map(&auth_url);
    let redirect_uri = params.get("redirect_uri").unwrap().clone();
    let state = params.get("state").unwrap().clone();
    let code_challenge = params.get("code_challenge").unwrap().clone();

    let response = send_callback(&redirect_uri, &state, "test-code").await;
    assert!(response.contains("200 OK"));
    assert!(response.ends_with("authorized"));

    let token = tokio::time::timeout(Duration::from_secs(5), pending.wait())
        .await
        .expect("callback flow should finish")
        .unwrap();
    assert_eq!(token.expose_secret(), "test-token");

    let requests = token_server.requests();
    assert_eq!(requests.len(), 1);
    let raw = requests[0].clone();
    assert!(raw.starts_with("POST /api/token HTTP/1.1"));
    let lower = raw.to_ascii_lowercase();
    assert!(lower.contains("content-type: application/x-www-form-urlencoded"));
    assert!(lower.contains("accept: application/json"));
    let body = raw.split("\r\n\r\n").nth(1).unwrap_or("");
    assert_eq!(
        form_param(body.as_bytes(), "grant_type").as_deref(),
        Some("authorization_code")
    );
    assert_eq!(
        form_param(body.as_bytes(), "code").as_deref(),
        Some("test-code")
    );
    assert_eq!(
        form_param(body.as_bytes(), "redirect_uri").as_deref(),
        Some(redirect_uri.as_str())
    );
    assert_eq!(
        form_param(body.as_bytes(), "client_id").as_deref(),
        Some("io.github.martinotten.kingfisher-chess")
    );
    let verifier = form_param(body.as_bytes(), "code_verifier").unwrap();
    let digest = Sha256::digest(verifier.as_bytes());
    let expected_challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest);
    assert_eq!(expected_challenge, code_challenge);
}

#[tokio::test]
async fn oauth_callback_rejects_mismatched_state_without_exchanging_code() {
    let token_server = MockHttpServer::start(|_| {
        http_response("200 OK", "application/json", &fixture("oauth_token.json"))
    });
    let config = LichessOAuthConfig {
        client_id: "io.github.martinotten.kingfisher-chess".into(),
        auth_url: "https://lichess.org/oauth".into(),
        token_url: format!("{}/api/token", token_server.base_url()),
        scope: "preference:read".into(),
    };
    let auth = AuthState::with_config(config).unwrap();
    let pending = auth
        .start_auth(
            "alice",
            Arc::new(ReqwestHttpClient::new()),
            CancelToken::new(),
        )
        .await
        .unwrap();
    let params = query_map(pending.auth_url());
    let redirect_uri = params.get("redirect_uri").unwrap().clone();
    let state = params.get("state").unwrap().clone();

    let response = send_callback(&redirect_uri, "wrong-state", "evil-code").await;
    assert!(response.ends_with("authorized"));
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(token_server.requests().is_empty());

    let response = send_callback(&redirect_uri, &state, "good-code").await;
    assert!(response.ends_with("authorized"));
    let token = tokio::time::timeout(Duration::from_secs(5), pending.wait())
        .await
        .expect("callback flow should finish")
        .unwrap();
    assert_eq!(token.expose_secret(), "test-token");
    assert_eq!(token_server.requests().len(), 1);
}

#[tokio::test]
async fn oauth_flow_cancel_stops_callback_server() {
    let config = LichessOAuthConfig {
        client_id: "io.github.martinotten.kingfisher-chess".into(),
        auth_url: "https://lichess.org/oauth".into(),
        token_url: "https://lichess.org/api/token".into(),
        scope: "preference:read".into(),
    };
    let auth = AuthState::with_config(config).unwrap();
    let cancel = CancelToken::new();
    let pending = auth
        .start_auth("alice", Arc::new(ReqwestHttpClient::new()), cancel.clone())
        .await
        .unwrap();
    cancel.cancel();
    let result = tokio::time::timeout(Duration::from_secs(5), pending.wait())
        .await
        .expect("cancelled callback server should exit");
    assert!(matches!(result, Err(AccountsError::Cancelled)));
}

#[tokio::test]
async fn sign_in_with_lichess_callback_stores_token_and_sign_out_removes_it() {
    let dir = tempfile::tempdir().unwrap();
    let http = MockHttpClient::new(vec![
        MockReply::ok_json("https://lichess.org/api/token", fixture("oauth_token.json")),
        MockReply::ok_json(
            "https://lichess.org/api/account",
            fixture("lichess_account.json"),
        ),
    ]);
    let credentials = Arc::new(InMemoryCredentialStore::new());
    let feedback = RecordingFeedback::new();
    let log = RecordingLog::new();
    let cancel = CancelToken::new();
    let config = LichessOAuthConfig {
        client_id: "io.github.martinotten.kingfisher-chess".into(),
        auth_url: "https://lichess.org/oauth".into(),
        token_url: "https://lichess.org/api/token".into(),
        scope: "preference:read".into(),
    };
    let service = AccountsService::new(http.clone(), credentials.clone(), dir.path())
        .with_network_policy(NetworkPolicy::none())
        .with_feedback(feedback.clone())
        .with_log(log.clone())
        .with_oauth(AuthState::with_config(config).unwrap());
    let pending = service
        .start_lichess_auth("alice", cancel.clone())
        .await
        .unwrap();
    let params = query_map(pending.auth_url());
    let redirect_uri = params.get("redirect_uri").unwrap().clone();
    let state = params.get("state").unwrap().clone();
    let response = send_callback(&redirect_uri, &state, "test-code").await;
    assert!(response.ends_with("authorized"));

    let session = service
        .complete_lichess_auth(pending, &cancel)
        .await
        .unwrap();
    assert_eq!(session.username, "Player");
    assert_eq!(session.account.id, "player");
    let stored = credentials
        .get_token(AccountProvider::Lichess, "Player")
        .unwrap()
        .expect("token should be stored");
    assert_eq!(stored.expose_secret(), "test-token");
    assert_eq!(
        service
            .lichess_token("Player")
            .unwrap()
            .unwrap()
            .expose_secret(),
        "test-token"
    );

    let serialized = serde_json::to_string(&session).unwrap();
    assert!(!serialized.contains("test-token"));
    assert!(!serialized.contains("accessToken"));
    assert!(!format!("{session:?}").contains("test-token"));
    assert!(!format!("{service:?}").contains("test-token"));
    assert!(!format!("{credentials:?}").contains("test-token"));

    let requests = http.requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].url, "https://lichess.org/api/token");
    assert_eq!(requests[0].method, ec_accounts::HttpMethod::Post);
    assert_eq!(requests[1].url, "https://lichess.org/api/account");
    assert_eq!(
        requests[1].headers.get("Authorization"),
        Some("Bearer test-token")
    );
    assert!(!format!("{:?}", requests[1]).contains("test-token"));

    service.sign_out_lichess("Player").unwrap();
    assert!(service.lichess_token("Player").unwrap().is_none());
    assert!(credentials.is_empty());
}

#[tokio::test]
async fn load_lichess_session_refreshes_from_stored_token() {
    let dir = tempfile::tempdir().unwrap();
    let http = MockHttpClient::new(vec![MockReply::ok_json(
        "https://lichess.org/api/account",
        fixture("lichess_account.json"),
    )]);
    let credentials = Arc::new(InMemoryCredentialStore::new());
    credentials
        .set_token(
            AccountProvider::Lichess,
            "Player",
            &AccessToken::new("stored-token"),
        )
        .unwrap();
    let service = AccountsService::new(http.clone(), credentials, dir.path())
        .with_network_policy(NetworkPolicy::none());
    let session = service
        .load_lichess_session("Player", &CancelToken::new())
        .await
        .unwrap()
        .expect("stored token should load a session");
    assert_eq!(session.username, "Player");
    assert_eq!(
        http.requests()[0].headers.get("Authorization"),
        Some("Bearer stored-token")
    );

    let empty_service = AccountsService::new(
        MockHttpClient::new(vec![]),
        Arc::new(InMemoryCredentialStore::new()),
        dir.path(),
    )
    .with_network_policy(NetworkPolicy::none());
    assert_eq!(
        empty_service
            .load_lichess_session("Nobody", &CancelToken::new())
            .await
            .unwrap(),
        None
    );
}

#[tokio::test]
async fn network_client_retries_transient_status_and_transport_errors() {
    let http = MockHttpClient::new(vec![
        MockReply::status(503, "Service Unavailable", "https://example.test/data"),
        MockReply::error(HttpError::Transport("offline".into())),
        MockReply::ok_json("https://example.test/data", r#"{"ok":true}"#),
    ]);
    let client = NetworkClient::with_policy(
        http.clone(),
        NetworkPolicy {
            retry: RetryPolicy {
                max_attempts: 3,
                base_delay: Duration::ZERO,
                max_delay: Duration::ZERO,
            },
            rate_limit: RateLimitPolicy::none(),
        },
    );
    let response = client
        .send(
            HttpRequest::get("https://example.test/data"),
            &CancelToken::new(),
        )
        .await
        .unwrap();
    assert!(response.ok());
    assert_eq!(http.request_count(), 3);
}

#[tokio::test]
async fn network_client_returns_last_response_after_retries_are_exhausted() {
    let http = MockHttpClient::new(vec![
        MockReply::status(500, "Internal Server Error", "https://example.test/data"),
        MockReply::status(500, "Internal Server Error", "https://example.test/data"),
    ]);
    let client = NetworkClient::with_policy(
        http.clone(),
        NetworkPolicy {
            retry: RetryPolicy {
                max_attempts: 2,
                base_delay: Duration::ZERO,
                max_delay: Duration::ZERO,
            },
            rate_limit: RateLimitPolicy::none(),
        },
    );
    let response = client
        .send(
            HttpRequest::get("https://example.test/data"),
            &CancelToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(response.status, 500);
    assert_eq!(http.request_count(), 2);
}

#[tokio::test]
async fn network_client_stops_on_cancel_during_backoff() {
    let http = MockHttpClient::new(vec![
        MockReply::status(503, "Service Unavailable", "https://example.test/data"),
        MockReply::ok_json("https://example.test/data", "{}"),
    ]);
    let client = NetworkClient::with_policy(
        http.clone(),
        NetworkPolicy {
            retry: RetryPolicy {
                max_attempts: 3,
                base_delay: Duration::from_millis(80),
                max_delay: Duration::from_millis(80),
            },
            rate_limit: RateLimitPolicy::none(),
        },
    );
    let cancel = CancelToken::new();
    let cancel_for_task = cancel.clone();
    let handle = tokio::spawn(async move {
        client
            .send(
                HttpRequest::get("https://example.test/data"),
                &cancel_for_task,
            )
            .await
    });
    loop {
        if http.request_count() >= 1 {
            break;
        }
        tokio::task::yield_now().await;
    }
    cancel.cancel();
    let result = tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .expect("cancelled retry should finish")
        .unwrap();
    assert!(matches!(result, Err(HttpError::Cancelled)));
    assert_eq!(http.request_count(), 1);
}

#[tokio::test]
async fn download_file_streams_chunks_with_progress_and_token() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("games.pgn");
    let http = MockHttpClient::new(vec![MockReply::body(
        200,
        "OK",
        "https://example.test/file.pgn",
        Vec::new(),
    )
    .chunks(vec![b"hello ".to_vec(), b"world".to_vec()], None)]);
    let progress = RecordingProgress::new();
    let log = RecordingLog::new();
    let token = AccessToken::new("secret");
    download_file(
        http.as_ref(),
        "job",
        "https://example.test/file.pgn",
        &path,
        Some(&token),
        true,
        Some(11),
        &*progress,
        &*log,
        &CancelToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "hello world");
    let events = progress.events();
    assert_eq!(events.len(), 3);
    assert!((events[0].progress - (6.0 / 11.0 * 100.0)).abs() < 0.001);
    assert!(!events[0].finished);
    assert_eq!(events[1].progress, 100.0);
    assert!(!events[1].finished);
    assert_eq!(events[2].progress, 100.0);
    assert!(events[2].finished);
    assert_eq!(events[2].id, "job");
    assert!(log
        .infos()
        .iter()
        .any(|line| line == "Downloading file from https://example.test/file.pgn"));
    let requests = http.requests();
    assert_eq!(
        requests[0].headers.get("Authorization"),
        Some("Bearer secret")
    );
    assert!(!format!("{:?}", requests[0]).contains("secret"));
}

#[tokio::test]
async fn download_file_cancellation_during_stream_leaves_no_partial_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("games.pgn");
    let http = MockHttpClient::new(vec![MockReply::body(
        200,
        "OK",
        "https://example.test/file.pgn",
        Vec::new(),
    )
    .chunks(
        vec![b"first".to_vec(), b"second".to_vec()],
        Some(Duration::from_secs(10)),
    )]);
    let progress = RecordingProgress::new();
    let log = RecordingLog::new();
    let cancel = CancelToken::new();
    let cancel_for_task = cancel.clone();
    let progress_for_task = progress.clone();
    let log_for_task = log.clone();
    let path_for_task = path.clone();
    let handle = tokio::spawn(async move {
        download_file(
            http.as_ref(),
            "job",
            "https://example.test/file.pgn",
            &path_for_task,
            None,
            true,
            Some(11),
            &*progress_for_task,
            &*log_for_task,
            &cancel_for_task,
        )
        .await
    });
    loop {
        if !progress.events().is_empty() {
            break;
        }
        tokio::task::yield_now().await;
    }
    cancel.cancel();
    let result = tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .expect("cancelled download should finish")
        .unwrap();
    assert!(matches!(result, Err(AccountsError::Cancelled)));
    assert!(!path.exists());
    assert!(progress.events().iter().all(|event| !event.finished));
}

#[tokio::test]
async fn cancelled_token_prevents_network_and_file_operations() {
    let dir = tempfile::tempdir().unwrap();
    let http = MockHttpClient::new(vec![]);
    let files = MockFiles::new("/db/Player_chesscom.pgn");
    let service = AccountsService::new(
        http.clone(),
        Arc::new(InMemoryCredentialStore::new()),
        dir.path(),
    )
    .with_network_policy(NetworkPolicy::none())
    .with_files(files.clone());
    let cancel = CancelToken::new();
    cancel.cancel();
    let error = service
        .download_chess_com_games("Player", None, &cancel)
        .await
        .unwrap_err();
    assert!(matches!(error, AccountsError::Cancelled));
    assert_eq!(http.request_count(), 0);
    assert!(files.cleared().is_empty());
    assert!(files.appended().is_empty());
}

#[tokio::test]
async fn accounts_service_downloads_chesscom_incrementally_to_the_games_file() {
    let dir = tempfile::tempdir().unwrap();
    let http = MockHttpClient::new(vec![
        MockReply::ok_json(
            "https://api.chess.com/pub/player/Player/games/archives",
            r#"{"archives":["https://api.chess.com/pub/player/Player/games/2023/12"]}"#,
        ),
        MockReply::ok_json(
            "https://api.chess.com/pub/player/Player/games/2023/12",
            fixture("chesscom_games_archive.json"),
        ),
    ]);
    let progress = RecordingProgress::new();
    let log = RecordingLog::new();
    let feedback = RecordingFeedback::new();
    let service = AccountsService::new(
        http.clone(),
        Arc::new(InMemoryCredentialStore::new()),
        dir.path(),
    )
    .with_network_policy(NetworkPolicy::none())
    .with_progress(progress.clone())
    .with_log(log.clone())
    .with_feedback(feedback.clone());

    let report = service
        .download_chess_com_games("Player", None, &CancelToken::new())
        .await
        .unwrap();
    assert_eq!(report.games_count, 1);
    assert_eq!(report.pgn, "[Event \"Live\"]\n1. e4 e5");
    let path = dir.path().join("Player_chesscom.pgn");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), report.pgn);
    assert_eq!(http.request_count(), 2);
    assert!(log
        .infos()
        .contains(&"Found 1 archives for Player".to_string()));
    assert_eq!(progress.events().last().unwrap().id, "chesscom_Player");
    assert_eq!(progress.events().last().unwrap().progress, 100.0);
    assert!(feedback.failures().is_empty());
}

#[tokio::test]
async fn accounts_service_downloads_lichess_games_to_the_databases_dir() {
    let dir = tempfile::tempdir().unwrap();
    let http = MockHttpClient::new(vec![MockReply::body(
        200,
        "OK",
        "https://lichess.org/api/games/user/alice",
        "1. e4 e5 *\n",
    )]);
    let progress = RecordingProgress::new();
    let service = AccountsService::new(
        http.clone(),
        Arc::new(InMemoryCredentialStore::new()),
        dir.path(),
    )
    .with_network_policy(NetworkPolicy::none())
    .with_progress(progress.clone());
    let token = AccessToken::new("secret-token");
    let report = service
        .download_lichess_games("alice", Some(123), 2, Some(&token), &CancelToken::new())
        .await
        .unwrap();
    assert_eq!(
        report.url,
        "https://lichess.org/api/games/user/alice?perfType=ultraBullet,bullet,blitz,rapid,classical,correspondence&rated=true&sort=dateAsc&since=123"
    );
    assert_eq!(report.total_size, Some(1800));
    let expected_path = dir.path().join("alice_lichess.pgn");
    assert_eq!(
        report.path.as_deref(),
        Some(expected_path.to_string_lossy().as_ref())
    );
    assert_eq!(
        std::fs::read_to_string(&expected_path).unwrap(),
        "1. e4 e5 *\n"
    );
    assert_eq!(report.pgn.as_deref(), Some("1. e4 e5 *\n"));
    let requests = http.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0].headers.get("Authorization"),
        Some("Bearer secret-token")
    );
    let events = progress.events();
    assert_eq!(events.last().unwrap().id, "lichess_alice");
    assert!(events.last().unwrap().finished);
    // The service should never write credentials into the games directory.
    let files: Vec<_> = std::fs::read_dir(dir.path()).unwrap().collect();
    assert_eq!(files.len(), 1);
}

#[tokio::test]
async fn accounts_service_routes_game_urls_and_explorer_requests() {
    let dir = tempfile::tempdir().unwrap();
    let http = MockHttpClient::new(vec![
        MockReply::ok_json(
            "https://www.chess.com/callback/live/game/123",
            fixture("chesscom_game_live.json"),
        ),
        MockReply::body(
            200,
            "OK",
            "https://lichess.org/game/export/AbCd1234",
            fixture("lichess_game.pgn"),
        ),
        MockReply::ok_json(
            "https://explorer.lichess.org/lichess",
            fixture("explorer_lichess.json"),
        ),
        MockReply::ok_json(
            "https://tablebase.lichess.org/standard",
            fixture("tablebase_win.json"),
        ),
    ]);
    let feedback = RecordingFeedback::new();
    let log = RecordingLog::new();
    let service = AccountsService::new(
        http.clone(),
        Arc::new(InMemoryCredentialStore::new()),
        dir.path(),
    )
    .with_network_policy(NetworkPolicy::none())
    .with_feedback(feedback)
    .with_log(log)
    .with_user_agent("Kingfisher/test");

    let chesscom_pgn = service
        .get_game_from_url("https://www.chess.com/game/live/123", &CancelToken::new())
        .await
        .unwrap();
    assert!(chesscom_pgn.contains("1. e4 e5"));
    let lichess_pgn = service
        .get_game_from_url("https://lichess.org/AbCd1234/white", &CancelToken::new())
        .await
        .unwrap();
    assert_eq!(lichess_pgn, "[Event \"Test\"]");
    let explorer = service
        .get_lichess_games(
            "fen",
            &ec_accounts::LichessGamesOptions {
                color: Some(ec_accounts::PlayerColor::White),
                ..Default::default()
            },
            None,
            &CancelToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(explorer.moves.len(), 0);
    let tablebase = service
        .get_tablebase_info("fen", &CancelToken::new())
        .await
        .unwrap();
    assert_eq!(
        tablebase.category,
        Some(ec_accounts::TablebaseCategory::Win)
    );
    let requests = http.requests();
    assert_eq!(
        requests[2].headers.get("User-Agent"),
        Some("Kingfisher/test")
    );
}

// Keep headers type used in tests for clarity when adding more adapter checks.
#[allow(dead_code)]
fn _headers_type(_: HttpHeaders) {}
