mod common;

use std::collections::VecDeque;
use std::sync::Mutex;

use async_trait::async_trait;
use chrono::{Local, TimeZone};
use common::{
    fixture, MockFiles, MockHttpClient, MockReply, RecordingFeedback, RecordingLichessDownload,
    RecordingLog, RecordingProgress,
};
use ec_accounts::{
    build_lichess_games_url, download_chess_com_games, download_lichess_games, get_stats,
    lookup_chess_com_account, lookup_lichess_account, AccessToken, AccountDownloadFilePort,
    AccountLookupResult, AccountsError, CancelToken, ChessComAccountAdapter, ChessComAccountPort,
    ChessComArchiveGame, ChessComArchiveResult, ChessComDownloadAdapter, ChessComDownloadDeps,
    ChessComDownloadPort, ChessComPerf, ChessComPerfLast, ChessComPerfRecord, ChessComStatEntry,
    ChessComStats, FileLichessDownloadPort, HttpHeaders, LichessAccount, LichessAccountAdapter,
    LichessAccountInput, LichessAccountPort, LichessDownloadPort, LichessDownloadRequest,
    LocalAccountFiles, LogSink, ProgressEvent,
};

struct StubChessComDownload {
    archives: Vec<String>,
    games: Mutex<VecDeque<ChessComArchiveResult>>,
    get_games_calls: Mutex<Vec<String>>,
}

impl StubChessComDownload {
    fn new(archives: Vec<&str>, games: Vec<ChessComArchiveResult>) -> Self {
        Self {
            archives: archives.into_iter().map(str::to_string).collect(),
            games: Mutex::new(games.into()),
            get_games_calls: Mutex::new(Vec::new()),
        }
    }

    fn get_games_calls(&self) -> Vec<String> {
        self.get_games_calls.lock().unwrap().clone()
    }
}

#[async_trait]
impl ChessComDownloadPort for StubChessComDownload {
    async fn get_archives(
        &self,
        _username: &str,
        cancel: &CancelToken,
    ) -> Result<Vec<String>, AccountsError> {
        cancel.check()?;
        Ok(self.archives.clone())
    }

    async fn get_games(
        &self,
        archive: &str,
        cancel: &CancelToken,
    ) -> Result<ChessComArchiveResult, AccountsError> {
        cancel.check()?;
        self.get_games_calls
            .lock()
            .unwrap()
            .push(archive.to_string());
        self.games
            .lock()
            .unwrap()
            .pop_front()
            .ok_or_else(|| AccountsError::InvalidResponse("no queued game result".into()))
    }
}

fn ok_games(pgns: &[Option<&str>]) -> ChessComArchiveResult {
    ChessComArchiveResult::Ok {
        games: pgns
            .iter()
            .map(|pgn| ChessComArchiveGame {
                pgn: pgn.map(str::to_string),
            })
            .collect(),
        status: 200,
        url: "https://api.chess.com/archive".to_string(),
    }
}

#[tokio::test]
async fn filters_chess_com_archives_by_approximate_month_and_emits_progress() {
    let files = MockFiles::new("/db/Player_chesscom.pgn");
    let feedback = RecordingFeedback::new();
    let log = RecordingLog::new();
    let progress = RecordingProgress::new();
    let provider = StubChessComDownload::new(
        vec![
            "https://api.chess.com/pub/player/Player/games/2023/11",
            "https://api.chess.com/pub/player/Player/games/2023/12",
        ],
        vec![ok_games(&[Some("one"), None])],
    );
    let timestamp = Local
        .with_ymd_and_hms(2023, 12, 12, 0, 0, 0)
        .unwrap()
        .timestamp_millis();
    let deps = ChessComDownloadDeps {
        provider: &provider,
        files: &*files,
        progress: &*progress,
        feedback: &*feedback,
        log: &*log,
    };

    let report = download_chess_com_games("Player", Some(timestamp), &deps, &CancelToken::new())
        .await
        .unwrap();

    assert_eq!(
        provider.get_games_calls(),
        vec!["https://api.chess.com/pub/player/Player/games/2023/12"]
    );
    assert_eq!(files.cleared(), vec!["/db/Player_chesscom.pgn"]);
    assert_eq!(
        files.appended(),
        vec![("/db/Player_chesscom.pgn".to_string(), "one\n".to_string())]
    );
    assert_eq!(
        progress.events(),
        vec![
            ProgressEvent {
                id: "chesscom_Player".into(),
                progress: 0.0,
                finished: false,
            },
            ProgressEvent {
                id: "chesscom_Player".into(),
                progress: 100.0,
                finished: false,
            },
        ]
    );
    assert!(feedback.failures().is_empty());
    assert_eq!(report.pgn, "one\n");
    assert_eq!(report.games_count, 2);
    assert_eq!(report.fetched_archives.len(), 1);
    assert_eq!(report.failed_archive, None);
}

#[tokio::test]
async fn awaits_each_archive_append_before_fetching_the_next() {
    let files = MockFiles::new("/db/Player_chesscom.pgn");
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    *files.append_gate.lock().unwrap() = Some(release_rx);
    let feedback = RecordingFeedback::new();
    let log = RecordingLog::new();
    let progress = RecordingProgress::new();
    let provider = StubChessComDownload::new(
        vec![
            "https://api.chess.com/pub/player/Player/games/2023/11",
            "https://api.chess.com/pub/player/Player/games/2023/12",
        ],
        vec![ok_games(&[Some("one")]), ok_games(&[Some("one")])],
    );
    let deps = ChessComDownloadDeps {
        provider: &provider,
        files: &*files,
        progress: &*progress,
        feedback: &*feedback,
        log: &*log,
    };

    let cancel = CancelToken::new();
    let download = download_chess_com_games("Player", None, &deps, &cancel);
    tokio::pin!(download);
    tokio::select! {
        _ = &mut download => panic!("download should wait for the first append"),
        _ = async {
            loop {
                if !provider.get_games_calls().is_empty() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        } => {}
    }
    assert_eq!(provider.get_games_calls().len(), 1);

    release_tx.send(()).unwrap();
    download.await.unwrap();
    assert_eq!(provider.get_games_calls().len(), 2);
}

#[tokio::test]
async fn surfaces_a_rejected_file_write_to_the_caller() {
    let files = MockFiles::new("/db/Player_chesscom.pgn");
    *files.append_error.lock().unwrap() = Some(std::io::Error::other("disk full").into());
    let feedback = RecordingFeedback::new();
    let log = RecordingLog::new();
    let progress = RecordingProgress::new();
    let provider = StubChessComDownload::new(
        vec!["https://api.chess.com/pub/player/Player/games/2023/12"],
        vec![ok_games(&[Some("one")])],
    );
    let deps = ChessComDownloadDeps {
        provider: &provider,
        files: &*files,
        progress: &*progress,
        feedback: &*feedback,
        log: &*log,
    };

    let error = download_chess_com_games("Player", None, &deps, &CancelToken::new())
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "disk full");
}

#[tokio::test]
async fn notifies_and_stops_chess_com_archive_writes_on_invalid_games() {
    let files = MockFiles::new("/db/Player_chesscom.pgn");
    let feedback = RecordingFeedback::new();
    let log = RecordingLog::new();
    let progress = RecordingProgress::new();
    let provider = StubChessComDownload::new(
        vec!["https://api.chess.com/games/2024/01"],
        vec![ChessComArchiveResult::InvalidResponse {
            status: 200,
            url: "https://api.chess.com/games/2024/01".into(),
        }],
    );
    let deps = ChessComDownloadDeps {
        provider: &provider,
        files: &*files,
        progress: &*progress,
        feedback: &*feedback,
        log: &*log,
    };

    let report = download_chess_com_games("Player", None, &deps, &CancelToken::new())
        .await
        .unwrap();
    assert_eq!(
        log.errors(),
        vec!["Failed to fetch Chess.com games: 200 https://api.chess.com/games/2024/01"]
    );
    let failures = feedback.failures();
    assert_eq!(failures.len(), 1);
    let message = &failures[0].1;
    assert_eq!(message.title.key, "Feedback.ChessComGamesFetchFailed");
    assert_eq!(message.message.key, "Feedback.ChessComGamesNotFound");
    assert_eq!(
        message
            .message
            .params
            .as_ref()
            .unwrap()
            .get("username")
            .map(String::as_str),
        Some("Player")
    );
    assert_eq!(
        message
            .message
            .params
            .as_ref()
            .unwrap()
            .get("archive")
            .map(String::as_str),
        Some("https://api.chess.com/games/2024/01")
    );
    assert!(files.appended().is_empty());
    assert!(progress.events().is_empty());
    assert_eq!(
        report.failed_archive.as_deref(),
        Some("https://api.chess.com/games/2024/01")
    );
}

#[tokio::test]
async fn builds_the_lichess_export_request_without_logging_the_token() {
    let download = RecordingLichessDownload::new();
    let token = AccessToken::new("private-token");
    let report = download_lichess_games(
        "Player",
        Some(123),
        10,
        Some(&token),
        &CancelToken::new(),
        &*download,
    )
    .await
    .unwrap();
    let requests = download.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].username, "Player");
    assert_eq!(
        requests[0].url,
        "https://lichess.org/api/games/user/Player?perfType=ultraBullet,bullet,blitz,rapid,classical,correspondence&rated=true&sort=dateAsc&since=123"
    );
    assert_eq!(
        requests[0].token.as_ref().map(AccessToken::expose_secret),
        Some("private-token")
    );
    assert_eq!(requests[0].total_size, Some(9000));
    assert_eq!(report.total_size, Some(9000));
    assert_eq!(
        build_lichess_games_url("Player", None),
        "https://lichess.org/api/games/user/Player?perfType=ultraBullet,bullet,blitz,rapid,classical,correspondence&rated=true&sort=dateAsc"
    );
}

struct StubChessComAccount {
    results: Mutex<VecDeque<AccountLookupResult<ChessComStats>>>,
}

#[async_trait]
impl ChessComAccountPort for StubChessComAccount {
    async fn get_account(
        &self,
        _username: &str,
        cancel: &CancelToken,
    ) -> Result<AccountLookupResult<ChessComStats>, AccountsError> {
        cancel.check()?;
        Ok(self.results.lock().unwrap().pop_front().unwrap())
    }
}

struct StubLichessAccount {
    results: Mutex<VecDeque<AccountLookupResult<LichessAccount>>>,
    calls: Mutex<Vec<LichessAccountInput>>,
}

#[async_trait]
impl LichessAccountPort for StubLichessAccount {
    async fn get_account(
        &self,
        input: &LichessAccountInput,
        cancel: &CancelToken,
    ) -> Result<AccountLookupResult<LichessAccount>, AccountsError> {
        cancel.check()?;
        self.calls.lock().unwrap().push(input.clone());
        Ok(self.results.lock().unwrap().pop_front().unwrap())
    }
}

#[tokio::test]
async fn returns_provider_accounts_without_feedback() {
    let feedback = RecordingFeedback::new();
    let log = RecordingLog::new();
    let chess_com = StubChessComAccount {
        results: Mutex::new(VecDeque::from([AccountLookupResult::Ok {
            account: ChessComStats::default(),
        }])),
    };
    let chess_stats =
        lookup_chess_com_account("Player", &chess_com, &*feedback, &*log, &CancelToken::new())
            .await
            .unwrap();
    assert_eq!(chess_stats, Some(ChessComStats::default()));
    assert!(feedback.failures().is_empty());

    let lichess = StubLichessAccount {
        results: Mutex::new(VecDeque::from([AccountLookupResult::Ok {
            account: LichessAccount {
                id: "p".into(),
                username: "p".into(),
                ..Default::default()
            },
        }])),
        calls: Mutex::new(Vec::new()),
    };
    let account = lookup_lichess_account(
        &LichessAccountInput::username("p"),
        &lichess,
        &*feedback,
        &*log,
        &CancelToken::new(),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(account.id, "p");
}

#[tokio::test]
async fn logs_and_returns_null_for_chess_com_missing_or_invalid_account_data() {
    let feedback = RecordingFeedback::new();
    let log = RecordingLog::new();
    let account = StubChessComAccount {
        results: Mutex::new(VecDeque::from([
            AccountLookupResult::NotFound {
                status: 404,
                url: "https://api.test/u".into(),
            },
            AccountLookupResult::InvalidResponse {
                status: 200,
                url: "https://api.test/u".into(),
                details: "bad stats".into(),
            },
        ])),
    };

    let result =
        lookup_chess_com_account("Player", &account, &*feedback, &*log, &CancelToken::new())
            .await
            .unwrap();
    assert_eq!(result, None);
    assert_eq!(
        log.errors().last().unwrap(),
        "Failed to fetch Chess.com account: 404 https://api.test/u"
    );
    let failures = feedback.failures();
    let message = &failures.last().unwrap().1;
    assert_eq!(message.title.key, "Feedback.ChessComAccountFetchFailed");
    assert_eq!(message.message.key, "Feedback.ChessComAccountNotFound");
    assert_eq!(
        message
            .message
            .params
            .as_ref()
            .unwrap()
            .get("username")
            .map(String::as_str),
        Some("Player")
    );

    let result =
        lookup_chess_com_account("Player", &account, &*feedback, &*log, &CancelToken::new())
            .await
            .unwrap();
    assert_eq!(result, None);
    assert_eq!(
        log.errors().last().unwrap(),
        "Invalid response for Chess.com account: 200 https://api.test/u\nbad stats"
    );
    let failures = feedback.failures();
    let message = &failures.last().unwrap().1;
    assert_eq!(
        message.message.key,
        "Feedback.ChessComAccountInvalidResponse"
    );
}

#[tokio::test]
async fn does_not_include_a_lichess_token_in_errors_or_feedback() {
    let feedback = RecordingFeedback::new();
    let log = RecordingLog::new();
    let account = StubLichessAccount {
        results: Mutex::new(VecDeque::from([AccountLookupResult::NotFound {
            status: 401,
            url: "https://lichess.org/api/account".into(),
        }])),
        calls: Mutex::new(Vec::new()),
    };
    let input = LichessAccountInput::token(AccessToken::new("secret-token"));
    let result = lookup_lichess_account(&input, &account, &*feedback, &*log, &CancelToken::new())
        .await
        .unwrap();
    assert_eq!(result, None);
    assert_eq!(
        log.errors(),
        vec!["Failed to fetch Lichess account: 401 https://lichess.org/api/account"]
    );
    let serialized = serde_json::to_string(&feedback.failures()).unwrap();
    assert!(!serialized.contains("secret-token"));
    assert_eq!(
        feedback.failures()[0]
            .1
            .message
            .params
            .as_ref()
            .unwrap()
            .get("username")
            .map(String::as_str),
        Some("undefined")
    );
    assert!(!format!("{input:?}").contains("secret-token"));
}

fn test_headers_provider() -> impl Fn(HttpHeaders) -> HttpHeaders + Send + Sync + 'static {
    |extra| {
        let mut headers = HttpHeaders::new().with("User-Agent", "app");
        headers.extend(extra);
        headers
    }
}

#[tokio::test]
async fn lichess_account_adapter_uses_username_endpoint_for_public_lookup() {
    let http = MockHttpClient::new(vec![MockReply::ok_json(
        "https://lichess.org/api/account",
        fixture("lichess_account.json"),
    )]);
    let adapter = LichessAccountAdapter::new(http.clone(), test_headers_provider());
    let result = adapter
        .get_account(
            &LichessAccountInput::username("Player"),
            &CancelToken::new(),
        )
        .await
        .unwrap();
    match result {
        AccountLookupResult::Ok { account } => assert_eq!(account.id, "player"),
        other => panic!("unexpected result: {other:?}"),
    }
    let requests = http.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].url, "https://lichess.org/api/user/Player");
    assert_eq!(requests[0].headers.get("User-Agent"), Some("app"));
    assert!(!requests[0].headers.contains("Authorization"));
}

#[tokio::test]
async fn lichess_account_adapter_uses_bearer_token_and_maps_http_failures() {
    let http = MockHttpClient::new(vec![MockReply::status(
        401,
        "Unauthorized",
        "https://lichess.org/api/account",
    )]);
    let adapter = LichessAccountAdapter::new(http.clone(), test_headers_provider());
    let result = adapter
        .get_account(
            &LichessAccountInput::token(AccessToken::new("secret")),
            &CancelToken::new(),
        )
        .await
        .unwrap();
    match result {
        AccountLookupResult::NotFound { status, .. } => assert_eq!(status, 401),
        other => panic!("unexpected result: {other:?}"),
    }
    let requests = http.requests();
    assert_eq!(requests[0].url, "https://lichess.org/api/account");
    assert_eq!(requests[0].headers.get("User-Agent"), Some("app"));
    assert_eq!(
        requests[0].headers.get("Authorization"),
        Some("Bearer secret")
    );
    assert!(!format!("{:?}", requests[0]).contains("secret"));
}

#[tokio::test]
async fn chesscom_account_adapter_normalizes_username_and_maps_valid_stats() {
    let url = "https://api.chess.com/pub/player/player/stats";
    let http = MockHttpClient::new(vec![MockReply::ok_json(
        url,
        fixture("chesscom_stats_ok.json"),
    )]);
    let adapter = ChessComAccountAdapter::new(http.clone(), |_| HttpHeaders::new());
    let result = adapter
        .get_account("Player", &CancelToken::new())
        .await
        .unwrap();
    match result {
        AccountLookupResult::Ok { account } => {
            assert_eq!(account.chess_blitz.unwrap().last.rating, 1800.0);
        }
        other => panic!("unexpected result: {other:?}"),
    }
    assert_eq!(http.requests()[0].url, url);
    assert!(http.requests()[0].headers.is_empty());
}

#[tokio::test]
async fn chesscom_account_adapter_returns_typed_not_found_and_invalid_dto_results() {
    let url = "https://api.chess.com/pub/player/player/stats";
    let http = MockHttpClient::new(vec![
        MockReply::status(404, "Not Found", url),
        MockReply::ok_json(url, fixture("chesscom_stats_invalid.json")),
    ]);
    let adapter = ChessComAccountAdapter::new(http.clone(), |_| HttpHeaders::new());
    let not_found = adapter
        .get_account("player", &CancelToken::new())
        .await
        .unwrap();
    assert!(matches!(not_found, AccountLookupResult::NotFound { .. }));
    let invalid = adapter
        .get_account("player", &CancelToken::new())
        .await
        .unwrap();
    match invalid {
        AccountLookupResult::InvalidResponse { details, .. } => {
            assert!(!details.is_empty());
        }
        other => panic!("unexpected result: {other:?}"),
    }
}

fn test_download_headers() -> impl Fn(HttpHeaders) -> HttpHeaders + Send + Sync + 'static {
    |_| HttpHeaders::new().with("User-Agent", "kingfisher-chess-test")
}

#[tokio::test]
async fn chesscom_download_adapter_loads_archives_list() {
    let url = "https://api.chess.com/pub/player/test/games/archives";
    let http = MockHttpClient::new(vec![MockReply::ok_json(url, r#"{"archives":["a","b"]}"#)]);
    let adapter = ChessComDownloadAdapter::new(http.clone(), test_download_headers());
    let archives = adapter
        .get_archives("test", &CancelToken::new())
        .await
        .unwrap();
    assert_eq!(archives, vec!["a", "b"]);
    let requests = http.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].url, url);
    assert_eq!(
        requests[0].headers.get("User-Agent"),
        Some("kingfisher-chess-test")
    );
}

#[tokio::test]
async fn chesscom_download_adapter_returns_games_of_an_archive() {
    let url = "https://api.chess.com/pub/player/test/games/archives";
    let http = MockHttpClient::new(vec![MockReply::ok_json(
        url,
        fixture("chesscom_games_archive.json"),
    )]);
    let adapter = ChessComDownloadAdapter::new(http.clone(), test_download_headers());
    let result = adapter
        .get_games("https://archive", &CancelToken::new())
        .await
        .unwrap();
    assert_eq!(
        result,
        ChessComArchiveResult::Ok {
            games: vec![ChessComArchiveGame {
                pgn: Some("[Event \"Live\"]\n1. e4 e5".to_string()),
            }],
            status: 200,
            url: url.to_string(),
        }
    );
    assert_eq!(http.requests()[0].url, "https://archive");
    assert_eq!(
        http.requests()[0].headers.get("User-Agent"),
        Some("kingfisher-chess-test")
    );
}

#[tokio::test]
async fn chesscom_download_adapter_keeps_missing_pgn_as_null() {
    let url = "https://api.chess.com/pub/player/test/games/archives";
    let http = MockHttpClient::new(vec![MockReply::ok_json(
        url,
        fixture("chesscom_games_missing_pgn.json"),
    )]);
    let adapter = ChessComDownloadAdapter::new(http.clone(), test_download_headers());
    let result = adapter
        .get_games("https://archive", &CancelToken::new())
        .await
        .unwrap();
    match result {
        ChessComArchiveResult::Ok { games, .. } => {
            assert_eq!(games, vec![ChessComArchiveGame { pgn: None }]);
        }
        other => panic!("unexpected result: {other:?}"),
    }
}

#[tokio::test]
async fn chesscom_download_adapter_reports_malformed_payload() {
    let url = "https://api.chess.com/pub/player/test/games/archives";
    let http = MockHttpClient::new(vec![MockReply::json(
        500,
        "Error",
        url,
        fixture("chesscom_games_malformed.json"),
    )]);
    let adapter = ChessComDownloadAdapter::new(http.clone(), test_download_headers());
    let result = adapter
        .get_games("https://archive", &CancelToken::new())
        .await
        .unwrap();
    assert_eq!(
        result,
        ChessComArchiveResult::InvalidResponse {
            status: 500,
            url: url.to_string(),
        }
    );
}

#[tokio::test]
async fn local_account_files_resolve_clear_and_append() {
    let files = LocalAccountFiles::new("/databases");
    assert_eq!(
        files.path_for("lichess.pgn").await.unwrap(),
        format!("/databases{}lichess.pgn", std::path::MAIN_SEPARATOR)
    );

    let dir = tempfile::tempdir().unwrap();
    let files = LocalAccountFiles::new(dir.path());
    let path = files.path_for("lichess.pgn").await.unwrap();
    files.clear(&path).await.unwrap();
    assert_eq!(tokio::fs::read_to_string(&path).await.unwrap(), "");
    files.append(&path, "[Event \"x\"]\n").await.unwrap();
    files.append(&path, "1. e4 e5 *\n").await.unwrap();
    assert_eq!(
        tokio::fs::read_to_string(&path).await.unwrap(),
        "[Event \"x\"]\n1. e4 e5 *\n"
    );
}

#[tokio::test]
async fn local_account_files_propagate_write_failures() {
    let dir = tempfile::tempdir().unwrap();
    let files = LocalAccountFiles::new(dir.path().join("missing"));
    let path = files.path_for("lichess.pgn").await.unwrap();
    let error = files.append(&path, "x").await.unwrap_err();
    assert!(matches!(error, AccountsError::Io(_)));
}

#[tokio::test]
async fn account_progress_and_log_adapters_emit_expected_payloads() {
    let (mut rx, sink) = ec_accounts::channel_sink(1);
    sink.emit(ProgressEvent {
        id: "job-1".into(),
        progress: 0.5,
        finished: false,
    });
    let event = rx.recv().await.unwrap();
    assert_eq!(
        serde_json::to_value(&event).unwrap(),
        serde_json::json!({ "id": "job-1", "progress": 0.5, "finished": false })
    );

    let log = RecordingLog::new();
    log.info("downloading");
    log.error("failed");
    assert_eq!(log.infos(), vec!["downloading"]);
    assert_eq!(log.errors(), vec!["failed"]);
}

#[tokio::test]
async fn file_lichess_download_port_resolves_path_and_passes_token() {
    let resolver = LocalAccountFiles::new("/databases");
    assert_eq!(
        resolver.path_for("alice_lichess.pgn").await.unwrap(),
        format!("/databases{}alice_lichess.pgn", std::path::MAIN_SEPARATOR)
    );

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("alice_lichess.pgn");
    let files = MockFiles::new(path.to_string_lossy().as_ref());
    let http = MockHttpClient::new(vec![MockReply::body(
        200,
        "OK",
        "https://lichess.org/api/games/user/alice",
        "[Event \"x\"]\n1. e4 e5 *\n",
    )]);
    let progress = RecordingProgress::new();
    let log = RecordingLog::new();
    let port =
        FileLichessDownloadPort::new(http.clone(), files.clone(), progress.clone(), log.clone());
    assert_eq!(
        port.path_for("alice").await.unwrap(),
        path.to_string_lossy()
    );

    let request = LichessDownloadRequest {
        username: "alice".into(),
        url: "https://lichess.org/api/games/user/alice".into(),
        token: Some(AccessToken::new("secret")),
        total_size: Some(42),
    };
    port.download(request, &CancelToken::new()).await.unwrap();
    let requests = http.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].url, "https://lichess.org/api/games/user/alice");
    assert_eq!(
        requests[0].headers.get("Authorization"),
        Some("Bearer secret")
    );
    assert_eq!(
        tokio::fs::read_to_string(&path).await.unwrap(),
        "[Event \"x\"]\n1. e4 e5 *\n"
    );
    let events = progress.events();
    assert_eq!(events.last().unwrap().id, "lichess_alice");
    assert_eq!(events.last().unwrap().progress, 100.0);
    assert!(events.last().unwrap().finished);
}

#[tokio::test]
async fn file_lichess_download_port_omits_authorization_without_a_token() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bob_lichess.pgn");
    let files = MockFiles::new(path.to_string_lossy().as_ref());
    let http = MockHttpClient::new(vec![MockReply::body(
        200,
        "OK",
        "https://lichess.org/api/games/user/bob",
        "pgn",
    )]);
    let port = FileLichessDownloadPort::new(
        http.clone(),
        files.clone(),
        RecordingProgress::new(),
        RecordingLog::new(),
    );
    let request = LichessDownloadRequest {
        username: "bob".into(),
        url: "https://lichess.org/api/games/user/bob".into(),
        token: None,
        total_size: Some(0),
    };
    port.download(request, &CancelToken::new()).await.unwrap();
    let requests = http.requests();
    assert!(!requests[0].headers.contains("Authorization"));
    assert_eq!(tokio::fs::read_to_string(&path).await.unwrap(), "pgn");
}

#[test]
fn chesscom_get_stats_maps_all_and_missing_ratings() {
    assert_eq!(
        get_stats(&ChessComStats::default()),
        Vec::<ChessComStatEntry>::new()
    );

    let stats = ChessComStats {
        chess_bullet: Some(perf(3100.0)),
        chess_blitz: Some(perf(3000.0)),
        chess_rapid: Some(perf(2900.0)),
        chess_daily: Some(perf(2500.0)),
    };
    assert_eq!(
        get_stats(&stats),
        vec![
            ChessComStatEntry {
                value: 3100.0,
                label: "Bullet".into()
            },
            ChessComStatEntry {
                value: 3000.0,
                label: "Blitz".into()
            },
            ChessComStatEntry {
                value: 2900.0,
                label: "Rapid".into()
            },
            ChessComStatEntry {
                value: 2500.0,
                label: "Daily".into()
            },
        ]
    );

    let partial = ChessComStats {
        chess_blitz: Some(perf(3000.0)),
        chess_daily: Some(perf(2500.0)),
        ..Default::default()
    };
    assert_eq!(
        get_stats(&partial),
        vec![
            ChessComStatEntry {
                value: 3000.0,
                label: "Blitz".into()
            },
            ChessComStatEntry {
                value: 2500.0,
                label: "Daily".into()
            },
        ]
    );
}

fn perf(rating: f64) -> ChessComPerf {
    ChessComPerf {
        last: ChessComPerfLast {
            rating,
            date: 0.0,
            rd: None,
        },
        record: ChessComPerfRecord {
            win: 0.0,
            loss: 0.0,
            draw: 0.0,
        },
    }
}
