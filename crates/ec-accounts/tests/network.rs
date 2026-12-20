mod common;

use std::collections::VecDeque;
use std::sync::Mutex;

use async_trait::async_trait;
use chrono::NaiveDate;
use common::{fixture, MockHttpClient, MockReply, RecordingFeedback, RecordingLog};
use ec_accounts::{
    get_chess_com_game_from_url, get_cloud_evaluation, get_fide_player, get_game_from_url,
    get_lichess_games, get_lichess_games_query_params, get_master_games,
    get_master_games_query_params, get_tablebase_info, AccessToken, AccountsError, CancelToken,
    ChessComGameAdapter, ChessComGamePort, ChessComGameResult, ChessComGameType,
    GetGameFromUrlPorts, HttpError, HttpHeaders, LichessAccount, LichessGameAdapter,
    LichessGamePort, LichessGameSpeed, LichessGamesOptions, LichessRating, LichessVariant,
    MasterGamesOptions, PlayerColor, TablebaseCategory,
};

struct StubChessComGame {
    results: Mutex<VecDeque<Result<ChessComGameResult, AccountsError>>>,
    calls: Mutex<Vec<(String, ChessComGameType)>>,
}

impl StubChessComGame {
    fn new(results: Vec<ChessComGameResult>) -> Self {
        Self {
            results: Mutex::new(results.into_iter().map(Ok).collect()),
            calls: Mutex::new(Vec::new()),
        }
    }

    fn calls(&self) -> Vec<(String, ChessComGameType)> {
        self.calls.lock().unwrap().clone()
    }
}

#[async_trait]
impl ChessComGamePort for StubChessComGame {
    async fn get_game(
        &self,
        game_id: &str,
        game_type: ChessComGameType,
        cancel: &CancelToken,
    ) -> Result<ChessComGameResult, AccountsError> {
        cancel.check()?;
        self.calls
            .lock()
            .unwrap()
            .push((game_id.to_string(), game_type));
        self.results.lock().unwrap().pop_front().unwrap()
    }
}

struct StubLichessGame {
    results: Mutex<VecDeque<Result<String, AccountsError>>>,
    calls: Mutex<Vec<String>>,
}

impl StubLichessGame {
    fn new(results: Vec<Result<String, AccountsError>>) -> Self {
        Self {
            results: Mutex::new(results.into()),
            calls: Mutex::new(Vec::new()),
        }
    }

    fn ok(pgn: &str) -> Self {
        Self::new(vec![Ok(pgn.to_string())])
    }

    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

#[async_trait]
impl LichessGamePort for StubLichessGame {
    async fn get_game(&self, game_id: &str, cancel: &CancelToken) -> Result<String, AccountsError> {
        cancel.check()?;
        self.calls.lock().unwrap().push(game_id.to_string());
        self.results.lock().unwrap().pop_front().unwrap()
    }
}

fn ports<'a>(
    chess_com: &'a StubChessComGame,
    lichess: &'a StubLichessGame,
    feedback: &'a std::sync::Arc<RecordingFeedback>,
    log: &'a std::sync::Arc<RecordingLog>,
) -> GetGameFromUrlPorts<'a> {
    GetGameFromUrlPorts {
        chess_com,
        lichess,
        feedback: feedback.as_ref(),
        log: log.as_ref(),
    }
}

#[tokio::test]
async fn routes_direct_chesscom_urls_and_preserves_branch_precedence() {
    let chess_com = StubChessComGame::new(vec![
        ChessComGameResult::Ok {
            pgn: "chesscom pgn".into(),
        },
        ChessComGameResult::Ok {
            pgn: "chesscom pgn".into(),
        },
    ]);
    let lichess = StubLichessGame::ok("lichess pgn");
    let feedback = RecordingFeedback::new();
    let log = RecordingLog::new();
    let p = ports(&chess_com, &lichess, &feedback, &log);

    assert_eq!(
        get_game_from_url(
            "https://www.chess.com/game/live/123",
            &p,
            &CancelToken::new()
        )
        .await
        .unwrap(),
        "chesscom pgn"
    );
    assert_eq!(
        chess_com.calls(),
        vec![("123".to_string(), ChessComGameType::Live)]
    );
    assert_eq!(
        get_game_from_url(
            "https://lichess.org/chess.com/game/123",
            &p,
            &CancelToken::new()
        )
        .await
        .unwrap(),
        "chesscom pgn"
    );
    assert!(lichess.calls().is_empty());
}

#[tokio::test]
async fn logs_and_notifies_for_unsupported_chesscom_paths_then_generic_caller_error() {
    let chess_com = StubChessComGame::new(vec![]);
    let lichess = StubLichessGame::ok("");
    let feedback = RecordingFeedback::new();
    let log = RecordingLog::new();
    let p = ports(&chess_com, &lichess, &feedback, &log);
    let url = "https://www.chess.com/events/championship";

    let error = get_game_from_url(url, &p, &CancelToken::new())
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "Failed to load Chess.com game");
    assert_eq!(
        log.errors(),
        vec![format!("Event URLs are not supported: {url}")]
    );
    let failures = feedback.failures();
    assert_eq!(
        failures[0].1.title.key,
        "Feedback.ChessComEventUrlNotSupported"
    );
    assert!(chess_com.calls().is_empty());
}

#[tokio::test]
async fn chesscom_standalone_entry_point_returns_null_and_policy() {
    let chess_com = StubChessComGame::new(vec![]);
    let feedback = RecordingFeedback::new();
    let log = RecordingLog::new();
    let url = "https://www.chess.com/member/player";
    let result = get_chess_com_game_from_url(
        url,
        &chess_com,
        feedback.as_ref(),
        log.as_ref(),
        &CancelToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(result, None);
    assert_eq!(
        log.errors(),
        vec![format!("Unsupported Chess.com URL format: {url}")]
    );
    assert_eq!(
        feedback.failures()[0].1.title.key,
        "Feedback.ChessComUnsupportedUrl"
    );
}

#[tokio::test]
async fn applies_typed_chesscom_not_found_and_invalid_response_messages() {
    let missing = StubChessComGame::new(vec![ChessComGameResult::NotFound {
        status: 404,
        url: "https://www.chess.com/callback/live/game/123".into(),
    }]);
    let lichess = StubLichessGame::ok("");
    let feedback = RecordingFeedback::new();
    let log = RecordingLog::new();
    let p = ports(&missing, &lichess, &feedback, &log);
    let game_url = "https://www.chess.com/game/live/123";
    let error = get_game_from_url(game_url, &p, &CancelToken::new())
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "Failed to load Chess.com game");
    assert_eq!(
        log.errors(),
        vec!["Failed to fetch Chess.com game: 404 https://www.chess.com/callback/live/game/123"]
    );
    let failure = &feedback.failures()[0].1;
    assert_eq!(failure.message.key, "Feedback.ChessComGameNotFound");
    assert_eq!(
        failure
            .message
            .params
            .as_ref()
            .unwrap()
            .get("url")
            .map(String::as_str),
        Some(game_url)
    );

    let invalid = StubChessComGame::new(vec![ChessComGameResult::InvalidResponse {
        status: 200,
        url: "https://www.chess.com/callback/live/game/123".into(),
        details: "bad DTO".into(),
    }]);
    let feedback = RecordingFeedback::new();
    let log = RecordingLog::new();
    let result = get_chess_com_game_from_url(
        game_url,
        &invalid,
        feedback.as_ref(),
        log.as_ref(),
        &CancelToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(result, None);
    assert_eq!(
        log.errors(),
        vec![
            "Invalid response for Chess.com game: 200 https://www.chess.com/callback/live/game/123\nbad DTO"
        ]
    );
    let failure = &feedback.failures()[0].1;
    assert_eq!(failure.message.key, "Feedback.ChessComInvalidResponse");
    assert_eq!(
        failure
            .message
            .params
            .as_ref()
            .unwrap()
            .get("url")
            .map(String::as_str),
        Some(game_url)
    );
}

#[tokio::test]
async fn extracts_lichess_ids_and_preserves_provider_throws() {
    let chess_com = StubChessComGame::new(vec![]);
    let lichess = StubLichessGame::new(vec![
        Ok("lichess pgn AbCd1234".into()),
        Err(HttpError::Transport("offline".into()).into()),
    ]);
    let feedback = RecordingFeedback::new();
    let log = RecordingLog::new();
    let p = ports(&chess_com, &lichess, &feedback, &log);

    assert_eq!(
        get_game_from_url(
            "https://lichess.org/game/export/AbCd1234/white",
            &p,
            &CancelToken::new()
        )
        .await
        .unwrap(),
        "lichess pgn AbCd1234"
    );
    assert_eq!(lichess.calls(), vec!["AbCd1234"]);
    assert_eq!(
        get_game_from_url(
            "https://lichess.org/game/export/white/black",
            &p,
            &CancelToken::new()
        )
        .await
        .unwrap_err()
        .to_string(),
        "Failed to load lichess game: invalid URL"
    );
    assert_eq!(
        get_game_from_url("https://lichess.org/game", &p, &CancelToken::new())
            .await
            .unwrap_err()
            .to_string(),
        "Failed to load lichess game: invalid URL"
    );
    let error = get_game_from_url("https://lichess.org/AbCd1234", &p, &CancelToken::new())
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "offline");
}

#[tokio::test]
async fn preserves_unsupported_provider_errors() {
    let chess_com = StubChessComGame::new(vec![]);
    let lichess = StubLichessGame::ok("");
    let feedback = RecordingFeedback::new();
    let log = RecordingLog::new();
    let p = ports(&chess_com, &lichess, &feedback, &log);
    let url = "https://example.test/a-game";
    assert_eq!(
        get_game_from_url(url, &p, &CancelToken::new())
            .await
            .unwrap_err()
            .to_string(),
        format!("Failed to load game from unsupported URL: {url}")
    );
}

#[tokio::test]
async fn lichess_game_adapter_requests_first_eight_chars_and_returns_pgn() {
    let http = MockHttpClient::new(vec![MockReply::body(
        200,
        "OK",
        "https://lichess.org/game/export/AbCd1234",
        fixture("lichess_game.pgn"),
    )]);
    let adapter = LichessGameAdapter::new(http.clone());
    let pgn = adapter
        .get_game("AbCd1234-extra", &CancelToken::new())
        .await
        .unwrap();
    assert_eq!(pgn, "[Event \"Test\"]");
    let requests = http.requests();
    assert_eq!(requests[0].url, "https://lichess.org/game/export/AbCd1234");
}

#[tokio::test]
async fn lichess_game_adapter_preserves_non_ok_error_path() {
    let http = MockHttpClient::new(vec![MockReply::status(
        404,
        "Not Found",
        "https://lichess.org/game/export/game-id-",
    )]);
    let adapter = LichessGameAdapter::new(http.clone());
    let error = adapter
        .get_game("game-id-long", &CancelToken::new())
        .await
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "Failed to load lichess game game-id-long - Not Found"
    );
}

fn game_headers() -> impl Fn(HttpHeaders) -> HttpHeaders + Send + Sync + 'static {
    |_| HttpHeaders::new().with("User-Agent", "test-agent")
}

#[tokio::test]
async fn chesscom_game_adapter_converts_valid_tcn_and_headers_to_pgn() {
    let url = "https://www.chess.com/callback/live/game/123";
    let http = MockHttpClient::new(vec![MockReply::ok_json(
        url,
        fixture("chesscom_game_live.json"),
    )]);
    let adapter = ChessComGameAdapter::new(http.clone(), game_headers());
    let result = adapter
        .get_game("123", ChessComGameType::Live, &CancelToken::new())
        .await
        .unwrap();
    match result {
        ChessComGameResult::Ok { pgn } => {
            assert!(pgn.contains("[Event \"Sample\"]"));
            assert!(pgn.contains("1. e4 e5"));
        }
        other => panic!("unexpected result: {other:?}"),
    }
    let requests = http.requests();
    assert_eq!(requests[0].url, url);
    assert_eq!(requests[0].headers.get("User-Agent"), Some("test-agent"));
}

#[tokio::test]
async fn chesscom_game_adapter_uses_daily_endpoint_and_accepts_empty_move_list() {
    let url = "https://www.chess.com/callback/daily/game/123";
    let http = MockHttpClient::new(vec![MockReply::ok_json(
        url,
        fixture("chesscom_game_daily_empty.json"),
    )]);
    let adapter = ChessComGameAdapter::new(http.clone(), game_headers());
    assert_eq!(
        adapter
            .get_game("123", ChessComGameType::Daily, &CancelToken::new())
            .await
            .unwrap(),
        ChessComGameResult::Ok { pgn: String::new() }
    );
    assert_eq!(http.requests()[0].url, url);
}

#[tokio::test]
async fn chesscom_game_adapter_returns_typed_not_found_and_invalid_response() {
    let url = "https://www.chess.com/callback/live/game/123";
    let http = MockHttpClient::new(vec![MockReply::status(404, "Not Found", url)]);
    let adapter = ChessComGameAdapter::new(http, game_headers());
    assert_eq!(
        adapter
            .get_game("123", ChessComGameType::Live, &CancelToken::new())
            .await
            .unwrap(),
        ChessComGameResult::NotFound {
            status: 404,
            url: url.to_string(),
        }
    );

    let http = MockHttpClient::new(vec![MockReply::ok_json(
        url,
        r#"{"game":{"moveList":12,"pgnHeaders":{}}}"#,
    )]);
    let adapter = ChessComGameAdapter::new(http, game_headers());
    match adapter
        .get_game("123", ChessComGameType::Live, &CancelToken::new())
        .await
        .unwrap()
    {
        ChessComGameResult::InvalidResponse {
            status,
            url: response_url,
            details,
        } => {
            assert_eq!(status, 200);
            assert_eq!(response_url, url);
            assert!(!details.is_empty());
        }
        other => panic!("unexpected result: {other:?}"),
    }
}

#[tokio::test]
async fn chesscom_game_adapter_propagates_transport_failures() {
    let http = MockHttpClient::new(vec![MockReply::error(HttpError::Transport(
        "offline".into(),
    ))]);
    let adapter = ChessComGameAdapter::new(http, game_headers());
    let error = adapter
        .get_game("123", ChessComGameType::Live, &CancelToken::new())
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "offline");
}

#[tokio::test]
async fn chesscom_game_adapter_preserves_json_and_tcn_rejections() {
    let url = "https://www.chess.com/callback/live/game/123";
    let http = MockHttpClient::new(vec![MockReply::ok_json(url, "{")]);
    let adapter = ChessComGameAdapter::new(http, game_headers());
    assert!(adapter
        .get_game("123", ChessComGameType::Live, &CancelToken::new())
        .await
        .is_err());

    let http = MockHttpClient::new(vec![MockReply::ok_json(
        url,
        r#"{"game":{"moveList":"\u0000","pgnHeaders":{}}}"#,
    )]);
    let adapter = ChessComGameAdapter::new(http, game_headers());
    assert!(adapter
        .get_game("123", ChessComGameType::Live, &CancelToken::new())
        .await
        .is_err());
}

fn date(year: i32, month: u32, day: u32) -> NaiveDate {
    NaiveDate::from_ymd_opt(year, month, day).unwrap()
}

#[test]
fn explorer_query_param_builders_match_ts_cases() {
    let options = LichessGamesOptions {
        color: Some(PlayerColor::White),
        player: Some("alice".into()),
        variant: Some(LichessVariant::Standard),
        speeds: Some(vec![LichessGameSpeed::Blitz]),
        ratings: Some(vec![LichessRating::R1600]),
        since: Some(date(2020, 1, 1)),
        until: Some(date(2021, 2, 1)),
        moves: Some(12),
        top_games: Some(3),
        recent_games: Some(2),
    };
    assert_eq!(
        get_lichess_games_query_params("startpos", Some(&options)),
        "fen=startpos&player=alice&color=white&variant=standard&speeds=blitz&ratings=1600&since=2020-01&until=2021-02&moves=12&topGames=3&recentGames=2"
    );
    assert_eq!(
        get_lichess_games_query_params("startpos", None),
        "fen=startpos"
    );

    let empty = LichessGamesOptions {
        color: Some(PlayerColor::White),
        speeds: Some(vec![]),
        ratings: Some(vec![]),
        moves: Some(0),
        top_games: Some(5),
        recent_games: Some(5),
        ..Default::default()
    };
    assert_eq!(
        get_lichess_games_query_params("startpos", Some(&empty)),
        "fen=startpos&moves=0"
    );
    let negative = LichessGamesOptions {
        color: Some(PlayerColor::White),
        moves: Some(-1),
        ..Default::default()
    };
    assert_eq!(
        get_lichess_games_query_params("startpos", Some(&negative)),
        "fen=startpos"
    );
    let bounds = LichessGamesOptions {
        color: Some(PlayerColor::Black),
        top_games: Some(4),
        recent_games: Some(4),
        ..Default::default()
    };
    assert_eq!(
        get_lichess_games_query_params("startpos", Some(&bounds)),
        "fen=startpos&topGames=4&recentGames=4"
    );
    let months = LichessGamesOptions {
        color: Some(PlayerColor::White),
        since: Some(date(2023, 9, 15)),
        until: Some(date(2023, 12, 15)),
        ..Default::default()
    };
    let params = get_lichess_games_query_params("startpos", Some(&months));
    assert!(params.contains("since=2023-09"));
    assert!(params.contains("until=2023-12"));
    let player_only = LichessGamesOptions {
        player: Some("alice".into()),
        ..Default::default()
    };
    assert_eq!(
        get_lichess_games_query_params("startpos", Some(&player_only)),
        "fen=startpos"
    );
    let joined = LichessGamesOptions {
        color: Some(PlayerColor::White),
        speeds: Some(vec![LichessGameSpeed::Blitz, LichessGameSpeed::Rapid]),
        ratings: Some(vec![LichessRating::R1000, LichessRating::R2500]),
        ..Default::default()
    };
    let params = get_lichess_games_query_params("startpos", Some(&joined));
    assert!(params.contains("speeds=blitz%2Crapid"));
    assert!(params.contains("ratings=1000%2C2500"));

    assert_eq!(
        get_master_games_query_params("a+b#c", None),
        "fen=a%2Bb%23c"
    );
    assert_eq!(
        get_master_games_query_params("startpos", None),
        "fen=startpos"
    );
    let master = MasterGamesOptions {
        since: Some(date(2020, 6, 1)),
        until: Some(date(2021, 8, 1)),
        moves: Some(10),
        top_games: Some(4),
    };
    assert_eq!(
        get_master_games_query_params("startpos", Some(&master)),
        "fen=startpos&since=2020&until=2021&moves=10&topGames=4"
    );
    let out_of_range = MasterGamesOptions {
        moves: Some(-1),
        top_games: Some(16),
        ..Default::default()
    };
    assert_eq!(
        get_master_games_query_params("startpos", Some(&out_of_range)),
        "fen=startpos"
    );
    let upper = MasterGamesOptions {
        top_games: Some(15),
        ..Default::default()
    };
    assert_eq!(
        get_master_games_query_params("startpos", Some(&upper)),
        "fen=startpos&topGames=15"
    );
    let beyond = MasterGamesOptions {
        top_games: Some(16),
        ..Default::default()
    };
    assert_eq!(
        get_master_games_query_params("startpos", Some(&beyond)),
        "fen=startpos"
    );
}

#[test]
fn explorer_schema_validation_matches_ts() {
    for variant in LichessVariant::ALL {
        let options = LichessGamesOptions {
            color: Some(PlayerColor::White),
            variant: Some(variant),
            ..Default::default()
        };
        assert!(options.validate().is_ok());
    }
    for speed in LichessGameSpeed::ALL {
        let options = LichessGamesOptions {
            color: Some(PlayerColor::White),
            speeds: Some(vec![speed]),
            ..Default::default()
        };
        assert!(options.validate().is_ok());
    }
    for rating in LichessRating::ALL {
        let options = LichessGamesOptions {
            color: Some(PlayerColor::White),
            ratings: Some(vec![rating]),
            ..Default::default()
        };
        assert!(options.validate().is_ok());
    }
    assert!(LichessGamesOptions::default().validate().is_err());
    assert!(serde_json::from_str::<PlayerColor>("\"gray\"").is_err());
    assert!(LichessGamesOptions {
        color: Some(PlayerColor::White),
        moves: Some(-1),
        ..Default::default()
    }
    .validate()
    .is_err());
    assert!(LichessGamesOptions {
        color: Some(PlayerColor::White),
        top_games: Some(-1),
        ..Default::default()
    }
    .validate()
    .is_err());
    assert!(LichessGamesOptions {
        color: Some(PlayerColor::White),
        recent_games: Some(-1),
        ..Default::default()
    }
    .validate()
    .is_err());
    let master = MasterGamesOptions {
        moves: Some(10),
        top_games: Some(4),
        ..Default::default()
    };
    assert!(master.validate().is_ok());
    assert!(MasterGamesOptions {
        moves: Some(-1),
        ..Default::default()
    }
    .validate()
    .is_err());
    assert!(MasterGamesOptions {
        top_games: Some(-1),
        ..Default::default()
    }
    .validate()
    .is_err());
}

const AGENT: &str = "app";

#[tokio::test]
async fn queries_the_lichess_explorer_without_player_and_with_token() {
    let http = MockHttpClient::new(vec![
        MockReply::ok_json(
            "https://explorer.lichess.org/lichess",
            fixture("explorer_lichess.json"),
        ),
        MockReply::ok_json(
            "https://explorer.lichess.org/player",
            fixture("explorer_lichess.json"),
        ),
    ]);
    let options = LichessGamesOptions {
        color: Some(PlayerColor::White),
        ..Default::default()
    };
    let data = get_lichess_games(
        http.as_ref(),
        AGENT,
        "fen",
        &options,
        None,
        &CancelToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(data.white, 1.0);
    assert_eq!(data.black, 2.0);
    assert_eq!(data.draws, 3.0);
    let requests = http.requests();
    assert!(requests[0]
        .url
        .starts_with("https://explorer.lichess.org/lichess?fen=fen"));
    assert!(requests[0].headers.contains("User-Agent"));

    let player_options = LichessGamesOptions {
        player: Some("alice".into()),
        color: Some(PlayerColor::Black),
        ..Default::default()
    };
    let token = AccessToken::new("secret");
    get_lichess_games(
        http.as_ref(),
        AGENT,
        "fen",
        &player_options,
        Some(&token),
        &CancelToken::new(),
    )
    .await
    .unwrap();
    let requests = http.requests();
    assert!(requests[1]
        .url
        .starts_with("https://explorer.lichess.org/player?fen=fen"));
    assert_eq!(
        requests[1].headers.get("Authorization"),
        Some("Bearer secret")
    );
}

#[tokio::test]
async fn lichess_explorer_reports_http_failures() {
    let http = MockHttpClient::new(vec![MockReply::status(
        429,
        "Too Many Requests",
        "https://explorer.lichess.org/lichess",
    )]);
    let options = LichessGamesOptions {
        color: Some(PlayerColor::White),
        ..Default::default()
    };
    let error = get_lichess_games(
        http.as_ref(),
        AGENT,
        "fen",
        &options,
        None,
        &CancelToken::new(),
    )
    .await
    .unwrap_err();
    assert_eq!(
        error.to_string(),
        "Failed to fetch Lichess games: 429 Too Many Requests"
    );
}

#[tokio::test]
async fn queries_the_masters_explorer_with_token_and_reports_failures() {
    let http = MockHttpClient::new(vec![
        MockReply::ok_json(
            "https://explorer.lichess.org/masters",
            fixture("explorer_master.json"),
        ),
        MockReply::status(
            500,
            "Internal Server Error",
            "https://explorer.lichess.org/masters",
        ),
    ]);
    let token = AccessToken::new("secret");
    get_master_games(
        http.as_ref(),
        AGENT,
        "fen",
        &MasterGamesOptions::default(),
        Some(&token),
        &CancelToken::new(),
    )
    .await
    .unwrap();
    let requests = http.requests();
    assert!(requests[0]
        .url
        .starts_with("https://explorer.lichess.org/masters?fen=fen"));
    assert_eq!(
        requests[0].headers.get("Authorization"),
        Some("Bearer secret")
    );
    let error = get_master_games(
        http.as_ref(),
        AGENT,
        "fen",
        &MasterGamesOptions::default(),
        None,
        &CancelToken::new(),
    )
    .await
    .unwrap_err();
    assert_eq!(
        error.to_string(),
        "Failed to fetch master games: 500 Internal Server Error"
    );
}

#[tokio::test]
async fn tablebase_loads_entry_and_reports_missing_entry() {
    let http = MockHttpClient::new(vec![
        MockReply::ok_json(
            "https://tablebase.lichess.org/standard",
            fixture("tablebase_win.json"),
        ),
        MockReply::status(404, "Not Found", "https://tablebase.lichess.org/standard"),
    ]);
    let data = get_tablebase_info(http.as_ref(), AGENT, "fen", &CancelToken::new())
        .await
        .unwrap();
    assert_eq!(data.category, Some(TablebaseCategory::Win));
    assert!(data.moves.is_empty());
    let requests = http.requests();
    assert_eq!(
        requests[0].url,
        "https://tablebase.lichess.org/standard?fen=fen"
    );
    assert!(requests[0].headers.contains("User-Agent"));
    let error = get_tablebase_info(http.as_ref(), AGENT, "fen", &CancelToken::new())
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "Failed to load tablebase info for fen.");
}

#[tokio::test]
async fn fide_lookup_by_id_name_and_failure() {
    let http = MockHttpClient::new(vec![
        MockReply::ok_json(
            "https://lichess.org/api/fide/player/1503014",
            fixture("fide_player.json"),
        ),
        MockReply::ok_json(
            "https://lichess.org/api/fide/player",
            fixture("fide_search.json"),
        ),
        MockReply::status(
            404,
            "Not Found",
            "https://lichess.org/api/fide/player/1503014",
        ),
        MockReply::status(404, "Not Found", "https://lichess.org/api/fide/player"),
    ]);
    let player = get_fide_player(http.as_ref(), AGENT, "1503014", &CancelToken::new())
        .await
        .unwrap();
    assert_eq!(player.name, "Carlsen, Magnus");
    let requests = http.requests();
    assert_eq!(
        requests[0].url,
        "https://lichess.org/api/fide/player/1503014"
    );
    assert_eq!(requests[0].headers.get("Accept"), Some("application/json"));

    let player = get_fide_player(http.as_ref(), AGENT, "Carlsen", &CancelToken::new())
        .await
        .unwrap();
    assert_eq!(player.name, "Carlsen, Magnus");
    assert_eq!(
        http.requests()[1].url,
        "https://lichess.org/api/fide/player?q=Carlsen"
    );

    assert_eq!(
        get_fide_player(http.as_ref(), AGENT, "1503014", &CancelToken::new())
            .await
            .unwrap_err()
            .to_string(),
        "Player not found"
    );
    assert_eq!(
        get_fide_player(http.as_ref(), AGENT, "Carlsen", &CancelToken::new())
            .await
            .unwrap_err()
            .to_string(),
        "Player not found"
    );
}

#[tokio::test]
async fn cloud_evaluation_requests_fen_and_multipv() {
    let http = MockHttpClient::new(vec![MockReply::ok_json(
        "https://lichess.org/api/cloud-eval",
        r#"{"fen":"fen","knodes":42,"depth":30,"pvs":[{"cp":35,"moves":"e2e4 e7e5"},{"mate":3,"moves":"e2e4"}]}"#,
    )]);
    let data = get_cloud_evaluation(http.as_ref(), AGENT, "fen", 3, &CancelToken::new())
        .await
        .unwrap();
    assert_eq!(data.knodes, 42.0);
    assert_eq!(data.depth, 30.0);
    assert_eq!(data.pvs.len(), 2);
    let requests = http.requests();
    assert!(requests[0].url.contains("fen=fen"));
    assert!(requests[0].url.contains("multiPv=3"));
    assert!(requests[0].headers.contains("User-Agent"));
}

// Keep LichessAccount imported for parity with the original account port tests.
#[allow(dead_code)]
fn _account_type(_: LichessAccount) {}

#[tokio::test]
async fn chessdb_queries_position_and_best_pv_with_brand_user_agent() {
    use ec_accounts::{api_user_agent, chessdb_score, get_chessdb_best_moves, ChessDbScore};

    let agent = api_user_agent(Some("0.1.0"));
    let http = MockHttpClient::new(vec![
        MockReply::ok_json(
            "https://www.chessdb.cn/cdb.php",
            r#"{"status":"ok","moves":[{"uci":"e2e4","san":"e4","score":120,"rank":1,"note":""},{"uci":"d2d4","san":"d4","score":40,"rank":2,"note":""}]}"#,
        ),
        MockReply::ok_json(
            "https://www.chessdb.cn/cdb.php",
            r#"{"status":"ok","depth":42,"score":120,"pv":["e2e4","e7e5"],"pvSAN":["e4","e5"]}"#,
        ),
    ]);
    let fen = "rnbqkbnr/pppppppp/8/8/4P3/8/PPPP1PPP/RNBQKBNR b KQkq - 0 1";
    let moves = get_chessdb_best_moves(http.as_ref(), &agent, fen, 2, &CancelToken::new())
        .await
        .unwrap();
    assert_eq!(moves.len(), 2);
    assert_eq!(moves[0].uci, vec!["e2e4", "e7e5"]);
    assert_eq!(moves[0].san, vec!["e4", "e5"]);
    assert_eq!(moves[0].score, ChessDbScore::Cp(-120));
    assert_eq!(moves[0].depth, 42);
    assert_eq!(moves[1].uci, vec!["d2d4"]);
    assert_eq!(moves[1].score, ChessDbScore::Cp(-40));
    assert_eq!(moves[1].depth, 0);

    let requests = http.requests();
    assert_eq!(requests.len(), 2);
    assert!(requests[0].url.contains("action=queryall"));
    assert!(requests[0].url.contains("json=1"));
    assert!(requests[0].url.contains("board="));
    assert!(requests[1].url.contains("action=querypv"));
    assert!(requests[1].url.contains("json=1"));
    assert!(requests[1].url.contains("stable=1"));
    for request in &requests {
        assert_eq!(request.headers.get("User-Agent"), Some(agent.as_str()));
        assert!(agent.contains("EnCroissant"));
        assert!(agent.contains("github.com/franciscoBSalgueiro/en-croissant"));
    }

    // React's tablebase thresholds: strict comparisons and the +1 mate rounding.
    assert_eq!(chessdb_score(120), ChessDbScore::Cp(120));
    assert_eq!(chessdb_score(29_500), ChessDbScore::Mate(250));
    assert_eq!(chessdb_score(-29_500), ChessDbScore::Mate(-250));
    assert_eq!(chessdb_score(29_499), ChessDbScore::Mate(251));
    assert_eq!(chessdb_score(23_000), ChessDbScore::Dtz(2_000));
    assert_eq!(chessdb_score(-23_000), ChessDbScore::Dtz(-2_000));
    assert_eq!(chessdb_score(17_000), ChessDbScore::Dtz(3_000));
    assert_eq!(chessdb_score(25_000), ChessDbScore::Dtz(0));
    assert_eq!(chessdb_score(20_000), ChessDbScore::Dtz(0));
    assert_eq!(chessdb_score(15_000), ChessDbScore::Cp(15_000));
}

#[tokio::test]
async fn chessdb_handles_missing_position_and_http_errors() {
    use ec_accounts::get_chessdb_best_moves;

    let http = MockHttpClient::new(vec![MockReply::ok_json(
        "https://www.chessdb.cn/cdb.php",
        r#"{"status":"unknown"}"#,
    )]);
    let moves = get_chessdb_best_moves(http.as_ref(), AGENT, "fen", 1, &CancelToken::new())
        .await
        .unwrap();
    assert!(moves.is_empty());
    // Status "unknown" returns no moves without issuing a second query.
    assert_eq!(http.request_count(), 1);

    let http = MockHttpClient::new(vec![MockReply::status(
        503,
        "Unavailable",
        "https://www.chessdb.cn/cdb.php",
    )]);
    let error = get_chessdb_best_moves(http.as_ref(), AGENT, "fen", 1, &CancelToken::new())
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        AccountsError::Http(HttpError::Status { status: 503, .. })
    ));

    // A nopv reply leaves the first move as returned by queryall.
    let http = MockHttpClient::new(vec![
        MockReply::ok_json(
            "https://www.chessdb.cn/cdb.php",
            r#"{"status":"ok","moves":[{"uci":"e2e4","san":"e4","score":35,"rank":1,"note":""}]}"#,
        ),
        MockReply::ok_json("https://www.chessdb.cn/cdb.php", r#"{"status":"nopv"}"#),
    ]);
    let moves = get_chessdb_best_moves(
        http.as_ref(),
        AGENT,
        "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1",
        1,
        &CancelToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(moves[0].uci, vec!["e2e4"]);
    assert_eq!(moves[0].san, vec!["e4"]);
    assert_eq!(moves[0].depth, 0);
}
