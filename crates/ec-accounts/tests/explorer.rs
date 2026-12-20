mod common;

use std::time::Duration;

use chrono::NaiveDate;
use common::{fixture, MockHttpClient, MockReply};
use ec_accounts::{
    get_lichess_games_query_params, get_master_games_query_params, lichess_explorer_url,
    masters_explorer_url, parse_explorer_response, AccessToken, CancelToken, ExplorerCachePolicy,
    ExplorerClient, ExplorerEndpoint, ExplorerError, HttpError, HttpHeaders,
    LichessExplorerOptions, LichessGameSpeed, LichessRating, MastersExplorerOptions, NetworkPolicy,
    PlayerColor,
};

fn date(year: i32, month: u32, day: u32) -> NaiveDate {
    NaiveDate::from_ymd_opt(year, month, day).unwrap()
}

fn lichess_options() -> LichessExplorerOptions {
    LichessExplorerOptions {
        color: Some(PlayerColor::White),
        player: Some("alice".into()),
        variant: Some(ec_accounts::LichessVariant::Standard),
        speeds: Some(vec![LichessGameSpeed::Blitz]),
        ratings: Some(vec![LichessRating::R1600]),
        since: Some(date(2020, 1, 1)),
        until: Some(date(2021, 2, 1)),
        moves: Some(12),
        top_games: Some(3),
        recent_games: Some(2),
    }
}

#[test]
fn react_query_builder_urls_match_ts_expectations() {
    let full = lichess_options();
    assert_eq!(
        lichess_explorer_url("startpos", &full),
        "https://explorer.lichess.org/player?fen=startpos&player=alice&color=white&variant=standard&speeds=blitz&ratings=1600&since=2020-01&until=2021-02&moves=12&topGames=3&recentGames=2"
    );
    assert_eq!(
        get_lichess_games_query_params("startpos", Some(&full)),
        "fen=startpos&player=alice&color=white&variant=standard&speeds=blitz&ratings=1600&since=2020-01&until=2021-02&moves=12&topGames=3&recentGames=2"
    );

    let no_player = LichessExplorerOptions {
        color: Some(PlayerColor::White),
        ..Default::default()
    };
    assert_eq!(
        lichess_explorer_url("fen", &no_player),
        "https://explorer.lichess.org/lichess?fen=fen"
    );
    assert_eq!(
        get_lichess_games_query_params("startpos", None),
        "fen=startpos"
    );
    assert_eq!(
        lichess_explorer_url("startpos", &LichessExplorerOptions::default()),
        "https://explorer.lichess.org/lichess?fen=startpos"
    );

    let empty_filters = LichessExplorerOptions {
        color: Some(PlayerColor::White),
        speeds: Some(vec![]),
        ratings: Some(vec![]),
        moves: Some(0),
        top_games: Some(5),
        recent_games: Some(5),
        ..Default::default()
    };
    assert_eq!(
        get_lichess_games_query_params("startpos", Some(&empty_filters)),
        "fen=startpos&moves=0"
    );

    let negative_moves = LichessExplorerOptions {
        color: Some(PlayerColor::White),
        moves: Some(-1),
        ..Default::default()
    };
    assert_eq!(
        get_lichess_games_query_params("startpos", Some(&negative_moves)),
        "fen=startpos"
    );

    let upper_bounds = LichessExplorerOptions {
        color: Some(PlayerColor::Black),
        top_games: Some(4),
        recent_games: Some(4),
        ..Default::default()
    };
    assert_eq!(
        get_lichess_games_query_params("startpos", Some(&upper_bounds)),
        "fen=startpos&topGames=4&recentGames=4"
    );

    let months = LichessExplorerOptions {
        color: Some(PlayerColor::White),
        since: Some(date(2023, 9, 15)),
        until: Some(date(2023, 12, 15)),
        ..Default::default()
    };
    let params = get_lichess_games_query_params("startpos", Some(&months));
    assert!(params.contains("since=2023-09"));
    assert!(params.contains("until=2023-12"));

    let player_without_color = LichessExplorerOptions {
        player: Some("alice".into()),
        ..Default::default()
    };
    assert_eq!(
        get_lichess_games_query_params("startpos", Some(&player_without_color)),
        "fen=startpos"
    );
    // React picks `/player` from `options.player` alone; the query builder
    // only emits `player`/`color` when both are present.
    assert_eq!(
        lichess_explorer_url("startpos", &player_without_color),
        "https://explorer.lichess.org/player?fen=startpos"
    );

    let joined = LichessExplorerOptions {
        color: Some(PlayerColor::White),
        speeds: Some(vec![LichessGameSpeed::Blitz, LichessGameSpeed::Rapid]),
        ratings: Some(vec![LichessRating::R1000, LichessRating::R2500]),
        ..Default::default()
    };
    let params = get_lichess_games_query_params("startpos", Some(&joined));
    assert!(params.contains("speeds=blitz%2Crapid"));
    assert!(params.contains("ratings=1000%2C2500"));

    assert_eq!(
        masters_explorer_url("a+b#c", &MastersExplorerOptions::default()),
        "https://explorer.lichess.org/masters?fen=a%2Bb%23c"
    );
    assert_eq!(
        get_master_games_query_params("a+b#c", None),
        "fen=a%2Bb%23c"
    );
    assert_eq!(
        masters_explorer_url("startpos", &MastersExplorerOptions::default()),
        "https://explorer.lichess.org/masters?fen=startpos"
    );
    assert_eq!(
        get_master_games_query_params("startpos", None),
        "fen=startpos"
    );

    let masters = MastersExplorerOptions {
        since: Some(date(2020, 6, 1)),
        until: Some(date(2021, 8, 1)),
        moves: Some(10),
        top_games: Some(4),
    };
    assert_eq!(
        masters_explorer_url("startpos", &masters),
        "https://explorer.lichess.org/masters?fen=startpos&since=2020&until=2021&moves=10&topGames=4"
    );
    assert_eq!(
        get_master_games_query_params("startpos", Some(&masters)),
        "fen=startpos&since=2020&until=2021&moves=10&topGames=4"
    );

    let out_of_range = MastersExplorerOptions {
        moves: Some(-1),
        top_games: Some(16),
        ..Default::default()
    };
    assert_eq!(
        get_master_games_query_params("startpos", Some(&out_of_range)),
        "fen=startpos"
    );
    let at_bound = MastersExplorerOptions {
        top_games: Some(15),
        ..Default::default()
    };
    assert_eq!(
        get_master_games_query_params("startpos", Some(&at_bound)),
        "fen=startpos&topGames=15"
    );
    let beyond_bound = MastersExplorerOptions {
        top_games: Some(16),
        ..Default::default()
    };
    assert_eq!(
        get_master_games_query_params("startpos", Some(&beyond_bound)),
        "fen=startpos"
    );

    let start_fen = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1";
    assert_eq!(
        get_master_games_query_params(start_fen, None),
        "fen=rnbqkbnr%2Fpppppppp%2F8%2F8%2F8%2F8%2FPPPPPPPP%2FRNBQKBNR+w+KQkq+-+0+1"
    );
}

#[test]
fn parses_real_masters_startpos_fixture() {
    let response = parse_explorer_response(
        ExplorerEndpoint::Masters,
        fixture("explorer_masters_startpos.json").as_bytes(),
    )
    .unwrap();
    assert_eq!(response.white, 958331.0);
    assert_eq!(response.draws, 1346565.0);
    assert_eq!(response.black, 692516.0);
    assert_eq!(response.moves.len(), 3);
    let e4 = &response.moves[0];
    assert_eq!(e4.uci, "e2e4");
    assert_eq!(e4.san, "e4");
    assert_eq!(e4.average_rating, 2390.0);
    assert_eq!(e4.white, 431551.0);
    assert_eq!(e4.draws, 610338.0);
    assert_eq!(e4.black, 326236.0);
    let opening = e4.opening.as_ref().unwrap();
    assert_eq!(opening.eco, "B00");
    assert_eq!(opening.name, "King's Pawn Game");

    let top_games = response.top_games.as_ref().unwrap();
    assert_eq!(top_games.len(), 2);
    assert_eq!(top_games[0].id, "dfYKaW8J");
    assert_eq!(top_games[0].winner, None);
    assert_eq!(top_games[0].black.name, "Nakamura, Hi");
    assert_eq!(top_games[0].black.rating, 2816.0);
    assert_eq!(top_games[0].white.name, "Carlsen, M.");
    assert_eq!(top_games[0].white.rating, 2839.0);
    assert_eq!(top_games[0].year, 2025.0);
    assert_eq!(top_games[0].month, "2025-10");
    assert_eq!(response.opening, None);
    assert_eq!(response.recent_games, None);
}

#[test]
fn parses_lichess_fixture_with_openings_top_and_recent_games() {
    let response = parse_explorer_response(
        ExplorerEndpoint::Lichess,
        fixture("explorer_lichess_startpos.json").as_bytes(),
    )
    .unwrap();
    assert_eq!(response.white, 24611.0);
    assert_eq!(response.draws, 18234.0);
    assert_eq!(response.black, 20987.0);
    assert_eq!(response.moves.len(), 3);
    assert_eq!(response.moves[0].san, "e4");
    assert_eq!(
        response.moves[0].opening.as_ref().unwrap().name,
        "King's Pawn Game"
    );
    assert_eq!(response.moves[0].opening.as_ref().unwrap().eco, "B00");

    let top = response.top_games.as_ref().unwrap();
    assert_eq!(top[0].id, "AbCd1234");
    assert_eq!(top[0].winner.as_deref(), Some("white"));
    assert_eq!(top[0].speed, "blitz");
    assert_eq!(top[0].mode, "rated");
    assert_eq!(top[1].winner, None);
    let recent = response.recent_games.as_ref().unwrap();
    assert_eq!(recent[0].id, "IjKl9012");
    assert_eq!(recent[0].winner.as_deref(), Some("black"));
    assert_eq!(recent[0].speed, "bullet");
    assert_eq!(recent[0].white.rating, 1880.0);
    assert_eq!(recent[0].year, 2025.0);
    assert_eq!(recent[0].month, "2025-10");

    let opening = response.opening.as_ref().unwrap();
    assert_eq!(opening.eco, "A00");
    assert_eq!(opening.name, "Start Position");
}

#[tokio::test]
async fn client_queries_lichess_and_players_endpoints_with_token() {
    let http = MockHttpClient::new(vec![
        MockReply::ok_json(
            "https://explorer.lichess.org/lichess",
            fixture("explorer_lichess_startpos.json"),
        ),
        MockReply::ok_json(
            "https://explorer.lichess.org/player",
            fixture("explorer_lichess_startpos.json"),
        ),
    ]);
    let client = ExplorerClient::new(http.clone(), NetworkPolicy::none());

    let options = LichessExplorerOptions {
        color: Some(PlayerColor::White),
        ..Default::default()
    };
    let data = client
        .get_lichess_games("fen", &options, None, &CancelToken::new())
        .await
        .unwrap();
    assert_eq!(data.white, 24611.0);
    let requests = http.requests();
    assert_eq!(
        requests[0].url,
        "https://explorer.lichess.org/lichess?fen=fen"
    );
    assert_eq!(requests[0].headers.get("Authorization"), None);
    assert!(requests[0].headers.contains("User-Agent"));

    let player_options = LichessExplorerOptions {
        player: Some("alice".into()),
        color: Some(PlayerColor::Black),
        ..Default::default()
    };
    let token = AccessToken::new("secret");
    client
        .get_lichess_games("fen", &player_options, Some(&token), &CancelToken::new())
        .await
        .unwrap();
    let requests = http.requests();
    assert_eq!(
        requests[1].url,
        "https://explorer.lichess.org/player?fen=fen&player=alice&color=black"
    );
    assert_eq!(
        requests[1].headers.get("Authorization"),
        Some("Bearer secret")
    );
}

#[tokio::test]
async fn client_queries_masters_with_token_and_parses_real_fixture() {
    let http = MockHttpClient::new(vec![MockReply::ok_json(
        "https://explorer.lichess.org/masters",
        fixture("explorer_masters_startpos.json"),
    )]);
    let client = ExplorerClient::new(http.clone(), NetworkPolicy::none())
        .with_user_agent_version(Some("0.16.1"));
    let token = AccessToken::new("secret");
    let data = client
        .get_master_games(
            "fen",
            &MastersExplorerOptions::default(),
            Some(&token),
            &CancelToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(data.moves[0].san, "e4");
    let requests = http.requests();
    assert_eq!(
        requests[0].url,
        "https://explorer.lichess.org/masters?fen=fen"
    );
    assert_eq!(
        requests[0].headers.get("Authorization"),
        Some("Bearer secret")
    );
    assert_eq!(
        requests[0].headers.get("User-Agent"),
        Some("EnCroissant/0.16.1 (https://github.com/franciscoBSalgueiro/en-croissant)")
    );
}

#[test]
fn player_body_is_parsed_as_one_json_document_like_response_json() {
    let single_line = format!("{}\n", fixture("explorer_lichess_startpos.json").trim_end());
    let parsed = parse_explorer_response(ExplorerEndpoint::Player, single_line.as_bytes()).unwrap();
    assert_eq!(parsed.moves.len(), 3);

    // React awaits `res.json()` on `/player`; it never iterates NDJSON lines or
    // keeps the last line, so a multi-line NDJSON body is a JSON parse error.
    let ndjson = "{\"white\":1,\"draws\":0,\"black\":0,\"moves\":[]}\n{\"white\":2,\"draws\":0,\"black\":0,\"moves\":[]}\n";
    let error = parse_explorer_response(ExplorerEndpoint::Player, ndjson.as_bytes()).unwrap_err();
    assert!(matches!(
        error,
        ExplorerError::InvalidResponse {
            endpoint: ExplorerEndpoint::Player,
            ..
        }
    ));
    assert!(error
        .to_string()
        .starts_with("Invalid response from player:"));
}

#[tokio::test]
async fn maps_rate_limit_429_with_retry_after_hint() {
    let http = MockHttpClient::new(vec![MockReply::status(
        429,
        "Too Many Requests",
        "https://explorer.lichess.org/lichess",
    )
    .headers(HttpHeaders::new().with("Retry-After", "30"))]);
    let client = ExplorerClient::new(http.clone(), NetworkPolicy::none());
    let options = LichessExplorerOptions {
        color: Some(PlayerColor::White),
        ..Default::default()
    };
    let error = client
        .get_lichess_games("fen", &options, None, &CancelToken::new())
        .await
        .unwrap_err();
    assert_eq!(
        error,
        ExplorerError::RateLimited {
            endpoint: ExplorerEndpoint::Lichess,
            status: 429,
            status_text: "Too Many Requests".into(),
            retry_after: Some(Duration::from_secs(30)),
        }
    );
    assert!(error.is_rate_limited());
    assert_eq!(error.status(), Some(429));
    assert_eq!(error.retry_after(), Some(Duration::from_secs(30)));
    assert_eq!(error.retry_hint().as_deref(), Some("Retry after 30s"));
    assert_eq!(
        error.to_string(),
        "Failed to fetch Lichess games: 429 Too Many Requests (rate limited; retry after 30s)"
    );

    let http = MockHttpClient::new(vec![MockReply::status(
        429,
        "Too Many Requests",
        "https://explorer.lichess.org/masters",
    )]);
    let client = ExplorerClient::new(http, NetworkPolicy::none());
    let error = client
        .get_master_games(
            "fen",
            &MastersExplorerOptions::default(),
            None,
            &CancelToken::new(),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        ExplorerError::RateLimited {
            endpoint: ExplorerEndpoint::Masters,
            retry_after: None,
            ..
        }
    ));
    assert_eq!(
        error.retry_hint().as_deref(),
        Some("Rate limited; retry later")
    );
}

#[tokio::test]
async fn maps_401_other_statuses_and_redacts_tokens_in_errors() {
    let http = MockHttpClient::new(vec![
        MockReply::body(
            401,
            "Unauthorized",
            "https://explorer.lichess.org/lichess",
            fixture("explorer_lichess_401.html"),
        ),
        MockReply::status(
            500,
            "Internal Server Error",
            "https://explorer.lichess.org/masters",
        ),
    ]);
    let client = ExplorerClient::new(http.clone(), NetworkPolicy::none());
    let token = AccessToken::new("super-secret");
    let options = LichessExplorerOptions {
        color: Some(PlayerColor::White),
        ..Default::default()
    };
    let error = client
        .get_lichess_games("fen", &options, Some(&token), &CancelToken::new())
        .await
        .unwrap_err();
    assert_eq!(
        error,
        ExplorerError::Unauthorized {
            endpoint: ExplorerEndpoint::Lichess,
            status: 401,
            status_text: "Unauthorized".into(),
        }
    );
    assert!(error.is_unauthorized());
    assert_eq!(error.status(), Some(401));
    assert_eq!(
        error.to_string(),
        "Failed to fetch Lichess games: 401 Unauthorized (Lichess authentication required)"
    );
    assert!(!format!("{error:?} {error}").contains("super-secret"));

    let error = client
        .get_master_games(
            "fen",
            &MastersExplorerOptions::default(),
            None,
            &CancelToken::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(
        error,
        ExplorerError::Http {
            endpoint: ExplorerEndpoint::Masters,
            status: 500,
            status_text: "Internal Server Error".into(),
        }
    );
    assert_eq!(
        error.to_string(),
        "Failed to fetch master games: 500 Internal Server Error"
    );
}

#[tokio::test]
async fn maps_network_disabled_transport_timeout_cancel_and_invalid_json() {
    let http = MockHttpClient::new(vec![]);
    let client =
        ExplorerClient::new(http.clone(), NetworkPolicy::none()).with_network_enabled(false);
    let options = LichessExplorerOptions {
        color: Some(PlayerColor::White),
        ..Default::default()
    };
    let error = client
        .get_lichess_games("fen", &options, None, &CancelToken::new())
        .await
        .unwrap_err();
    assert_eq!(
        error,
        ExplorerError::NetworkDisabled {
            endpoint: ExplorerEndpoint::Lichess
        }
    );
    assert!(error.is_network_disabled());
    assert!(error.to_string().contains("network disabled by policy"));
    assert_eq!(http.request_count(), 0);

    let http = MockHttpClient::new(vec![
        MockReply::error(HttpError::Transport("offline".into())),
        MockReply::error(HttpError::Timeout),
        MockReply::ok_json("https://explorer.lichess.org/lichess", "{"),
    ]);
    let client = ExplorerClient::new(http.clone(), NetworkPolicy::none());
    let error = client
        .get_lichess_games("fen", &options, None, &CancelToken::new())
        .await
        .unwrap_err();
    assert_eq!(
        error,
        ExplorerError::Network {
            endpoint: ExplorerEndpoint::Lichess,
            message: "offline".into(),
        }
    );
    let error = client
        .get_lichess_games("fen", &options, None, &CancelToken::new())
        .await
        .unwrap_err();
    assert_eq!(
        error,
        ExplorerError::Network {
            endpoint: ExplorerEndpoint::Lichess,
            message: "HTTP request timed out".into(),
        }
    );
    let error = client
        .get_lichess_games("fen", &options, None, &CancelToken::new())
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        ExplorerError::InvalidResponse {
            endpoint: ExplorerEndpoint::Lichess,
            ..
        }
    ));

    let http = MockHttpClient::new(vec![]);
    let client = ExplorerClient::new(http.clone(), NetworkPolicy::none());
    let cancel = CancelToken::new();
    cancel.cancel();
    let error = client
        .get_lichess_games("fen", &options, None, &cancel)
        .await
        .unwrap_err();
    assert_eq!(error, ExplorerError::Cancelled);
    assert_eq!(http.request_count(), 0);
}

#[tokio::test]
async fn caches_by_url_and_does_not_cache_errors() {
    let http = MockHttpClient::new(vec![
        MockReply::ok_json(
            "https://explorer.lichess.org/lichess",
            fixture("explorer_lichess_startpos.json"),
        ),
        MockReply::ok_json(
            "https://explorer.lichess.org/lichess",
            fixture("explorer_lichess_startpos.json"),
        ),
        MockReply::status(
            429,
            "Too Many Requests",
            "https://explorer.lichess.org/lichess",
        ),
        MockReply::ok_json(
            "https://explorer.lichess.org/lichess",
            fixture("explorer_lichess_startpos.json"),
        ),
    ]);
    let client = ExplorerClient::new(http.clone(), NetworkPolicy::none());
    let options = LichessExplorerOptions {
        color: Some(PlayerColor::White),
        ..Default::default()
    };

    let first = client
        .get_lichess_games("fen", &options, None, &CancelToken::new())
        .await
        .unwrap();
    let second = client
        .get_lichess_games("fen", &options, None, &CancelToken::new())
        .await
        .unwrap();
    assert_eq!(first, second);
    assert_eq!(http.request_count(), 1);
    assert_eq!(client.cache_len(), 1);
    assert_eq!(
        client.cached_urls(),
        vec!["https://explorer.lichess.org/lichess?fen=fen".to_string()]
    );

    // A different URL (changed option) is a cache miss.
    let changed = LichessExplorerOptions {
        top_games: Some(2),
        ..options.clone()
    };
    client
        .get_lichess_games("fen", &changed, None, &CancelToken::new())
        .await
        .unwrap();
    assert_eq!(http.request_count(), 2);

    // Failed responses are not cached.
    let fresh = LichessExplorerOptions {
        color: Some(PlayerColor::White),
        moves: Some(1),
        ..Default::default()
    };
    let error = client
        .get_lichess_games("fen", &fresh, None, &CancelToken::new())
        .await
        .unwrap_err();
    assert!(error.is_rate_limited());
    client
        .get_lichess_games("fen", &fresh, None, &CancelToken::new())
        .await
        .unwrap();
    assert_eq!(http.request_count(), 4);
    assert_eq!(client.cache_len(), 3);

    // Clones share the cache, and cache hits still work when network is off.
    let offline = client.clone().with_network_enabled(false);
    offline
        .get_lichess_games("fen", &options, None, &CancelToken::new())
        .await
        .unwrap();
    assert_eq!(http.request_count(), 4);
    let error = offline
        .get_lichess_games("other-fen", &options, None, &CancelToken::new())
        .await
        .unwrap_err();
    assert!(error.is_network_disabled());
    assert_eq!(http.request_count(), 4);

    client.clear_cache();
    assert_eq!(client.cache_len(), 0);
}

#[tokio::test]
async fn cache_respects_ttl_capacity_and_can_be_disabled() {
    let http = MockHttpClient::new(vec![
        MockReply::ok_json("https://explorer.lichess.org/lichess", "{\"moves\":[]}"),
        MockReply::ok_json("https://explorer.lichess.org/lichess", "{\"moves\":[]}"),
        MockReply::ok_json("https://explorer.lichess.org/lichess", "{\"moves\":[]}"),
        MockReply::ok_json("https://explorer.lichess.org/lichess", "{\"moves\":[]}"),
        MockReply::ok_json("https://explorer.lichess.org/lichess", "{\"moves\":[]}"),
        MockReply::ok_json("https://explorer.lichess.org/lichess", "{\"moves\":[]}"),
    ]);
    let options = LichessExplorerOptions {
        color: Some(PlayerColor::White),
        ..Default::default()
    };

    // TTL expiry causes a refetch.
    let ttl_client = ExplorerClient::new(http.clone(), NetworkPolicy::none())
        .with_cache_policy(ExplorerCachePolicy::new(Duration::from_millis(15), 8));
    ttl_client
        .get_lichess_games("fen", &options, None, &CancelToken::new())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;
    ttl_client
        .get_lichess_games("fen", &options, None, &CancelToken::new())
        .await
        .unwrap();
    assert_eq!(http.request_count(), 2);

    // LRU capacity eviction: A, B, A (hit), C (evicts B), B (miss).
    let lru_client = ExplorerClient::new(http.clone(), NetworkPolicy::none())
        .with_cache_policy(ExplorerCachePolicy::new(Duration::from_secs(60), 2));
    for fen in ["a", "b", "a", "c", "b"] {
        lru_client
            .get_lichess_games(fen, &options, None, &CancelToken::new())
            .await
            .unwrap();
    }
    assert_eq!(http.request_count(), 6);
    assert_eq!(lru_client.cache_len(), 2);

    // Disabled cache always requests.
    let http_disabled = MockHttpClient::new(vec![
        MockReply::ok_json("https://explorer.lichess.org/lichess", "{\"moves\":[]}"),
        MockReply::ok_json("https://explorer.lichess.org/lichess", "{\"moves\":[]}"),
    ]);
    let disabled =
        ExplorerClient::new(http_disabled.clone(), NetworkPolicy::none()).without_cache();
    for _ in 0..2 {
        disabled
            .get_lichess_games("fen", &options, None, &CancelToken::new())
            .await
            .unwrap();
    }
    assert_eq!(http_disabled.request_count(), 2);
    assert_eq!(disabled.cache_len(), 0);
}
