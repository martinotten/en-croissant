//! End-to-end tests over the public `DbService` API: import, browse, edit,
//! export collections, cancellation/reopen, legacy conversion on copies and
//! maintenance commands.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::cancel::CancelToken;
use crate::error::DbError;
use crate::events::{DbProgressEvent, DbProgressSink, NoopProgressSink};
use crate::models::{
    GameQuery, GameSort, PlayerQuery, PlayerSort, QueryOptions, Sides, SortDirection,
    TournamentQuery, TournamentSort,
};
use crate::service::DbService;
use crate::testutil::RecordingProgressSink;

const FIXTURE_PGN: &str = r#"[Event "Alpha"]
[Site "Lisboa"]
[White "Carlsen"]
[Black "Kasparov"]
[Date "2026.01.10"]
[WhiteElo "2800"]
[BlackElo "2851"]
[Result "1-0"]

1. e4 e5 1-0

[Event "Alpha"]
[Site "https://lichess.org/abcdefgh"]
[White "Nakamura"]
[Black "Carlsen"]
[Date "2026.02.10"]
[WhiteElo "3100"]
[BlackElo "2800"]
[Result "0-1"]

1. e4 e5 0-1

[Event "Beta"]
[Site "Chess.com"]
[White "Carlsen"]
[Black "Caruana"]
[Date "2026.03.10"]
[WhiteElo "2800"]
[BlackElo "2750"]
[Result "1/2-1/2"]

1. e4 e5 1/2-1/2
"#;

fn options<SortT>(sort: SortT, direction: SortDirection) -> QueryOptions<SortT> {
    QueryOptions {
        skip_count: false,
        page: None,
        page_size: None,
        sort,
        direction,
    }
}

async fn import_fixture(service: &DbService, dir: &Path) -> PathBuf {
    let pgn_path = dir.join("fixture.pgn");
    std::fs::write(&pgn_path, FIXTURE_PGN).unwrap();
    let db_path = dir.join("fixture.duckdb");
    let recorder = Arc::new(RecordingProgressSink::new());
    let sink: Arc<dyn DbProgressSink> = recorder.clone();
    service
        .convert_pgn(
            vec![pgn_path],
            db_path.clone(),
            None,
            "Imported DB".to_string(),
            Some("Test database".to_string()),
            sink,
            CancelToken::new(),
        )
        .await
        .unwrap();
    match recorder.events().last() {
        Some(DbProgressEvent::Convert {
            games: 3,
            name: None,
            ..
        }) => {}
        other => panic!("unexpected final progress event: {other:?}"),
    }
    db_path
}

#[tokio::test]
async fn import_pgn_into_disposable_database_and_browse_catalog() {
    let temp = tempfile::tempdir().unwrap();
    let service = DbService::default();
    let db_path = import_fixture(&service, temp.path()).await;

    let info = service.get_db_info(db_path.clone()).await.unwrap();
    assert!(!info.needs_conversion);
    assert_eq!(info.title, "Imported DB");
    assert_eq!(info.description, "Test database");
    assert_eq!(info.game_count, 3);
    assert_eq!(info.event_count, 2);
    assert_eq!(info.player_count, 4);
    assert_eq!(info.filename, "fixture.duckdb");
    assert!(info.storage_size > 0);

    // Sorted, filtered and paginated game query.
    let mut query = GameQuery {
        options: Some(QueryOptions {
            skip_count: false,
            page: Some(1),
            page_size: Some(2),
            sort: GameSort::Date,
            direction: SortDirection::Desc,
        }),
        ..Default::default()
    };
    let page = service
        .get_games(db_path.clone(), query.clone())
        .await
        .unwrap();
    assert_eq!(page.count, Some(3));
    assert_eq!(page.data.len(), 2);
    assert_eq!(page.data[0].date.as_deref(), Some("2026.03.10"));
    assert_eq!(page.data[1].date.as_deref(), Some("2026.02.10"));
    assert_eq!(page.data[0].event, "Beta");
    assert_eq!(page.data[0].result, crate::models::Outcome::Draw);

    query.options = Some(QueryOptions {
        page: Some(2),
        page_size: Some(2),
        sort: GameSort::Date,
        direction: SortDirection::Desc,
        skip_count: true,
    });
    let second_page = service
        .get_games(db_path.clone(), query.clone())
        .await
        .unwrap();
    assert_eq!(second_page.count, None);
    assert_eq!(second_page.data.len(), 1);
    assert_eq!(second_page.data[0].white, "Carlsen");
    assert_eq!(second_page.data[0].black, "Kasparov");

    let filtered = GameQuery {
        sides: Some(Sides::WhiteBlack),
        player1: Some("Carlsen".to_string()),
        outcome: Some("1-0".to_string()),
        ..Default::default()
    };
    let filtered_games = service.get_games(db_path.clone(), filtered).await.unwrap();
    assert_eq!(filtered_games.count, Some(1));
    assert_eq!(filtered_games.data[0].black, "Kasparov");

    // Players: sorted, filtered and paginated.
    let players = service
        .get_players(
            db_path.clone(),
            PlayerQuery {
                options: options(PlayerSort::Name, SortDirection::Asc),
                name: None,
                range: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(players.count, Some(4));
    let names: Vec<&str> = players
        .data
        .iter()
        .map(|player| player.name.as_deref().unwrap())
        .collect();
    assert_eq!(names, vec!["Carlsen", "Caruana", "Kasparov", "Nakamura"]);

    let named_players = service
        .get_players(
            db_path.clone(),
            PlayerQuery {
                options: QueryOptions {
                    skip_count: false,
                    page: Some(1),
                    page_size: Some(2),
                    sort: PlayerSort::Elo,
                    direction: SortDirection::Desc,
                },
                name: Some("carl".to_string()),
                range: Some((2700, 2900)),
            },
        )
        .await
        .unwrap();
    assert_eq!(named_players.count, Some(1));
    assert_eq!(named_players.data[0].name.as_deref(), Some("Carlsen"));
    assert_eq!(named_players.data[0].elo, Some(2800));

    // Tournaments with per-event game counts.
    let tournaments = service
        .get_tournaments(
            db_path.clone(),
            TournamentQuery {
                options: options(TournamentSort::GamesCount, SortDirection::Desc),
                name: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(tournaments.count, Some(2));
    assert_eq!(tournaments.data[0].name.as_deref(), Some("Alpha"));
    assert_eq!(tournaments.data[0].games_count, 2);
    assert_eq!(tournaments.data[1].name.as_deref(), Some("Beta"));
    assert_eq!(tournaments.data[1].games_count, 1);

    let filtered_tournaments = service
        .get_tournaments(
            db_path.clone(),
            TournamentQuery {
                options: options(TournamentSort::Name, SortDirection::Asc),
                name: Some("bet".to_string()),
            },
        )
        .await
        .unwrap();
    assert_eq!(filtered_tournaments.count, Some(1));
    assert_eq!(filtered_tournaments.data[0].name.as_deref(), Some("Beta"));

    // Player game info emits database progress events.
    let recorder = Arc::new(RecordingProgressSink::new());
    let sink: Arc<dyn DbProgressSink> = recorder.clone();
    let player_info = service
        .get_players_game_info(db_path.clone(), "Carlsen".to_string(), sink)
        .await
        .unwrap();
    assert!(!player_info.site_stats_data.is_empty());
    assert!(matches!(
        recorder.events().last(),
        Some(DbProgressEvent::Database(progress))
            if progress.id == "Carlsen" && (progress.progress - 100.0).abs() < f64::EPSILON
    ));
}

#[tokio::test]
async fn edit_game_metadata_compact_clear_and_delete_database() {
    let temp = tempfile::tempdir().unwrap();
    let service = DbService::default();
    let db_path = import_fixture(&service, temp.path()).await;

    service
        .edit_db_info(
            db_path.clone(),
            Some("Renamed DB".to_string()),
            Some("Edited description".to_string()),
        )
        .await
        .unwrap();
    let info = service.get_db_info(db_path.clone()).await.unwrap();
    assert_eq!(info.title, "Renamed DB");
    assert_eq!(info.description, "Edited description");

    let games = service
        .get_games(db_path.clone(), GameQuery::default())
        .await
        .unwrap();
    let first_id = games.data[0].id;
    service
        .write_db_game(
            db_path.clone(),
            first_id,
            "[Event \"Edited\"]\n[White \"Edited White\"]\n[Black \"Edited Black\"]\n[Result \"1-0\"]\n\n1. d4 d5 1-0".to_string(),
        )
        .await
        .unwrap();
    let edited = service
        .get_games(
            db_path.clone(),
            GameQuery {
                sides: Some(Sides::WhiteBlack),
                player1: Some("Edited White".to_string()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(edited.count, Some(1));
    assert_eq!(edited.data[0].event, "Edited");
    assert!(edited.data[0].moves.contains("d4"));

    assert!(matches!(
        service
            .write_db_game(db_path.clone(), 999_999, "1. e4 *".to_string())
            .await,
        Err(DbError::GameNotFound(_))
    ));

    service
        .delete_db_game(db_path.clone(), first_id)
        .await
        .unwrap();
    assert_eq!(
        service
            .get_db_info(db_path.clone())
            .await
            .unwrap()
            .game_count,
        2
    );

    service.compact_database(db_path.clone()).await.unwrap();
    assert_eq!(
        service
            .get_db_info(db_path.clone())
            .await
            .unwrap()
            .game_count,
        2
    );

    service.clear_caches(&db_path);
    assert_eq!(
        service
            .get_db_info(db_path.clone())
            .await
            .unwrap()
            .game_count,
        2
    );

    service.delete_database(db_path.clone()).await.unwrap();
    assert!(!db_path.exists());
    assert!(service.get_db_info(db_path).await.is_err());
}

#[tokio::test]
async fn export_and_copy_and_delete_collections() {
    let temp = tempfile::tempdir().unwrap();
    let service = DbService::default();
    let db_path = import_fixture(&service, temp.path()).await;

    let query = GameQuery {
        sides: Some(Sides::WhiteBlack),
        player1: Some("Carlsen".to_string()),
        ..Default::default()
    };
    let ids = service
        .collection_ids(db_path.clone(), query)
        .await
        .unwrap();
    assert_eq!(ids.len(), 2);

    let export_path = temp.path().join("collection.pgn");
    service
        .export_collection(db_path.clone(), ids.clone(), export_path.clone())
        .await
        .unwrap();
    let exported = std::fs::read_to_string(&export_path).unwrap();
    assert_eq!(exported.matches("[White \"Carlsen\"]").count(), 2);
    assert!(exported.contains("[Event \"Alpha\"]"));
    assert!(exported.contains("[Event \"Beta\"]"));
    assert!(!exported.contains("Nakamura"));

    let whole_path = temp.path().join("whole.pgn");
    service
        .export_to_pgn(db_path.clone(), whole_path.clone())
        .await
        .unwrap();
    let whole = std::fs::read_to_string(&whole_path).unwrap();
    assert_eq!(whole.matches("[White ").count(), 3);

    let copied_path = temp.path().join("copied.duckdb");
    let copied = service
        .copy_collection(db_path.clone(), ids.clone(), copied_path.clone(), true)
        .await
        .unwrap();
    assert_eq!(copied, 2);
    let copied_info = service.get_db_info(copied_path).await.unwrap();
    assert_eq!(copied_info.game_count, 2);
    assert_eq!(copied_info.title, "copied.duckdb");

    let deleted = service
        .delete_collection(db_path.clone(), ids)
        .await
        .unwrap();
    assert_eq!(deleted, 2);
    assert_eq!(service.get_db_info(db_path).await.unwrap().game_count, 1);
}

#[tokio::test]
async fn delete_duplicates_empty_games_and_merge_players() {
    let temp = tempfile::tempdir().unwrap();
    let service = DbService::default();
    let pgn_path = temp.path().join("cleaning.pgn");
    std::fs::write(
        &pgn_path,
        "[White \"A\"]\n[Black \"B\"]\n\n1. e4 *\n\n\
         [White \"A\"]\n[Black \"B\"]\n\n1. e4 *\n\n\
         *\n\n\
         [White \"Kasparov\"]\n[Black \"Other\"]\n\n1. d4 *\n\n\
         [White \"Nakamura\"]\n[Black \"Third\"]\n\n1. c4 *\n\n",
    )
    .unwrap();
    let db_path = temp.path().join("cleaning.duckdb");
    service
        .convert_pgn(
            vec![pgn_path],
            db_path.clone(),
            None,
            "Cleaning".to_string(),
            None,
            Arc::new(NoopProgressSink),
            CancelToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(
        service
            .get_db_info(db_path.clone())
            .await
            .unwrap()
            .game_count,
        5
    );

    service
        .delete_duplicated_games(db_path.clone())
        .await
        .unwrap();
    assert_eq!(
        service
            .get_db_info(db_path.clone())
            .await
            .unwrap()
            .game_count,
        4
    );
    service.delete_empty_games(db_path.clone()).await.unwrap();
    assert_eq!(
        service
            .get_db_info(db_path.clone())
            .await
            .unwrap()
            .game_count,
        3
    );

    service
        .merge_players(
            db_path.clone(),
            "Kasparov".to_string(),
            "Nakamura".to_string(),
        )
        .await
        .unwrap();
    let merged = service
        .get_games(
            db_path.clone(),
            GameQuery {
                sides: Some(Sides::WhiteBlack),
                player1: Some("Nakamura".to_string()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(merged.count, Some(2));

    assert!(matches!(
        service
            .merge_players(db_path.clone(), "A".to_string(), "B".to_string())
            .await,
        Err(DbError::NotDistinctPlayers)
    ));
}

#[tokio::test]
async fn cancel_import_mid_way_then_reopen_database_is_consistent() {
    let temp = tempfile::tempdir().unwrap();
    let pgn_path = temp.path().join("many.pgn");
    let mut pgn = String::new();
    for _ in 0..10_050 {
        pgn.push_str("[White \"A\"]\n[Black \"B\"]\n[Result \"*\"]\n\n1. e4 *\n\n");
    }
    std::fs::write(&pgn_path, pgn).unwrap();
    let db_path = temp.path().join("cancelled.duckdb");

    struct CancelOnConvert {
        cancel: CancelToken,
        emitted: std::sync::Mutex<Vec<DbProgressEvent>>,
    }
    impl DbProgressSink for CancelOnConvert {
        fn emit(&self, event: DbProgressEvent) {
            if matches!(event, DbProgressEvent::Convert { .. }) {
                self.cancel.cancel();
            }
            self.emitted.lock().unwrap().push(event);
        }
    }

    let cancel = CancelToken::new();
    let sink_state = Arc::new(CancelOnConvert {
        cancel: cancel.clone(),
        emitted: std::sync::Mutex::new(Vec::new()),
    });
    let sink: Arc<dyn DbProgressSink> = sink_state.clone();
    {
        let service = DbService::default();
        let result = service
            .convert_pgn(
                vec![pgn_path.clone()],
                db_path.clone(),
                None,
                "Cancelled".to_string(),
                None,
                sink,
                cancel,
            )
            .await;
        assert!(matches!(result, Err(DbError::Cancelled)));
        let events = sink_state.emitted.lock().unwrap().clone();
        assert!(events.iter().any(|event| matches!(
            event,
            DbProgressEvent::Convert {
                games: 10_000,
                name: Some(name),
                ..
            } if name == "many.pgn"
        )));
        assert!(matches!(
            events.last(),
            Some(DbProgressEvent::Convert {
                games: 10_000,
                name: None,
                ..
            })
        ));
    }

    // Reopen from a fresh service after the cancelled import released the pool.
    let reopened = DbService::default();
    let info = reopened.get_db_info(db_path.clone()).await.unwrap();
    assert_eq!(info.game_count, 10_000);
    let page = reopened
        .get_games(
            db_path.clone(),
            GameQuery {
                options: Some(QueryOptions {
                    skip_count: false,
                    page: Some(1),
                    page_size: Some(5),
                    sort: GameSort::Id,
                    direction: SortDirection::Asc,
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(page.count, Some(10_000));
    assert_eq!(page.data.len(), 5);
    assert!(page.data.iter().all(|game| game.white == "A"));

    // The reopened database remains writable.
    let extra_pgn = temp.path().join("extra.pgn");
    std::fs::write(&extra_pgn, "[White \"Z\"]\n[Black \"Y\"]\n\n1. d4 *\n\n").unwrap();
    reopened
        .convert_pgn(
            vec![extra_pgn],
            db_path.clone(),
            None,
            "Unused".to_string(),
            None,
            Arc::new(NoopProgressSink),
            CancelToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(
        reopened.get_db_info(db_path).await.unwrap().game_count,
        10_001
    );
}

#[tokio::test]
async fn convert_legacy_database_on_a_copy_preserves_source() {
    let temp = tempfile::tempdir().unwrap();
    let original_path = temp.path().join("original.db3");
    let copy_path = temp.path().join("copy.db3");
    let dest_path = temp.path().join("converted.duckdb");

    {
        let db = rusqlite::Connection::open(&original_path).unwrap();
        db.execute_batch(
            "CREATE TABLE Info (Name TEXT, Value TEXT);
             INSERT INTO Info VALUES ('Title', 'Legacy title'), ('Description', 'Old games');
             CREATE TABLE Players (ID INTEGER, Name TEXT);
             INSERT INTO Players VALUES (1, 'White'), (2, 'Black');
             CREATE TABLE Events (ID INTEGER, Name TEXT);
             INSERT INTO Events VALUES (1, 'Test');
             CREATE TABLE Sites (ID INTEGER, Name TEXT);
             INSERT INTO Sites VALUES (1, 'Lisboa');
             CREATE TABLE Games (ID INTEGER, EventID INTEGER, SiteID INTEGER, Date TEXT,
                UTCTime TEXT, Round INTEGER, WhiteID INTEGER, BlackID INTEGER, WhiteElo INTEGER,
                BlackElo INTEGER, Result TEXT, TimeControl TEXT, ECO TEXT, FEN TEXT, Moves BLOB);
             INSERT INTO Games VALUES (42, 1, 1, '2020.??.??', '12:34:56', 3, 1, 2,
                2400, 2300, '1-0', '300+3', 'C20', NULL, X'0C');",
        )
        .unwrap();
    }
    std::fs::copy(&original_path, &copy_path).unwrap();
    let original_bytes = std::fs::read(&original_path).unwrap();
    let copy_bytes = std::fs::read(&copy_path).unwrap();

    let service = DbService::default();
    let legacy_info = service.get_db_info(copy_path.clone()).await.unwrap();
    assert!(legacy_info.needs_conversion);
    assert_eq!(legacy_info.title, "Legacy title");
    assert_eq!(legacy_info.game_count, 1);

    let recorder = Arc::new(RecordingProgressSink::new());
    let sink: Arc<dyn DbProgressSink> = recorder.clone();
    service
        .convert_legacy_database(
            copy_path.clone(),
            dest_path.clone(),
            sink,
            CancelToken::new(),
        )
        .await
        .unwrap();

    assert_eq!(std::fs::read(&original_path).unwrap(), original_bytes);
    assert_eq!(std::fs::read(&copy_path).unwrap(), copy_bytes);
    match recorder.events().as_slice() {
        [DbProgressEvent::Convert {
            games: 1,
            name: None,
            ..
        }] => {}
        other => panic!("unexpected legacy progress events: {other:?}"),
    }

    let info = service.get_db_info(dest_path.clone()).await.unwrap();
    assert!(!info.needs_conversion);
    assert_eq!(info.title, "Legacy title");
    assert_eq!(info.description, "Old games");
    assert_eq!(info.game_count, 1);
    let games = service
        .get_games(dest_path, GameQuery::default())
        .await
        .unwrap();
    assert_eq!(games.data.len(), 1);
    assert!(games.data[0].moves.contains("e4"));
    assert_eq!(games.data[0].white, "White");
    assert_eq!(games.data[0].black, "Black");
}

#[tokio::test]
async fn read_only_database_can_be_browsed_but_never_changed() {
    let temp = tempfile::tempdir().unwrap();
    let writer = DbService::default();
    let db_path = import_fixture(&writer, temp.path()).await;
    writer.clear_all_caches();
    let before = std::fs::read(&db_path).unwrap();

    let service = DbService::default();
    service.set_read_only(&db_path, true).unwrap();
    let info = service.get_db_info(db_path.clone()).await.unwrap();
    assert_eq!(info.game_count, 3);
    assert_eq!(info.player_count, 4);
    let games = service
        .get_games(db_path.clone(), GameQuery::default())
        .await
        .unwrap();
    assert_eq!(games.data.len(), 3);
    let players = service
        .get_players(
            db_path.clone(),
            PlayerQuery {
                options: options(PlayerSort::Name, SortDirection::Asc),
                name: None,
                range: None,
            },
        )
        .await
        .unwrap();
    assert!(!players.data.is_empty());

    assert!(service
        .edit_db_info(db_path.clone(), Some("Changed".into()), None)
        .await
        .is_err());
    assert!(service
        .delete_db_game(db_path.clone(), games.data[0].id)
        .await
        .is_err());
    assert!(service.compact_database(db_path.clone()).await.is_err());
    assert!(service.delete_database(db_path.clone()).await.is_err());

    service.clear_all_caches();
    assert_eq!(std::fs::read(&db_path).unwrap(), before);
    assert!(!db_path.with_extension("duckdb.wal").exists());
}
