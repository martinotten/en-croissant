//! Command-level wrapper tests: conversions, event emission and error mapping.

use std::sync::{Arc, Mutex};

use tauri::{Listener, Manager};
use tauri_specta::Event;

use super::commands::*;
use super::models::*;
use crate::error::Error;
use crate::AppState;

fn mock_app() -> tauri::App<tauri::test::MockRuntime> {
    let builder = tauri_specta::Builder::<tauri::test::MockRuntime>::new().events(
        tauri_specta::collect_events![DatabaseProgress, crate::progress::ProgressEvent],
    );
    let app = tauri::test::mock_app();
    builder.mount_events(app.handle());
    app
}

async fn import_fixture(
    app: &tauri::App<tauri::test::MockRuntime>,
) -> (tempfile::TempDir, std::path::PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let pgn = directory.path().join("games.pgn");
    std::fs::write(
        &pgn,
        "[Event \"Alpha\"]\n[Site \"Lisboa\"]\n[White \"Alice\"]\n[Black \"Bob\"]\n[Result \"1-0\"]\n\n1. e4 e5 1-0",
    )
    .unwrap();
    let db_path = directory.path().join("games.duckdb");
    convert_pgn(
        vec![pgn],
        db_path.clone(),
        None,
        app.handle().clone(),
        "My DB".to_string(),
        Some("desc".to_string()),
        app.state(),
    )
    .await
    .unwrap();
    (directory, db_path)
}

#[tokio::test]
async fn convert_pgn_imports_and_emits_convert_progress() {
    let app = mock_app();
    app.manage(AppState::default());
    let events: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    {
        let captured = events.clone();
        app.listen("convert_progress", move |event| {
            captured.lock().unwrap().push(event.payload().to_string());
        });
    }

    let (_dir, db_path) = import_fixture(&app).await;
    let info = get_db_info(db_path, app.state()).await.unwrap();
    assert_eq!(info.title, "My DB");
    assert_eq!(info.description, "desc");
    assert_eq!(info.game_count, 1);

    let events = events.lock().unwrap();
    let last = events.last().expect("expected a convert_progress event");
    let payload: serde_json::Value = serde_json::from_str(last).unwrap();
    assert_eq!(payload[0], 1);
    assert!(payload[2].is_null());
}

#[tokio::test]
async fn query_commands_convert_shared_models_back_to_tauri_dtos() {
    let app = mock_app();
    app.manage(AppState::default());
    let (_dir, db_path) = import_fixture(&app).await;

    let games = get_games(db_path.clone(), GameQuery::default(), app.state())
        .await
        .unwrap();
    assert_eq!(games.count, Some(1));
    assert_eq!(games.data[0].white, "Alice");
    assert_eq!(games.data[0].result, Outcome::WhiteWin);

    let players = get_players(
        db_path.clone(),
        PlayerQuery {
            options: QueryOptions {
                skip_count: false,
                page: None,
                page_size: None,
                sort: PlayerSort::Name,
                direction: SortDirection::Asc,
            },
            name: None,
            range: None,
        },
        app.state(),
    )
    .await
    .unwrap();
    assert_eq!(players.count, Some(2));
    assert_eq!(players.data[0].name.as_deref(), Some("Alice"));

    let tournaments = get_tournaments(
        db_path.clone(),
        TournamentQuery {
            options: QueryOptions {
                skip_count: false,
                page: None,
                page_size: None,
                sort: TournamentSort::Name,
                direction: SortDirection::Asc,
            },
            name: None,
        },
        app.state(),
    )
    .await
    .unwrap();
    assert_eq!(tournaments.data[0].name.as_deref(), Some("Alpha"));
    assert_eq!(tournaments.data[0].games_count, 1);
}

#[tokio::test]
async fn get_players_game_info_emits_database_progress_event() {
    let app = mock_app();
    app.manage(AppState::default());
    let (_dir, db_path) = import_fixture(&app).await;
    let events: Arc<Mutex<Vec<DatabaseProgress>>> = Arc::new(Mutex::new(Vec::new()));
    {
        let captured = events.clone();
        DatabaseProgress::listen_any(app.handle(), move |event| {
            captured.lock().unwrap().push(event.payload);
        });
    }

    let info = get_players_game_info(
        db_path,
        "Alice".to_string(),
        app.state(),
        app.handle().clone(),
    )
    .await
    .unwrap();
    assert_eq!(info.site_stats_data.len(), 1);
    assert_eq!(info.site_stats_data[0].player, "Alice");

    let events = events.lock().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].id, "Alice");
    assert_eq!(events[0].progress, 100.0);
}

#[tokio::test]
async fn merge_players_maps_shared_errors() {
    let app = mock_app();
    app.manage(AppState::default());
    let (_dir, db_path) = import_fixture(&app).await;

    let error = merge_players(db_path, "Alice".to_string(), "Bob".to_string(), app.state())
        .await
        .unwrap_err();
    assert!(matches!(error, Error::NotDistinctPlayers));
}

#[tokio::test]
async fn search_wrappers_return_empty_without_a_position() {
    let app = mock_app();
    app.manage(AppState::default());
    let path = std::path::PathBuf::from("unused.duckdb");

    let (stats, games) = search_position(
        path.clone(),
        GameQuery::default(),
        "tab-1".to_string(),
        app.state(),
    )
    .await
    .unwrap();
    assert!(stats.is_empty());
    assert!(games.is_empty());
    assert!(!is_position_in_db(path, GameQuery::default(), app.state())
        .await
        .unwrap());
}

#[tokio::test]
async fn db_info_missing_file_maps_to_io_error_without_deleting() {
    let app = mock_app();
    app.manage(AppState::default());
    let directory = tempfile::tempdir().unwrap();
    let missing = directory.path().join("missing.duckdb");

    let error = get_db_info(missing.clone(), app.state())
        .await
        .err()
        .expect("missing database should error");
    assert!(matches!(error, Error::Io(_)));
    assert!(!missing.exists());
}
