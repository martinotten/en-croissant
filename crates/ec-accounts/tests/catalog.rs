mod common;

use std::io::Write;
use std::time::Duration;

use common::{MockHttpClient, MockReply, RecordingLog, RecordingProgress};
use ec_accounts::{
    engine_binary_path, engine_catalog_url, fetch_database_catalog, fetch_engine_catalog,
    fetch_puzzle_catalog, install_database, install_engine, install_puzzle, is_bmi2_compatible,
    platform_os, puzzle_target_path, AccountsError, CancelToken, CatalogClient, CatalogError,
    DatabaseCatalogEntry, EngineCatalogEntry, NetworkPolicy, PuzzleCatalogEntry,
};

fn zip_bytes(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut cursor = std::io::Cursor::new(Vec::new());
    {
        let mut zip = zip::ZipWriter::new(&mut cursor);
        let options = zip::write::SimpleFileOptions::default();
        for (name, data) in files {
            zip.start_file(*name, options).unwrap();
            zip.write_all(data).unwrap();
        }
        zip.finish().unwrap();
    }
    cursor.into_inner()
}

#[tokio::test]
async fn puzzle_catalog_deserializes_real_shape_and_fetches_url() {
    let body = r#"[
        {
            "title": "Lichess Puzzles 2026",
            "description": "A collection of all puzzles from Lichess.org",
            "puzzleCount": 5751400,
            "storageSize": 324546560,
            "downloadLink": "https://db.encroissant.org/Lichess Puzzles 2026.duckdb"
        }
    ]"#;
    let http = MockHttpClient::new(vec![MockReply::ok_json(
        "https://www.encroissant.org/puzzle_databases",
        body,
    )]);
    let cancel = CancelToken::new();
    let entries = fetch_puzzle_catalog(&*http, &cancel).await.unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].title, "Lichess Puzzles 2026");
    assert_eq!(
        entries[0].description,
        "A collection of all puzzles from Lichess.org"
    );
    assert_eq!(entries[0].puzzle_count, 5_751_400);
    assert_eq!(entries[0].storage_size, 324_546_560);
    assert_eq!(
        entries[0].download_link.as_deref(),
        Some("https://db.encroissant.org/Lichess Puzzles 2026.duckdb")
    );
    let requests = http.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].method, ec_accounts::HttpMethod::Get);
    assert_eq!(
        requests[0].url,
        "https://www.encroissant.org/puzzle_databases"
    );

    let failing = MockHttpClient::new(vec![MockReply::status(
        503,
        "Service Unavailable",
        "https://www.encroissant.org/puzzle_databases",
    )]);
    let error = fetch_puzzle_catalog(&*failing, &cancel).await.unwrap_err();
    assert!(matches!(
        error,
        AccountsError::Http(ec_accounts::HttpError::Status { status: 503, .. })
    ));
}

#[tokio::test]
async fn database_catalog_deserializes_real_shape_and_fetches_url() {
    let body = r#"[
        {
            "title": "Lumbra's Gigabase",
            "game_count": 10235596,
            "player_count": 586599,
            "storage_size": 1929654272,
            "downloadLink": "https://db.encroissant.org/Lumbra's GigaBase.duckdb"
        },
        {
            "title": "Described",
            "description": "Has a description",
            "game_count": 2,
            "player_count": 3,
            "storage_size": 4
        }
    ]"#;
    let http = MockHttpClient::new(vec![MockReply::ok_json(
        "https://www.encroissant.org/databases",
        body,
    )]);
    let entries = fetch_database_catalog(&*http, &CancelToken::new())
        .await
        .unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].title, "Lumbra's Gigabase");
    assert_eq!(entries[0].description, "");
    assert_eq!(entries[0].game_count, 10_235_596);
    assert_eq!(entries[0].player_count, 586_599);
    assert_eq!(entries[0].storage_size, 1_929_654_272);
    assert!(entries[0].download_link.is_some());
    assert_eq!(entries[1].description, "Has a description");
    assert!(entries[1].download_link.is_none());
    assert_eq!(
        http.requests()[0].url,
        "https://www.encroissant.org/databases"
    );
}

#[tokio::test]
async fn engine_catalog_uses_tauri_os_names_and_filters_os_and_bmi2() {
    assert_eq!(platform_os(), std::env::consts::OS);
    assert_eq!(
        engine_catalog_url("linux", false),
        "https://www.encroissant.org/engines?os=linux&bmi2=false"
    );
    assert_eq!(
        engine_catalog_url("macos", true),
        "https://www.encroissant.org/engines?os=macos&bmi2=true"
    );
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    assert_eq!(is_bmi2_compatible(), is_x86_feature_detected!("bmi2"));
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    assert!(!is_bmi2_compatible());

    let body = r#"[
        {
            "name": "Stockfish",
            "version": "19",
            "os": "linux",
            "bmi2": false,
            "image": "https://example.test/stockfish.png",
            "downloadLink": "https://example.test/stockfish-linux.tar.gz",
            "path": "stockfish/stockfish-linux",
            "elo": 3635,
            "downloadSize": 81388977
        },
        {
            "name": "Stockfish",
            "version": "19",
            "os": "linux",
            "bmi2": true,
            "downloadLink": "https://example.test/stockfish-linux.tar.gz",
            "path": "stockfish/stockfish-linux",
            "elo": 3635,
            "downloadSize": 81388977
        },
        {
            "name": "Stockfish",
            "version": "19",
            "os": "windows",
            "bmi2": false,
            "downloadLink": "https://example.test/stockfish-win.zip",
            "path": "stockfish/stockfish.exe",
            "elo": 3635,
            "downloadSize": 81431614
        }
    ]"#;
    let http = MockHttpClient::new(vec![MockReply::ok_json(
        "https://www.encroissant.org/engines?os=linux&bmi2=false",
        body,
    )]);
    let entries = fetch_engine_catalog(&*http, "linux", false, &CancelToken::new())
        .await
        .unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "Stockfish");
    assert_eq!(entries[0].version, "19");
    assert_eq!(entries[0].path, "stockfish/stockfish-linux");
    assert_eq!(entries[0].elo, Some(3635));
    assert_eq!(entries[0].download_size, Some(81_388_977));
    assert_eq!(
        http.requests()[0].url,
        "https://www.encroissant.org/engines?os=linux&bmi2=false"
    );
}

#[tokio::test]
async fn catalog_client_wraps_mock_http_with_network_policy_none() {
    let http = MockHttpClient::new(vec![MockReply::ok_json(
        "https://www.encroissant.org/puzzle_databases",
        "[]",
    )]);
    let client = CatalogClient::new(http.clone(), NetworkPolicy::none());
    let entries = client.fetch_puzzles(&CancelToken::new()).await.unwrap();
    assert!(entries.is_empty());
    assert_eq!(http.request_count(), 1);
}

#[tokio::test]
async fn install_puzzle_downloads_to_temp_renames_and_reports_progress() {
    let dir = tempfile::tempdir().unwrap();
    let http = MockHttpClient::new(vec![MockReply::body(
        200,
        "OK",
        "https://example.test/puzzles.duckdb",
        b"duckdb-bytes".to_vec(),
    )
    .chunks(
        vec![b"duckdb-".to_vec(), b"bytes".to_vec()],
        Some(Duration::from_millis(5)),
    )]);
    let progress = RecordingProgress::new();
    let log = RecordingLog::new();
    let entry = PuzzleCatalogEntry {
        title: "Lichess Puzzles 2026".into(),
        description: String::new(),
        puzzle_count: 1,
        storage_size: 12,
        path: String::new(),
        download_link: Some("https://example.test/puzzles.duckdb".into()),
    };
    let path = install_puzzle(
        &*http,
        "puzzle_db_0",
        &entry,
        dir.path(),
        &*progress,
        &*log,
        &CancelToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(path, puzzle_target_path(dir.path(), "Lichess Puzzles 2026"));
    assert_eq!(std::fs::read(&path).unwrap(), b"duckdb-bytes");
    // No temporary files are left behind.
    let names: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, vec!["Lichess Puzzles 2026.duckdb"]);

    let events = progress.events();
    assert!(!events.is_empty());
    assert_eq!(events.last().unwrap().id, "puzzle_db_0");
    assert_eq!(events.last().unwrap().progress, 100.0);
    assert!(events.last().unwrap().finished);
    assert!(events.iter().any(|event| !event.finished));
}

#[tokio::test]
async fn install_never_overwrites_an_existing_file() {
    let dir = tempfile::tempdir().unwrap();
    let target = puzzle_target_path(dir.path(), "Existing");
    std::fs::write(&target, b"keep me").unwrap();
    let http = MockHttpClient::new(vec![MockReply::body(
        200,
        "OK",
        "https://example.test/existing.duckdb",
        b"new".to_vec(),
    )]);
    let entry = PuzzleCatalogEntry {
        title: "Existing".into(),
        description: String::new(),
        puzzle_count: 0,
        storage_size: 0,
        path: String::new(),
        download_link: Some("https://example.test/existing.duckdb".into()),
    };
    let error = install_puzzle(
        &*http,
        "puzzle_db_0",
        &entry,
        dir.path(),
        &*RecordingProgress::new(),
        &*RecordingLog::new(),
        &CancelToken::new(),
    )
    .await
    .unwrap_err();
    assert!(matches!(error, CatalogError::TargetExists(_)));
    assert_eq!(std::fs::read(&target).unwrap(), b"keep me");
    assert_eq!(http.request_count(), 0);
}

#[tokio::test]
async fn install_database_writes_title_duckdb() {
    let dir = tempfile::tempdir().unwrap();
    let http = MockHttpClient::new(vec![MockReply::body(
        200,
        "OK",
        "https://example.test/db.duckdb",
        b"database".to_vec(),
    )]);
    let entry = DatabaseCatalogEntry {
        title: "Lumbra's Gigabase".into(),
        description: String::new(),
        game_count: 10,
        player_count: 5,
        storage_size: 100,
        download_link: Some("https://example.test/db.duckdb".into()),
    };
    let path = install_database(
        &*http,
        "db_0",
        &entry,
        dir.path(),
        &*RecordingProgress::new(),
        &*RecordingLog::new(),
        &CancelToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(path, dir.path().join("Lumbra's Gigabase.duckdb"));
    assert_eq!(std::fs::read(&path).unwrap(), b"database");
}

#[tokio::test]
async fn cancel_during_download_removes_partial_temp_file() {
    let dir = tempfile::tempdir().unwrap();
    let http = MockHttpClient::new(vec![MockReply::body(
        200,
        "OK",
        "https://example.test/big.duckdb",
        Vec::new(),
    )
    .chunks(
        vec![vec![1u8; 4], vec![2u8; 4]],
        Some(Duration::from_millis(120)),
    )]);
    let cancel = CancelToken::new();
    let canceller = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(20)).await;
        canceller.cancel();
    });
    let entry = PuzzleCatalogEntry {
        title: "Big".into(),
        description: String::new(),
        puzzle_count: 0,
        storage_size: 0,
        path: String::new(),
        download_link: Some("https://example.test/big.duckdb".into()),
    };
    let error = install_puzzle(
        &*http,
        "puzzle_db_0",
        &entry,
        dir.path(),
        &*RecordingProgress::new(),
        &*RecordingLog::new(),
        &cancel,
    )
    .await
    .unwrap_err();
    assert!(matches!(
        error,
        CatalogError::Accounts(AccountsError::Cancelled)
    ));
    assert!(!dir.path().join("Big.duckdb").exists());
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[tokio::test]
async fn install_engine_archive_extracts_marks_executable_and_returns_binary() {
    let dir = tempfile::tempdir().unwrap();
    let archive = zip_bytes(&[
        ("stockfish/stockfish-linux", b"#!/bin/sh\necho engine\n"),
        ("stockfish/README", b"readme"),
    ]);
    let http = MockHttpClient::new(vec![MockReply::body(
        200,
        "OK",
        "https://example.test/stockfish-linux.zip",
        archive,
    )]);
    let entry = EngineCatalogEntry {
        name: "Stockfish".into(),
        version: "19".into(),
        os: "linux".into(),
        bmi2: false,
        image: None,
        download_link: Some("https://example.test/stockfish-linux.zip".into()),
        path: "stockfish/stockfish-linux".into(),
        elo: Some(3635),
        download_size: Some(100),
    };
    let progress = RecordingProgress::new();
    let binary = install_engine(
        &*http,
        "engine_0",
        &entry,
        dir.path(),
        &*progress,
        &*RecordingLog::new(),
        &CancelToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(binary, engine_binary_path(dir.path(), &entry.path).unwrap());
    assert_eq!(std::fs::read(&binary).unwrap(), b"#!/bin/sh\necho engine\n");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&binary).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);
    }
    assert!(dir.path().join("stockfish/README").is_file());
    // Only the extracted tree remains (no temp archive or staging directory).
    let names: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, vec!["stockfish"]);
    assert!(progress.events().last().unwrap().finished);
}

#[tokio::test]
async fn install_engine_plain_binary_and_refuses_overwrite() {
    let dir = tempfile::tempdir().unwrap();
    let http = MockHttpClient::new(vec![MockReply::body(
        200,
        "OK",
        "https://example.test/mock-engine",
        b"#!/bin/sh\necho ok\n".to_vec(),
    )]);
    let entry = EngineCatalogEntry {
        name: "Mock".into(),
        version: "1".into(),
        os: "linux".into(),
        bmi2: false,
        image: None,
        download_link: Some("https://example.test/mock-engine".into()),
        path: "mock-engine".into(),
        elo: None,
        download_size: None,
    };
    let binary = install_engine(
        &*http,
        "engine_0",
        &entry,
        dir.path(),
        &*RecordingProgress::new(),
        &*RecordingLog::new(),
        &CancelToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(binary, dir.path().join("mock-engine"));
    assert!(binary.is_file());
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);

    let again = MockHttpClient::new(vec![]);
    let error = install_engine(
        &*again,
        "engine_0",
        &entry,
        dir.path(),
        &*RecordingProgress::new(),
        &*RecordingLog::new(),
        &CancelToken::new(),
    )
    .await
    .unwrap_err();
    assert!(matches!(error, CatalogError::TargetExists(_)));
    assert_eq!(again.request_count(), 0);
}

#[tokio::test]
async fn install_engine_archive_refuses_to_overwrite_existing_files() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("stockfish")).unwrap();
    std::fs::write(dir.path().join("stockfish/README"), b"original").unwrap();
    let archive = zip_bytes(&[
        ("stockfish/stockfish-linux", b"binary"),
        ("stockfish/README", b"new"),
    ]);
    let http = MockHttpClient::new(vec![MockReply::body(
        200,
        "OK",
        "https://example.test/stockfish-linux.zip",
        archive,
    )]);
    let entry = EngineCatalogEntry {
        name: "Stockfish".into(),
        version: "19".into(),
        os: "linux".into(),
        bmi2: false,
        image: None,
        download_link: Some("https://example.test/stockfish-linux.zip".into()),
        path: "stockfish/stockfish-linux".into(),
        elo: None,
        download_size: None,
    };
    let error = install_engine(
        &*http,
        "engine_0",
        &entry,
        dir.path(),
        &*RecordingProgress::new(),
        &*RecordingLog::new(),
        &CancelToken::new(),
    )
    .await
    .unwrap_err();
    assert!(matches!(error, CatalogError::TargetExists(_)));
    assert_eq!(
        std::fs::read(dir.path().join("stockfish/README")).unwrap(),
        b"original"
    );
    assert!(!dir.path().join("stockfish/stockfish-linux").exists());
    // The temporary archive and extraction directory were cleaned up.
    let names: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, vec!["stockfish"]);
}

#[test]
fn engine_binary_path_rejects_traversal() {
    assert!(engine_binary_path(std::path::Path::new("/engines"), "../evil").is_none());
    assert!(engine_binary_path(std::path::Path::new("/engines"), "/abs").is_none());
    assert!(engine_binary_path(std::path::Path::new("/engines"), "").is_none());
    assert_eq!(
        engine_binary_path(std::path::Path::new("/engines"), "stockfish/engine"),
        Some(std::path::PathBuf::from("/engines/stockfish/engine"))
    );
}
