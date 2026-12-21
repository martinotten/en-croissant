use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ec_migration::keys::{local_key_metadata, KeyDisposition};
use ec_migration::tree::{classify_board_shape, ShapeIssue};
use ec_migration::{
    plan_import_json, plan_import_value, plan_tauri_app_data_dir, ApplyFault, BoardShape,
    DirectoryKey, FileProfileWriter, GameInputColor, GpuiPreferences, ImportPlan, MigrationError,
    PlayEngine, PlayGoMode, PlayOpponentSettings, PlayTimeControl, PlayTimeUnit, ProfileWriter,
    RecentFileKind, ReportGoMode, ReportSettings, SkipReason, UnsupportedKind,
    LOCAL_STORAGE_ALLOWLIST,
};
use ec_practice::{deck_storage_key, PracticeAutoDifficulty, PracticeData};
use serde_json::Value;

const FULL: &str = include_str!("../fixtures/snapshot-v1-full.json");
const SESSION: &str = include_str!("../fixtures/snapshot-v1-session.json");
const MINIMAL: &str = include_str!("../fixtures/snapshot-v1-minimal.json");
const INVALID: &str = include_str!("../fixtures/snapshot-v1-invalid.json");
const TOKEN: &str = include_str!("../fixtures/snapshot-v1-token.json");
const UNKNOWN_VERSION: &str = include_str!("../fixtures/snapshot-v1-unknown-version.json");
const WRONG_FORMAT: &str = include_str!("../fixtures/snapshot-wrong-format.json");
const LANGUAGE_UNSUPPORTED: &str =
    include_str!("../fixtures/snapshot-v1-language-unsupported.json");
const LAYOUT: &str = include_str!("../fixtures/snapshot-v1-layout.json");
const TREE_FIXTURE: &str = include_str!("../fixtures/tree-session-v0.json");
const LEGACY_SHAPE: &str = include_str!("../fixtures/legacy-shape-a0.json");

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir()
            .join("ec-migration-tests")
            .join(format!("{}-{counter}-{name}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write_file(path: &Path, contents: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, contents).unwrap();
}

fn snapshot_value(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

fn set_local(value: &mut Value, key: &str, raw: &str) {
    value["localStorage"]
        .as_object_mut()
        .unwrap()
        .insert(key.to_string(), Value::String(raw.to_string()));
}

fn skipped_has(plan: &ImportPlan, key: &str, predicate: impl Fn(&SkipReason) -> bool) -> bool {
    plan.report
        .skipped
        .iter()
        .any(|item| item.key == key && predicate(&item.reason))
}

#[test]
fn full_snapshot_maps_allowlisted_preferences_and_reports_gaps() {
    let snapshot = snapshot_value(FULL);
    let local = snapshot["localStorage"].as_object().unwrap();
    for key in LOCAL_STORAGE_ALLOWLIST {
        assert!(local.contains_key(*key), "full fixture is missing `{key}`");
        assert!(local_key_metadata(key).is_some(), "no metadata for `{key}`");
    }

    let plan = plan_import_json(FULL).unwrap();
    assert_eq!(
        plan.exported_at.as_deref(),
        Some("2026-12-19T12:34:56.000Z")
    );

    // Mapped GPUI preference patch.
    assert_eq!(plan.preferences.theme.as_deref(), Some("walnut"));
    assert_eq!(plan.preferences.piece_set.as_deref(), Some("cburnett"));
    assert_eq!(plan.preferences.notation.as_deref(), Some("letters"));
    assert_eq!(plan.preferences.show_dests, Some(false));
    assert_eq!(plan.preferences.show_sidebar, Some(false));
    assert_eq!(plan.preferences.show_tab_bar, Some(true));
    assert_eq!(plan.preferences.move_highlight, Some(false));
    assert_eq!(
        plan.preferences.detached_engine.as_deref(),
        Some("/engines/stockfish")
    );
    assert_eq!(plan.preferences.locale.as_deref(), Some("de"));
    assert_eq!(
        plan.preferences.sound_collection.as_deref(),
        Some("standard")
    );
    assert_eq!(plan.preferences.sound_volume, Some(0.5));
    assert_eq!(plan.preferences.table_view, Some(true));
    assert_eq!(
        plan.preferences.game_input_color,
        Some(GameInputColor::Black)
    );
    assert_eq!(
        plan.preferences.game_player1_settings,
        Some(PlayOpponentSettings::Human {
            name: Some("Alice".into()),
            time_control: Some(PlayTimeControl {
                milliseconds: 180_000,
                increment: Some(2_000),
                moves: None,
            }),
            time_unit: Some(PlayTimeUnit::M),
            increment_unit: Some(PlayTimeUnit::S),
        })
    );
    assert_eq!(
        plan.preferences.game_player2_settings,
        Some(PlayOpponentSettings::Engine {
            time_control: None,
            time_unit: None,
            increment_unit: None,
            engine: None,
            go: PlayGoMode::Time { c: 500 },
            engine_settings: Some(Vec::new()),
        })
    );
    assert_eq!(plan.preferences.game_same_time_control, Some(false));
    assert_eq!(
        plan.preferences.game_opening_book_path,
        Some(Some("/books/book.bin".into()))
    );
    assert_eq!(plan.preferences.game_opening_book_enabled, Some(true));
    assert_eq!(plan.preferences.game_opening_book_max_ply, Some(30));
    assert_eq!(
        plan.preferences.report,
        Some(ReportSettings {
            novelty: true,
            reversed: false,
            variations: true,
            go_mode: ReportGoMode::Time,
            go_value: 500,
            engine: String::new(),
        })
    );

    let shortcuts = plan.preferences.shortcuts.as_ref().unwrap();
    let expected = [
        ("new", "secondary-t"),
        ("close", "secondary-w"),
        ("open", "secondary-o"),
        ("save", "secondary-s"),
        ("copy-pgn", "secondary-k"),
        ("flip", "f"),
        ("forward", "right"),
        ("back", "left"),
        ("go-start", "shift-up"),
        ("go-end", "shift-down"),
        ("delete-move", "delete"),
        ("next-tab", "ctrl-tab"),
        ("previous-tab", "ctrl-shift-tab"),
        ("report", "f12"),
    ];
    assert_eq!(shortcuts.len(), expected.len());
    for (action, binding) in expected {
        assert_eq!(
            shortcuts.get(action).map(String::as_str),
            Some(binding),
            "action {action}"
        );
    }

    // Puzzle settings mapped into GPUI's puzzles.json model.
    assert_eq!(
        plan.puzzles.selected,
        Some(Some(PathBuf::from("/puzzles/standard.duckdb")))
    );
    assert_eq!(plan.puzzles.min_rating, Some(1200));
    assert_eq!(plan.puzzles.max_rating, Some(1800));
    assert_eq!(plan.puzzles.theme, Some(Some("fork".to_string())));
    assert_eq!(plan.puzzles.hide_rating, Some(true));
    assert_eq!(plan.puzzles.progressive, Some(true));
    assert_eq!(plan.puzzles.jump_immediately, Some(false));
    assert_eq!(plan.puzzles.track_time, Some(false));

    // Practice data mapped using ec-practice types.
    assert_eq!(plan.practice.coverage_min_games, Some(25));
    assert_eq!(
        plan.practice.auto_difficulty,
        Some(PracticeAutoDifficulty::Good)
    );

    // Database reference mapped into GPUI's databases.json model.
    assert_eq!(
        plan.databases.reference,
        Some(Some(PathBuf::from("/databases/ref.duckdb")))
    );
    let lichess = plan.database_panel.lichess.as_ref().unwrap();
    assert_eq!(lichess.ratings, Some(vec![1600, 1800]));
    assert_eq!(lichess.speeds, Some(vec!["blitz".to_string()]));
    assert_eq!(lichess.since, chrono::NaiveDate::from_ymd_opt(2020, 1, 1));
    assert_eq!(lichess.color.as_deref(), Some("white"));
    let masters = plan.database_panel.masters.as_ref().unwrap();
    assert_eq!(masters.since, chrono::NaiveDate::from_ymd_opt(2019, 1, 1));
    assert_eq!(masters.moves, Some(12));
    assert!(plan
        .report
        .imported
        .iter()
        .any(|item| item.key == "localStorage.lichess-all-options"));
    assert!(plan
        .report
        .imported
        .iter()
        .any(|item| item.key == "localStorage.lichess-master-options"));

    // Custom directories are all present in the plan with missing detection.
    assert_eq!(plan.custom_directories.len(), 4);
    let document = plan
        .custom_directories
        .iter()
        .find(|directory| directory.key == DirectoryKey::Document)
        .unwrap();
    assert_eq!(document.path, PathBuf::from("/nonexistent/documents"));
    assert!(!document.exists);

    // Recent file is parsed but reported as missing.
    assert_eq!(plan.recent_files.len(), 1);
    assert_eq!(plan.recent_files[0].kind, RecentFileKind::Game);
    assert!(!plan.recent_files[0].exists);
    assert!(skipped_has(
        &plan,
        "localStorage.recent-files[0]",
        |reason| matches!(reason, SkipReason::MissingPath(_))
    ));

    // Unsupported mapped-value gaps and key dispositions.
    assert!(plan.report.unsupported.iter().any(|item| {
        item.key == "localStorage.native-bar" && item.kind == UnsupportedKind::Obsolete
    }));
    assert!(plan
        .report
        .imported
        .iter()
        .any(|item| item.key == "localStorage.sound-collection"));
    assert!(plan
        .report
        .imported
        .iter()
        .any(|item| item.key == "localStorage.sound-volume"));
    assert!(!plan
        .report
        .unsupported
        .iter()
        .any(|item| item.key.starts_with("localStorage.keybinds.")));

    // Mapped keys are imported, obsolete/future keys are not silently dropped.
    assert!(plan
        .report
        .imported
        .iter()
        .any(|item| item.key == "localStorage.piece-set"));
    assert!(plan
        .report
        .imported
        .iter()
        .any(|item| item.key == "localStorage.puzzle-ratings"));
    assert_eq!(
        local_key_metadata("native-bar").unwrap().disposition,
        KeyDisposition::Obsolete
    );
    for key in [
        "letters",
        "show-sidebar",
        "show-tabbar",
        "detached-engine",
        "table-view",
        "game-input-color",
        "game-player1-settings",
        "game-player2-settings",
        "game-same-time-control",
        "game-opening-book-path",
        "game-opening-book-enabled",
        "game-opening-book-max-ply",
        "lichess-all-options",
        "lichess-master-options",
    ] {
        assert_eq!(
            local_key_metadata(key).unwrap().disposition,
            KeyDisposition::Mapped,
            "{key} should be mapped"
        );
    }

    // Resolving against defaults produces valid GPUI preferences.
    let resolved = plan.resolve_preferences(&Default::default());
    assert_eq!(resolved.theme, "walnut");
    assert_eq!(resolved.piece_set, "cburnett");
    assert_eq!(resolved.notation, "letters");
    assert_eq!(resolved.locale, "de");
    assert_eq!(resolved.sound_collection, "standard");
    assert_eq!(resolved.sound_volume, 0.5);
    assert!(!resolved.show_dests);
    assert!(!resolved.show_sidebar);
    assert!(resolved.show_tab_bar);
    assert_eq!(resolved.detached_engine, "/engines/stockfish");
    assert!(resolved.table_view);
    assert_eq!(resolved.game_input_color, GameInputColor::Black);
    assert_eq!(
        resolved.game_player1_settings,
        PlayOpponentSettings::Human {
            name: Some("Alice".into()),
            time_control: Some(PlayTimeControl {
                milliseconds: 180_000,
                increment: Some(2_000),
                moves: None,
            }),
            time_unit: Some(PlayTimeUnit::M),
            increment_unit: Some(PlayTimeUnit::S),
        }
    );
    assert_eq!(
        resolved.game_player2_settings,
        PlayOpponentSettings::Engine {
            time_control: None,
            time_unit: None,
            increment_unit: None,
            engine: None,
            go: PlayGoMode::Time { c: 500 },
            engine_settings: Some(Vec::new()),
        }
    );
    assert!(!resolved.game_same_time_control);
    assert_eq!(
        resolved.game_opening_book_path.as_deref(),
        Some("/books/book.bin")
    );
    assert!(resolved.game_opening_book_enabled);
    assert_eq!(resolved.game_opening_book_max_ply, 30);
    assert!(!resolved.move_highlight);
    assert_eq!(
        resolved.report,
        ReportSettings {
            novelty: true,
            reversed: false,
            variations: true,
            go_mode: ReportGoMode::Time,
            go_value: 500,
            engine: String::new(),
        }
    );
    assert!(plan.report.imported.iter().any(|item| {
        item.key == "localStorage.report-settings"
            && item.detail.contains("preferences.report")
            && item.detail.contains("reversed = false")
    }));
    assert!(!plan
        .report
        .unsupported
        .iter()
        .any(|item| item.key == "localStorage.report-settings"));
    resolved.validate().unwrap();
    assert_eq!(
        plan.report.summary(),
        ec_migration::ImportReportSummary {
            imported: plan.report.imported.len(),
            skipped: plan.report.skipped.len(),
            unsupported: plan.report.unsupported.len(),
        }
    );
}

#[test]
fn invalid_values_are_skipped_individually_without_aborting() {
    let plan = plan_import_json(INVALID).unwrap();
    assert_eq!(plan.preferences.move_highlight, Some(false));
    assert_eq!(plan.preferences.piece_set, None);
    assert_eq!(plan.preferences.notation, None);
    assert_eq!(plan.preferences.show_dests, None);
    assert_eq!(plan.preferences.theme, None);
    assert_eq!(plan.preferences.locale.as_deref(), Some("fr"));
    assert_eq!(plan.puzzles.theme, Some(Some("fork".to_string())));
    assert_eq!(plan.puzzles.min_rating, None);
    assert!(plan.practice.decks.is_empty());

    assert_eq!(
        plan.preferences
            .shortcuts
            .as_ref()
            .unwrap()
            .get("new")
            .map(String::as_str),
        Some("secondary-t")
    );

    for key in [
        "localStorage.piece-set",
        "localStorage.board-image",
        "localStorage.move-notation",
        "localStorage.show-dests",
        "localStorage.sound-volume",
        "localStorage.puzzle-ratings",
        "localStorage.coverage-min-games",
        "localStorage.practice-auto-difficulty",
        "localStorage.document-dir",
        "localStorage.databases-dir",
        "localStorage.mantine-color-scheme",
        "localStorage.windowsState",
        "localStorage.lichess-all-options",
        "localStorage.lichess-master-options",
        "localStorage.recent-files[0]",
        "localStorage.recent-files[1]",
        "localStorage.recent-files[2]",
        "localStorage.keybinds.BROKEN",
        "localStorage.keybinds.SAVE_FILE",
        "localStorage.deck-/games/broken.pgn-0",
        "localStorage.deck-/games/badkey.pgn-not-a-game",
    ] {
        assert!(
            plan.report.skipped.iter().any(|item| item.key == key),
            "expected skipped item for {key}; got {:#?}",
            plan.report.skipped
        );
    }
    assert!(skipped_has(&plan, "localStorage.document-dir", |reason| {
        matches!(reason, SkipReason::EmptyValue)
    }));
    assert!(skipped_has(
        &plan,
        "localStorage.keybinds.SAVE_FILE",
        |reason| matches!(reason, SkipReason::InvalidValue(_))
    ));
}

#[test]
fn unknown_versions_formats_and_malformed_json_are_rejected() {
    let error = plan_import_json(UNKNOWN_VERSION).unwrap_err();
    assert!(
        matches!(
            error,
            MigrationError::UnsupportedVersion {
                found: 2,
                supported: 1
            }
        ),
        "unexpected error: {error}"
    );
    let message = error.to_string();
    assert!(message.contains("version 2"), "{message}");
    assert!(message.contains("supports version 1"), "{message}");

    let error = plan_import_json(WRONG_FORMAT).unwrap_err();
    assert!(matches!(error, MigrationError::InvalidFormat { .. }));

    let error = plan_import_json("{ not json").unwrap_err();
    assert!(matches!(error, MigrationError::InvalidJson(_)));

    let missing = r#"{"format":"encroissant-migration","localStorage":{}}"#;
    assert!(matches!(
        plan_import_json(missing),
        Err(MigrationError::MalformedSnapshot(_))
    ));
    let value: Value = serde_json::from_str(
        r#"{"format":"encroissant-migration","version":1,"exportedAt":"2026-12-19T12:34:56.000Z","localStorage":{}}"#,
    )
    .unwrap();
    assert!(plan_import_value(&value).is_ok());
}

#[test]
fn access_tokens_and_secret_fields_are_dropped_and_reported() {
    let plan = plan_import_json(TOKEN).unwrap();
    let report_json = plan.report.to_json_pretty().unwrap();
    assert!(!report_json.contains("token-secret"));
    let debug_plan = format!("{plan:?}");
    assert!(!debug_plan.contains("token-secret"));
    assert_eq!(plan.preferences.piece_set.as_deref(), Some("staunty"));
    assert_eq!(
        plan.preferences
            .shortcuts
            .as_ref()
            .unwrap()
            .get("new")
            .map(String::as_str),
        Some("secondary-t")
    );
    assert!(plan.tabs.tabs.is_empty());
    assert_eq!(plan.practice.decks.len(), 1);
    assert!(plan
        .practice
        .decks
        .contains_key(&("/games/ok.pgn".to_string(), 0)));

    for key in [
        "localStorage.sessions",
        "localStorage.access-token",
        "localStorage.keybinds.LEAK",
        "localStorage.deck-/games/leak.pgn-0",
        "sessionStorage.sessionToken",
        "trees.tab-1",
        "topLevel.accessToken",
    ] {
        assert!(
            skipped_has(&plan, key, |reason| matches!(
                reason,
                SkipReason::CredentialRejected
            )),
            "expected credential rejection for {key}: {:#?}",
            plan.report.skipped
        );
    }
}

#[test]
fn session_snapshot_imports_tabs_and_ec_domain_trees() {
    let plan = plan_import_json(SESSION).unwrap();
    assert_eq!(plan.tabs.tabs.len(), 3);
    assert_eq!(plan.tabs.active.as_deref(), Some("tab-1"));
    assert_eq!(plan.tabs.tabs[0].id, "tab-1");
    assert_eq!(plan.tabs.tabs[0].name, "Game");
    assert_eq!(plan.tabs.tabs[0].kind, ec_migration::TabKind::Analysis);

    let tab1_tree = plan.tabs.tabs[0].tree.as_ref().unwrap();
    assert!(!tab1_tree.dirty);
    assert_eq!(tab1_tree.practice_path, None);
    assert_eq!(tab1_tree.tree.nodes().len(), 2);
    assert!(tab1_tree.tree.to_pgn().contains("1. e4"));
    let mut tree = tab1_tree.tree.clone();
    tree.forward();
    assert_eq!(tree.nodes()[1].san, "e4");
    assert!(tree.nodes()[1].fen.contains("4P3"));

    let practice_tree = plan.tabs.tabs[1].tree.as_ref().unwrap();
    assert!(practice_tree.dirty);
    assert_eq!(practice_tree.practice_path, Some(vec![0]));

    assert!(plan.tabs.tabs[2].tree.is_none());
    assert!(skipped_has(&plan, "trees.tab-2", |reason| matches!(
        reason,
        SkipReason::MissingTree(id) if id == "tab-2"
    )));

    // Legacy a0 shapes and dtz scores are dropped and reported without
    // rejecting the tree itself.
    assert!(skipped_has(
        &plan,
        "trees.tab-1.state.root.children[0].shapes[0]",
        |reason| matches!(reason, SkipReason::InvalidValue(message) if message.contains("a0"))
    ));
    assert!(plan.report.unsupported.iter().any(|item| {
        item.key == "trees.tab-1.state.root.children[0].score" && item.reason.contains("dtz")
    }));

    // Stored tree fixture parses directly and rejects non-v0 versions.
    let parsed = ec_migration::parse_stored_tree(TREE_FIXTURE).unwrap();
    assert_eq!(parsed.version, Some(0));
    let other_version = TREE_FIXTURE.replace("\"version\": 0", "\"version\": 7");
    assert!(ec_migration::parse_stored_tree(&other_version).is_err());

    // Per-tree invalid version is skipped, not fatal to the snapshot.
    let mut value = snapshot_value(SESSION);
    value["trees"]["tab-1"]["version"] = Value::from(9);
    let plan = plan_import_value(&value).unwrap();
    assert!(plan.tabs.tabs[0].tree.is_none());
    assert!(skipped_has(&plan, "trees.tab-1", |reason| matches!(
        reason,
        SkipReason::UnsupportedTreeVersion(9)
    )));
}

#[test]
fn layout_fixture_maps_wide_and_compact_mosaic_state_to_migrated_tabs() {
    let plan = plan_import_json(LAYOUT).unwrap();
    assert_eq!(plan.tabs.tabs.len(), 2);
    assert_eq!(plan.tabs.active.as_deref(), Some("layout-tab-1"));

    let wide = plan.layout.windows_state.as_ref().expect("wide layout");
    let wide_node = wide.current_node.as_ref().expect("wide node");
    assert_eq!(wide_node.split_at("").map(|(_, pct)| pct), Some(42.0));
    assert_eq!(wide_node.split_at("second").map(|(_, pct)| pct), Some(65.0));
    assert_eq!(
        wide_node.leaves(),
        vec![
            ec_migration::PaneId::Left,
            ec_migration::PaneId::TopRight,
            ec_migration::PaneId::BottomRight,
        ]
    );
    let compact = plan
        .layout
        .compact_windows_state
        .as_ref()
        .expect("compact layout");
    let compact_node = compact.current_node.as_ref().expect("compact node");
    assert_eq!(compact_node.split_at("").map(|(_, pct)| pct), Some(55.0));
    assert_eq!(
        compact_node.leaves(),
        vec![ec_migration::PaneId::Left, ec_migration::PaneId::TopRight]
    );
    let imported = plan
        .report
        .imported
        .iter()
        .find(|item| item.key == "localStorage.windowsState")
        .expect("wide layout imported");
    assert!(imported.detail.contains("layout-tab-1"));
    assert!(imported.detail.contains("layout-tab-2"));
    assert!(plan
        .report
        .imported
        .iter()
        .any(|item| item.key == "localStorage.compactWindowsState"));
    assert!(!plan
        .report
        .unsupported
        .iter()
        .any(|item| item.key.starts_with("localStorage.windowsState")
            || item.key.starts_with("localStorage.compactWindowsState")));

    // The reference writer persists the layouts and validates the trees.
    let root = TempDir::new("layout");
    let mut writer = FileProfileWriter::new(root.path());
    writer.apply(&plan).unwrap();
    let profile = writer.load().unwrap();
    assert_eq!(profile.layout, plan.layout);
    assert_eq!(profile.tabs.len(), 2);
}

#[test]
fn layout_requires_session_tabs_and_skips_invalid_or_orphan_values() {
    // The full fixture has windowsState/compactWindowsState but no session
    // snapshot, so the layouts are skipped with an explicit reason.
    let full = plan_import_json(FULL).unwrap();
    assert!(full.layout.is_empty());
    for key in [
        "localStorage.windowsState",
        "localStorage.compactWindowsState",
    ] {
        assert!(
            skipped_has(&full, key, |reason| matches!(
                reason,
                SkipReason::NoSessionTabs
            )),
            "expected NoSessionTabs for {key}; got {:#?}",
            full.report.skipped
        );
        assert!(!full.report.imported.iter().any(|item| item.key == key));
        assert!(!full.report.unsupported.iter().any(|item| item.key == key));
    }

    let snapshot = snapshot_value(LAYOUT);
    for (key, raw) in [
        ("windowsState", r#"{"currentNode":"unknown"}"#),
        (
            "windowsState",
            r#"{"currentNode":{"direction":"row","first":"left","second":"left"}}"#,
        ),
        (
            "windowsState",
            r#"{"currentNode":{"direction":"row","first":"left","second":"topRight","splitPercentage":150}}"#,
        ),
        ("windowsState", r#"{"direction":"row"}"#),
        ("compactWindowsState", r#"{"currentNode":[1,2]}"#),
    ] {
        let mut value = snapshot.clone();
        set_local(&mut value, key, raw);
        let plan = plan_import_value(&value).unwrap();
        assert!(
            skipped_has(&plan, &format!("localStorage.{key}"), |reason| matches!(
                reason,
                SkipReason::InvalidValue(_)
            )),
            "expected InvalidValue for {key} = {raw}; got {:#?}",
            plan.report.skipped
        );
    }

    // `currentNode: null` is a valid React reset to the default layout.
    let mut value = snapshot.clone();
    set_local(&mut value, "compactWindowsState", r#"{"currentNode":null}"#);
    let plan = plan_import_value(&value).unwrap();
    assert_eq!(
        plan.layout.compact_windows_state,
        Some(ec_migration::LayoutState::new(None))
    );

    // Missing session tabs also skips layouts when the session key is present
    // but empty.
    let mut value = snapshot;
    value["sessionStorage"]["tabs"] = Value::String("[]".into());
    let plan = plan_import_value(&value).unwrap();
    assert!(plan.layout.is_empty());
    assert!(skipped_has(
        &plan,
        "localStorage.windowsState",
        |reason| matches!(reason, SkipReason::NoSessionTabs)
    ));
}

#[test]
fn legacy_shape_fixture_is_recognized_and_rejected_for_gpui() {
    let shape: BoardShape = serde_json::from_str(LEGACY_SHAPE).unwrap();
    assert_eq!(shape.orig, "a0");
    assert_eq!(shape.dest.as_deref(), Some("e4"));
    assert_eq!(shape.brush.as_deref(), Some("green"));
    assert!(shape.modifiers.is_some());
    assert!(shape.piece.is_some());
    assert!(shape.custom_svg.is_some());
    assert!(shape.label.is_some());

    let issue = classify_board_shape(&shape).unwrap_err();
    assert!(matches!(issue, ShapeIssue::LegacySentinel(ref square) if square == "a0"));
    assert!(issue.to_string().contains("a0"));

    let modern = BoardShape {
        orig: "e2".to_string(),
        dest: Some("e4".to_string()),
        brush: Some("green".to_string()),
        modifiers: None,
        piece: None,
        custom_svg: None,
        label: None,
        below: None,
    };
    let markup = classify_board_shape(&modern).unwrap();
    assert_eq!(markup.color, 'G');
    assert_eq!(markup.orig, "e2");
    assert_eq!(markup.dest.as_deref(), Some("e4"));

    let invalid = BoardShape {
        orig: "z9".to_string(),
        dest: None,
        brush: Some("red".to_string()),
        modifiers: None,
        piece: None,
        custom_svg: None,
        label: None,
        below: None,
    };
    assert!(matches!(
        classify_board_shape(&invalid),
        Err(ShapeIssue::InvalidSquare(_))
    ));
}

#[test]
fn keybind_conversion_and_conflict_resolution() {
    use ec_migration::keybinds::convert_tauri_keystroke;

    assert_eq!(convert_tauri_keystroke("mod+t").unwrap(), "secondary-t");
    assert_eq!(convert_tauri_keystroke("cmd+t").unwrap(), "cmd-t");
    assert!(convert_tauri_keystroke("mod+mod+t").is_err());
    assert_eq!(
        convert_tauri_keystroke("ctrl+shift+tab").unwrap(),
        "ctrl-shift-tab"
    );
    assert_eq!(
        convert_tauri_keystroke("shift+arrowup").unwrap(),
        "shift-up"
    );
    assert_eq!(convert_tauri_keystroke("super+o").unwrap(), "cmd-o");
    assert_eq!(convert_tauri_keystroke("arrowright").unwrap(), "right");
    assert_eq!(convert_tauri_keystroke("f12").unwrap(), "f12");
    assert!(convert_tauri_keystroke("bad key").is_err());
    assert!(convert_tauri_keystroke("ctrl+").is_err());
    assert!(convert_tauri_keystroke("shift+ctrl").is_err());

    let mut value = snapshot_value(MINIMAL);
    set_local(
        &mut value,
        "keybinds",
        r#"{"NEW_TAB":{"keys":"mod+t"},"CLOSE_TAB":{"keys":"mod+t"},"MYSTERY":{"keys":"mod+y"}}"#,
    );
    let plan = plan_import_value(&value).unwrap();
    let shortcuts = plan.preferences.shortcuts.as_ref().unwrap();
    // Sorted action order: CLOSE_TAB wins mod+t; NEW_TAB is reported as a conflict.
    assert_eq!(shortcuts.len(), 1);
    assert_eq!(
        shortcuts.get("close").map(String::as_str),
        Some("secondary-t")
    );
    assert!(skipped_has(
        &plan,
        "localStorage.keybinds.NEW_TAB",
        |reason| matches!(reason, SkipReason::Conflict { .. })
    ));
    assert!(skipped_has(
        &plan,
        "localStorage.keybinds.MYSTERY",
        |reason| matches!(reason, SkipReason::UnknownAction(_))
    ));
}

#[test]
fn apply_is_idempotent_and_merges_recent_engines_tabs_and_directories() {
    let profile_dir = TempDir::new("profile");
    let existing_doc = TempDir::new("documents");
    let existing_db = TempDir::new("databases");
    let existing_engines = TempDir::new("engines");
    let existing_puzzles = TempDir::new("puzzles");
    let recent_file = existing_doc.path().join("game.pgn");
    write_file(&recent_file, "[Event \"Recent\"]\n\n1. e4 *\n");
    let engine_bin = existing_engines.path().join("stockfish");
    write_file(&engine_bin, "#!/bin/sh\n");

    // Snapshot with real existing directories and a real recent file.
    let mut snapshot = snapshot_value(FULL);
    set_local(
        &mut snapshot,
        "document-dir",
        &serde_json::to_string(existing_doc.path().to_str().unwrap()).unwrap(),
    );
    set_local(
        &mut snapshot,
        "databases-dir",
        &serde_json::to_string(existing_db.path().to_str().unwrap()).unwrap(),
    );
    set_local(
        &mut snapshot,
        "engines-dir",
        &serde_json::to_string(existing_engines.path().to_str().unwrap()).unwrap(),
    );
    set_local(
        &mut snapshot,
        "puzzles-dir",
        &serde_json::to_string(existing_puzzles.path().to_str().unwrap()).unwrap(),
    );
    set_local(
        &mut snapshot,
        "recent-files",
        &serde_json::to_string(&serde_json::json!([{
            "name": "game",
            "path": recent_file.to_str().unwrap(),
            "type": "game",
            "lastOpened": 1766147696000i64,
        }]))
        .unwrap(),
    );
    let snapshot_plan = plan_import_value(&snapshot).unwrap();
    let document = snapshot_plan
        .custom_directories
        .iter()
        .find(|directory| directory.key == DirectoryKey::Document)
        .unwrap();
    assert!(document.exists);
    assert!(snapshot_plan.recent_files[0].exists);

    // Session plan for tabs/trees.
    let session_plan = plan_import_json(SESSION).unwrap();

    // Manual Tauri app-data folder for engines.
    let app_data = TempDir::new("tauri-app-data");
    write_file(
        &app_data.path().join("engines/engines.json"),
        &serde_json::to_string(&serde_json::json!([
            {
                "type": "local",
                "id": "engine-1",
                "name": "Stockfish",
                "version": "16",
                "path": engine_bin.to_str().unwrap(),
                "enabled": true
            },
            {
                "type": "local",
                "name": "Missing",
                "version": "1",
                "path": existing_engines.path().join("missing-engine").to_str().unwrap()
            },
            {
                "type": "lichess",
                "name": "Lichess Cloud",
                "url": "https://lichess.org"
            }
        ]))
        .unwrap(),
    );
    let folder_plan = plan_tauri_app_data_dir(app_data.path()).unwrap();
    assert_eq!(folder_plan.engines.len(), 3);
    assert!(folder_plan.engines[0].exists);
    assert!(!folder_plan.engines[1].exists);
    assert!(folder_plan.engines[2].exists);
    assert_eq!(folder_plan.engines[2].kind, "lichess");
    assert_eq!(folder_plan.engines[2].url, "https://lichess.org");
    assert!(folder_plan.engines[2].is_remote());

    let mut writer = FileProfileWriter::new(profile_dir.path());
    writer.apply(&snapshot_plan).unwrap();
    let first = writer.load().unwrap();
    assert_eq!(first.preferences.theme, "walnut");
    assert_eq!(first.preferences.piece_set, "cburnett");
    assert_eq!(first.preferences.locale, "de");
    assert_eq!(
        first.preferences.report,
        ReportSettings {
            novelty: true,
            reversed: false,
            variations: true,
            go_mode: ReportGoMode::Time,
            go_value: 500,
            engine: String::new(),
        }
    );
    assert_eq!(first.preferences.recent, vec![recent_file.clone()]);
    assert_eq!(first.directories.len(), 4);
    assert_eq!(
        first.database_panel.lichess.as_ref().unwrap().ratings,
        Some(vec![1600, 1800])
    );
    assert_eq!(
        first.database_panel.masters.as_ref().unwrap().moves,
        Some(12)
    );
    assert_eq!(first.practice.decks.len(), 3);
    let deck = first
        .practice
        .decks
        .get("deck-/games/repertoire.pgn-0")
        .unwrap();
    assert_eq!(deck.positions.len(), 1);
    assert_eq!(deck.positions[0].answer, "Nf3");
    let stored: Value = serde_json::to_value(&first).unwrap();
    assert_eq!(
        stored["practice"]["decks"]["deck-/games/repertoire.pgn-0"]["positions"][0]["answer"],
        Value::String("Nf3".into())
    );
    assert_eq!(
        stored["practice"]["decks"]["deck-/games/repertoire.pgn-0"]["positions"][0]["card"]["due"],
        Value::String("2026-01-15T12:00:00.000Z".into())
    );
    assert_eq!(
        first.directories.get("document-dir"),
        Some(&existing_doc.path().to_path_buf())
    );

    // Importing the same snapshot again yields exactly the same profile.
    writer.apply(&snapshot_plan).unwrap();
    assert_eq!(writer.load().unwrap(), first);

    writer.apply(&session_plan).unwrap();
    let with_tabs = writer.load().unwrap();
    assert_eq!(with_tabs.tabs.len(), 3);
    assert_eq!(with_tabs.active_tab.as_deref(), Some("tab-1"));
    assert!(with_tabs.tabs[0].pgn.as_ref().unwrap().contains("1. e4"));
    assert_eq!(with_tabs.tabs[1].practice_path, Some(vec![0]));
    assert_eq!(with_tabs.practice.coverage_min_games, 25);
    assert_eq!(
        with_tabs.practice.auto_difficulty,
        PracticeAutoDifficulty::Good
    );
    assert_eq!(with_tabs.practice.decks.len(), 3);

    writer.apply(&session_plan).unwrap();
    assert_eq!(writer.load().unwrap(), with_tabs);

    writer.apply(&folder_plan).unwrap();
    let with_engines = writer.load().unwrap();
    assert_eq!(with_engines.preferences.engines, vec![engine_bin.clone()]);
    writer.apply(&folder_plan).unwrap();
    let repeated = writer.load().unwrap();
    assert_eq!(repeated, with_engines);
    assert_eq!(repeated.preferences.engines, vec![engine_bin]);
    assert_eq!(repeated.preferences.recent.len(), 1);
    assert_eq!(repeated.tabs.len(), 3);

    // Merging a patch does not reset unrelated existing preferences.
    let merge_dir = TempDir::new("merge");
    let mut existing = ec_migration::ReferenceProfile::default();
    existing.preferences.theme = "blue".to_string();
    write_file(
        &merge_dir.path().join("migration-profile.json"),
        &serde_json::to_string(&existing).unwrap(),
    );
    let mut merge_writer = FileProfileWriter::new(merge_dir.path());
    let mut partial = snapshot_value(FULL);
    partial["localStorage"]
        .as_object_mut()
        .unwrap()
        .remove("board-image");
    let partial_plan = plan_import_value(&partial).unwrap();
    assert_eq!(partial_plan.preferences.theme, None);
    merge_writer.apply(&partial_plan).unwrap();
    let merged = merge_writer.load().unwrap();
    assert_eq!(merged.preferences.theme, "blue");
    assert_eq!(merged.preferences.piece_set, "cburnett");

    let minimal = plan_import_json(MINIMAL).unwrap();
    merge_writer.apply(&minimal).unwrap();
    assert_eq!(merge_writer.load().unwrap(), merged);
}

#[test]
fn interrupted_writes_leave_old_or_new_consistent_profile() {
    let profile_dir = TempDir::new("interrupt");
    let mut snapshot_a = snapshot_value(FULL);
    set_local(&mut snapshot_a, "board-image", "\"wood.jpg\"");
    let plan_a = plan_import_value(&snapshot_a).unwrap();

    let mut snapshot_b = snapshot_value(FULL);
    set_local(&mut snapshot_b, "board-image", "\"green.png\"");
    let plan_b = plan_import_value(&snapshot_b).unwrap();

    let mut snapshot_c = snapshot_value(FULL);
    set_local(&mut snapshot_c, "board-image", "\"gray.svg\"");
    let plan_c = plan_import_value(&snapshot_c).unwrap();

    let mut writer = FileProfileWriter::new(profile_dir.path());
    writer.apply(&plan_a).unwrap();
    let old = writer.load().unwrap();
    assert_eq!(old.preferences.theme, "walnut");

    writer.set_fault(Some(ApplyFault::BeforeWrite));
    let error = writer.apply(&plan_b).unwrap_err();
    assert!(matches!(
        error,
        MigrationError::SimulatedFailure(ApplyFault::BeforeWrite)
    ));
    assert_eq!(writer.load().unwrap(), old);

    writer.set_fault(Some(ApplyFault::AfterTempWriteBeforeRename));
    let error = writer.apply(&plan_b).unwrap_err();
    assert!(matches!(
        error,
        MigrationError::SimulatedFailure(ApplyFault::AfterTempWriteBeforeRename)
    ));
    assert_eq!(writer.load().unwrap(), old);
    let leftovers: Vec<_> = fs::read_dir(profile_dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .filter(|name| name != "migration-profile.json")
        .collect();
    assert!(leftovers.is_empty(), "temporary files left: {leftovers:?}");

    writer.set_fault(None);
    writer.apply(&plan_b).unwrap();
    let new = writer.load().unwrap();
    assert_eq!(new.preferences.theme, "sage");

    // Failure after rename reports an interruption but leaves the complete new
    // profile in place.
    writer.set_fault(Some(ApplyFault::AfterRename));
    let error = writer.apply(&plan_c).unwrap_err();
    assert!(matches!(
        error,
        MigrationError::SimulatedFailure(ApplyFault::AfterRename)
    ));
    let newest = writer.load().unwrap();
    assert_eq!(newest.preferences.theme, "gray");
    assert_ne!(newest, new);

    writer.set_fault(None);
    writer.apply(&plan_c).unwrap();
    assert_eq!(writer.load().unwrap(), newest);
}

#[test]
fn manual_tauri_folder_import_reads_engines_and_databases_and_reports_storage() {
    let app_data = TempDir::new("manual-folder");
    let engine_bin = app_data.path().join("bin/stockfish");
    write_file(&engine_bin, "#!/bin/sh\n");
    write_file(
        &app_data.path().join("engines/engines.json"),
        &serde_json::to_string(&serde_json::json!([
            {
                "type": "local",
                "id": "react-engine-1",
                "name": "Stockfish",
                "version": "16",
                "path": engine_bin.to_str().unwrap()
            },
            {
                "type": "local",
                "name": "Gone",
                "version": "1",
                "path": app_data.path().join("bin/gone").to_str().unwrap()
            },
            {
                "type": "lichess",
                "name": "Cloud",
                "url": "https://lichess.org"
            },
            {
                "type": "chessdb",
                "id": "cloud-db",
                "name": "ChessDB",
                "url": "https://chessdb.cn",
                "loaded": true,
                "settings": [{"name": "MultiPV", "value": "1"}]
            },
            {
                "type": "local",
                "name": "Leaky",
                "path": app_data.path().join("bin/leak").to_str().unwrap(),
                "accessToken": "token-secret"
            },
            {"type": "mystery"}
        ]))
        .unwrap(),
    );
    write_file(&app_data.path().join("puzzles/standard.duckdb"), "db");
    write_file(&app_data.path().join("puzzles/extra.db3"), "db");
    write_file(&app_data.path().join("puzzles/readme.txt"), "ignore");
    write_file(&app_data.path().join("db/ref.duckdb"), "db");

    let plan = plan_tauri_app_data_dir(app_data.path()).unwrap();
    for key in ["localStorage", "sessionStorage", "trees"] {
        assert!(
            skipped_has(&plan, key, |reason| matches!(
                reason,
                SkipReason::UnavailableOffline(_)
            )),
            "offline storage must be reported for {key}"
        );
    }
    let offline_message = plan
        .report
        .skipped
        .iter()
        .find(|item| item.key == "localStorage")
        .map(|item| item.reason.to_string())
        .unwrap();
    assert!(offline_message.contains("cannot be read"));

    assert_eq!(plan.engines.len(), 4);
    assert_eq!(plan.engines[0].id, "react-engine-1");
    assert_eq!(plan.engines[0].path, engine_bin);
    assert!(plan.engines[0].exists);
    assert!(plan.engines[0].is_local());
    assert!(!plan.engines[1].exists);
    assert_eq!(plan.engines[2].kind, "lichess");
    assert_eq!(plan.engines[2].name, "Cloud");
    assert_eq!(plan.engines[2].url, "https://lichess.org");
    assert!(plan.engines[2].exists);
    assert!(plan.engines[2].is_remote());
    assert_eq!(plan.engines[3].id, "cloud-db");
    assert_eq!(plan.engines[3].kind, "chessdb");
    assert_eq!(plan.engines[3].name, "ChessDB");
    assert_eq!(plan.engines[3].url, "https://chessdb.cn");
    assert_eq!(plan.engines[3].loaded, Some(true));
    assert_eq!(
        plan.engines[3].settings,
        Some(serde_json::json!([{"name": "MultiPV", "value": "1"}]))
    );
    assert!(skipped_has(&plan, "engines/engines.json[1]", |reason| {
        matches!(reason, SkipReason::MissingPath(_))
    }));
    assert!(!plan
        .report
        .unsupported
        .iter()
        .any(|item| { item.key.starts_with("engines/") }));
    assert!(plan
        .report
        .imported
        .iter()
        .any(|item| { item.key == "engines/engines.json[2]" && item.detail.contains("lichess") }));
    assert!(plan
        .report
        .imported
        .iter()
        .any(|item| { item.key == "engines/engines.json[3]" && item.detail.contains("chessdb") }));
    assert!(skipped_has(&plan, "engines/engines.json[4]", |reason| {
        matches!(reason, SkipReason::CredentialRejected)
    }));
    assert!(skipped_has(&plan, "engines/engines.json[5]", |reason| {
        matches!(reason, SkipReason::InvalidValue(_))
    }));
    let report_json = plan.report.to_json_pretty().unwrap();
    assert!(!report_json.contains("token-secret"));

    assert_eq!(
        plan.puzzles.databases,
        Some(vec![
            app_data.path().join("puzzles/extra.db3"),
            app_data.path().join("puzzles/standard.duckdb"),
        ])
    );
    assert_eq!(
        plan.databases.opened,
        vec![app_data.path().join("db/ref.duckdb")]
    );
    assert!(plan.preferences.is_empty());

    // Missing engines/directories are reported, not fatal.
    let empty = TempDir::new("empty-folder");
    let plan = plan_tauri_app_data_dir(empty.path()).unwrap();
    assert!(skipped_has(
        &plan,
        "engines/engines.json",
        |reason| matches!(reason, SkipReason::MissingPath(_))
    ));
    assert!(skipped_has(&plan, "puzzles", |reason| {
        matches!(reason, SkipReason::MissingDirectory(_))
    }));
    assert!(skipped_has(&plan, "db", |reason| matches!(
        reason,
        SkipReason::MissingDirectory(_)
    )));

    assert!(matches!(
        plan_tauri_app_data_dir(&empty.path().join("nope")),
        Err(MigrationError::Io(_))
    ));
}

#[test]
fn exporter_v1_serde_shape_roundtrips_all_snapshot_shapes() {
    let full: ec_migration::MigrationExportV1 = serde_json::from_str(FULL).unwrap();
    assert_eq!(full.format, "encroissant-migration");
    assert_eq!(full.version, 1);
    assert!(full.session_storage.is_none());
    assert!(full.trees.is_none());
    let roundtrip: ec_migration::MigrationExportV1 =
        serde_json::from_str(&serde_json::to_string(&full).unwrap()).unwrap();
    assert_eq!(roundtrip, full);

    let session: ec_migration::MigrationExportV1 = serde_json::from_str(SESSION).unwrap();
    assert!(session.session_storage.is_some());
    assert_eq!(session.trees.as_ref().unwrap().len(), 2);
    assert_eq!(session.missing_trees, Some(vec!["tab-2".to_string()]));
    let tree = session.trees.as_ref().unwrap().get("tab-1").unwrap();
    assert_eq!(tree.version, Some(0));
    let roundtrip: ec_migration::MigrationExportV1 =
        serde_json::from_str(&serde_json::to_string(&session).unwrap()).unwrap();
    assert_eq!(roundtrip, session);
}

#[test]
fn language_maps_supported_tags_and_reports_unsupported() {
    let plan = plan_import_json(FULL).unwrap();
    assert_eq!(plan.preferences.locale.as_deref(), Some("de"));
    assert!(plan
        .report
        .imported
        .iter()
        .any(|item| item.key == "localStorage.i18nextLng" && item.detail.contains("de")));

    for (tag, expected) in [
        ("en-US", "en"),
        ("en_GB", "en-GB"),
        ("de-DE", "de"),
        ("fr-FR", "fr"),
        ("FR", "fr"),
        ("es-ES", "es-ES"),
        ("it-IT", "it-IT"),
        ("pt_PT", "pt-PT"),
        ("pl-PL", "pl-PL"),
        ("ru-RU", "ru-RU"),
        ("uk-UA", "uk-UA"),
        ("be-BY", "be-BY"),
        ("nb-NO", "nb-NO"),
        ("tr-TR", "tr-TR"),
        ("ko-KR", "ko-KR"),
        ("zh-CN", "zh-CN"),
        ("zh-TW", "zh-TW"),
    ] {
        let mut value = snapshot_value(MINIMAL);
        set_local(&mut value, "i18nextLng", tag);
        let plan = plan_import_value(&value).unwrap();
        assert_eq!(
            plan.preferences.locale.as_deref(),
            Some(expected),
            "language tag {tag}"
        );
    }

    // JSON-quoted values are accepted too.
    let mut quoted = snapshot_value(MINIMAL);
    set_local(&mut quoted, "i18nextLng", "\"fr-FR\"");
    assert_eq!(
        plan_import_value(&quoted)
            .unwrap()
            .preferences
            .locale
            .as_deref(),
        Some("fr")
    );

    let unsupported = plan_import_json(LANGUAGE_UNSUPPORTED).unwrap();
    assert_eq!(unsupported.preferences.locale, None);
    let item = unsupported
        .report
        .unsupported
        .iter()
        .find(|item| item.key == "localStorage.i18nextLng")
        .unwrap();
    assert_eq!(item.kind, UnsupportedKind::NotYetSupported);
    assert!(item.reason.contains("ja-JP"), "{}", item.reason);
    assert_eq!(
        unsupported.preferences.piece_set.as_deref(),
        Some("staunty")
    );
    assert_eq!(
        unsupported.resolve_preferences(&Default::default()).locale,
        "en"
    );

    let mut invalid = snapshot_value(MINIMAL);
    set_local(&mut invalid, "i18nextLng", "not a language");
    let plan = plan_import_value(&invalid).unwrap();
    assert_eq!(plan.preferences.locale, None);
    assert!(skipped_has(&plan, "localStorage.i18nextLng", |reason| {
        matches!(reason, SkipReason::InvalidValue(_))
    }));
}

#[test]
fn report_settings_map_react_atom_with_defaults_and_clamping() {
    // Full exporter fixture carries the React atom's default shape.
    let full = plan_import_json(FULL).unwrap();
    let report = full.preferences.report.clone().unwrap();
    assert_eq!(
        report,
        ReportSettings {
            novelty: true,
            reversed: false,
            variations: true,
            go_mode: ReportGoMode::Time,
            go_value: 500,
            engine: String::new(),
        }
    );
    assert_eq!(
        local_key_metadata("report-settings").unwrap().disposition,
        KeyDisposition::Mapped
    );

    // Native camelCase serialization with typed go mode.
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(
        json,
        serde_json::json!({
            "novelty": true,
            "reversed": false,
            "variations": true,
            "goMode": "time",
            "goValue": 500,
            "engine": "",
        })
    );
    let roundtrip: ReportSettings = serde_json::from_value(json).unwrap();
    assert_eq!(roundtrip, report);

    // All three React go modes, with custom values and an engine id.
    for (mode, label, value, expected_mode) in [
        ("Depth", "Depth", 18, ReportGoMode::Depth),
        ("Time", "Time", 1500, ReportGoMode::Time),
        ("Nodes", "Nodes", 2_500_000, ReportGoMode::Nodes),
    ] {
        let raw = format!(
            r#"{{"novelty":false,"reversed":true,"variations":false,"goMode":{{"t":"{label}","c":{value}}},"engine":"engine-1"}}"#
        );
        let mut value_doc = snapshot_value(MINIMAL);
        set_local(&mut value_doc, "report-settings", &raw);
        let plan = plan_import_value(&value_doc).unwrap();
        let settings = plan.preferences.report.as_ref().unwrap();
        assert_eq!(settings.go_mode, expected_mode, "mode {mode}");
        assert_eq!(settings.go_value, value);
        assert!(!settings.novelty);
        assert!(settings.reversed);
        assert!(!settings.variations);
        assert_eq!(settings.engine, "engine-1");
        settings.validate().unwrap();
    }

    // Missing or garbage fields fall back to safe dialog defaults.
    let lenient = ReportSettings::from_react_json(
        r#"{"novelty":"yes","reversed":42,"variations":null,"goMode":{"t":"Bogus","c":9},"engine":false}"#,
    )
    .unwrap();
    assert_eq!(lenient, ReportSettings::default());
    let missing = ReportSettings::from_react_json("{}").unwrap();
    assert_eq!(missing, ReportSettings::default());
    let missing_value = ReportSettings::from_react_json(r#"{"goMode":{"t":"Depth"}}"#).unwrap();
    assert_eq!(missing_value.go_mode, ReportGoMode::Depth);
    assert_eq!(missing_value.go_value, 20);
    let missing_nodes = ReportSettings::from_react_json(r#"{"goMode":{"t":"Nodes"}}"#).unwrap();
    assert_eq!(missing_nodes.go_value, 1_000_000);

    // Out-of-range values clamp to the GPUI-valid range.
    for (raw_c, expected) in [
        ("0", 1),
        ("-5", 1),
        ("0.5", 1),
        ("12.9", 12),
        ("4294967296", u32::MAX),
        ("1e30", u32::MAX),
    ] {
        let raw = format!(r#"{{"goMode":{{"t":"Time","c":{raw_c}}},"engine":"  stockfish  "}}"#);
        let settings = ReportSettings::from_react_json(&raw).unwrap();
        assert_eq!(settings.go_value, expected, "c = {raw_c}");
        assert_eq!(settings.engine, "  stockfish  ");
        settings.validate().unwrap();
    }

    // Garbage go values fall back to the selected mode's default.
    let garbage_c =
        ReportSettings::from_react_json(r#"{"goMode":{"t":"Depth","c":"deep"}}"#).unwrap();
    assert_eq!(garbage_c.go_mode, ReportGoMode::Depth);
    assert_eq!(garbage_c.go_value, 20);

    // Invalid engine ids are dropped to the empty default so the result validates.
    for raw_engine in [
        r#""bad\u0000engine""#.to_string(),
        serde_json::to_string(&"x".repeat(513)).unwrap(),
    ] {
        let raw = format!(r#"{{"engine":{raw_engine}}}"#);
        let settings = ReportSettings::from_react_json(&raw).unwrap();
        assert_eq!(settings.engine, "");
        settings.validate().unwrap();
    }

    // Non-object / malformed JSON skips the key and leaves existing report settings untouched.
    for bad in ["not json", "42", "[]", "null"] {
        let mut value = snapshot_value(MINIMAL);
        set_local(&mut value, "report-settings", bad);
        let plan = plan_import_value(&value).unwrap();
        assert_eq!(plan.preferences.report, None, "raw = {bad}");
        assert!(skipped_has(
            &plan,
            "localStorage.report-settings",
            |reason| matches!(reason, SkipReason::InvalidValue(_))
        ));
    }

    // Garbage fields still import a valid, complete report settings patch.
    let mut garbage = snapshot_value(MINIMAL);
    set_local(
        &mut garbage,
        "report-settings",
        r#"{"novelty":"nope","reversed":null,"variations":0,"goMode":{"t":"Nodes","c":-10},"engine":7}"#,
    );
    let plan = plan_import_value(&garbage).unwrap();
    let settings = plan.preferences.report.as_ref().unwrap();
    assert_eq!(settings.go_mode, ReportGoMode::Nodes);
    assert_eq!(settings.go_value, 1);
    assert!(settings.novelty);
    assert!(settings.reversed);
    assert!(settings.variations);
    assert_eq!(settings.engine, "");
    settings.validate().unwrap();
    assert!(plan.report.imported.iter().any(|item| {
        item.key == "localStorage.report-settings" && item.detail.contains("nodes 1")
    }));

    // Applying preserves report settings and remains idempotent.
    let dir = TempDir::new("report-settings");
    let mut writer = FileProfileWriter::new(dir.path());
    writer.apply(&full).unwrap();
    let stored = writer.load().unwrap();
    assert_eq!(stored.preferences.report, report);
    writer.apply(&full).unwrap();
    assert_eq!(writer.load().unwrap(), stored);
}

#[test]
fn practice_decks_roundtrip_and_malformed_decks_are_skipped() {
    let plan = plan_import_json(FULL).unwrap();
    assert_eq!(plan.practice.decks.len(), 3);
    let deck = plan
        .practice
        .decks
        .get(&("/games/repertoire.pgn".to_string(), 0))
        .unwrap();
    assert_eq!(deck.positions.len(), 1);
    assert_eq!(deck.positions[0].answer, "Nf3");
    assert!(plan
        .practice
        .decks
        .contains_key(&("/games/my-repertoire.pgn".to_string(), 3)));
    assert!(plan.practice.decks.contains_key(&(String::new(), 0)));

    assert_eq!(
        deck_storage_key("/games/repertoire.pgn", 0),
        "deck-/games/repertoire.pgn-0"
    );
    assert_eq!(
        ec_migration::parse_deck_storage_key("deck-/games/repertoire.pgn-0"),
        Some(("/games/repertoire.pgn".to_string(), 0))
    );
    assert_eq!(
        ec_migration::parse_deck_storage_key("deck--0"),
        Some((String::new(), 0))
    );
    assert_eq!(
        ec_migration::parse_deck_storage_key("deck-a-b-7"),
        Some(("a-b".to_string(), 7))
    );
    assert_eq!(ec_migration::parse_deck_storage_key("deck-no-game"), None);
    assert!(plan.report.imported.iter().any(|item| {
        item.key == "localStorage.deck-/games/repertoire.pgn-0"
            && item.detail.contains("1 positions")
    }));

    // ec-practice persistence round-trip.
    let raw = deck.to_storage_json().unwrap();
    assert_eq!(PracticeData::from_storage_json(&raw).unwrap(), *deck);

    // FileProfileWriter writes validated decks idempotently and round-trips
    // through disk.
    let dir = TempDir::new("decks");
    let mut writer = FileProfileWriter::new(dir.path());
    writer.apply(&plan).unwrap();
    let profile = writer.load().unwrap();
    assert_eq!(profile.practice.decks.len(), 3);
    let stored_deck = profile
        .practice
        .decks
        .get("deck-/games/repertoire.pgn-0")
        .unwrap();
    assert_eq!(stored_deck, deck);
    assert_eq!(
        PracticeData::from_storage_json(&serde_json::to_string(stored_deck).unwrap()).unwrap(),
        *stored_deck
    );
    writer.apply(&plan).unwrap();
    assert_eq!(writer.load().unwrap(), profile);
    assert_eq!(
        ec_migration::ReferenceProfile::load_from_dir(dir.path()).unwrap(),
        profile
    );

    // Malformed decks in the real exporter fixture are skipped individually.
    let invalid = plan_import_json(INVALID).unwrap();
    assert!(invalid.practice.decks.is_empty());
    assert!(skipped_has(
        &invalid,
        "localStorage.deck-/games/broken.pgn-0",
        |reason| matches!(reason, SkipReason::InvalidValue(message) if message.contains("invalid practice deck"))
    ));
    assert!(skipped_has(
        &invalid,
        "localStorage.deck-/games/badkey.pgn-not-a-game",
        |reason| matches!(reason, SkipReason::InvalidValue(_))
    ));

    // Non-string deck values are invalid per key, not fatal.
    let mut value = snapshot_value(MINIMAL);
    value["localStorage"]["deck-a.pgn-1"] = Value::from(42);
    let plan = plan_import_value(&value).unwrap();
    assert!(plan.practice.decks.is_empty());
    assert!(skipped_has(
        &plan,
        "localStorage.deck-a.pgn-1",
        |reason| matches!(reason, SkipReason::InvalidValue(_))
    ));
}

#[test]
fn minimal_snapshot_plans_no_changes() {
    let plan = plan_import_json(MINIMAL).unwrap();
    assert!(plan.preferences.is_empty());
    assert!(plan.recent_files.is_empty());
    assert!(plan.custom_directories.is_empty());
    assert!(plan.tabs.tabs.is_empty());
    assert!(plan.report.skipped.is_empty());
    assert!(plan.report.unsupported.is_empty());
    assert!(plan.report.is_clean());
    assert!(plan
        .report
        .to_json_pretty()
        .unwrap()
        .contains("\"skipped\": []"));
}

#[test]
fn sound_collection_and_volume_validate_against_ec_sound() {
    for collection in ec_sound::collections() {
        let mut value = snapshot_value(MINIMAL);
        set_local(
            &mut value,
            "sound-collection",
            &serde_json::to_string(collection.id).unwrap(),
        );
        set_local(&mut value, "sound-volume", "0.25");
        let plan = plan_import_value(&value).unwrap();
        assert_eq!(
            plan.preferences.sound_collection.as_deref(),
            Some(collection.id)
        );
        assert_eq!(plan.preferences.sound_volume, Some(0.25));
    }

    let mut unknown = snapshot_value(MINIMAL);
    set_local(&mut unknown, "sound-collection", "\"not-a-collection\"");
    let plan = plan_import_value(&unknown).unwrap();
    assert_eq!(plan.preferences.sound_collection, None);
    assert!(skipped_has(
        &plan,
        "localStorage.sound-collection",
        |reason| matches!(reason, SkipReason::InvalidValue(_))
    ));

    for bad in ["\"-0.1\"", "\"1.5\"", "\"quiet\""] {
        let mut volume = snapshot_value(MINIMAL);
        set_local(&mut volume, "sound-volume", bad);
        let plan = plan_import_value(&volume).unwrap();
        assert_eq!(plan.preferences.sound_volume, None);
        assert!(skipped_has(
            &plan,
            "localStorage.sound-volume",
            |reason| matches!(reason, SkipReason::InvalidValue(_))
        ));
    }

    // Applying the patch resolves the new sound fields and validates.
    let plan = plan_import_json(FULL).unwrap();
    let existing = ec_migration::GpuiPreferences {
        sound_collection: "piano".into(),
        sound_volume: 0.1,
        ..Default::default()
    };
    let resolved = plan.resolve_preferences(&existing);
    assert_eq!(resolved.sound_collection, "standard");
    assert_eq!(resolved.sound_volume, 0.5);
    resolved.validate().unwrap();

    let mut invalid = existing.clone();
    invalid.sound_collection = "nope".into();
    assert!(invalid.validate().is_err());
    invalid = existing.clone();
    invalid.sound_volume = 2.0;
    assert!(invalid.validate().is_err());
}

#[test]
fn every_tauri_keymap_action_maps_to_a_gpui_action() {
    use ec_migration::keybinds::{tauri_action, TauriAction};

    // Action names from src/state/keybinds.ts.
    let source = include_str!("../../../src/state/keybinds.ts");
    let actions: Vec<&str> = source
        .lines()
        .filter_map(|line| line.trim().split_once(": { name:").map(|(name, _)| name))
        .collect();
    assert_eq!(actions.len(), 37, "{actions:?}");
    for action in actions {
        assert!(
            matches!(tauri_action(action), TauriAction::Mapped(_)),
            "{action} is not mapped"
        );
    }
}

#[test]
fn board_input_appearance_and_privacy_preferences_are_mapped() {
    let plan = plan_import_json(FULL).unwrap();
    let prefs = &plan.preferences;
    assert_eq!(prefs.show_coordinates.as_deref(), Some("edge"));
    assert_eq!(prefs.show_arrows, Some(true));
    assert_eq!(prefs.show_variation_arrows, Some(false));
    assert_eq!(prefs.show_consecutive_arrows, Some(true));
    assert_eq!(prefs.snap_arrows, Some(true));
    assert_eq!(prefs.move_method.as_deref(), Some("drag"));
    assert_eq!(prefs.piece_animation.as_deref(), Some("fast"));
    assert_eq!(prefs.auto_promote, Some(false));
    assert_eq!(prefs.auto_save, Some(true));
    assert_eq!(prefs.preview_board_on_hover, Some(true));
    assert_eq!(prefs.flip_board_after_move, Some(true));
    assert_eq!(prefs.board_scroll, Some(true));
    assert_eq!(prefs.material_display.as_deref(), Some("all"));
    assert_eq!(prefs.default_panel_tab.as_deref(), Some("analysis"));
    assert_eq!(prefs.erase_drawables_on_click, Some(true));
    assert_eq!(prefs.spell_check, Some(true));
    assert_eq!(prefs.move_input, Some(true));
    assert_eq!(prefs.forced_en_passant, Some(true));
    assert_eq!(prefs.app_theme.as_deref(), Some("dark"));
    assert_eq!(prefs.accent_color.as_deref(), Some("violet"));
    assert_eq!(prefs.font_size, Some(110));
    assert_eq!(prefs.board_image.as_deref(), Some("wood.jpg"));
    assert_eq!(prefs.is_3d, Some(false));
    assert_eq!(prefs.telemetry_enabled, Some(false));

    let resolved = plan.resolve_preferences(&Default::default());
    resolved.validate().unwrap();
    assert_eq!(resolved.font_size, 110);
    assert_eq!(resolved.app_theme, "dark");
    assert_eq!(resolved.accent_color, "violet");
    assert_eq!(resolved.board_image, "wood.jpg");
    assert_eq!(resolved.move_method, "drag");
    assert!(!resolved.auto_promote);
    assert!(resolved.board_scroll);

    // The full fixture has no remaining unsupported board/input/appearance keys.
    for key in [
        "mantine-color-scheme",
        "mantine-primary-color",
        "auto-save",
        "default-panel-tab",
        "move-method",
        "piece-animation",
        "move-input",
        "snap-dests",
        "show-arrows",
        "show-consecutive-arrows",
        "show-variation-arrows",
        "erase-drawables-on-click",
        "auto-promote",
        "board-scroll",
        "material-display",
        "forced-ep",
        "show-coordinates-v2",
        "is-3d",
        "preview-board-on-hover",
        "flip-board-after-move",
        "font-size",
        "spell-check",
        "board-image",
    ] {
        assert_eq!(
            local_key_metadata(key).unwrap().disposition,
            KeyDisposition::Mapped,
            "{key}"
        );
        assert!(
            !plan
                .report
                .unsupported
                .iter()
                .any(|item| item.key == format!("localStorage.{key}")),
            "{key} should not be unsupported"
        );
    }
    // LAN notation is now imported too.
    let mut snapshot = snapshot_value(MINIMAL);
    set_local(&mut snapshot, "move-notation", "\"lan\"");
    let plan = plan_import_value(&snapshot).unwrap();
    assert_eq!(plan.preferences.notation.as_deref(), Some("lan"));
}

#[test]
fn licensed_piece_sets_are_imported_and_unlicensed_ones_reported() {
    for piece_set in [
        "anarcandy",
        "fantasy",
        "governor",
        "kiwen-suwi",
        "kosal",
        "libra",
        "spatial",
    ] {
        let mut snapshot = snapshot_value(MINIMAL);
        set_local(&mut snapshot, "piece-set", &format!("\"{piece_set}\""));
        let plan = plan_import_value(&snapshot).unwrap();
        assert_eq!(
            plan.preferences.piece_set.as_deref(),
            Some(piece_set),
            "{piece_set}"
        );
    }
    for piece_set in [
        "alpha",
        "chess7",
        "companion",
        "leipzig",
        "reillycraig",
        "riohacha",
    ] {
        let mut snapshot = snapshot_value(MINIMAL);
        set_local(&mut snapshot, "piece-set", &format!("\"{piece_set}\""));
        let plan = plan_import_value(&snapshot).unwrap();
        assert_eq!(plan.preferences.piece_set, None, "{piece_set}");
        assert!(
            plan.report
                .unsupported
                .iter()
                .any(|item| item.key == "localStorage.piece-set"),
            "{piece_set} should be reported unsupported"
        );
    }
}

#[test]
fn removed_3d_board_and_piece_preferences_map_to_2d_defaults_with_a_reason() {
    for board_image in [
        "Black-White-Aluminium.png",
        "Brushed-Aluminium.png",
        "China-Blue.png",
        "China-Green.png",
        "China-Grey.png",
        "China-Scarlet.png",
        "China-Yellow.png",
        "Classic-Blue.png",
        "Glass.png",
        "Gold-Silver.png",
        "Green-Glass.png",
        "Jade.png",
        "Light-Wood.png",
        "Marble.png",
        "Power-Coated.png",
        "Purple-Black.png",
        "Rosewood.png",
        "Wax.png",
        "Wood-Glass.png",
        "Woodi.png",
    ] {
        let mut snapshot = snapshot_value(MINIMAL);
        set_local(&mut snapshot, "board-image", &format!("\"{board_image}\""));
        let plan = plan_import_value(&snapshot).unwrap();
        assert_eq!(
            plan.preferences.board_image.as_deref(),
            Some("gray.svg"),
            "{board_image}"
        );
        assert_eq!(
            plan.preferences.theme.as_deref(),
            Some("gray"),
            "{board_image}"
        );
        assert!(
            plan.report.unsupported.iter().any(|item| {
                item.key == "localStorage.board-image"
                    && item.reason.contains("removed for licensing")
                    && item.reason.contains("gray.svg")
            }),
            "{board_image} should report the 2D fallback reason"
        );

        let existing = GpuiPreferences {
            board_image: "wood.jpg".into(),
            theme: "walnut".into(),
            ..Default::default()
        };
        let resolved = plan.resolve_preferences(&existing);
        resolved.validate().unwrap();
        assert_eq!(resolved.board_image, "gray.svg");
        assert_eq!(resolved.theme, "gray");
    }

    for piece_set in [
        "Basic",
        "CubesAndPi",
        "Experimental",
        "Glass",
        "Metal",
        "ModernJade",
        "ModernWood",
        "RedVBlue",
        "Staunton",
        "Trimmed",
        "Wood",
    ] {
        let mut snapshot = snapshot_value(MINIMAL);
        set_local(&mut snapshot, "piece-set", &format!("\"{piece_set}\""));
        let plan = plan_import_value(&snapshot).unwrap();
        assert_eq!(
            plan.preferences.piece_set.as_deref(),
            Some("cburnett"),
            "{piece_set}"
        );
        assert!(
            plan.report.unsupported.iter().any(|item| {
                item.key == "localStorage.piece-set"
                    && item.reason.contains("removed for licensing")
                    && item.reason.contains("cburnett")
            }),
            "{piece_set} should report the 2D fallback reason"
        );

        let existing = GpuiPreferences {
            piece_set: "fantasy".into(),
            ..Default::default()
        };
        let resolved = plan.resolve_preferences(&existing);
        resolved.validate().unwrap();
        assert_eq!(resolved.piece_set, "cburnett");
    }
}

#[test]
fn detached_engine_letters_and_sidebar_keys_validate_and_clear() {
    // Full fixture maps both the actual React `letters` key and the legacy
    // `move-notation` alias, plus detached-engine and sidebar visibility.
    let mut snapshot = snapshot_value(FULL);
    set_local(&mut snapshot, "detached-engine", "null");
    set_local(&mut snapshot, "letters", "\"lan\"");
    let plan = plan_import_value(&snapshot).unwrap();
    assert_eq!(plan.preferences.detached_engine.as_deref(), Some(""));
    assert_eq!(plan.preferences.notation.as_deref(), Some("lan"));
    let resolved = plan.resolve_preferences(&Default::default());
    assert_eq!(resolved.detached_engine, "");
    assert_eq!(resolved.notation, "lan");
    resolved.validate().unwrap();

    // The actual `letters` key works on its own (without move-notation).
    let mut snapshot = snapshot_value(FULL);
    snapshot["localStorage"]
        .as_object_mut()
        .unwrap()
        .remove("move-notation");
    set_local(&mut snapshot, "letters", "\"symbols\"");
    let plan = plan_import_value(&snapshot).unwrap();
    assert_eq!(plan.preferences.notation.as_deref(), Some("symbols"));

    // Invalid values are skipped individually and do not abort the import.
    let mut snapshot = snapshot_value(FULL);
    snapshot["localStorage"]
        .as_object_mut()
        .unwrap()
        .remove("move-notation");
    set_local(&mut snapshot, "detached-engine", "\"\"");
    set_local(&mut snapshot, "letters", "\"algebraic\"");
    set_local(&mut snapshot, "show-sidebar", "\"yes\"");
    set_local(&mut snapshot, "show-tabbar", "42");
    let plan = plan_import_value(&snapshot).unwrap();
    assert_eq!(plan.preferences.detached_engine, None);
    assert_eq!(plan.preferences.notation, None);
    assert_eq!(plan.preferences.show_sidebar, None);
    assert_eq!(plan.preferences.show_tab_bar, None);
    for key in [
        "localStorage.detached-engine",
        "localStorage.letters",
        "localStorage.show-sidebar",
        "localStorage.show-tabbar",
    ] {
        assert!(
            plan.report.skipped.iter().any(|item| item.key == key),
            "expected skipped item for {key}"
        );
    }

    // A non-string detached-engine value is rejected; an overlong/control id
    // is also rejected by the preference validator.
    let mut snapshot = snapshot_value(FULL);
    set_local(&mut snapshot, "detached-engine", "42");
    let plan = plan_import_value(&snapshot).unwrap();
    assert_eq!(plan.preferences.detached_engine, None);
    assert!(skipped_has(
        &plan,
        "localStorage.detached-engine",
        |reason| { matches!(reason, SkipReason::InvalidValue(_)) }
    ));

    let prefs = ec_migration::GpuiPreferences {
        detached_engine: "bad\nengine".into(),
        ..Default::default()
    };
    assert!(prefs.validate().is_err());
    let prefs = ec_migration::GpuiPreferences {
        detached_engine: "x".repeat(513),
        ..Default::default()
    };
    assert!(prefs.validate().is_err());
}

#[test]
fn play_setup_and_table_view_keys_map_validate_and_clear() {
    let snapshot = snapshot_value(FULL);
    let plan = plan_import_value(&snapshot).unwrap();
    assert_eq!(
        plan.preferences.game_input_color,
        Some(GameInputColor::Black)
    );
    assert_eq!(plan.preferences.table_view, Some(true));

    // Clearing the opening book path maps `null` to None; resolving over
    // existing preferences clears the stored path.
    let mut snapshot = snapshot_value(FULL);
    set_local(&mut snapshot, "game-opening-book-path", "null");
    set_local(&mut snapshot, "game-input-color", "\"random\"");
    let plan = plan_import_value(&snapshot).unwrap();
    assert_eq!(plan.preferences.game_opening_book_path, Some(None));
    assert_eq!(
        plan.preferences.game_input_color,
        Some(GameInputColor::Random)
    );
    let existing = ec_migration::GpuiPreferences {
        game_opening_book_path: Some("/old/book.bin".into()),
        ..Default::default()
    };
    let resolved = plan.resolve_preferences(&existing);
    assert_eq!(resolved.game_opening_book_path, None);
    assert_eq!(resolved.game_input_color, GameInputColor::Random);

    // Engine opponent settings preserve the React LocalEngine shape and go mode.
    let mut snapshot = snapshot_value(FULL);
    set_local(
        &mut snapshot,
        "game-player2-settings",
        &serde_json::json!({
            "type": "engine",
            "engine": {
                "type": "local",
                "id": "engine-1",
                "name": "Stockfish 17",
                "version": "17",
                "path": "/engines/stockfish",
                "elo": 3500
            },
            "go": {"t": "Depth", "c": 18},
            "engineSettings": [{"name": "MultiPV", "value": 2}]
        })
        .to_string(),
    );
    let plan = plan_import_value(&snapshot).unwrap();
    assert_eq!(
        plan.preferences.game_player2_settings,
        Some(PlayOpponentSettings::Engine {
            time_control: None,
            time_unit: None,
            increment_unit: None,
            engine: Some(PlayEngine {
                kind: "local".into(),
                id: "engine-1".into(),
                name: "Stockfish 17".into(),
                version: "17".into(),
                path: "/engines/stockfish".into(),
                extra: [("elo".to_string(), serde_json::json!(3500))]
                    .into_iter()
                    .collect(),
            }),
            go: PlayGoMode::Depth { c: 18 },
            engine_settings: Some(vec![serde_json::json!({"name": "MultiPV", "value": 2})]),
        })
    );

    // Invalid values are skipped individually without aborting the import.
    let mut snapshot = snapshot_value(FULL);
    set_local(&mut snapshot, "table-view", "\"yes\"");
    set_local(&mut snapshot, "game-input-color", "\"purple\"");
    set_local(
        &mut snapshot,
        "game-player1-settings",
        "{\"type\":\"robot\"}",
    );
    set_local(
        &mut snapshot,
        "game-player2-settings",
        "{\"type\":\"engine\",\"engine\":{\"type\":\"local\",\"path\":\"\"},\"go\":{\"t\":\"Time\",\"c\":1}}",
    );
    set_local(&mut snapshot, "game-same-time-control", "\"yes\"");
    set_local(&mut snapshot, "game-opening-book-path", "\"\"");
    set_local(&mut snapshot, "game-opening-book-enabled", "\"yes\"");
    set_local(&mut snapshot, "game-opening-book-max-ply", "0");
    let plan = plan_import_value(&snapshot).unwrap();
    assert_eq!(plan.preferences.table_view, None);
    assert_eq!(plan.preferences.game_input_color, None);
    assert_eq!(plan.preferences.game_player1_settings, None);
    assert_eq!(plan.preferences.game_player2_settings, None);
    assert_eq!(plan.preferences.game_same_time_control, None);
    assert_eq!(plan.preferences.game_opening_book_path, None);
    assert_eq!(plan.preferences.game_opening_book_enabled, None);
    assert_eq!(plan.preferences.game_opening_book_max_ply, None);
    for key in [
        "localStorage.table-view",
        "localStorage.game-input-color",
        "localStorage.game-player1-settings",
        "localStorage.game-player2-settings",
        "localStorage.game-same-time-control",
        "localStorage.game-opening-book-path",
        "localStorage.game-opening-book-enabled",
        "localStorage.game-opening-book-max-ply",
    ] {
        assert!(
            plan.report.skipped.iter().any(|item| item.key == key),
            "expected skipped item for {key}"
        );
    }

    let invalid = ec_migration::GpuiPreferences {
        game_opening_book_max_ply: 0,
        ..Default::default()
    };
    assert!(invalid.validate().is_err());
    let invalid = ec_migration::GpuiPreferences {
        game_player1_settings: PlayOpponentSettings::Engine {
            time_control: None,
            time_unit: None,
            increment_unit: None,
            engine: Some(PlayEngine::from_path("", "Engine")),
            go: PlayGoMode::Time { c: 500 },
            engine_settings: None,
        },
        ..Default::default()
    };
    assert!(invalid.validate().is_err());
}

#[test]
fn remote_engines_map_chessdb_and_lichess_with_validation() {
    let raw = serde_json::json!([
        {
            "type": "chessdb",
            "id": "db-1",
            "name": "ChessDB",
            "url": "https://chessdb.cn",
            "image": null,
            "loaded": true,
            "enabled": false,
            "go": {"t": "Infinite"},
            "settings": [{"name": "MultiPV", "value": "2"}]
        },
        {
            "type": "lichess",
            "id": "lc-1",
            "name": "Lichess Cloud",
            "url": "https://lichess.org",
            "loaded": null
        },
        {"type": "lichess", "name": "", "url": "https://lichess.org"},
        {"type": "chessdb", "name": "Bad", "url": "   "}
    ]);
    let mut report = ec_migration::ImportReport::default();
    let entries =
        ec_migration::engines::plan_engines_value(&raw, "engines/engines.json", &mut report);
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].kind, "chessdb");
    assert_eq!(entries[0].id, "db-1");
    assert_eq!(entries[0].url, "https://chessdb.cn");
    assert!(!entries[0].enabled);
    assert_eq!(entries[0].go, Some(serde_json::json!({"t": "Infinite"})));
    assert_eq!(
        entries[0].settings,
        Some(serde_json::json!([{"name": "MultiPV", "value": "2"}]))
    );
    assert_eq!(entries[1].kind, "lichess");
    assert_eq!(entries[1].name, "Lichess Cloud");
    assert_eq!(entries[1].loaded, None);
    assert!(report.unsupported.is_empty());
    assert!(skipped_has(
        &ImportPlan {
            report: report.clone(),
            ..Default::default()
        },
        "engines/engines.json[2]",
        |reason| matches!(reason, SkipReason::InvalidValue(message) if message.contains("name and url"))
    ));
    assert!(skipped_has(
        &ImportPlan {
            report,
            ..Default::default()
        },
        "engines/engines.json[3]",
        |reason| matches!(reason, SkipReason::InvalidValue(message) if message.contains("name and url"))
    ));
}

#[test]
fn auto_save_false_is_preserved_from_snapshot() {
    let mut snapshot = snapshot_value(FULL);
    set_local(&mut snapshot, "auto-save", "false");
    let plan = plan_import_value(&snapshot).unwrap();
    assert_eq!(plan.preferences.auto_save, Some(false));
    let dir = TempDir::new("auto-save-false");
    let mut writer = FileProfileWriter::new(dir.path());
    writer.apply(&plan).unwrap();
    let profile = writer.load().unwrap();
    assert!(!profile.preferences.auto_save);
}
