use super::*;
use ec_db::{DbService, GameQuery, GameSort, QueryOptions, SortDirection};
use gpui::TestAppContext;
use std::sync::Arc;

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

fn open_database_workspace<'a>(
    cx: &'a mut TestAppContext,
    profile: &Path,
) -> (Entity<Workspace>, &'a mut VisualTestContext) {
    cx.update(bind_keys);
    let profile = profile.to_path_buf();
    cx.add_window_view(move |window, cx| {
        let mut view = Workspace::new_with_profile_dir(cx, profile.clone());
        view.load_database_state_from_dir(profile, cx);
        view.fide_http = Arc::new(OfflineHttp);
        view.focus.focus(window, cx);
        view
    })
}

fn all_games_query() -> GameQuery {
    GameQuery {
        options: Some(QueryOptions {
            skip_count: true,
            page: None,
            page_size: None,
            sort: GameSort::Id,
            direction: SortDirection::Asc,
        }),
        ..Default::default()
    }
}

#[gpui::test]
fn databases_import_browse_edit_export_cancel_and_reopen(cx: &mut TestAppContext) {
    let profile = tempfile::tempdir().unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let pgn = scratch.path().join("fixture.pgn");
    std::fs::write(&pgn, FIXTURE_PGN).unwrap();
    let (workspace, cx) = open_database_workspace(cx, profile.path());

    // Import into a disposable DuckDB database.
    workspace.update(cx, |view, cx| {
        view.database_start_import_files(
            vec![pgn.clone()],
            "Acceptance DB".into(),
            "Round 4".into(),
            cx,
        );
    });
    wait_until(cx, &workspace, |view, _| {
        view.databases.entries.iter().any(|entry| {
            entry
                .info
                .as_ref()
                .is_some_and(|info| !info.needs_conversion && info.title == "Acceptance DB")
        })
    });
    let db_path = workspace.read_with(cx, |view, _| {
        view.databases
            .entries
            .iter()
            .find(|entry| {
                entry
                    .info
                    .as_ref()
                    .is_some_and(|info| info.title == "Acceptance DB")
            })
            .unwrap()
            .path
            .clone()
    });
    assert!(db_path.starts_with(profile.path().join("databases")));

    // Open the database view and browse games/players/tournaments via the UI.
    workspace.update(cx, |view, cx| view.database_open_view(db_path.clone(), cx));
    wait_for_bounds(cx, "db-game-row-0");
    click(cx, "db-tab-players");
    wait_for_bounds(cx, "db-player-row-0");
    click(cx, "db-player-row-0");
    wait_for_bounds(cx, "db-player-card");
    click(cx, "db-tab-tournaments");
    wait_for_bounds(cx, "db-tournament-row-0");
    let alpha_id = workspace.read_with(cx, |view, _| {
        let service = Arc::clone(&view.databases.service);
        let games = service
            .runtime
            .block_on(async {
                service
                    .db
                    .get_games(db_path.clone(), all_games_query())
                    .await
            })
            .unwrap();
        games
            .data
            .iter()
            .find(|game| game.event == "Alpha")
            .unwrap()
            .id
    });
    let row = cx.debug_bounds("db-tournament-row-0").unwrap();
    cx.simulate_click(
        gpui::point(
            row.origin.x + gpui::px(48.0),
            row.origin.y + row.size.height / 2.0,
        ),
        Default::default(),
    );
    cx.run_until_parked();
    let tournament_selector: &'static str =
        Box::leak(format!("db-tournament-game-{alpha_id}").into_boxed_str());
    wait_for_bounds(cx, tournament_selector);
    click(cx, "db-tab-games");
    wait_for_bounds(cx, "db-game-row-0");

    // Edit a game: open it, play a move and save back to DuckDB.
    workspace.update(cx, |view, cx| view.database_open_game_index(0, cx));
    wait_until(cx, &workspace, |view, cx| {
        view.page == crate::Page::Board && view.documents[view.game].read(cx).database.is_some()
    });
    let game_id = workspace.read_with(cx, |view, cx| {
        view.documents[view.game]
            .read(cx)
            .database
            .as_ref()
            .unwrap()
            .game_id
    });
    workspace.update(cx, |view, cx| {
        let doc = view.documents[view.game].clone();
        let mut tree = doc.read(cx).tree.clone();
        while let Some(&child) = tree.nodes()[tree.current()].children.first() {
            tree.select(child);
        }
        doc.update(cx, |doc, _| doc.tree = tree);
        view.play("Nf3", cx);
        view.save_document_to_database(cx);
    });
    wait_until(cx, &workspace, |view, cx| {
        let doc = view.documents[view.game].read(cx);
        !doc.saving && !doc.dirty()
    });
    let saved = workspace.read_with(cx, |view, _| {
        let service = Arc::clone(&view.databases.service);
        service.runtime.block_on(async {
            service
                .db
                .get_games(db_path.clone(), all_games_query())
                .await
                .unwrap()
        })
    });
    let edited = saved.data.iter().find(|game| game.id == game_id).unwrap();
    assert!(edited.moves.contains("Nf3"), "moves: {}", edited.moves);

    // Export a collection of one game to a new PGN file.
    let collection = scratch.path().join("collection.pgn");
    workspace.update(cx, |view, cx| {
        view.export_collection_to_pgn(db_path.clone(), vec![game_id], collection.clone(), cx);
    });
    wait_until(cx, &workspace, |_, _| collection.exists());
    let exported = std::fs::read_to_string(&collection).unwrap();
    assert!(exported.contains("Nf3"), "{exported}");
    assert_eq!(exported.matches("[Event ").count(), 1);

    // Cancel a long import midway, then reopen the partial database.
    let many = scratch.path().join("many.pgn");
    let mut many_pgn = String::new();
    for _ in 0..10_050 {
        many_pgn.push_str("[White \"A\"]\n[Black \"B\"]\n[Result \"*\"]\n\n1. e4 *\n\n");
    }
    std::fs::write(&many, many_pgn).unwrap();
    workspace.update(cx, |view, cx| {
        view.databases.cancel_after_games = Some(10_000);
        view.database_start_import_files(
            vec![many.clone()],
            "Cancelled Acceptance".into(),
            String::new(),
            cx,
        );
    });
    wait_until(cx, &workspace, |view, _| {
        view.databases.entries.iter().any(|entry| {
            entry.info.as_ref().is_some_and(|info| {
                info.title == "Cancelled Acceptance" && info.game_count == 10_000
            })
        })
    });
    let cancelled = workspace.read_with(cx, |view, _| {
        view.databases
            .entries
            .iter()
            .find(|entry| {
                entry
                    .info
                    .as_ref()
                    .is_some_and(|info| info.title == "Cancelled Acceptance")
            })
            .unwrap()
            .path
            .clone()
    });
    assert!(cancelled.exists());
    workspace.update(cx, |view, cx| {
        view.database_open_view(cancelled.clone(), cx)
    });
    wait_for_bounds(cx, "db-game-row-0");
    let cancelled_count = workspace.read_with(cx, |view, _| {
        let service = Arc::clone(&view.databases.service);
        service.runtime.block_on(async {
            service
                .db
                .get_db_info(cancelled.clone())
                .await
                .unwrap()
                .game_count
        })
    });
    assert_eq!(cancelled_count, 10_000);

    // Position search: without the AIX extension the panel must explain why
    // instead of failing silently.
    let has_extension =
        workspace.read_with(cx, |view, _| view.databases.service.extension.is_some());
    if !has_extension {
        workspace.update(cx, |view, cx| {
            view.database_set_reference(Some(db_path.clone()), cx);
            let doc = view.documents[view.game].clone();
            let mut tree = ec_domain::Tree::parse("1. e4 e5 *").unwrap();
            let child = tree.nodes()[0].children[0];
            tree.select(child);
            doc.update(cx, |doc, _| doc.tree = tree);
            view.page = crate::Page::Board;
            view.panel_tab = crate::PanelTab::Database;
            view.refresh(false, cx);
        });
        wait_until(cx, &workspace, |view, _| {
            view.databases.panel_stats_error().is_some()
        });
        let error = workspace.read_with(cx, |view, _| view.databases.panel_stats_error().unwrap());
        assert!(error.contains("AIX extension"), "{error}");
    }

    // Reopen the profile in a fresh workspace: both databases are still listed.
    // The first one has to release the files, which Windows locks.
    workspace.read_with(cx, |view, _| view.databases.service.db.clear_all_caches());
    let profile_dir = profile.path().to_path_buf();
    let (reopened, cx) = cx.add_window_view(move |window, cx| {
        let mut view = Workspace::new_with_profile_dir(cx, profile_dir.clone());
        view.load_database_state_from_dir(profile_dir, cx);
        view.focus.focus(window, cx);
        view
    });
    wait_until(cx, &reopened, |view, _| {
        view.databases
            .entries
            .iter()
            .any(|entry| entry.path == cancelled)
    });
    reopened.update(cx, |view, cx| {
        view.database_open_view(cancelled.clone(), cx)
    });
    wait_for_bounds(cx, "db-game-row-0");
    let _ = DbService::default();
}
