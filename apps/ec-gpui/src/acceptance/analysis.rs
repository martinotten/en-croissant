use super::*;
#[cfg(unix)]
use crate::pages::analysis_panel::TabEngineSettings;
#[cfg(unix)]
use ec_domain::Tree;
use gpui::TestAppContext;

const ANNOTATED_PGN: &str = "[Event \"Gate\"]\n[White \"Alice\"]\n[Black \"Bob\"]\n[Result \"*\"]\n\n1. e4 {Opening comment} e5 (1... c5 {Sicilian} 2. Nf3) 2. Nf3! $14 {Spanish-ish} *\n";

fn annotated_file(dir: &Path) -> PathBuf {
    let path = dir.join("annotated.pgn");
    std::fs::write(&path, ANNOTATED_PGN).unwrap();
    path
}

#[gpui::test]
fn analysis_gate_edit_save_reopen_undo_redo_and_failures(cx: &mut TestAppContext) {
    let profile = crate::canonical_tempdir().unwrap();
    let scratch = crate::canonical_tempdir().unwrap();
    let path = annotated_file(scratch.path());
    let (workspace, cx) = open_workspace(cx, profile.path(), PanelTab::Annotate);
    workspace.update(cx, |view, cx| view.load_game(Some(path.clone()), 0, cx));
    wait_until(cx, &workspace, |view, cx| {
        view.documents[view.game].read(cx).path.as_deref() == Some(path.as_path())
            && view.tree(cx).nodes().len() > 1
    });
    click(cx, "panel-tab-annotate");
    workspace.read_with(cx, |view, cx| {
        let tree = view.tree(cx);
        assert_eq!(tree.nodes()[0].children.len(), 1);
        let e4 = tree.nodes()[0].children[0];
        assert_eq!(tree.nodes()[e4].san, "e4");
        assert_eq!(tree.nodes()[e4].children.len(), 2, "mainline + variation");
        assert!(
            tree.nodes()[e4]
                .comments
                .join(" ")
                .contains("Opening comment")
        );
        let e5 = tree.nodes()[e4].children[0];
        assert_eq!(tree.nodes()[e5].san, "e5");
        let nf3 = tree.nodes()[e5].children[0];
        assert_eq!(tree.nodes()[nf3].san, "Nf3");
        assert!(tree.nodes()[nf3].comments.join(" ").contains("Spanish-ish"));
        assert!(tree.nodes()[nf3].nags.contains(&1));
        assert!(tree.nodes()[nf3].nags.contains(&14));
    });

    // Edit the mainline move by clicking on the board: 2... Nc6.
    cx.simulate_keystrokes("end");
    cx.run_until_parked();
    let b8 = cx.debug_bounds("b8").unwrap().center();
    let c6 = cx.debug_bounds("c6").unwrap().center();
    cx.simulate_click(b8, Default::default());
    cx.run_until_parked();
    cx.simulate_click(c6, Default::default());
    cx.run_until_parked();
    workspace.read_with(cx, |view, cx| {
        let tree = view.tree(cx);
        assert_eq!(tree.nodes()[tree.current()].san, "Nc6");
    });

    // Add a new variation after 1. e4: 1... d5.
    cx.simulate_keystrokes("home right");
    cx.run_until_parked();
    workspace.read_with(cx, |view, cx| {
        let tree = view.tree(cx);
        assert_eq!(tree.nodes()[tree.current()].san, "e4");
    });
    let d7 = cx.debug_bounds("d7").unwrap().center();
    let d5 = cx.debug_bounds("d5").unwrap().center();
    cx.simulate_click(d7, Default::default());
    cx.run_until_parked();
    cx.simulate_click(d5, Default::default());
    cx.run_until_parked();
    workspace.read_with(cx, |view, cx| {
        let tree = view.tree(cx);
        assert_eq!(tree.nodes()[tree.current()].san, "d5");
        let e4 = tree.nodes()[0].children[0];
        assert_eq!(tree.nodes()[e4].children.len(), 3, "new variation added");
    });

    // Comment in the editor on the new variation.
    let comment = cx.debug_bounds("comment").unwrap().center();
    cx.simulate_click(comment, Default::default());
    cx.simulate_input("Variation note ♟");
    cx.run_until_parked();
    // Blur the editor and annotate the node with a NAG (!) and an arrow.
    let a3 = cx.debug_bounds("a3").unwrap().center();
    cx.simulate_click(a3, Default::default());
    cx.run_until_parked();
    cx.simulate_keystrokes("2");
    cx.run_until_parked();
    let d2 = cx.debug_bounds("d2").unwrap().center();
    let d4 = cx.debug_bounds("d4").unwrap().center();
    cx.simulate_mouse_down(d2, gpui::MouseButton::Right, Default::default());
    cx.simulate_mouse_up(d4, gpui::MouseButton::Right, Default::default());
    cx.run_until_parked();
    workspace.read_with(cx, |view, cx| {
        let tree = view.tree(cx);
        let node = &tree.nodes()[tree.current()];
        assert!(node.comments.join(" ").contains("Variation note ♟"));
        assert!(node.nags.contains(&1), "NAG added: {:?}", node.nags);
        assert!(
            node.comments.iter().any(|c| c.contains("[%cal Gd2d4]")),
            "arrow shape saved: {:?}",
            node.comments
        );
    });

    // Undo/redo the arrow annotation.
    cx.simulate_keystrokes(shortcut!("z"));
    cx.run_until_parked();
    workspace.read_with(cx, |view, cx| {
        let tree = view.tree(cx);
        assert!(
            !tree.nodes()[tree.current()]
                .comments
                .iter()
                .any(|c| c.contains("[%cal Gd2d4]")),
            "undo removes arrow"
        );
    });
    cx.simulate_keystrokes(shortcut!("shift-z"));
    cx.run_until_parked();
    workspace.read_with(cx, |view, cx| {
        let tree = view.tree(cx);
        assert!(
            tree.nodes()[tree.current()]
                .comments
                .iter()
                .any(|c| c.contains("[%cal Gd2d4]")),
            "redo restores arrow"
        );
    });

    // Save in place and verify the file contains every edit.
    cx.simulate_keystrokes(shortcut!("s"));
    wait_until(cx, &workspace, |view, cx| {
        let doc = view.documents[view.game].read(cx);
        !doc.saving && !view.dirty(view.game, cx)
    });
    let saved = std::fs::read_to_string(&path).unwrap();
    assert!(saved.contains("Nc6"), "{saved}");
    assert!(saved.contains("d5"), "{saved}");
    assert!(saved.contains("Variation note ♟"), "{saved}");
    assert!(saved.contains("$1"), "{saved}");
    assert!(saved.contains("[%cal Gd2d4]"), "{saved}");
    assert!(
        saved.contains("c5"),
        "original variation preserved: {saved}"
    );
    let saved_pgn = workspace.read_with(cx, |view, cx| view.tree(cx).to_pgn());

    // Reopen the file in a fresh profile: no variations or annotations lost.
    let reopened_profile = crate::canonical_tempdir().unwrap();
    let (reopened, cx) = open_workspace(cx, reopened_profile.path(), PanelTab::Annotate);
    reopened.update(cx, |view, cx| view.load_game(Some(path.clone()), 0, cx));
    wait_until(cx, &reopened, |view, cx| {
        view.documents[view.game].read(cx).path.as_deref() == Some(path.as_path())
            && view.tree(cx).nodes().len() > 1
    });
    reopened.read_with(cx, |view, cx| {
        let tree = view.tree(cx);
        assert_eq!(tree.to_pgn(), saved_pgn);
        let e4 = tree.nodes()[0].children[0];
        assert_eq!(tree.nodes()[e4].children.len(), 3);
        let d5 = tree.nodes()[e4]
            .children
            .iter()
            .copied()
            .find(|&id| tree.nodes()[id].san == "d5")
            .expect("d5 variation");
        assert!(
            tree.nodes()[d5]
                .comments
                .join(" ")
                .contains("Variation note ♟")
        );
        assert!(tree.nodes()[d5].nags.contains(&1));
        assert!(
            tree.nodes()[d5]
                .comments
                .iter()
                .any(|c| c.contains("[%cal Gd2d4]"))
        );
    });

    // Failed write on a read-only target reports an error and keeps dirty state.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut permissions = std::fs::metadata(&path).unwrap().permissions();
        permissions.set_readonly(true);
        std::fs::set_permissions(&path, permissions).unwrap();
        let before = std::fs::read(&path).unwrap();
        reopened.update(cx, |view, cx| {
            view.change(|tree| tree.toggle_nag(2), cx);
        });
        cx.update(|window, cx| {
            reopened.update(cx, |view, cx| view.focus.focus(window, cx));
        });
        cx.simulate_keystrokes(shortcut!("s"));
        cx.run_until_parked();
        assert!(cx.debug_bounds("file-dialog").is_some());
        reopened.read_with(cx, |view, cx| {
            assert!(view.dirty(view.game, cx));
            assert!(view.message.contains("read-only"), "{}", view.message);
        });
        assert_eq!(std::fs::read(&path).unwrap(), before);
        click(cx, "file-dialog-cancel");
        assert!(cx.debug_bounds("file-dialog").is_none());
        reopened.read_with(cx, |view, cx| assert!(view.dirty(view.game, cx)));

        // Dirty close confirmation: cancel keeps the tab and edits.
        cx.simulate_keystrokes(shortcut!("w"));
        cx.run_until_parked();
        assert!(cx.debug_bounds("confirm-dialog").is_some());
        click(cx, "confirm-cancel");
        assert!(cx.debug_bounds("confirm-dialog").is_none());
        reopened.read_with(cx, |view, cx| {
            assert_eq!(view.documents.len(), 2);
            assert!(view.dirty(view.game, cx));
        });
        // Discarding closes the tab.
        cx.simulate_keystrokes(shortcut!("w"));
        cx.run_until_parked();
        click(cx, "confirm-discard");
        reopened.read_with(cx, |view, cx| {
            assert_eq!(view.documents.len(), 1);
            assert_eq!(view.tree(cx), &Tree::default());
        });

        let mut permissions = std::fs::metadata(&path).unwrap().permissions();
        permissions.set_mode(0o644);
        std::fs::set_permissions(&path, permissions).unwrap();
    }
}

#[cfg(unix)]
fn scripted_engine(dir: &Path) -> PathBuf {
    write_script(
        dir,
        "acceptance-engine.sh",
        r#"#!/bin/sh
while IFS= read -r cmd; do
  case "$cmd" in
    uci) printf 'id name AcceptanceEngine\nuciok\n' ;;
    isready) printf 'readyok\n' ;;
    go*)
      printf 'info depth 4 seldepth 8 multipv 1 score cp 25 nodes 1000 nps 2000 pv e7e5 g1f3\n'
      ;;
    quit) exit 0 ;;
  esac
done
"#,
    )
}

#[cfg(unix)]
#[gpui::test]
fn two_tabs_analyse_independently(cx: &mut TestAppContext) {
    let profile = crate::canonical_tempdir().unwrap();
    let scratch = crate::canonical_tempdir().unwrap();
    let engine = scripted_engine(scratch.path());
    let game_a = scratch.path().join("a.pgn");
    let game_b = scratch.path().join("b.pgn");
    std::fs::write(&game_a, "[Event \"A\"]\n\n1. e4 *\n").unwrap();
    std::fs::write(&game_b, "[Event \"B\"]\n\n1. d4 *\n").unwrap();

    let (workspace, cx) = open_workspace(cx, profile.path(), PanelTab::Analysis);
    workspace.update(cx, |view, cx| {
        view.load_game(Some(game_a.clone()), 0, cx);
    });
    wait_until(cx, &workspace, |view, cx| {
        view.documents[view.game].read(cx).path.as_deref() == Some(game_a.as_path())
    });
    let index_a = workspace.read_with(cx, |view, _| view.game);
    workspace.update(cx, |view, cx| {
        view.load_game(Some(game_b.clone()), 0, cx);
    });
    wait_until(cx, &workspace, |view, cx| {
        view.documents[view.game].read(cx).path.as_deref() == Some(game_b.as_path())
    });
    let index_b = workspace.read_with(cx, |view, _| view.game);
    assert_ne!(index_a, index_b);
    workspace.update(cx, |view, cx| {
        for index in [index_a, index_b] {
            view.documents[index].update(cx, |doc, _| {
                while let Some(&child) = doc.tree.nodes()[doc.tree.current()].children.first() {
                    doc.tree.select(child);
                }
            });
        }
    });
    let fen_a = workspace.read_with(cx, |view, cx| view.documents[index_a].read(cx).tree.fen());
    let fen_b = workspace.read_with(cx, |view, cx| view.documents[index_b].read(cx).tree.fen());
    assert_ne!(fen_a, fen_b);
    workspace.update(cx, |view, cx| {
        view.engines = vec![crate::pages::engines::EngineProfile {
            id: "acceptance".into(),
            name: "AcceptanceEngine".into(),
            path: engine.clone(),
            settings: vec![crate::pages::engines::EngineSetting {
                name: "MultiPV".into(),
                value: serde_json::json!(1),
            }],
            loaded: true,
            ..Default::default()
        }];
        view.page = crate::Page::Board;
        view.panel_tab = PanelTab::Analysis;
        view.set_analysis_tab(crate::review::AnalysisTab::Engines, cx);
        view.switch(index_a, cx);
    });
    cx.run_until_parked();
    // Enable analysis only on tab A.
    workspace.update(cx, |view, cx| {
        view.analysis_toggle_engine("acceptance".into(), cx)
    });
    wait_until(cx, &workspace, |view, _| {
        view.analysis_panel
            .runs
            .iter()
            .any(|run| run.key == "acceptance" && !run.lines.is_empty())
    });
    workspace.read_with(cx, |view, cx| {
        let doc = view.documents[index_a].read(cx);
        let settings = doc.analysis_engines.get("acceptance").unwrap();
        assert!(settings.enabled);
        let doc_b = view.documents[index_b].read(cx);
        assert!(
            !doc_b
                .analysis_engines
                .get("acceptance")
                .is_some_and(|s| s.enabled),
            "tab B must stay independently disabled"
        );
    });
    // Switching to tab B stops A's engine and does not start B's.
    workspace.update(cx, |view, cx| view.switch(index_b, cx));
    cx.run_until_parked();
    workspace.read_with(cx, |view, _| {
        assert!(
            view.analysis_panel.runs.is_empty(),
            "tab B has no enabled engine"
        );
    });
    // Enable analysis on tab B; switching back restores tab A's enabled state.
    workspace.update(cx, |view, cx| {
        view.analysis_toggle_engine("acceptance".into(), cx)
    });
    wait_until(cx, &workspace, |view, _| {
        view.analysis_panel
            .runs
            .iter()
            .any(|run| run.key == "acceptance" && !run.lines.is_empty())
    });
    workspace.update(cx, |view, cx| view.switch(index_a, cx));
    wait_until(cx, &workspace, |view, _| {
        view.analysis_panel
            .runs
            .iter()
            .any(|run| run.key == "acceptance" && !run.lines.is_empty())
    });
    workspace.read_with(cx, |view, _| {
        let logged: Vec<&str> = view
            .engine_logs
            .iter()
            .filter(|line| line.kind == crate::logs::LogKind::Gui)
            .map(|line| line.value.as_str())
            .collect();
        assert!(
            logged.iter().any(|line| line.contains(&fen_a)),
            "tab A fen was searched: {logged:?}"
        );
        assert!(
            logged.iter().any(|line| line.contains(&fen_b)),
            "tab B fen was searched: {logged:?}"
        );
    });
    // Trees remain independent.
    workspace.update(cx, |view, cx| {
        view.play("e5", cx);
    });
    cx.run_until_parked();
    workspace.read_with(cx, |view, cx| {
        assert_eq!(view.documents[index_a].read(cx).tree.nodes()[1].san, "e4");
        assert_eq!(view.documents[index_a].read(cx).tree.nodes().len(), 3);
        assert_eq!(view.documents[index_b].read(cx).tree.nodes()[1].san, "d4");
        assert_eq!(view.documents[index_b].read(cx).tree.nodes().len(), 2);
    });
    let _ = TabEngineSettings::for_engine(&crate::pages::engines::EngineProfile::default());
    workspace.update(cx, |view, _| view.analysis_shutdown());
}

#[gpui::test]
fn auto_save_debounce_pauses_on_external_change_and_overwrites_on_click(cx: &mut TestAppContext) {
    let profile = crate::canonical_tempdir().unwrap();
    let scratch = crate::canonical_tempdir().unwrap();
    let path = scratch.path().join("auto-save.pgn");
    let original =
        "[Event \"Auto Save\"]\n[White \"Alice\"]\n[Black \"Bob\"]\n[Result \"*\"]\n\n1. e4 *\n";
    std::fs::write(&path, original).unwrap();
    let (workspace, cx) = open_workspace(cx, profile.path(), PanelTab::Info);
    workspace.update(cx, |view, cx| view.load_game(Some(path.clone()), 0, cx));
    wait_until(cx, &workspace, |view, cx| {
        view.documents[view.game].read(cx).path.as_deref() == Some(path.as_path())
            && view.tree(cx).nodes().len() > 1
    });
    assert!(workspace.read_with(cx, |view, _| view.preferences.auto_save));

    // Debounced auto-save writes the opened file without Ctrl+S.
    workspace.update(cx, |view, cx| {
        view.change(
            |tree| {
                let _ = tree.set_comment("auto saved note".into());
            },
            cx,
        );
    });
    wait_until(cx, &workspace, |view, cx| {
        !view.dirty(view.game, cx)
            && view.documents[view.game]
                .read(cx)
                .auto_save_paused
                .is_none()
    });
    let saved = std::fs::read_to_string(&path).unwrap();
    assert!(saved.contains("auto saved note"), "{saved}");

    // External change pauses auto-save with a non-modal notice and no dialog.
    workspace.update(cx, |view, cx| {
        view.change(
            |tree| {
                let _ = tree.set_comment("conflict edit".into());
            },
            cx,
        );
    });
    let external = "[Event \"External\"]\n\n1. d4 *\n";
    std::fs::write(&path, external).unwrap();
    wait_until(cx, &workspace, |view, cx| {
        view.documents[view.game]
            .read(cx)
            .auto_save_paused
            .is_some()
    });
    assert_eq!(std::fs::read_to_string(&path).unwrap(), external);
    assert!(cx.debug_bounds("auto-save-notice").is_some());
    assert!(cx.debug_bounds("auto-save-save-as").is_some());
    assert!(cx.debug_bounds("auto-save-overwrite").is_some());
    assert!(cx.debug_bounds("file-dialog").is_none());

    // Explicit Overwrite is the only way the changed file is replaced.
    click(cx, "auto-save-overwrite");
    wait_until(cx, &workspace, |view, cx| {
        !view.dirty(view.game, cx)
            && view.documents[view.game]
                .read(cx)
                .auto_save_paused
                .is_none()
    });
    let overwritten = std::fs::read_to_string(&path).unwrap();
    assert!(overwritten.contains("conflict edit"), "{overwritten}");
    assert!(!overwritten.contains("External"), "{overwritten}");
    assert!(cx.debug_bounds("auto-save-notice").is_none());

    // Read-only file pauses without writing or opening a modal dialog.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut permissions = std::fs::metadata(&path).unwrap().permissions();
        permissions.set_readonly(true);
        std::fs::set_permissions(&path, permissions).unwrap();
        let before = std::fs::read(&path).unwrap();
        workspace.update(cx, |view, cx| {
            view.change(
                |tree| {
                    let _ = tree.set_comment("read only edit".into());
                },
                cx,
            );
        });
        wait_until(cx, &workspace, |view, cx| {
            matches!(
                view.documents[view.game].read(cx).auto_save_paused,
                Some(crate::document::AutoSaveFailure::ReadOnly(_))
            )
        });
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert!(cx.debug_bounds("auto-save-notice").is_some());
        assert!(cx.debug_bounds("auto-save-save-as").is_some());
        assert!(cx.debug_bounds("auto-save-overwrite").is_none());
        assert!(cx.debug_bounds("file-dialog").is_none());
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644));
    }
}
