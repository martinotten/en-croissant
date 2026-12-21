use super::*;
use crate::pages::play::PlayerKind;
use gpui::TestAppContext;
use std::sync::Arc;

fn active_play(
    workspace: &Entity<Workspace>,
    cx: &mut VisualTestContext,
) -> Entity<crate::pages::play::PlayTab> {
    workspace
        .read_with(cx, |view, app| view.active_play_tab(app))
        .expect("active play tab")
}

fn play_snapshot(
    workspace: &Entity<Workspace>,
    cx: &mut VisualTestContext,
    profile: &Path,
) -> serde_json::Value {
    workspace.update(cx, |view, cx| view.write_session_now(cx));
    let saved = crate::session_store::read_saved_tabs(profile).unwrap();
    let tab = saved
        .tabs
        .iter()
        .find(|tab| tab.kind == "play")
        .expect("play tab in session");
    serde_json::to_value(tab.play.clone().expect("play snapshot")).unwrap()
}

#[track_caller]
fn wait_play_snapshot(
    cx: &mut VisualTestContext,
    workspace: &Entity<Workspace>,
    profile: &Path,
    mut check: impl FnMut(&serde_json::Value) -> bool,
) {
    let caller = std::panic::Location::caller();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        cx.executor().advance_clock(Duration::from_millis(25));
        cx.run_until_parked();
        let snapshot = play_snapshot(workspace, cx, profile);
        if check(&snapshot) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for play snapshot (line {})",
            caller.line()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn quick_engine(dir: &Path) -> PathBuf {
    write_script(
        dir,
        "play-quick-engine.sh",
        r#"#!/bin/sh
while IFS= read -r cmd; do
  case "$cmd" in
    uci) printf 'id name QuickPlayEngine\nuciok\n' ;;
    isready) printf 'readyok\n' ;;
    position*) : ;;
    go*) printf 'bestmove e7e5\n' ;;
    quit) exit 0 ;;
  esac
done
"#,
    )
}

#[cfg(unix)]
#[gpui::test]
fn play_timed_engine_game_takeback_resignation_timeout_and_clocks(cx: &mut TestAppContext) {
    cx.update(bind_keys);
    let profile = tempfile::tempdir().unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let engine = quick_engine(scratch.path());
    let clock = Arc::new(ec_game::ManualClock::new());
    let clock_for_view = Arc::clone(&clock);
    let profile_dir = profile.path().to_path_buf();
    let (workspace, cx) = cx.add_window_view(move |window, cx| {
        let mut view = Workspace::new_with_profile_dir(cx, profile_dir.clone());
        view.play_clock = clock_for_view;
        view.focus.focus(window, cx);
        view
    });
    workspace.update(cx, |view, cx| view.open_play_tab(cx));
    wait_until(cx, &workspace, |view, app| {
        view.active_play_tab(app).is_some()
    });
    let play = active_play(&workspace, cx);
    play.update(cx, |tab, cx| {
        tab.set_kind(false, PlayerKind::Engine, Some(engine.clone()), cx);
        tab.apply_preset(true, 1, 0, cx);
    });
    cx.run_until_parked();
    click(cx, "play-start");
    wait_for_bounds(cx, "play-resign");
    let snapshot = play_snapshot(&workspace, cx, profile.path());
    assert_eq!(snapshot["phase"], "playing");
    assert_eq!(snapshot["whiteTime"], 60_000);
    assert_eq!(snapshot["blackTime"], 60_000);

    // White plays e4; the scripted engine answers e5.
    click(cx, "e2");
    click(cx, "e4");
    wait_play_snapshot(cx, &workspace, profile.path(), |snap| {
        snap["moves"]
            .as_array()
            .is_some_and(|moves| moves.len() == 2)
    });
    let snapshot = play_snapshot(&workspace, cx, profile.path());
    assert_eq!(snapshot["moves"][0]["san"], "e4");
    assert_eq!(snapshot["moves"][1]["san"], "e5");
    assert_eq!(snapshot["turn"], "white");

    // Takeback removes the engine reply and the human move.
    click(cx, "play-takeback");
    wait_play_snapshot(cx, &workspace, profile.path(), |snap| {
        snap["moves"]
            .as_array()
            .is_some_and(|moves| moves.is_empty())
    });
    let snapshot = play_snapshot(&workspace, cx, profile.path());
    assert_eq!(snapshot["phase"], "playing");
    assert_eq!(snapshot["turn"], "white");

    // Resignation ends the game immediately.
    click(cx, "play-resign");
    wait_for_bounds(cx, "play-game-over");
    let snapshot = play_snapshot(&workspace, cx, profile.path());
    assert_eq!(snapshot["phase"], "finished");
    let result = snapshot["result"].to_string().to_lowercase();
    assert!(result.contains("resignation"), "{result}");
    assert_eq!(snapshot["moves"].as_array().unwrap().len(), 0);

    // Play again with the same settings; advance the manual clock to flag White.
    click(cx, "game-over-again");
    wait_play_snapshot(cx, &workspace, profile.path(), |snap| {
        snap["phase"] == "playing" && snap["moves"].as_array().is_some_and(|m| m.is_empty())
    });
    clock.advance(Duration::from_millis(60_001));
    wait_play_snapshot(cx, &workspace, profile.path(), |snap| {
        snap["phase"] == "finished"
            && snap["result"]
                .to_string()
                .to_lowercase()
                .contains("timeout")
    });
    let timed_out = play_snapshot(&workspace, cx, profile.path());
    // Clocks stop after timeout: further time passes without changing state.
    clock.advance(Duration::from_millis(30_000));
    cx.run_until_parked();
    let later = play_snapshot(&workspace, cx, profile.path());
    assert_eq!(later["phase"], "finished");
    assert_eq!(later["whiteTime"], timed_out["whiteTime"]);
    assert_eq!(later["blackTime"], timed_out["blackTime"]);
    play.update(cx, |tab, _| tab.shutdown());
}

#[cfg(unix)]
#[gpui::test]
fn closing_play_tab_during_engine_thinking_reaps_engine_and_stops_clocks(cx: &mut TestAppContext) {
    cx.update(bind_keys);
    let profile = tempfile::tempdir().unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let script = write_script(
        scratch.path(),
        "play-slow-engine.sh",
        r#"#!/bin/sh
DIR="$(dirname "$0")"
echo $$ > "$DIR/engine.pid"
while IFS= read -r cmd; do
  case "$cmd" in
    uci) printf 'id name SlowPlayEngine\nuciok\n' ;;
    isready) printf 'readyok\n' ;;
    position*) : ;;
    go*)
      sleep 60 &
      echo $! > "$DIR/child.pid"
      wait
      ;;
    quit) exit 0 ;;
  esac
done
"#,
    );
    let clock = Arc::new(ec_game::ManualClock::new());
    let clock_for_view = Arc::clone(&clock);
    let profile_dir = profile.path().to_path_buf();
    let (workspace, cx) = cx.add_window_view(move |window, cx| {
        let mut view = Workspace::new_with_profile_dir(cx, profile_dir.clone());
        view.play_clock = clock_for_view;
        view.focus.focus(window, cx);
        view
    });
    workspace.update(cx, |view, cx| view.open_play_tab(cx));
    wait_until(cx, &workspace, |view, app| {
        view.active_play_tab(app).is_some()
    });
    let play = active_play(&workspace, cx);
    play.update(cx, |tab, cx| {
        tab.set_kind(false, PlayerKind::Engine, Some(script.clone()), cx);
        tab.apply_preset(true, 1, 0, cx);
    });
    cx.run_until_parked();
    click(cx, "play-start");
    wait_for_bounds(cx, "play-resign");
    click(cx, "e2");
    click(cx, "e4");
    let read_pid = |path: &Path| {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|text| text.trim().parse::<u32>().ok())
    };
    let pid_path = scratch.path().join("engine.pid");
    let child_path = scratch.path().join("child.pid");
    let deadline = Instant::now() + Duration::from_secs(5);
    let (pid, child_pid) = loop {
        if let (Some(pid), Some(child_pid)) = (read_pid(&pid_path), read_pid(&child_path)) {
            break (pid, child_pid);
        }
        assert!(
            Instant::now() < deadline,
            "engine did not start thinking in time"
        );
        cx.run_until_parked();
        std::thread::sleep(Duration::from_millis(10));
    };
    assert!(process_alive(pid), "engine should be running");
    assert!(process_alive(child_pid), "engine helper should be running");
    let game_id = workspace.read_with(cx, |view, _| {
        view.play_sessions
            .iter()
            .find_map(|session| session.lock().unwrap().clone())
            .expect("active game id")
    });
    // Close the play tab while the engine is thinking.
    let close = cx.debug_bounds("tab-close-0").unwrap().center();
    cx.simulate_click(close, Default::default());
    cx.run_until_parked();
    let deadline = Instant::now() + Duration::from_secs(3);
    while process_alive(pid) || process_alive(child_pid) {
        assert!(
            Instant::now() < deadline,
            "engine processes ({pid}, {child_pid}) survived tab close"
        );
        cx.run_until_parked();
        std::thread::sleep(Duration::from_millis(10));
    }
    // The game was aborted in the authoritative manager: its clock is gone.
    workspace.update(cx, |view, cx| {
        assert!(view.active_play_tab(cx).is_none());
        assert!(
            view.play_sessions
                .iter()
                .all(|session| session.lock().unwrap().is_none())
        );
        let service = view.play_service.clone().expect("play service");
        let state = service
            .runtime
            .block_on(service.manager.get_game_state(&game_id));
        assert!(state.is_err(), "aborted game must no longer exist");
    });
    clock.advance(Duration::from_millis(120_000));
    cx.run_until_parked();
    workspace.update(cx, |view, cx| {
        assert!(view.active_play_tab(cx).is_none());
        assert_eq!(view.documents.len(), 1);
    });
}
