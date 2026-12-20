use super::*;
use crate::preferences;
use gpui::TestAppContext;
use std::fs;
use std::path::PathBuf;

#[cfg(unix)]
fn write_engine_script(dir: &Path, name: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(name);
    fs::write(&path, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    path
}

#[cfg(not(unix))]
fn write_engine_script(dir: &Path, name: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, "engine").unwrap();
    path
}

#[gpui::test]
fn welcome_import_from_tauri_app_data_folder_reloads_workspace(cx: &mut TestAppContext) {
    let root = tempfile::tempdir().unwrap();
    let profile = root.path().join("profile");
    let tauri = root.path().join("tauri-app-data");
    fs::create_dir_all(tauri.join("engines")).unwrap();
    let engine_path = write_engine_script(root.path(), "fixture-engine");
    fs::write(
        tauri.join("engines/engines.json"),
        serde_json::to_string(&serde_json::json!([{
            "type": "local",
            "name": "Fixture Engine",
            "version": "1.0",
            "path": engine_path.to_str().unwrap(),
        }]))
        .unwrap(),
    )
    .unwrap();

    cx.update(bind_keys);
    let profile_for_window = profile.clone();
    let (workspace, cx) = cx.add_window_view(move |window, cx| {
        let view = Workspace::new_first_run_with_profile_dir(cx, profile_for_window);
        if view.welcome.open {
            view.focus_welcome(window, cx);
        }
        view
    });
    cx.run_until_parked();
    workspace.read_with(cx, |view, _| assert!(view.welcome.open));
    assert!(cx.debug_bounds("welcome-card").is_some());

    // Simulate the detection result pointing at the fixture folder.
    workspace.update(cx, |view, cx| {
        view.welcome.tauri_data_dir = Some(tauri.clone());
        cx.notify();
    });
    cx.run_until_parked();
    assert!(cx.debug_bounds("welcome-tauri-found").is_some());
    click(cx, "welcome-language-trigger");
    click(cx, "welcome-language-de");
    click(cx, "welcome-theme-light");
    click(cx, "welcome-import");
    wait_for_bounds(cx, "migration-apply");
    workspace.read_with(cx, |view, cx| {
        assert_eq!(
            view.migration.path.read(cx).text(),
            tauri.display().to_string()
        );
        assert!(view.migration.plan.is_some());
    });
    click(cx, "migration-apply");

    assert!(profile.join(preferences::FIRST_RUN_MARKER).is_file());
    assert!(profile.join("preferences.json").is_file());
    assert!(profile.join("engines.json").is_file());
    workspace.read_with(cx, |view, _| assert!(!view.welcome.open));
    assert!(cx.debug_bounds("welcome-screen").is_none());

    // Reload a fresh workspace from the migrated profile: welcome stays gone
    // and the imported engine plus welcome preferences are present.
    let profile_for_reload = profile.clone();
    let (reloaded, cx2) = cx.add_window_view(move |window, cx| {
        let view = Workspace::new_with_profile_dir_checked(cx, profile_for_reload, false);
        view.focus.focus(window, cx);
        view
    });
    cx2.run_until_parked();
    reloaded.read_with(cx2, |view, _| {
        assert!(!view.welcome.open);
        assert_eq!(view.preferences.locale, "de");
        assert_eq!(view.preferences.app_theme, "light");
        assert_eq!(view.engines.len(), 1);
        assert_eq!(view.engines[0].name, "Fixture Engine");
        assert_eq!(view.engines[0].path, engine_path);
    });
    assert!(cx2.debug_bounds("welcome-screen").is_none());
}
