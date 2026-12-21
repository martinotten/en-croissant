use super::*;
use crate::files;
use gpui::{Entity, TestAppContext, VisualTestContext, px, size};

fn open_settings_workspace<'a>(
    cx: &'a mut TestAppContext,
    profile: &'a std::path::Path,
) -> (Entity<Workspace>, &'a mut VisualTestContext) {
    let docs = tempfile::tempdir().unwrap();
    files::set_document_dir(profile, docs.path()).unwrap();
    cx.update(crate::bind_keys);
    let profile_dir = profile.to_path_buf();
    let (workspace, cx) = cx.add_window_view(move |window, cx| {
        let mut view = Workspace::new_with_profile_dir(cx, profile_dir);
        view.disable_dev_vision_model();
        view.page = crate::Page::Settings;
        view.settings_section = crate::SettingsSection::Data;
        view.focus.focus(window, cx);
        view
    });
    cx.run_until_parked();
    cx.simulate_resize(size(px(1280.), px(1800.)));
    cx.run_until_parked();
    (workspace, cx)
}

#[gpui::test]
fn settings_vision_model_row_switches_missing_installed_and_remove(cx: &mut TestAppContext) {
    let profile = tempfile::tempdir().unwrap();
    let (workspace, cx) = open_settings_workspace(cx, profile.path());
    workspace.read_with(cx, |view, _| {
        assert_eq!(view.vision_model_status_label(), "Not installed");
    });
    assert!(cx.debug_bounds("settings-vision-model-status").is_some());
    assert!(cx.debug_bounds("settings-vision-download").is_some());
    assert!(cx.debug_bounds("settings-vision-remove").is_none());

    let model = crate::vision_model::installed_path(profile.path());
    std::fs::create_dir_all(model.parent().unwrap()).unwrap();
    std::fs::write(&model, vec![0u8; 12 * 1024]).unwrap();
    workspace.update(cx, |_, cx| cx.notify());
    cx.run_until_parked();
    workspace.read_with(cx, |view, _| {
        assert_eq!(view.vision_model_status_label(), "Installed (12 KB)");
    });
    assert!(cx.debug_bounds("settings-vision-remove").is_some());
    assert!(cx.debug_bounds("settings-vision-download").is_none());

    let remove = cx.debug_bounds("settings-vision-remove").unwrap().center();
    cx.simulate_click(remove, Default::default());
    cx.run_until_parked();
    assert!(!model.exists());
    workspace.read_with(cx, |view, _| {
        assert_eq!(view.vision_model_status_label(), "Not installed");
    });
    assert!(cx.debug_bounds("settings-vision-download").is_some());
    assert!(cx.debug_bounds("settings-vision-remove").is_none());
}

#[gpui::test]
fn settings_vision_model_row_does_not_download_without_click(cx: &mut TestAppContext) {
    let profile = tempfile::tempdir().unwrap();
    let (workspace, cx) = open_settings_workspace(cx, profile.path());
    workspace.update(cx, |view, cx| {
        view.preferences.network_enabled = false;
        view.start_vision_download(cx);
    });
    cx.run_until_parked();
    workspace.read_with(cx, |view, _| {
        assert!(!view.vision_model.downloading);
        let error = view.vision_model.error.clone().unwrap_or_default();
        assert!(error.contains("Settings"), "{error}");
    });
    assert!(!crate::vision_model::installed_path(profile.path()).exists());
}
