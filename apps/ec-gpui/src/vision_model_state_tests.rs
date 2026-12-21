use super::*;
use crate::Workspace;
use crate::files;
use ec_accounts::{CancelToken, HttpClient, HttpError, HttpRequest, HttpResponse, NetworkPolicy};
use gpui::{Entity, TestAppContext, VisualTestContext, px, size};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

struct CountingHttp {
    calls: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl HttpClient for CountingHttp {
    async fn send(
        &self,
        request: HttpRequest,
        _cancel: &CancelToken,
    ) -> Result<HttpResponse, HttpError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(HttpError::Transport(format!(
            "unexpected request: {}",
            request.url
        )))
    }
}

fn open_workspace<'a>(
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
        view.focus.focus(window, cx);
        view
    });
    cx.run_until_parked();
    cx.simulate_resize(size(px(1280.), px(1000.)));
    cx.run_until_parked();
    (workspace, cx)
}

fn set_counting_backend(
    workspace: &Entity<Workspace>,
    cx: &mut VisualTestContext,
    calls: &Arc<AtomicUsize>,
) {
    let http: Arc<dyn HttpClient> = Arc::new(CountingHttp {
        calls: Arc::clone(calls),
    });
    workspace.update(cx, |view, _| {
        view.set_vision_model_test_backend(http, NetworkPolicy::none());
    });
}

#[gpui::test]
fn opening_image_with_missing_model_shows_dialog_and_makes_no_request(cx: &mut TestAppContext) {
    let profile = tempfile::tempdir().unwrap();
    let (workspace, cx) = open_workspace(cx, profile.path());
    let calls = Arc::new(AtomicUsize::new(0));
    set_counting_backend(&workspace, cx, &calls);
    workspace.update(cx, |view, cx| {
        view.open_diagram(PathBuf::from("board.png"), cx);
    });
    cx.run_until_parked();
    workspace.read_with(cx, |view, _| {
        assert!(view.vision_model.dialog.is_some());
        assert!(!view.vision_model.downloading);
        assert!(view.vision_model.error.is_none());
    });
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert!(cx.debug_bounds("vision-model-dialog").is_some());
    assert!(cx.debug_bounds("vision-model-notice").is_some());
    assert!(cx.debug_bounds("vision-model-download").is_some());
    assert!(cx.debug_bounds("vision-model-cancel").is_some());

    let cancel = cx.debug_bounds("vision-model-cancel").unwrap().center();
    cx.simulate_click(cancel, Default::default());
    cx.run_until_parked();
    workspace.read_with(cx, |view, _| {
        assert!(view.vision_model.dialog.is_none());
    });
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[gpui::test]
fn network_disabled_explains_settings_and_makes_no_request(cx: &mut TestAppContext) {
    let profile = tempfile::tempdir().unwrap();
    let (workspace, cx) = open_workspace(cx, profile.path());
    let calls = Arc::new(AtomicUsize::new(0));
    set_counting_backend(&workspace, cx, &calls);
    workspace.update(cx, |view, cx| {
        view.preferences.network_enabled = false;
        view.open_diagram(PathBuf::from("board.png"), cx);
    });
    cx.run_until_parked();
    workspace.read_with(cx, |view, _| {
        assert!(view.vision_model.dialog.is_some());
        let error = view.vision_model.error.clone().unwrap_or_default();
        assert!(error.contains("Settings"), "{error}");
        assert!(error.contains("Network access"), "{error}");
    });
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    let download = cx.debug_bounds("vision-model-download").unwrap().center();
    cx.simulate_click(download, Default::default());
    cx.run_until_parked();
    workspace.read_with(cx, |view, _| {
        assert!(!view.vision_model.downloading);
        assert!(view.vision_model.dialog.is_some());
        let error = view.vision_model.error.clone().unwrap_or_default();
        assert!(error.contains("Settings"), "{error}");
    });
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert!(!crate::vision_model::installed_path(profile.path()).exists());
}

#[gpui::test]
fn info_image_import_with_missing_model_opens_same_dialog(cx: &mut TestAppContext) {
    let profile = tempfile::tempdir().unwrap();
    let (workspace, cx) = open_workspace(cx, profile.path());
    let calls = Arc::new(AtomicUsize::new(0));
    set_counting_backend(&workspace, cx, &calls);
    workspace.update(cx, |view, cx| {
        view.import_info_diagram(PathBuf::from("info-board.png"), cx);
    });
    cx.run_until_parked();
    workspace.read_with(cx, |view, _| {
        assert!(view.vision_model.dialog.is_some());
        assert_eq!(
            view.vision_model.dialog.as_ref().map(|d| &d.request),
            Some(&VisionRequest::Info(PathBuf::from("info-board.png")))
        );
    });
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}
