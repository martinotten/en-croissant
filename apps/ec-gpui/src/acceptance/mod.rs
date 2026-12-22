//! Round 4 acceptance scenarios from `GPUI-MIGRATION.md` §2 and §3.
//!
//! Each test uses a temporary profile, disposable copies of fixtures and
//! scripted engines or local test doubles; no network access is required.

mod analysis;
mod databases;
// Scripted engines are shell scripts.
#[cfg(unix)]
mod play;
mod puzzles;

use crate::{PanelTab, Workspace, bind_keys};
use gpui::{App, Entity, TestAppContext, VisualTestContext};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[track_caller]
pub(crate) fn wait_until(
    cx: &mut VisualTestContext,
    workspace: &Entity<Workspace>,
    mut check: impl FnMut(&Workspace, &App) -> bool,
) {
    let caller = std::panic::Location::caller();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        cx.executor().advance_clock(Duration::from_millis(25));
        cx.run_until_parked();
        if workspace.read_with(cx, |view, app| check(view, app)) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for acceptance condition (line {})",
            caller.line()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[track_caller]
pub(crate) fn wait_for_bounds(cx: &mut VisualTestContext, id: &'static str) {
    let caller = std::panic::Location::caller();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        cx.executor().advance_clock(Duration::from_millis(25));
        cx.run_until_parked();
        if cx.debug_bounds(id).is_some() {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for debug bounds {id} (line {})",
            caller.line()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[track_caller]
pub(crate) fn click(cx: &mut VisualTestContext, id: &'static str) {
    let bounds = cx
        .debug_bounds(id)
        .unwrap_or_else(|| panic!("missing debug bounds for {id}"));
    cx.simulate_click(bounds.center(), Default::default());
    cx.run_until_parked();
}

pub(crate) fn scroll_into_view(
    cx: &mut VisualTestContext,
    container: &'static str,
    target: &'static str,
) {
    for _ in 0..30 {
        let Some(area) = cx.debug_bounds(container) else {
            return;
        };
        let Some(bounds) = cx.debug_bounds(target) else {
            return;
        };
        if bounds.center().y >= area.top() && bounds.center().y <= area.bottom() {
            return;
        }
        let delta = if bounds.center().y > area.bottom() {
            -1.
        } else {
            1.
        };
        cx.simulate_event(gpui::ScrollEvent {
            position: area.center(),
            delta: gpui::ScrollDelta::Lines(gpui::point(0., delta)),
            modifiers: Default::default(),
            touch_phase: Default::default(),
            source: Default::default(),
        });
        cx.run_until_parked();
    }
}

pub(crate) fn open_workspace<'a>(
    cx: &'a mut TestAppContext,
    profile: &Path,
    panel_tab: PanelTab,
) -> (Entity<Workspace>, &'a mut VisualTestContext) {
    cx.update(bind_keys);
    let profile = profile.to_path_buf();
    cx.add_window_view(move |window, cx| {
        let mut view = Workspace::new_with_profile_dir(cx, profile);
        if view.active_is_new_tab(cx) {
            view.convert_new_tab_to_analysis(None, cx);
        }
        view.panel_tab = panel_tab;
        view.preferences.flip_board_after_move = false;
        view.focus.focus(window, cx);
        view
    })
}

/// Writes an executable script.
///
/// A child process does the writing. If this process opened the file itself, a
/// process started by a parallel test could inherit the open handle, and running
/// the script would fail with "Text file busy" (ETXTBSY) on Linux.
#[cfg(unix)]
pub(crate) fn write_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let path = dir.join(name);
    let mut writer = Command::new("/bin/sh")
        .args(["-c", r#"cat > "$0" && chmod 755 "$0""#])
        .arg(&path)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    // Dropping the handle ends the script's input.
    writer
        .stdin
        .take()
        .unwrap()
        .write_all(body.as_bytes())
        .unwrap();
    assert!(writer.wait().unwrap().success());
    path
}

#[cfg(unix)]
pub(crate) fn process_alive(pid: u32) -> bool {
    std::process::Command::new("/bin/sh")
        .arg("-c")
        .arg(format!("kill -0 {pid} 2>/dev/null"))
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

pub(crate) struct OfflineHttp;

#[async_trait::async_trait]
impl ec_accounts::HttpClient for OfflineHttp {
    async fn send(
        &self,
        _request: ec_accounts::HttpRequest,
        _cancel: &ec_accounts::CancelToken,
    ) -> Result<ec_accounts::HttpResponse, ec_accounts::HttpError> {
        Err(ec_accounts::HttpError::Transport("offline".into()))
    }

    async fn stream(
        &self,
        _request: ec_accounts::HttpRequest,
        _cancel: &ec_accounts::CancelToken,
    ) -> Result<ec_accounts::HttpStream, ec_accounts::HttpError> {
        Err(ec_accounts::HttpError::Transport("offline".into()))
    }
}
