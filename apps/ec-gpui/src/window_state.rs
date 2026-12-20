//! Persisted window geometry for the GPUI preview profile.
//!
//! `window.json` stores the last windowed bounds and maximized flag. On
//! startup the saved geometry is clamped onto a currently visible display
//! (using visible work-area bounds) so a disconnected monitor or changed
//! resolution cannot leave the window off-screen. Writes are atomic and refuse
//! to replace symlinks.

use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::Path;

const FILE_NAME: &str = "window.json";
const SCHEMA_VERSION: u32 = 1;
pub(crate) const FIRST_RUN_WIDTH: f32 = 1050.;
pub(crate) const FIRST_RUN_HEIGHT: f32 = 760.;
const MIN_WIDTH: f32 = 480.;
const MIN_HEIGHT: f32 = 360.;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DisplayRect {
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
}

impl DisplayRect {
    pub fn right(&self) -> f32 {
        self.x + self.width
    }
    pub fn bottom(&self) -> f32 {
        self.y + self.height
    }
    fn intersection_area(&self, other: &StoredWindowState) -> f32 {
        let left = self.x.max(other.x);
        let top = self.y.max(other.y);
        let right = self.right().min(other.x + other.width);
        let bottom = self.bottom().min(other.y + other.height);
        (right - left).max(0.) * (bottom - top).max(0.)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct StoredWindowState {
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
    #[serde(default)]
    pub maximized: bool,
}

impl StoredWindowState {
    fn is_valid(&self) -> bool {
        self.x.is_finite()
            && self.y.is_finite()
            && self.width.is_finite()
            && self.height.is_finite()
            && self.width > 0.
            && self.height > 0.
    }
}

#[derive(Serialize)]
struct StoredFile {
    version: u32,
    x: f32,
    y: f32,
    width: f32,
    height: f32,
    maximized: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoadedFile {
    version: u32,
    x: f32,
    y: f32,
    width: f32,
    height: f32,
    #[serde(default)]
    maximized: bool,
}

pub(crate) fn load_from_dir(dir: &Path) -> Option<StoredWindowState> {
    let path = dir.join(FILE_NAME);
    let metadata = fs::symlink_metadata(&path).ok()?;
    if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
        return None;
    }
    let bytes = fs::read(&path).ok()?;
    let loaded: LoadedFile = serde_json::from_slice(&bytes).ok()?;
    if loaded.version != SCHEMA_VERSION {
        return None;
    }
    let state = StoredWindowState {
        x: loaded.x,
        y: loaded.y,
        width: loaded.width,
        height: loaded.height,
        maximized: loaded.maximized,
    };
    state.is_valid().then_some(state)
}

pub(crate) fn save_to_dir(dir: &Path, state: &StoredWindowState) -> Result<(), String> {
    if !state.is_valid() {
        return Err("window state contains invalid geometry".into());
    }
    fs::create_dir_all(dir).map_err(|error| {
        format!(
            "failed to create profile directory {}: {error}",
            dir.display()
        )
    })?;
    let path = dir.join(FILE_NAME);
    if let Ok(metadata) = fs::symlink_metadata(&path) {
        if metadata.file_type().is_symlink() {
            return Err(format!(
                "refusing to replace {}: symbolic link",
                path.display()
            ));
        }
        if !metadata.file_type().is_file() {
            return Err(format!(
                "refusing to replace {}: not a regular file",
                path.display()
            ));
        }
    }
    let stored = StoredFile {
        version: SCHEMA_VERSION,
        x: state.x,
        y: state.y,
        width: state.width,
        height: state.height,
        maximized: state.maximized,
    };
    let mut bytes = serde_json::to_vec_pretty(&stored)
        .map_err(|error| format!("failed to serialize window state: {error}"))?;
    bytes.push(b'\n');
    let mut temporary = tempfile::Builder::new()
        .prefix(".ec-gpui-window-")
        .suffix(".tmp")
        .tempfile_in(dir)
        .map_err(|error| format!("failed to create temporary window state file: {error}"))?;
    temporary
        .write_all(&bytes)
        .map_err(|error| format!("failed to write window state: {error}"))?;
    temporary
        .as_file()
        .sync_all()
        .map_err(|error| format!("failed to flush window state: {error}"))?;
    temporary
        .persist(&path)
        .map_err(|error| format!("failed to replace window state: {}", error.error))?;
    Ok(())
}

/// Clamps saved geometry to the visible work area of the display with the
/// largest overlap (falling back to the first display). Returns `None` when
/// there are no displays or the state is invalid.
pub(crate) fn clamp_to_displays(
    state: StoredWindowState,
    displays: &[DisplayRect],
) -> Option<StoredWindowState> {
    if !state.is_valid() || displays.is_empty() {
        return None;
    }
    let display = displays
        .iter()
        .max_by(|a, b| {
            a.intersection_area(&state)
                .partial_cmp(&b.intersection_area(&state))
                .unwrap_or(std::cmp::Ordering::Equal)
        })
        .unwrap();
    let max_width = display.width.max(1.);
    let max_height = display.height.max(1.);
    let min_width = MIN_WIDTH.min(max_width);
    let min_height = MIN_HEIGHT.min(max_height);
    let width = state.width.clamp(min_width, max_width);
    let height = state.height.clamp(min_height, max_height);
    let x = state
        .x
        .clamp(display.x, (display.right() - width).max(display.x));
    let y = state
        .y
        .clamp(display.y, (display.bottom() - height).max(display.y));
    Some(StoredWindowState {
        x,
        y,
        width,
        height,
        maximized: state.maximized,
    })
}

/// Converts the persisted state into a window rectangle, returning `None` when
/// no usable display geometry exists (caller then centers a first-run window).
pub(crate) fn restored_rect(
    state: Option<StoredWindowState>,
    displays: &[DisplayRect],
) -> Option<StoredWindowState> {
    clamp_to_displays(state?, displays)
}

impl crate::Workspace {
    fn window_state_from_window(window: &gpui::Window) -> StoredWindowState {
        let bounds = window.window_bounds();
        let rect = bounds.get_bounds();
        let maximized = matches!(bounds, gpui::WindowBounds::Maximized(_)) || window.is_maximized();
        StoredWindowState {
            x: f32::from(rect.origin.x),
            y: f32::from(rect.origin.y),
            width: f32::from(rect.size.width),
            height: f32::from(rect.size.height),
            maximized,
        }
    }

    pub(crate) fn attach_window_state(
        &mut self,
        window: &mut gpui::Window,
        cx: &mut gpui::Context<Self>,
    ) {
        self.window_state = Some(Self::window_state_from_window(window));
        let subscription = cx.observe_window_bounds(window, |view, window, cx| {
            view.record_window_bounds(window, cx);
        });
        self._window_state_sub = Some(subscription);
    }

    pub(crate) fn record_window_bounds(
        &mut self,
        window: &gpui::Window,
        cx: &mut gpui::Context<Self>,
    ) {
        let state = Self::window_state_from_window(window);
        if !state.is_valid() {
            return;
        }
        if self.window_state == Some(state) {
            return;
        }
        self.window_state = Some(state);
        let Some(dir) = self.profile_dir.clone() else {
            return;
        };
        // Debounce geometry writes while the user drags or resizes.
        let previous = self.window_save.take();
        let state = self.window_state.unwrap();
        let executor = cx.background_executor().clone();
        self.window_save = Some(cx.spawn(async move |_this, cx| {
            if let Some(previous) = previous {
                previous.await;
            }
            executor.timer(std::time::Duration::from_millis(250)).await;
            let executor = cx.background_executor().clone();
            executor
                .spawn(async move {
                    let _ = save_to_dir(&dir, &state);
                })
                .await;
        }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn first_run() -> StoredWindowState {
        StoredWindowState {
            x: 0.,
            y: 0.,
            width: FIRST_RUN_WIDTH,
            height: FIRST_RUN_HEIGHT,
            maximized: false,
        }
    }

    fn display(x: f32, y: f32, width: f32, height: f32) -> DisplayRect {
        DisplayRect {
            x,
            y,
            width,
            height,
        }
    }

    #[test]
    fn round_trips_and_rejects_malformed_or_symlink_files() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(load_from_dir(dir.path()), None);
        let state = StoredWindowState {
            x: 12.,
            y: 34.,
            width: 900.,
            height: 700.,
            maximized: true,
        };
        save_to_dir(dir.path(), &state).unwrap();
        assert_eq!(load_from_dir(dir.path()), Some(state));

        fs::write(dir.path().join(FILE_NAME), "{ broken").unwrap();
        assert_eq!(load_from_dir(dir.path()), None);

        fs::write(
            dir.path().join(FILE_NAME),
            r#"{"version":2,"x":0,"y":0,"width":1,"height":1}"#,
        )
        .unwrap();
        assert_eq!(load_from_dir(dir.path()), None);

        let invalid = StoredWindowState {
            x: f32::NAN,
            ..state
        };
        assert!(save_to_dir(dir.path(), &invalid).is_err());

        #[cfg(unix)]
        {
            let target = dir.path().join("target.json");
            fs::write(&target, "keep").unwrap();
            let path = dir.path().join(FILE_NAME);
            fs::remove_file(&path).unwrap();
            std::os::unix::fs::symlink(&target, &path).unwrap();
            assert!(load_from_dir(dir.path()).is_none());
            assert!(save_to_dir(dir.path(), &state).is_err());
            assert_eq!(fs::read_to_string(&target).unwrap(), "keep");
        }
    }

    #[test]
    fn clamps_offscreen_and_oversized_geometry_to_visible_display() {
        let displays = [
            display(0., 0., 1920., 1040.),
            display(1920., 0., 1280., 984.),
        ];
        // Off-screen right of every display snaps into the nearest display.
        let clamped = clamp_to_displays(
            StoredWindowState {
                x: 9000.,
                y: 5000.,
                width: 1000.,
                height: 800.,
                maximized: false,
            },
            &displays,
        )
        .unwrap();
        assert!(clamped.x >= 1920. && clamped.x + clamped.width <= 3200.);
        assert!(clamped.y >= 0. && clamped.y + clamped.height <= 984.);

        // Oversized window shrinks to the visible work area.
        let clamped = clamp_to_displays(
            StoredWindowState {
                x: -500.,
                y: -500.,
                width: 5000.,
                height: 4000.,
                maximized: true,
            },
            &displays,
        )
        .unwrap();
        assert_eq!(
            (clamped.x, clamped.y, clamped.width, clamped.height),
            (0., 0., 1920., 1040.)
        );
        assert!(clamped.maximized);

        // No displays / invalid state fall back to the caller's default.
        assert!(clamp_to_displays(first_run(), &[]).is_none());
        let mut invalid = first_run();
        invalid.width = 0.;
        assert!(clamp_to_displays(invalid, &displays).is_none());
    }

    #[test]
    fn chooses_the_display_with_the_largest_overlap() {
        let displays = [
            display(0., 0., 1000., 800.),
            display(1000., 0., 1000., 800.),
        ];
        let clamped = clamp_to_displays(
            StoredWindowState {
                x: 1100.,
                y: 100.,
                width: 600.,
                height: 500.,
                maximized: false,
            },
            &displays,
        )
        .unwrap();
        assert_eq!(clamped.x, 1100.);
        assert_eq!(clamped.width, 600.);
    }
}
