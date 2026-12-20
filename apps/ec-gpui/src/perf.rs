//! Opt-in frame-time recorder for the release gate.
//!
//! Inactive (a single relaxed atomic load in `main` hooks, no per-frame
//! callbacks) unless `EC_GPUI_PERF=<output.json>` is set. When enabled it:
//!
//! - records process `main` entry → first frame → first board view;
//! - installs a `Window::on_next_frame` callback chain that records every
//!   frame interval, the UI thread CPU time consumed since the previous
//!   callback (an approximation of layout/prepaint/paint/present plus event
//!   dispatch), and whether a drag and/or engine analysis is active;
//! - records display scale factor/refresh rate, peak RSS, version, git
//!   commit, OS/arch and (best effort) GPU;
//! - writes the raw samples and summary statistics as JSON on quit.
//!
//! The callback chain keeps the window requesting frames at the display
//! refresh rate while recording, so idle numbers include that wake-up cost;
//! this mode is a measurement harness, not a production mode.
//!
//! Setting `EC_GPUI_PERF_AUTODRAG=1` additionally drives a scripted drag with
//! synthetic `PlatformInput` mouse events through `Window::dispatch_event` so
//! a run is reproducible without a human dragging the piece. Because the user
//! opted in through the environment, autodrag mode also enables the first
//! loaded engine for the open tab, starts dragging only once analysis is
//! streaming, and quits after `EC_GPUI_PERF_SECONDS` (default 30) seconds of
//! dragging under analysis so the report is written without manual steps.

use gpui::{
    App, Bounds, Context, IntoElement, Modifiers, MouseButton, MouseDownEvent, MouseMoveEvent,
    MouseUpEvent, ParentElement, Pixels, PlatformInput, Point, Size, Styled, WeakEntity, Window,
    point, px,
};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::Workspace;

const ENV_PATH: &str = "EC_GPUI_PERF";
const ENV_AUTODRAG: &str = "EC_GPUI_PERF_AUTODRAG";
const ENV_GPU: &str = "EC_GPUI_PERF_GPU";
const ENV_SECONDS: &str = "EC_GPUI_PERF_SECONDS";
const DEFAULT_AUTO_SECONDS: f64 = 30.0;
const SCHEMA_VERSION: u32 = 1;
const FRAME_BUDGET_MS: f64 = 16.7;

static ACTIVE: AtomicBool = AtomicBool::new(false);
static FINISHED: AtomicBool = AtomicBool::new(false);
static RECORDER: OnceLock<Mutex<Recorder>> = OnceLock::new();
static BOARD_BOUNDS: Mutex<Option<Bounds<Pixels>>> = Mutex::new(None);

/// Invisible overlay placed inside the board surface while recording; it
/// captures the real on-screen board rectangle for synthetic dragging, so the
/// geometry stays correct with resizable panels or other layout changes.
pub(crate) fn board_bounds_probe() -> impl IntoElement {
    gpui::div().absolute().top_0().left_0().size_full().child(
        gpui::canvas(
            |bounds, _, _| {
                if let Ok(mut slot) = BOARD_BOUNDS.lock() {
                    *slot = Some(bounds);
                }
            },
            |_, _, _, _| {},
        )
        .size_full(),
    )
}

fn probed_board_geometry(flipped: bool) -> Option<BoardGeometry> {
    let bounds = (*BOARD_BOUNDS.lock().ok()?)?;
    let width = f32::from(bounds.size.width);
    if width <= 0.0 {
        return None;
    }
    Some(BoardGeometry {
        x: f32::from(bounds.origin.x),
        y: f32::from(bounds.origin.y),
        side: width / 8.0,
        flipped,
    })
}

// ---------------------------------------------------------------------------
// Statistics
// ---------------------------------------------------------------------------

/// Summary statistics over a list of milliseconds.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct Stats {
    pub count: usize,
    pub mean_ms: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub max_ms: f64,
    pub pct_over_16_7: f64,
}

impl Stats {
    pub(crate) fn from_samples(samples: &[f64]) -> Self {
        let count = samples.len();
        if count == 0 {
            return Self::default();
        }
        let mut sorted: Vec<f64> = samples.to_vec();
        sorted.sort_by(|a, b| a.total_cmp(b));
        let sum: f64 = sorted.iter().sum();
        let over = sorted
            .iter()
            .filter(|value| **value > FRAME_BUDGET_MS)
            .count();
        Self {
            count,
            mean_ms: round3(sum / count as f64),
            p50_ms: round3(percentile(&sorted, 50.0)),
            p95_ms: round3(percentile(&sorted, 95.0)),
            p99_ms: round3(percentile(&sorted, 99.0)),
            max_ms: round3(*sorted.last().unwrap_or(&0.0)),
            pct_over_16_7: round3(over as f64 * 100.0 / count as f64),
        }
    }
}

/// Linearly interpolated percentile over an ascending slice.
pub(crate) fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let p = p.clamp(0.0, 100.0);
    if sorted.len() == 1 {
        return sorted[0];
    }
    let rank = p / 100.0 * (sorted.len() - 1) as f64;
    let low = rank.floor() as usize;
    let high = rank.ceil() as usize;
    if low == high {
        return sorted[low];
    }
    let weight = rank - low as f64;
    sorted[low] + (sorted[high] - sorted[low]) * weight
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct CategoryStats {
    pub count: usize,
    pub mean_ms: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub max_ms: f64,
    pub pct_over_16_7: f64,
    pub cpu_mean_ms: f64,
    pub cpu_p50_ms: f64,
    pub cpu_p95_ms: f64,
    pub cpu_p99_ms: f64,
    pub cpu_max_ms: f64,
}

impl CategoryStats {
    fn from_frames<'a>(frames: impl Iterator<Item = &'a FrameSample>) -> Self {
        let frames: Vec<&FrameSample> = frames.collect();
        let intervals: Vec<f64> = frames.iter().map(|frame| frame.interval_ms).collect();
        let cpu: Vec<f64> = frames.iter().map(|frame| frame.cpu_ms).collect();
        let time = Stats::from_samples(&intervals);
        let cpu_stats = Stats::from_samples(&cpu);
        Self {
            count: time.count,
            mean_ms: time.mean_ms,
            p50_ms: time.p50_ms,
            p95_ms: time.p95_ms,
            p99_ms: time.p99_ms,
            max_ms: time.max_ms,
            pct_over_16_7: time.pct_over_16_7,
            cpu_mean_ms: cpu_stats.mean_ms,
            cpu_p50_ms: cpu_stats.p50_ms,
            cpu_p95_ms: cpu_stats.p95_ms,
            cpu_p99_ms: cpu_stats.p99_ms,
            cpu_max_ms: cpu_stats.max_ms,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct Summary {
    pub all: CategoryStats,
    /// Dragging while engine analysis is running.
    pub dragging_and_analysing: CategoryStats,
    /// Dragging without engine analysis.
    pub dragging: CategoryStats,
    /// Engine analysis without dragging.
    pub analysing: CategoryStats,
    /// Neither dragging nor analysing.
    pub idle: CategoryStats,
}

impl Summary {
    pub(crate) fn from_frames(frames: &[FrameSample]) -> Self {
        Self {
            all: CategoryStats::from_frames(frames.iter()),
            dragging_and_analysing: CategoryStats::from_frames(
                frames.iter().filter(|f| f.dragging && f.analysing),
            ),
            dragging: CategoryStats::from_frames(
                frames.iter().filter(|f| f.dragging && !f.analysing),
            ),
            analysing: CategoryStats::from_frames(
                frames.iter().filter(|f| !f.dragging && f.analysing),
            ),
            idle: CategoryStats::from_frames(frames.iter().filter(|f| !f.dragging && !f.analysing)),
        }
    }
}

// ---------------------------------------------------------------------------
// Report schema
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct FrameSample {
    /// Milliseconds since `main` entry at the frame callback.
    pub t_ms: f64,
    /// Time since the previous frame callback.
    pub interval_ms: f64,
    /// UI-thread CPU time consumed since the previous frame callback
    /// (layout/prepaint/paint/present plus event dispatch).
    pub cpu_ms: f64,
    pub dragging: bool,
    pub analysing: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct DisplayInfo {
    pub scale_factor: Option<f32>,
    pub refresh_hz: Option<f64>,
    pub refresh_interval_ms: Option<f64>,
    pub viewport_width: Option<f32>,
    pub viewport_height: Option<f32>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct StartupInfo {
    /// `main` entry → first window frame callback (just before the first draw).
    pub first_frame_ms: Option<f64>,
    /// `main` entry → first frame callback where the board page was active.
    pub first_board_ms: Option<f64>,
    pub first_board_frame: Option<u64>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct MemoryInfo {
    pub peak_rss_bytes: Option<u64>,
    pub peak_rss_mb: Option<f64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct Report {
    pub schema_version: u32,
    pub app_version: String,
    pub git_commit: String,
    pub os: String,
    pub os_version: Option<String>,
    pub arch: String,
    pub gpu: Option<String>,
    pub started_at: String,
    pub duration_ms: f64,
    pub display: DisplayInfo,
    pub startup: StartupInfo,
    pub memory: MemoryInfo,
    pub synthetic_autodrag: bool,
    pub summary: Summary,
    pub frames: Vec<FrameSample>,
}

// ---------------------------------------------------------------------------
// Process / system probes (no extra crate dependencies)
// ---------------------------------------------------------------------------

#[cfg(unix)]
mod sys {
    use core::ffi::{c_int, c_long};

    #[repr(C)]
    struct Timespec {
        tv_sec: c_long,
        tv_nsec: c_long,
    }

    #[cfg(target_os = "macos")]
    #[repr(C)]
    struct Timeval {
        tv_sec: c_long,
        tv_usec: i32,
    }

    #[cfg(not(target_os = "macos"))]
    #[repr(C)]
    struct Timeval {
        tv_sec: c_long,
        tv_usec: c_long,
    }

    // Linux and macOS share the 64-bit `struct rusage` layout: two timevals
    // followed by fifteen `long` counters (`ru_maxrss` first).
    #[repr(C)]
    struct Rusage {
        ru_utime: Timeval,
        ru_stime: Timeval,
        ru_maxrss: c_long,
        rest: [c_long; 14],
    }

    unsafe extern "C" {
        fn clock_gettime(clk_id: c_int, tp: *mut Timespec) -> c_int;
        fn getrusage(who: c_int, usage: *mut Rusage) -> c_int;
    }

    #[cfg(target_os = "macos")]
    const CLOCK_THREAD_CPUTIME_ID: c_int = 16;
    #[cfg(not(target_os = "macos"))]
    const CLOCK_THREAD_CPUTIME_ID: c_int = 3;

    const RUSAGE_SELF: c_int = 0;

    /// CPU time consumed by the calling thread in nanoseconds.
    pub(super) fn thread_cpu_ns() -> u64 {
        let mut ts = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `ts` is a valid, initialized `timespec` for the duration of the call.
        let result = unsafe { clock_gettime(CLOCK_THREAD_CPUTIME_ID, &mut ts) };
        if result != 0 {
            return 0;
        }
        (ts.tv_sec.max(0) as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(ts.tv_nsec.max(0) as u64)
    }

    /// Peak resident set size in bytes (`getrusage` reports bytes on macOS
    /// and kilobytes on Linux).
    pub(super) fn peak_rss_bytes() -> Option<u64> {
        let mut usage = Rusage {
            ru_utime: Timeval {
                tv_sec: 0,
                #[cfg(target_os = "macos")]
                tv_usec: 0,
                #[cfg(not(target_os = "macos"))]
                tv_usec: 0,
            },
            ru_stime: Timeval {
                tv_sec: 0,
                #[cfg(target_os = "macos")]
                tv_usec: 0,
                #[cfg(not(target_os = "macos"))]
                tv_usec: 0,
            },
            ru_maxrss: 0,
            rest: [0; 14],
        };
        // SAFETY: `usage` is a valid, initialized `rusage` buffer.
        let result = unsafe { getrusage(RUSAGE_SELF, &mut usage) };
        if result != 0 || usage.ru_maxrss <= 0 {
            return None;
        }
        let value = usage.ru_maxrss as u64;
        Some(if cfg!(target_os = "macos") {
            value
        } else {
            value.saturating_mul(1024)
        })
    }
}

#[cfg(not(unix))]
mod sys {
    pub(super) fn thread_cpu_ns() -> u64 {
        0
    }

    pub(super) fn peak_rss_bytes() -> Option<u64> {
        None
    }
}

fn thread_cpu_ns() -> u64 {
    sys::thread_cpu_ns()
}

fn os_version() -> Option<String> {
    if cfg!(target_os = "macos") {
        let output = std::process::Command::new("sw_vers")
            .arg("-productVersion")
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
        return (!text.is_empty()).then_some(text);
    }
    if cfg!(target_os = "linux") {
        if let Ok(contents) = fs::read_to_string("/etc/os-release") {
            for line in contents.lines() {
                if let Some(value) = line.strip_prefix("PRETTY_NAME=") {
                    let value = value.trim().trim_matches('"');
                    if !value.is_empty() {
                        return Some(value.to_string());
                    }
                }
            }
        }
        let output = std::process::Command::new("uname")
            .arg("-r")
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
        return (!text.is_empty()).then_some(text);
    }
    None
}

fn gpu_name() -> Option<String> {
    if let Ok(value) = std::env::var(ENV_GPU) {
        let value = value.trim();
        if !value.is_empty() {
            return Some(value.to_string());
        }
    }
    if cfg!(target_os = "macos") {
        // Best effort with a short bound so a slow profiler cannot stall quit.
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let result = std::process::Command::new("system_profiler")
                .arg("SPDisplaysDataType")
                .output();
            let _ = tx.send(result);
        });
        if let Ok(Ok(output)) = rx.recv_timeout(Duration::from_millis(2000)) {
            let text = String::from_utf8_lossy(&output.stdout);
            let mut names: Vec<String> = Vec::new();
            for line in text.lines() {
                let trimmed = line.trim();
                if let Some(value) = trimmed.strip_prefix("Chipset Model:") {
                    let value = value.trim();
                    if !value.is_empty() && !names.iter().any(|name| name == value) {
                        names.push(value.to_string());
                    }
                }
            }
            if !names.is_empty() {
                return Some(names.join(", "));
            }
        }
    }
    None
}

fn git_commit() -> String {
    if let Some(commit) = option_env!("EC_GPUI_GIT_COMMIT") {
        let commit = commit.trim();
        if !commit.is_empty() {
            return commit.to_string();
        }
    }
    let output = std::process::Command::new("git")
        .arg("-C")
        .arg(env!("CARGO_MANIFEST_DIR"))
        .args(["rev-parse", "HEAD"])
        .output();
    if let Ok(output) = output
        && output.status.success()
    {
        let commit = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if !commit.is_empty() {
            return commit;
        }
    }
    "unknown".to_string()
}

// ---------------------------------------------------------------------------
// Synthetic drag
// ---------------------------------------------------------------------------

const AUTO_DRAG_FRAMES: u32 = 24;
const AUTO_DRAG_WAIT_FRAMES: u32 = 6;

#[derive(Clone, Copy, Debug)]
struct BoardGeometry {
    x: f32,
    y: f32,
    side: f32,
    flipped: bool,
}

#[derive(Clone, Copy, Debug)]
struct AutoMove {
    from: Point<gpui::Pixels>,
    to: Point<gpui::Pixels>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AutoPhase {
    Idle,
    Dragging,
}

#[derive(Clone, Copy, Debug)]
struct AutoDrag {
    phase: AutoPhase,
    wait_frames: u32,
    step: u32,
    from: Point<gpui::Pixels>,
    to: Point<gpui::Pixels>,
    side: f32,
}

impl Default for AutoDrag {
    fn default() -> Self {
        Self {
            phase: AutoPhase::Idle,
            wait_frames: AUTO_DRAG_WAIT_FRAMES,
            step: 0,
            from: point(px(0.), px(0.)),
            to: point(px(0.), px(0.)),
            side: 0.0,
        }
    }
}

impl AutoDrag {
    fn needs_move(&self) -> bool {
        self.phase == AutoPhase::Idle && self.wait_frames == 0
    }

    fn next_event(
        &mut self,
        geometry: Option<BoardGeometry>,
        legal_move: Option<AutoMove>,
        viewport: Size<gpui::Pixels>,
    ) -> Option<PlatformInput> {
        match self.phase {
            AutoPhase::Idle => {
                if self.wait_frames > 0 {
                    self.wait_frames -= 1;
                    return None;
                }
                let geometry = geometry?;
                let legal_move = legal_move?;
                self.from = legal_move.from;
                self.to = legal_move.to;
                self.side = geometry.side;
                self.step = 0;
                self.phase = AutoPhase::Dragging;
                Some(PlatformInput::MouseDown(MouseDownEvent {
                    button: MouseButton::Left,
                    position: legal_move.from,
                    modifiers: Modifiers::default(),
                    click_count: 1,
                    first_mouse: false,
                }))
            }
            AutoPhase::Dragging => {
                if self.step < AUTO_DRAG_FRAMES {
                    let progress = (self.step + 1) as f32 / AUTO_DRAG_FRAMES as f32;
                    // The first move jumps further than GPUI's drag threshold;
                    // the rest glide toward the destination square.
                    let start = point(
                        self.from.x + px(self.side * 0.4),
                        self.from.y + px(self.side * 0.4),
                    );
                    let position = point(
                        px(f32::from(start.x)
                            + (f32::from(self.to.x) - f32::from(start.x)) * progress),
                        px(f32::from(start.y)
                            + (f32::from(self.to.y) - f32::from(start.y)) * progress),
                    );
                    self.step += 1;
                    Some(PlatformInput::MouseMove(MouseMoveEvent {
                        position,
                        pressed_button: Some(MouseButton::Left),
                        modifiers: Modifiers::default(),
                    }))
                } else {
                    self.phase = AutoPhase::Idle;
                    self.wait_frames = AUTO_DRAG_WAIT_FRAMES;
                    // Release off the board so no move is played and the same
                    // legal move can be dragged again next cycle.
                    let release = point(viewport.width - px(4.), viewport.height - px(4.));
                    Some(PlatformInput::MouseUp(MouseUpEvent {
                        button: MouseButton::Left,
                        position: release,
                        modifiers: Modifiers::default(),
                        click_count: 1,
                    }))
                }
            }
        }
    }
}

/// Computes the on-screen board rectangle from the same layout constants the
/// board page uses. Used only by synthetic drag mode.
fn board_geometry(view: &Workspace, cx: &App, viewport: Size<gpui::Pixels>) -> BoardGeometry {
    let doc = view.documents[view.game].read(cx);
    let flipped = doc.flipped;
    if let Some(geometry) = probed_board_geometry(flipped) {
        return geometry;
    }
    let eval_open = doc.eval_open;
    let sidebar = if view.preferences.show_sidebar {
        crate::SIDEBAR_WIDTH
    } else {
        0.0
    };
    let width = f32::from(viewport.width);
    let height = f32::from(viewport.height);
    let available = (width - sidebar) * 0.46;
    let split = view.comparison.is_some();
    let column_width = view
        .board_width
        .min(if split {
            (available - 12.0) / 2.0
        } else {
            available
        })
        .min(height - 165.0)
        .max(140.0);
    let bar_space = if eval_open { 33.0 } else { 0.0 };
    let board_size = (column_width - bar_space).max(140.0);
    let menu_height = if crate::menus::shows_in_app_menu() {
        crate::menus::MENU_BAR_HEIGHT
    } else {
        0.0
    };
    let tab_height = if view.preferences.show_tab_bar {
        crate::theme::TAB_HEIGHT
    } else {
        0.0
    };
    // Status line: FONT_XS text with pt(2) + pb(6) padding.
    let status_height = crate::theme::FONT_XS * 1.25 + 8.0;
    let content_top = menu_height + tab_height;
    let content_height = (height - content_top - status_height).max(0.0);
    let board_x = sidebar + 12.0 + bar_space;
    let middle_top = content_top + 8.0 + 30.0;
    let middle_height = (content_height - 8.0 - 60.0).max(0.0);
    let board_y = middle_top + ((middle_height - board_size) / 2.0).max(0.0);
    BoardGeometry {
        x: board_x,
        y: board_y,
        side: board_size / 8.0,
        flipped,
    }
}

fn square_center(geometry: BoardGeometry, square_index: usize) -> Point<gpui::Pixels> {
    let cell = if geometry.flipped {
        63 - square_index
    } else {
        square_index
    };
    let row = cell / 8;
    let col = cell % 8;
    point(
        px(geometry.x + (col as f32 + 0.5) * geometry.side),
        px(geometry.y + (row as f32 + 0.5) * geometry.side),
    )
}

fn legal_move_points(geometry: BoardGeometry, moves: &[String]) -> Option<AutoMove> {
    for mv in moves {
        if mv.len() < 4 {
            continue;
        }
        let from = crate::board::parse_square(&mv[0..2])?;
        let to = crate::board::parse_square(&mv[2..4])?;
        return Some(AutoMove {
            from: square_center(geometry, from),
            to: square_center(geometry, to),
        });
    }
    None
}

// ---------------------------------------------------------------------------
// Recorder
// ---------------------------------------------------------------------------

struct Recorder {
    path: PathBuf,
    process_start: Instant,
    started_at: String,
    frame_index: u64,
    first_frame_ms: Option<f64>,
    first_board_ms: Option<f64>,
    first_board_frame: Option<u64>,
    last_frame: Option<(Instant, u64)>,
    frames: Vec<FrameSample>,
    display: DisplayInfo,
    workspace: Option<WeakEntity<Workspace>>,
    auto_drag: Option<AutoDrag>,
    /// Autodrag: the engine has been enabled once (never re-enabled if the
    /// user turns it off again).
    auto_engine_requested: bool,
    /// Autodrag: accumulated drag-under-analysis time and quit threshold.
    auto_gate_ms: f64,
    auto_seconds: f64,
    auto_quit_requested: bool,
}

impl Recorder {
    fn new(path: PathBuf, process_start: Instant, synthetic_autodrag: bool) -> Self {
        Self {
            path,
            process_start,
            started_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            frame_index: 0,
            first_frame_ms: None,
            first_board_ms: None,
            first_board_frame: None,
            last_frame: None,
            frames: Vec::new(),
            display: DisplayInfo::default(),
            workspace: None,
            auto_drag: synthetic_autodrag.then(AutoDrag::default),
            auto_engine_requested: false,
            auto_gate_ms: 0.0,
            auto_seconds: std::env::var(ENV_SECONDS)
                .ok()
                .and_then(|value| value.trim().parse::<f64>().ok())
                .filter(|value| *value > 0.0)
                .unwrap_or(DEFAULT_AUTO_SECONDS),
            auto_quit_requested: false,
        }
    }

    fn record(
        &mut self,
        now: Instant,
        cpu_ns: u64,
        dragging: bool,
        analysing: bool,
        board_present: bool,
    ) {
        let elapsed_ms = now.duration_since(self.process_start).as_secs_f64() * 1000.0;
        if self.first_frame_ms.is_none() {
            self.first_frame_ms = Some(round3(elapsed_ms));
        }
        if board_present && self.first_board_ms.is_none() {
            self.first_board_ms = Some(round3(elapsed_ms));
            self.first_board_frame = Some(self.frame_index);
        }
        let sample = self.last_frame.map(|(last_time, last_cpu)| {
            let interval_ms = now.duration_since(last_time).as_secs_f64() * 1000.0;
            let cpu_ms = cpu_ns.saturating_sub(last_cpu) as f64 / 1_000_000.0;
            FrameSample {
                t_ms: round3(elapsed_ms),
                interval_ms: round3(interval_ms),
                cpu_ms: round3(cpu_ms),
                dragging,
                analysing,
            }
        });
        self.last_frame = Some((now, cpu_ns));
        self.frame_index += 1;
        if let Some(sample) = sample {
            if self.auto_drag.is_some() && sample.dragging && sample.analysing {
                self.auto_gate_ms += sample.interval_ms;
            }
            self.frames.push(sample);
        }
    }
}

fn round3(value: f64) -> f64 {
    (value * 1000.0).round() / 1000.0
}

fn env_truthy(name: &str) -> bool {
    match std::env::var(name) {
        Ok(value) => matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        ),
        Err(_) => false,
    }
}

/// Captures `main` entry as the process start; call first in `main`.
pub(crate) fn init_process() {
    let Ok(raw) = std::env::var(ENV_PATH) else {
        return;
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return;
    }
    let start = Instant::now();
    let auto_drag = env_truthy(ENV_AUTODRAG);
    let recorder = Recorder::new(PathBuf::from(trimmed), start, auto_drag);
    if RECORDER.set(Mutex::new(recorder)).is_ok() {
        ACTIVE.store(true, Ordering::Release);
    }
}

pub(crate) fn enabled() -> bool {
    ACTIVE.load(Ordering::Acquire)
}

/// Starts the per-frame callback chain for the main window.
pub(crate) fn attach(
    window: &mut Window,
    cx: &mut Context<Workspace>,
    workspace: WeakEntity<Workspace>,
) {
    if !enabled() {
        return;
    }
    let Some(recorder) = RECORDER.get() else {
        return;
    };
    let scale_factor = window.scale_factor();
    let refresh = window.refresh_interval(cx);
    let viewport = window.viewport_size();
    if let Ok(mut recorder) = recorder.lock() {
        recorder.workspace = Some(workspace);
        recorder.display = DisplayInfo {
            scale_factor: Some(scale_factor),
            refresh_hz: refresh.map(|interval| {
                let seconds = interval.as_secs_f64();
                if seconds > 0.0 { 1.0 / seconds } else { 0.0 }
            }),
            refresh_interval_ms: refresh.map(|interval| interval.as_secs_f64() * 1000.0),
            viewport_width: Some(f32::from(viewport.width)),
            viewport_height: Some(f32::from(viewport.height)),
        };
    }
    window.on_next_frame(frame_tick);
}

fn frame_tick(window: &mut Window, cx: &mut App) {
    if !enabled() {
        return;
    }
    let now = Instant::now();
    let cpu_ns = thread_cpu_ns();
    let viewport = window.viewport_size();
    let Some(recorder) = RECORDER.get() else {
        return;
    };
    let (weak, auto_needs_move, auto_enabled, auto_engine_requested) = match recorder.lock() {
        Ok(recorder) => (
            recorder.workspace.clone(),
            recorder
                .auto_drag
                .as_ref()
                .is_some_and(AutoDrag::needs_move),
            recorder.auto_drag.is_some(),
            recorder.auto_engine_requested,
        ),
        Err(_) => return,
    };
    let state = weak
        .as_ref()
        .and_then(|weak| {
            weak.read_with(cx, |view, cx| {
                let analysing = view
                    .analysis_panel
                    .runs
                    .iter()
                    .any(|run| run.analysis.is_some());
                let board_present =
                    view.page == crate::Page::Board && !view.documents[view.game].read(cx).new_tab;
                let geometry =
                    (auto_enabled && board_present).then(|| board_geometry(view, cx, viewport));
                // Synthetic drags start only while analysis is streaming so
                // every drag sample counts toward the drag-under-analysis gate.
                let legal_move = (auto_needs_move && board_present && analysing)
                    .then(|| {
                        let geometry = geometry?;
                        let moves = view.tree(cx).legal_moves();
                        legal_move_points(geometry, &moves)
                    })
                    .flatten();
                (analysing, board_present, geometry, legal_move)
            })
            .ok()
        })
        .unwrap_or((false, false, None, None));
    let (analysing, board_present, geometry, legal_move) = state;
    if auto_enabled && board_present && !analysing && !auto_engine_requested {
        start_first_engine(weak.as_ref(), cx);
        if let Ok(mut recorder) = recorder.lock() {
            recorder.auto_engine_requested = true;
        }
    }
    let auto_event = match recorder.lock() {
        Ok(mut recorder) => recorder
            .auto_drag
            .as_mut()
            .and_then(|auto| auto.next_event(geometry, legal_move, viewport)),
        Err(_) => None,
    };
    if let Some(event) = auto_event {
        let _ = window.dispatch_event(event, cx);
    }
    let dragging = cx.has_active_drag();
    let quit = match recorder.lock() {
        Ok(mut recorder) => {
            recorder.record(now, cpu_ns, dragging, analysing, board_present);
            let due = recorder.auto_drag.is_some()
                && !recorder.auto_quit_requested
                && recorder.auto_gate_ms >= recorder.auto_seconds * 1000.0;
            if due {
                recorder.auto_quit_requested = true;
            }
            due
        }
        Err(_) => false,
    };
    if quit {
        eprintln!("perf: autodrag finished, quitting to write the report");
        cx.quit();
        return;
    }
    window.on_next_frame(frame_tick);
}

/// Autodrag only: enables the first loaded engine for the active tab, as if
/// the user had pressed its play button in the Analysis panel.
fn start_first_engine(weak: Option<&WeakEntity<Workspace>>, cx: &mut App) {
    let Some(weak) = weak else {
        return;
    };
    let _ = weak.update(cx, |view, cx| {
        let Some(engine) = view.engines.iter().find(|engine| engine.loaded) else {
            eprintln!("perf: no loaded engine to start for autodrag");
            return;
        };
        let key = crate::review::engine_key(engine);
        view.panel_tab = crate::PanelTab::Analysis;
        view.analysis_toggle_engine(key, cx);
    });
}

/// Writes the JSON report on quit; idempotent.
pub(crate) fn finish() {
    if !enabled() || FINISHED.swap(true, Ordering::AcqRel) {
        return;
    }
    let Some(recorder) = RECORDER.get() else {
        return;
    };
    let state = match recorder.lock() {
        Ok(mut recorder) => {
            let display = recorder.display.clone();
            let frames = std::mem::take(&mut recorder.frames);
            let first_frame_ms = recorder.first_frame_ms;
            let first_board_ms = recorder.first_board_ms;
            let first_board_frame = recorder.first_board_frame;
            let duration_ms = round3(recorder.process_start.elapsed().as_secs_f64() * 1000.0);
            let path = recorder.path.clone();
            let started_at = recorder.started_at.clone();
            let synthetic_autodrag = recorder.auto_drag.is_some();
            (
                path,
                started_at,
                duration_ms,
                display,
                frames,
                first_frame_ms,
                first_board_ms,
                first_board_frame,
                synthetic_autodrag,
            )
        }
        Err(_) => return,
    };
    let (
        path,
        started_at,
        duration_ms,
        display,
        frames,
        first_frame_ms,
        first_board_ms,
        first_board_frame,
        synthetic_autodrag,
    ) = state;
    let summary = Summary::from_frames(&frames);
    let peak = sys::peak_rss_bytes();
    let report = Report {
        schema_version: SCHEMA_VERSION,
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        git_commit: git_commit(),
        os: std::env::consts::OS.to_string(),
        os_version: os_version(),
        arch: std::env::consts::ARCH.to_string(),
        gpu: gpu_name(),
        started_at,
        duration_ms,
        display,
        startup: StartupInfo {
            first_frame_ms,
            first_board_ms,
            first_board_frame,
        },
        memory: MemoryInfo {
            peak_rss_bytes: peak,
            peak_rss_mb: peak.map(|bytes| round3(bytes as f64 / (1024.0 * 1024.0))),
        },
        synthetic_autodrag,
        summary: summary.clone(),
        frames,
    };
    match write_report(&path, &report) {
        Ok(()) => {
            eprintln!(
                "perf: wrote {} ({} frames, {:.1}s; dragging+analysing p95={:.2} ms [n={}], dragging p95={:.2} ms [n={}], idle p95={:.2} ms [n={}])",
                path.display(),
                report.frames.len(),
                report.duration_ms / 1000.0,
                report.summary.dragging_and_analysing.p95_ms,
                report.summary.dragging_and_analysing.count,
                report.summary.dragging.p95_ms,
                report.summary.dragging.count,
                report.summary.idle.p95_ms,
                report.summary.idle.count,
            );
        }
        Err(error) => eprintln!("perf: failed to write {}: {error}", path.display()),
    }
}

fn write_report(path: &Path, report: &Report) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|error| format!("failed to create {}: {error}", parent.display()))?;
    }
    let mut bytes = serde_json::to_vec_pretty(report)
        .map_err(|error| format!("failed to serialize report: {error}"))?;
    bytes.push(b'\n');
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    fs::write(&tmp, &bytes)
        .map_err(|error| format!("failed to write {}: {error}", tmp.display()))?;
    if let Err(error) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("failed to rename to {}: {error}", path.display()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(interval_ms: f64, cpu_ms: f64, dragging: bool, analysing: bool) -> FrameSample {
        FrameSample {
            t_ms: 0.0,
            interval_ms,
            cpu_ms,
            dragging,
            analysing,
        }
    }

    #[test]
    fn percentile_interpolates_known_values() {
        let values = [10.0, 20.0, 30.0, 40.0, 50.0];
        assert_eq!(percentile(&values, 0.0), 10.0);
        assert_eq!(percentile(&values, 50.0), 30.0);
        assert!((percentile(&values, 95.0) - 48.0).abs() < 1e-9);
        assert!((percentile(&values, 99.0) - 49.6).abs() < 1e-9);
        assert_eq!(percentile(&values, 100.0), 50.0);
        assert_eq!(percentile(&[7.5], 95.0), 7.5);
        assert_eq!(percentile(&[], 95.0), 0.0);
    }

    #[test]
    fn stats_summarize_mean_percentiles_and_budget() {
        let stats = Stats::from_samples(&[10.0, 20.0, 30.0, 40.0, 50.0]);
        assert_eq!(stats.count, 5);
        assert_eq!(stats.mean_ms, 30.0);
        assert_eq!(stats.p50_ms, 30.0);
        assert_eq!(stats.p95_ms, 48.0);
        assert_eq!(stats.p99_ms, 49.6);
        assert_eq!(stats.max_ms, 50.0);
        // 20, 30, 40 and 50 exceed 16.7 ms; 10 does not.
        assert_eq!(stats.pct_over_16_7, 80.0);

        let sorted_unsorted = Stats::from_samples(&[50.0, 10.0, 30.0, 20.0, 40.0]);
        assert_eq!(sorted_unsorted, stats);
    }

    #[test]
    fn stats_handle_empty_and_single_sample() {
        let empty = Stats::from_samples(&[]);
        assert_eq!(empty.count, 0);
        assert_eq!(empty.mean_ms, 0.0);
        assert_eq!(empty.p95_ms, 0.0);
        assert_eq!(empty.pct_over_16_7, 0.0);

        let single = Stats::from_samples(&[12.5]);
        assert_eq!(single.count, 1);
        assert_eq!(single.mean_ms, 12.5);
        assert_eq!(single.p50_ms, 12.5);
        assert_eq!(single.p95_ms, 12.5);
        assert_eq!(single.p99_ms, 12.5);
        assert_eq!(single.max_ms, 12.5);
        assert_eq!(single.pct_over_16_7, 0.0);
    }

    #[test]
    fn stats_boundary_is_strictly_greater_than_16_7() {
        let stats = Stats::from_samples(&[16.7, 16.701, 16.699]);
        assert_eq!(stats.count, 3);
        assert_eq!(stats.pct_over_16_7, 33.333);
    }

    #[test]
    fn summary_splits_drag_analysis_and_idle_categories() {
        let frames = vec![
            sample(10.0, 1.0, true, true),
            sample(20.0, 2.0, true, true),
            sample(30.0, 3.0, true, false),
            sample(40.0, 4.0, false, true),
            sample(50.0, 5.0, false, false),
            sample(60.0, 6.0, false, false),
        ];
        let summary = Summary::from_frames(&frames);
        assert_eq!(summary.all.count, 6);
        assert_eq!(summary.all.mean_ms, 35.0);
        assert_eq!(summary.dragging_and_analysing.count, 2);
        assert_eq!(summary.dragging_and_analysing.mean_ms, 15.0);
        assert_eq!(summary.dragging_and_analysing.cpu_mean_ms, 1.5);
        assert_eq!(summary.dragging.count, 1);
        assert_eq!(summary.dragging.mean_ms, 30.0);
        assert_eq!(summary.analysing.count, 1);
        assert_eq!(summary.analysing.mean_ms, 40.0);
        assert_eq!(summary.idle.count, 2);
        assert_eq!(summary.idle.mean_ms, 55.0);
        assert_eq!(summary.idle.cpu_max_ms, 6.0);
        assert_eq!(summary.idle.pct_over_16_7, 100.0);

        let empty = Summary::from_frames(&[]);
        assert_eq!(empty.all.count, 0);
        assert_eq!(empty.dragging_and_analysing.count, 0);
        assert_eq!(empty.dragging.count, 0);
        assert_eq!(empty.analysing.count, 0);
        assert_eq!(empty.idle.count, 0);
    }

    #[test]
    fn frame_sample_serializes_with_expected_keys() {
        let value = serde_json::to_value(sample(16.667, 2.5, true, false)).unwrap();
        assert_eq!(value["interval_ms"], 16.667);
        assert_eq!(value["cpu_ms"], 2.5);
        assert_eq!(value["dragging"], true);
        assert_eq!(value["analysing"], false);
    }

    #[test]
    fn report_roundtrips_through_json() {
        let frames = vec![
            sample(16.0, 1.0, true, true),
            sample(20.0, 2.0, false, false),
        ];
        let report = Report {
            schema_version: SCHEMA_VERSION,
            app_version: "test".into(),
            git_commit: "abc123".into(),
            os: "linux".into(),
            os_version: Some("Test OS".into()),
            arch: "x86_64".into(),
            gpu: None,
            started_at: "2026-01-01T00:00:00.000Z".into(),
            duration_ms: 123.0,
            display: DisplayInfo {
                scale_factor: Some(2.0),
                refresh_hz: Some(60.0),
                refresh_interval_ms: Some(16.666),
                viewport_width: Some(1200.0),
                viewport_height: Some(800.0),
            },
            startup: StartupInfo {
                first_frame_ms: Some(10.0),
                first_board_ms: Some(25.0),
                first_board_frame: Some(2),
            },
            memory: MemoryInfo {
                peak_rss_bytes: Some(1024),
                peak_rss_mb: Some(0.001),
            },
            synthetic_autodrag: false,
            summary: Summary::from_frames(&frames),
            frames,
        };
        let json = serde_json::to_string(&report).unwrap();
        let parsed: Report = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, report);
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert!(value["summary"]["dragging_and_analysing"]["p95_ms"].is_number());
        assert!(value["startup"]["first_board_ms"].is_number());
    }

    #[test]
    fn square_centers_follow_board_orientation() {
        let geometry = BoardGeometry {
            x: 100.0,
            y: 50.0,
            side: 60.0,
            flipped: false,
        };
        // Square index 0 is a8: top-left cell.
        let a8 = square_center(geometry, 0);
        assert!((f32::from(a8.x) - 130.0).abs() < 1e-3);
        assert!((f32::from(a8.y) - 80.0).abs() < 1e-3);
        // Square index 60 is e1: file 4, rank 1 -> bottom row.
        let e1 = square_center(geometry, 60);
        assert!((f32::from(e1.x) - (100.0 + 4.5 * 60.0)).abs() < 1e-3);
        assert!((f32::from(e1.y) - (50.0 + 7.5 * 60.0)).abs() < 1e-3);

        let flipped = BoardGeometry {
            flipped: true,
            ..geometry
        };
        let flipped_a8 = square_center(flipped, 0);
        assert!((f32::from(flipped_a8.x) - (100.0 + 7.5 * 60.0)).abs() < 1e-3);
        assert!((f32::from(flipped_a8.y) - (50.0 + 7.5 * 60.0)).abs() < 1e-3);
    }

    #[test]
    fn legal_move_points_pick_first_legal_move() {
        let geometry = BoardGeometry {
            x: 0.0,
            y: 0.0,
            side: 64.0,
            flipped: false,
        };
        let moves = vec!["e2e4".to_string(), "d2d4".to_string()];
        let chosen = legal_move_points(geometry, &moves).unwrap();
        let expected_from = square_center(geometry, crate::board::parse_square("e2").unwrap());
        let expected_to = square_center(geometry, crate::board::parse_square("e4").unwrap());
        assert_eq!(chosen.from, expected_from);
        assert_eq!(chosen.to, expected_to);
        assert!(legal_move_points(geometry, &[]).is_none());
    }

    #[test]
    fn auto_drag_emits_press_moves_and_offboard_release() {
        let geometry = BoardGeometry {
            x: 0.0,
            y: 0.0,
            side: 64.0,
            flipped: false,
        };
        let legal = legal_move_points(geometry, &["e2e4".to_string()]);
        let viewport = gpui::size(px(1000.), px(800.));
        let mut auto = AutoDrag::default();
        // Wait frames produce nothing.
        for _ in 0..AUTO_DRAG_WAIT_FRAMES {
            assert!(auto.next_event(Some(geometry), legal, viewport).is_none());
        }
        assert!(auto.needs_move());
        let press = auto.next_event(Some(geometry), legal, viewport).unwrap();
        assert!(matches!(press, PlatformInput::MouseDown(_)));
        let mut moves = 0;
        for _ in 0..AUTO_DRAG_FRAMES {
            let event = auto.next_event(Some(geometry), legal, viewport).unwrap();
            match event {
                PlatformInput::MouseMove(event) => {
                    assert_eq!(event.pressed_button, Some(MouseButton::Left));
                    moves += 1;
                }
                other => panic!("expected mouse move, got {other:?}"),
            }
        }
        assert_eq!(moves, AUTO_DRAG_FRAMES);
        let release = auto.next_event(Some(geometry), legal, viewport).unwrap();
        match release {
            PlatformInput::MouseUp(event) => {
                assert!((f32::from(event.position.x) - 996.0).abs() < 1e-3);
                assert!((f32::from(event.position.y) - 796.0).abs() < 1e-3);
            }
            other => panic!("expected mouse up, got {other:?}"),
        }
        assert_eq!(auto.phase, AutoPhase::Idle);
        assert!(!auto.needs_move());
    }
}
