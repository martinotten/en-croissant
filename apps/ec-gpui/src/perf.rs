//! Opt-in frame-time recorder for the release gate.
//!
//! Inactive (a single relaxed atomic load in `main` hooks, no per-frame
//! callbacks) unless `EC_GPUI_PERF=<output.json>` is set. When enabled it:
//!
//! - records process `main` entry → first frame → first board view;
//! - installs a `Window::on_next_frame` callback chain that records every
//!   frame interval, the UI thread CPU time consumed since the previous
//!   callback (an approximation of layout/prepaint/paint/present plus event
//!   dispatch), and whether a drag, engine analysis or scripted scroll is
//!   active;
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
//!
//! `EC_GPUI_PERF_SCENARIO` selects one of the hands-off protocol scenarios:
//! `drag-analysis` (default, manual drag unless autodrag is enabled),
//! `baseline-animate` (minimal animated window, no workspace/board/engine),
//! `large-pgn`, `db-scroll`, `memory`, `autosave` and `launch`. The scenario
//! summary is written under `scenario_summary` in schema version 2 reports.

use gpui::{
    App, Bounds, Context, IntoElement, Modifiers, MouseButton, MouseDownEvent, MouseMoveEvent,
    MouseUpEvent, ParentElement, Pixels, PlatformInput, Point, Render, ScrollDelta, ScrollEvent,
    ScrollSource, Size, Styled, TouchPhase, WeakEntity, Window, point, px,
};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::Workspace;

const ENV_PATH: &str = "EC_GPUI_PERF";
const ENV_AUTODRAG: &str = "EC_GPUI_PERF_AUTODRAG";
const ENV_GPU: &str = "EC_GPUI_PERF_GPU";
const ENV_SECONDS: &str = "EC_GPUI_PERF_SECONDS";
const ENV_SCENARIO: &str = "EC_GPUI_PERF_SCENARIO";
const ENV_PGN: &str = "EC_GPUI_PERF_PGN";
const ENV_DB: &str = "EC_GPUI_PERF_DB";
/// `1` flips the analysis board once it is shown (drag runs in flipped
/// orientation, as the measurement protocol requires).
const ENV_FLIP: &str = "EC_GPUI_PERF_FLIP";
const DEFAULT_AUTO_SECONDS: f64 = 30.0;
const SCHEMA_VERSION: u32 = 2;
const FRAME_BUDGET_MS: f64 = 16.7;
const LAUNCH_SETTLE_FRAMES: u32 = 10;
const LAUNCH_MAX_WAIT_MS: f64 = 30_000.0;
const LARGE_PGN_TIMEOUT_MS: f64 = 120_000.0;
const DB_IMPORT_TIMEOUT_MS: f64 = 300_000.0;
const DB_LIST_TIMEOUT_MS: f64 = 60_000.0;
const DB_PAGE_SIZE: i32 = 50;
const DB_WHEEL_EVENTS: usize = 20;
const DB_SCROLL_PAGES: usize = 10;
const DB_SCROLL_DELTA_PX: f32 = 480.0;
const DB_SCROLL_STEP_FRAMES: u32 = 2;
const DB_SCROLL_TAIL_FRAMES: u32 = 4;
const MEMORY_SETTLE_LAUNCH_MS: f64 = 1000.0;
const MEMORY_SETTLE_PGN_MS: f64 = 500.0;
const MEMORY_SAMPLE_INTERVAL_MS: f64 = 200.0;
const MEMORY_ENGINE_START_TIMEOUT_MS: f64 = 15_000.0;
const AUTOSAVE_EDIT_INTERVAL_MS: f64 = 2000.0;
const AUTOSAVE_DEFAULT_SECONDS: f64 = 20.0;
const AUTOSAVE_TARGET_MAX_MS: f64 = 50.0;
const AUTOSAVE_TIMEOUT_MS: f64 = 120_000.0;
const SCENARIO_FINISH_FRAMES: u32 = 2;

static ACTIVE: AtomicBool = AtomicBool::new(false);
static FINISHED: AtomicBool = AtomicBool::new(false);
static BASELINE_ANIMATE: AtomicBool = AtomicBool::new(false);
static RECORDER: OnceLock<Mutex<Recorder>> = OnceLock::new();
static BOARD_BOUNDS: Mutex<Option<Bounds<Pixels>>> = Mutex::new(None);
static SCROLL_BOUNDS: Mutex<Option<Bounds<Pixels>>> = Mutex::new(None);
static WORK_ACCUM: OnceLock<Mutex<WorkAccum>> = OnceLock::new();
static BACKGROUND_SESSION_WRITES: AtomicU64 = AtomicU64::new(0);
static BACKGROUND_SESSION_NS: AtomicU64 = AtomicU64::new(0);

/// Main-thread work recorded by app hooks between two frame callbacks.
/// Per-frame samples carry the delta; report totals sum the frames plus
/// background session writes (which are intentionally off the main thread).
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct WorkSample {
    pub engine_updates: u32,
    pub engine_update_ns: u64,
    pub session_writes: u32,
    pub session_write_ns: u64,
    pub autosave_events: u32,
    pub autosave_ns: u64,
    pub notifies: u32,
}

impl WorkSample {
    fn main_work_ms(&self) -> f64 {
        round3(
            (self.engine_update_ns + self.session_write_ns + self.autosave_ns) as f64 / 1_000_000.0,
        )
    }
}

#[derive(Default)]
struct WorkAccum {
    engine_updates: u32,
    engine_update_ns: u64,
    session_writes: u32,
    session_write_ns: u64,
    autosave_events: u32,
    autosave_ns: u64,
    notifies: u32,
}

fn work_mutex() -> &'static Mutex<WorkAccum> {
    WORK_ACCUM.get_or_init(|| Mutex::new(WorkAccum::default()))
}

fn duration_ns(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

fn with_work(mut update: impl FnMut(&mut WorkAccum)) {
    if !enabled() {
        return;
    }
    if let Ok(mut accum) = work_mutex().lock() {
        update(&mut accum);
    }
}

/// Records one main-thread analysis-loop poll; `applied` is true when it
/// consumed an `Evaluation`, `BestMove` or `Error` event.
pub(crate) fn note_engine_update(elapsed: Duration, applied: bool) {
    let ns = duration_ns(elapsed);
    with_work(|accum| {
        if applied {
            accum.engine_updates = accum.engine_updates.saturating_add(1);
        }
        accum.engine_update_ns = accum.engine_update_ns.saturating_add(ns);
    });
}

/// Records main-thread session snapshot (and, for the synchronous quit/test
/// path, the file write) work.
pub(crate) fn note_session_write(elapsed: Duration) {
    let ns = duration_ns(elapsed);
    with_work(|accum| {
        accum.session_writes = accum.session_writes.saturating_add(1);
        accum.session_write_ns = accum.session_write_ns.saturating_add(ns);
    });
}

/// Records a background `tabs.json` write; this is report-level context, not
/// main-thread work.
pub(crate) fn note_session_background_write(elapsed: Duration) {
    if !enabled() {
        return;
    }
    BACKGROUND_SESSION_WRITES.fetch_add(1, Ordering::Relaxed);
    let ns = duration_ns(elapsed);
    let _ = BACKGROUND_SESSION_NS.try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
        Some(value.saturating_add(ns))
    });
}

/// Records one main-thread auto-save start/result callback.
pub(crate) fn note_autosave_event(elapsed: Duration) {
    let ns = duration_ns(elapsed);
    with_work(|accum| {
        accum.autosave_events = accum.autosave_events.saturating_add(1);
        accum.autosave_ns = accum.autosave_ns.saturating_add(ns);
    });
}

/// Records a tracked workspace notification (analysis publish/update, refresh,
/// auto-save result, session write).
pub(crate) fn note_notify() {
    with_work(|accum| {
        accum.notifies = accum.notifies.saturating_add(1);
    });
}

fn take_work() -> WorkSample {
    if !enabled() {
        return WorkSample::default();
    }
    let Ok(mut accum) = work_mutex().lock() else {
        return WorkSample::default();
    };
    let sample = WorkSample {
        engine_updates: accum.engine_updates,
        engine_update_ns: accum.engine_update_ns,
        session_writes: accum.session_writes,
        session_write_ns: accum.session_write_ns,
        autosave_events: accum.autosave_events,
        autosave_ns: accum.autosave_ns,
        notifies: accum.notifies,
    };
    *accum = WorkAccum::default();
    sample
}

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

/// Invisible overlay placed inside the database games table while recording;
/// it captures the real on-screen list rectangle for synthetic wheel events.
pub(crate) fn scroll_bounds_probe() -> impl IntoElement {
    gpui::div().absolute().top_0().left_0().size_full().child(
        gpui::canvas(
            |bounds, _, _| {
                if let Ok(mut slot) = SCROLL_BOUNDS.lock() {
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

fn probed_scroll_center() -> Option<Point<Pixels>> {
    let bounds = (*SCROLL_BOUNDS.lock().ok()?)?;
    if f32::from(bounds.size.width) <= 0.0 || f32::from(bounds.size.height) <= 0.0 {
        return None;
    }
    Some(bounds.center())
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

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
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
    /// Display refresh period (ms) used for pacing/missed-frame estimates.
    pub refresh_interval_ms: Option<f64>,
    /// `sum(interval_ms) / refresh_interval_ms` for this category.
    pub expected_frames: Option<f64>,
    /// `max(0, round(expected_frames - count))`.
    pub missed_frames: Option<usize>,
    /// `missed_frames * 100 / count` (0 when the category is empty).
    pub missed_pct: Option<f64>,
    /// Jitter-tolerant p95: each late interval is merged with the immediately
    /// following fast interval when their sum is within ±1.5 ms of an integer
    /// multiple `k` of the refresh period, contributing `sum / k`.
    pub p95_paced_ms: Option<f64>,
}

const PACED_TOLERANCE_MS: f64 = 1.5;

/// Pacing-aware intervals: a late interval (longer than one refresh period
/// but shorter than two periods minus the 1.5 ms tolerance) followed by a
/// fast interval (shorter than one period) is merged with it when their sum
/// is within ±1.5 ms of `k` refresh periods; the pair contributes `sum / k`
/// (one effective per-refresh interval). Genuine multi-refresh drops are not
/// merged and remain in the paced sequence.
fn paced_intervals(intervals: &[f64], refresh_ms: f64) -> Vec<f64> {
    if !(refresh_ms.is_finite() && refresh_ms > 0.0) {
        return intervals.to_vec();
    }
    let mut paced = Vec::with_capacity(intervals.len());
    let mut index = 0usize;
    while index < intervals.len() {
        let current = intervals[index];
        let late = current > refresh_ms && current < 2.0 * refresh_ms - PACED_TOLERANCE_MS;
        if late && index + 1 < intervals.len() {
            let next = intervals[index + 1];
            let fast = next < refresh_ms;
            if fast {
                let sum = current + next;
                let multiple = (sum / refresh_ms).round().max(1.0);
                if (sum - multiple * refresh_ms).abs() <= PACED_TOLERANCE_MS {
                    paced.push(sum / multiple);
                    index += 2;
                    continue;
                }
            }
        }
        paced.push(current);
        index += 1;
    }
    paced
}

fn p95_of_samples(samples: &[f64]) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    percentile(&sorted, 95.0)
}

impl CategoryStats {
    fn from_frames<'a>(
        frames: impl Iterator<Item = &'a FrameSample>,
        refresh_interval_ms: Option<f64>,
    ) -> Self {
        let frames: Vec<&FrameSample> = frames.collect();
        let intervals: Vec<f64> = frames.iter().map(|frame| frame.interval_ms).collect();
        let cpu: Vec<f64> = frames.iter().map(|frame| frame.cpu_ms).collect();
        let time = Stats::from_samples(&intervals);
        let cpu_stats = Stats::from_samples(&cpu);
        let refresh = refresh_interval_ms.filter(|value| value.is_finite() && *value > 0.0);
        let (expected_frames, missed_frames, missed_pct, p95_paced_ms) = match refresh {
            Some(refresh_ms) => {
                let expected = intervals.iter().sum::<f64>() / refresh_ms;
                let missed = ((expected - time.count as f64).round() as i64).max(0) as usize;
                let missed_pct = if time.count > 0 {
                    round3(missed as f64 * 100.0 / time.count as f64)
                } else {
                    0.0
                };
                let paced = paced_intervals(&intervals, refresh_ms);
                (
                    Some(round3(expected)),
                    Some(missed),
                    Some(missed_pct),
                    Some(round3(p95_of_samples(&paced))),
                )
            }
            None => (None, None, None, None),
        };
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
            refresh_interval_ms: refresh.map(round3),
            expected_frames,
            missed_frames,
            missed_pct,
            p95_paced_ms,
        }
    }
}

/// Gate verdict and the criterion that decided it.
pub(crate) fn gate_verdict(stats: &CategoryStats) -> (bool, &'static str) {
    if stats.count == 0 {
        return (false, "no samples");
    }
    if stats.p95_ms <= FRAME_BUDGET_MS {
        return (true, "raw p95 <= 16.7 ms");
    }
    if stats.missed_frames == Some(0)
        && let (Some(paced), Some(refresh)) = (stats.p95_paced_ms, stats.refresh_interval_ms)
        && paced <= refresh + 0.5
    {
        return (true, "0 missed frames and p95_paced <= refresh + 0.5 ms");
    }
    (false, "raw p95 > 16.7 ms and jitter criterion failed")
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
    /// Frames recorded during the scripted database scroll sequence.
    pub scrolling: CategoryStats,
    /// Frames recorded while an auto-save was in flight.
    #[serde(default)]
    pub saving: CategoryStats,
}

impl Summary {
    #[cfg(test)]
    pub(crate) fn from_frames(frames: &[FrameSample]) -> Self {
        Self::from_frames_with_refresh(frames, None)
    }

    pub(crate) fn from_frames_with_refresh(
        frames: &[FrameSample],
        refresh_interval_ms: Option<f64>,
    ) -> Self {
        Self {
            all: CategoryStats::from_frames(frames.iter(), refresh_interval_ms),
            dragging_and_analysing: CategoryStats::from_frames(
                frames.iter().filter(|f| f.dragging && f.analysing),
                refresh_interval_ms,
            ),
            dragging: CategoryStats::from_frames(
                frames.iter().filter(|f| f.dragging && !f.analysing),
                refresh_interval_ms,
            ),
            analysing: CategoryStats::from_frames(
                frames.iter().filter(|f| !f.dragging && f.analysing),
                refresh_interval_ms,
            ),
            idle: CategoryStats::from_frames(
                frames.iter().filter(|f| !f.dragging && !f.analysing),
                refresh_interval_ms,
            ),
            scrolling: CategoryStats::from_frames(
                frames.iter().filter(|f| f.scrolling),
                refresh_interval_ms,
            ),
            saving: CategoryStats::from_frames(
                frames.iter().filter(|f| f.saving),
                refresh_interval_ms,
            ),
        }
    }
}

// ---------------------------------------------------------------------------
// Report schema
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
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
    /// True during the scripted database games-table scroll sequence.
    #[serde(default)]
    pub scrolling: bool,
    /// True while a background auto-save was in flight.
    #[serde(default)]
    pub saving: bool,
    /// Engine event-loop polls that consumed an event since the previous
    /// frame callback.
    #[serde(default)]
    pub engine_updates: u32,
    /// Main-thread wall time spent in the engine event-loop update since the
    /// previous frame callback (including empty polls).
    #[serde(default)]
    pub engine_update_ms: f64,
    /// Session snapshot/write operations started on the main thread since the
    /// previous frame callback.
    #[serde(default)]
    pub session_writes: u32,
    /// Main-thread wall time spent building/writing the session snapshot.
    #[serde(default)]
    pub session_write_ms: f64,
    /// Auto-save start/result callbacks applied on the main thread.
    #[serde(default)]
    pub autosave_events: u32,
    /// Main-thread wall time spent in auto-save callbacks.
    #[serde(default)]
    pub autosave_ms: f64,
    /// Tracked workspace notifications since the previous frame callback.
    #[serde(default)]
    pub notifies: u32,
    /// Sum of the known main-thread work timings above.
    #[serde(default)]
    pub main_work_ms: f64,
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

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct LaunchSummary {
    pub first_frame_ms: Option<f64>,
    pub first_board_ms: Option<f64>,
    pub first_board_frame: Option<u64>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct DragAnalysisSummary {
    pub dragging_and_analysing_p95_ms: f64,
    pub dragging_and_analysing_count: usize,
    pub gate_pass: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate_criterion: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct BaselineAnimateSummary {
    #[serde(default)]
    pub frames: CategoryStats,
    #[serde(default)]
    pub p95_ms: f64,
    #[serde(default)]
    pub p95_paced_ms: Option<f64>,
    #[serde(default)]
    pub missed_frames: Option<usize>,
    #[serde(default)]
    pub count: usize,
    #[serde(default)]
    pub gate_pass: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate_criterion: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct LargePgnSummary {
    pub pgn_path: Option<String>,
    pub pgn_sha256: Option<String>,
    pub pgn_bytes: Option<u64>,
    pub games: Option<usize>,
    pub t_board_ms: Option<f64>,
    pub t_indexed_ms: Option<f64>,
    pub peak_rss_bytes: Option<u64>,
    pub peak_rss_mb: Option<f64>,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct DbScrollSummary {
    pub database_path: Option<String>,
    pub imported: bool,
    pub import_ms: Option<f64>,
    pub games: usize,
    pub page_size: usize,
    pub wheel_events: usize,
    pub scroll: CategoryStats,
    pub peak_rss_bytes: Option<u64>,
    pub peak_rss_mb: Option<f64>,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct MemoryCheckpoint {
    pub t_ms: f64,
    pub peak_rss_bytes: Option<u64>,
    pub peak_rss_mb: Option<f64>,
    pub current_rss_bytes: Option<u64>,
    pub current_rss_mb: Option<f64>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct MemoryAnalysisSummary {
    pub duration_ms: f64,
    pub target_ms: f64,
    pub samples: usize,
    pub engine_pids: Vec<u32>,
    pub app_peak_rss_bytes: Option<u64>,
    pub app_peak_rss_mb: Option<f64>,
    pub engine_peak_rss_bytes: Option<u64>,
    pub engine_peak_rss_mb: Option<f64>,
    pub total_peak_rss_bytes: Option<u64>,
    pub total_peak_rss_mb: Option<f64>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct MemoryScenarioSummary {
    pub after_launch: Option<MemoryCheckpoint>,
    pub after_large_pgn: Option<MemoryCheckpoint>,
    pub analysis: Option<MemoryAnalysisSummary>,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct AutosaveSummary {
    pub pgn_path: Option<String>,
    pub pgn_bytes: Option<u64>,
    pub games: Option<usize>,
    pub edits: usize,
    pub duration_ms: f64,
    pub saving: CategoryStats,
    pub target_max_ms: f64,
    pub target_pass: Option<bool>,
    pub peak_rss_bytes: Option<u64>,
    pub peak_rss_mb: Option<f64>,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct ScenarioSummary {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drag_analysis: Option<DragAnalysisSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_animate: Option<BaselineAnimateSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch: Option<LaunchSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub large_pgn: Option<LargePgnSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub db_scroll: Option<DbScrollSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory: Option<MemoryScenarioSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autosave: Option<AutosaveSummary>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct DiagnosticsSummary {
    #[serde(default)]
    pub engine_updates: u64,
    #[serde(default)]
    pub engine_update_ms: f64,
    #[serde(default)]
    pub session_writes: u64,
    #[serde(default)]
    pub session_write_ms: f64,
    #[serde(default)]
    pub session_background_writes: u64,
    #[serde(default)]
    pub session_background_ms: f64,
    #[serde(default)]
    pub autosave_events: u64,
    #[serde(default)]
    pub autosave_ms: f64,
    #[serde(default)]
    pub notifies: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct Report {
    pub schema_version: u32,
    pub scenario: String,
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
    /// The board was flipped by `EC_GPUI_PERF_FLIP=1` before measuring.
    #[serde(default)]
    pub board_flipped: bool,
    #[serde(default)]
    pub diagnostics: DiagnosticsSummary,
    pub summary: Summary,
    pub scenario_summary: ScenarioSummary,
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

fn rss_mb(bytes: u64) -> f64 {
    round3(bytes as f64 / (1024.0 * 1024.0))
}

#[cfg(target_os = "linux")]
fn process_rss_bytes(pid: u32) -> Option<u64> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
            return Some(kb.saturating_mul(1024));
        }
    }
    None
}

#[cfg(all(unix, not(target_os = "linux")))]
fn process_rss_bytes(pid: u32) -> Option<u64> {
    let output = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &pid.to_string()])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let kb: u64 = String::from_utf8_lossy(&output.stdout)
        .trim()
        .parse()
        .ok()?;
    Some(kb.saturating_mul(1024))
}

#[cfg(not(unix))]
fn process_rss_bytes(_pid: u32) -> Option<u64> {
    None
}

fn current_rss_bytes() -> Option<u64> {
    process_rss_bytes(std::process::id())
}

#[cfg(target_os = "linux")]
fn child_process_pids() -> Vec<u32> {
    let self_pid = std::process::id();
    let mut pids = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return pids;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
            continue;
        };
        let Some((_, after)) = stat.rsplit_once(')') else {
            continue;
        };
        let mut fields = after.split_whitespace();
        let _state = fields.next();
        let Some(ppid) = fields.next().and_then(|value| value.parse::<u32>().ok()) else {
            continue;
        };
        if ppid == self_pid && pid != self_pid {
            pids.push(pid);
        }
    }
    pids.sort_unstable();
    pids
}

#[cfg(all(unix, not(target_os = "linux")))]
fn child_process_pids() -> Vec<u32> {
    let self_pid = std::process::id();
    let Ok(output) = std::process::Command::new("ps")
        .args(["-axo", "pid=,ppid=,comm="])
        .output()
    else {
        return Vec::new();
    };
    let mut pids = Vec::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let mut parts = line.split_whitespace();
        let Some(pid) = parts.next().and_then(|value| value.parse::<u32>().ok()) else {
            continue;
        };
        let Some(ppid) = parts.next().and_then(|value| value.parse::<u32>().ok()) else {
            continue;
        };
        let comm = parts.collect::<Vec<_>>().join(" ");
        let base = Path::new(comm.trim())
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        if ppid == self_pid && pid != self_pid && !matches!(base, "ps" | "pgrep") {
            pids.push(pid);
        }
    }
    pids.sort_unstable();
    pids
}

#[cfg(not(unix))]
fn child_process_pids() -> Vec<u32> {
    Vec::new()
}

fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut message = data.to_vec();
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in message.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (index, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[index] = u32::from_be_bytes(*word);
        }
        for index in 16..64 {
            let s0 = w[index - 15].rotate_right(7)
                ^ w[index - 15].rotate_right(18)
                ^ (w[index - 15] >> 3);
            let s1 = w[index - 2].rotate_right(17)
                ^ w[index - 2].rotate_right(19)
                ^ (w[index - 2] >> 10);
            w[index] = w[index - 16]
                .wrapping_add(s0)
                .wrapping_add(w[index - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for index in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[index])
                .wrapping_add(w[index]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }
    let mut out = String::with_capacity(64);
    for word in state {
        out.push_str(&format!("{word:08x}"));
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Scenario {
    DragAnalysis,
    BaselineAnimate,
    LargePgn,
    DbScroll,
    Memory,
    Autosave,
    Launch,
}

impl Scenario {
    fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "drag-analysis" => Some(Self::DragAnalysis),
            "baseline-animate" => Some(Self::BaselineAnimate),
            "large-pgn" => Some(Self::LargePgn),
            "db-scroll" => Some(Self::DbScroll),
            "memory" => Some(Self::Memory),
            "autosave" => Some(Self::Autosave),
            "launch" => Some(Self::Launch),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::DragAnalysis => "drag-analysis",
            Self::BaselineAnimate => "baseline-animate",
            Self::LargePgn => "large-pgn",
            Self::DbScroll => "db-scroll",
            Self::Memory => "memory",
            Self::Autosave => "autosave",
            Self::Launch => "launch",
        }
    }
}

fn env_path(name: &str) -> Option<PathBuf> {
    let value = std::env::var(name).ok()?;
    let value = value.trim();
    (!value.is_empty()).then(|| PathBuf::from(value))
}

fn cli_pgn_path() -> Option<PathBuf> {
    for arg in std::env::args_os().skip(1) {
        let text = arg.to_string_lossy();
        if text == "--" || text.starts_with('-') {
            continue;
        }
        return Some(PathBuf::from(arg));
    }
    None
}

fn canonical_or_original(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn same_path(left: &Path, right: &Path) -> bool {
    left == right || canonical_or_original(left) == canonical_or_original(right)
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
// Scenario driving
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Observation {
    analysing: bool,
    board_present: bool,
    board_probe: bool,
    geometry: Option<BoardGeometry>,
    legal_move: Option<AutoMove>,
    active_path: Option<PathBuf>,
    source_games: Option<usize>,
    tree_nodes: usize,
    loaded_engine: bool,
    db_ready_paths: Vec<PathBuf>,
    db_busy: bool,
    db_error: String,
    db_games: Option<(bool, usize, usize, String)>,
    scroll_center: Option<Point<Pixels>>,
    saving: bool,
    dirty: bool,
    auto_save: bool,
}

#[derive(Default)]
struct Directive {
    open_pgn: Option<PathBuf>,
    start_import: Option<PathBuf>,
    add_existing_db: Option<PathBuf>,
    open_db_view: Option<PathBuf>,
    db_page_size: Option<i32>,
    start_engine: bool,
    scroll_event: Option<PlatformInput>,
    scrolling: bool,
    synthetic_move: bool,
    set_autosave_panel: bool,
    quit: bool,
    quit_reason: Option<&'static str>,
}

fn observe(
    view: &Workspace,
    cx: &App,
    viewport: Size<Pixels>,
    auto_needs_move: bool,
) -> Observation {
    let (active_path, source_games, tree_nodes, flipped) = {
        let doc = view.documents[view.game].read(cx);
        (
            doc.path.clone(),
            doc.source.as_ref().map(|source| source.len()),
            doc.tree.nodes().len(),
            doc.flipped,
        )
    };
    let analysing = view
        .analysis_panel
        .runs
        .iter()
        .any(|run| run.analysis.is_some());
    let board_present =
        view.page == crate::Page::Board && !view.documents[view.game].read(cx).new_tab;
    let board_probe = probed_board_geometry(flipped).is_some();
    let geometry = board_present.then(|| board_geometry(view, cx, viewport));
    let legal_move = if auto_needs_move && board_present && analysing {
        geometry.and_then(|geometry| legal_move_points(geometry, &view.tree(cx).legal_moves()))
    } else {
        None
    };
    Observation {
        analysing,
        board_present,
        board_probe,
        geometry,
        legal_move,
        active_path,
        source_games,
        tree_nodes,
        loaded_engine: view.engines.iter().any(|engine| engine.loaded),
        db_ready_paths: view
            .databases
            .entries
            .iter()
            .filter_map(|entry| entry.ready().map(|_| entry.path.clone()))
            .collect(),
        db_busy: view.perf_database_busy(),
        db_error: view.perf_database_error(),
        db_games: view.perf_games_state(),
        scroll_center: probed_scroll_center(),
        saving: view.documents.iter().any(|doc| doc.read(cx).saving),
        dirty: view.dirty(view.game, cx),
        auto_save: view.preferences.auto_save,
    }
}

fn memory_checkpoint(elapsed_ms: f64) -> MemoryCheckpoint {
    let peak = sys::peak_rss_bytes();
    let current = current_rss_bytes();
    MemoryCheckpoint {
        t_ms: round3(elapsed_ms),
        peak_rss_bytes: peak,
        peak_rss_mb: peak.map(rss_mb),
        current_rss_bytes: current,
        current_rss_mb: current.map(rss_mb),
    }
}

#[derive(Default)]
struct LaunchState {
    settle_frames: u32,
}

struct LargePgnState {
    target: Option<PathBuf>,
    indexed_recorded: bool,
    board_recorded: bool,
    settle_frames: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DbPhase {
    Start,
    Importing,
    WaitingEntry,
    WaitingList,
    WaitingLayout,
    Scrolling,
    Finish,
}

struct DbScrollState {
    phase: DbPhase,
    phase_started: Instant,
    dest: Option<PathBuf>,
    existing_path: Option<PathBuf>,
    page_size_requested: bool,
    layout_frames: u32,
    next_step: usize,
    wait_frames: u32,
    tail_frames: u32,
    finish_frames: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MemoryPhase {
    LaunchSettle,
    OpeningPgn,
    SettlingPgn,
    WaitingEngine,
    Analysing,
    Finish,
}

struct MemoryState {
    phase: MemoryPhase,
    phase_started: Instant,
    engine_requested: bool,
    last_sample: Instant,
    engine_pids: Vec<u32>,
    engine_peak_rss: u64,
    total_peak_rss: u64,
    samples: usize,
    finish_frames: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AutosavePhase {
    Opening,
    Editing,
    Finish,
}

struct AutosaveState {
    phase: AutosavePhase,
    phase_started: Instant,
    target: Option<PathBuf>,
    next_edit_ms: f64,
    edits: usize,
    finish_frames: u32,
}

enum ScenarioState {
    DragAnalysis,
    BaselineAnimate,
    Launch(LaunchState),
    LargePgn(LargePgnState),
    DbScroll(DbScrollState),
    Memory(MemoryState),
    Autosave(AutosaveState),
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
    baseline_animation: Option<WeakEntity<BaselineAnimation>>,
    auto_drag: Option<AutoDrag>,
    /// Autodrag: the engine has been enabled once (never re-enabled if the
    /// user turns it off again).
    auto_engine_requested: bool,
    /// `EC_GPUI_PERF_FLIP=1`: flip the board once it is present.
    flip_requested: bool,
    board_flipped: bool,
    /// Autodrag: accumulated drag-under-analysis time and quit threshold.
    auto_gate_ms: f64,
    auto_seconds: f64,
    auto_quit_requested: bool,
    scenario: Scenario,
    scenario_state: ScenarioState,
    scenario_summary: ScenarioSummary,
    scenario_error: Option<String>,
    scenario_finish_frames: u32,
    pgn_path: Option<PathBuf>,
}

impl Recorder {
    fn new(path: PathBuf, process_start: Instant, synthetic_autodrag: bool) -> Self {
        let scenario = match std::env::var(ENV_SCENARIO) {
            Ok(raw) => match Scenario::parse(&raw) {
                Some(scenario) => scenario,
                None => {
                    eprintln!(
                        "perf: unknown scenario `{}` (expected drag-analysis, baseline-animate, large-pgn, db-scroll, memory, autosave or launch); using drag-analysis",
                        raw.trim()
                    );
                    Scenario::DragAnalysis
                }
            },
            Err(_) => Scenario::DragAnalysis,
        };
        let pgn_path = env_path(ENV_PGN)
            .or_else(cli_pgn_path)
            .map(|path| canonical_or_original(&path));
        let existing_db = env_path(ENV_DB).map(|path| canonical_or_original(&path));
        let auto_drag =
            (scenario == Scenario::DragAnalysis && synthetic_autodrag).then(AutoDrag::default);
        let auto_seconds = std::env::var(ENV_SECONDS)
            .ok()
            .and_then(|value| value.trim().parse::<f64>().ok())
            .filter(|value| *value > 0.0)
            .unwrap_or(if scenario == Scenario::Autosave {
                AUTOSAVE_DEFAULT_SECONDS
            } else {
                DEFAULT_AUTO_SECONDS
            });
        let mut scenario_summary = ScenarioSummary::default();
        let scenario_state = match scenario {
            Scenario::DragAnalysis => ScenarioState::DragAnalysis,
            Scenario::BaselineAnimate => {
                scenario_summary.baseline_animate = Some(BaselineAnimateSummary::default());
                ScenarioState::BaselineAnimate
            }
            Scenario::Launch => {
                scenario_summary.launch = Some(LaunchSummary::default());
                ScenarioState::Launch(LaunchState::default())
            }
            Scenario::LargePgn => {
                let mut summary = LargePgnSummary::default();
                if let Some(target) = &pgn_path {
                    summary.pgn_path = Some(target.display().to_string());
                } else {
                    summary.error = Some(
                        "no large PGN path provided (pass it on the command line or set EC_GPUI_PERF_PGN)"
                            .to_string(),
                    );
                }
                scenario_summary.large_pgn = Some(summary);
                ScenarioState::LargePgn(LargePgnState {
                    target: pgn_path.clone(),
                    indexed_recorded: false,
                    board_recorded: false,
                    settle_frames: 0,
                })
            }
            Scenario::DbScroll => {
                scenario_summary.db_scroll = Some(DbScrollSummary {
                    page_size: DB_PAGE_SIZE as usize,
                    wheel_events: DB_WHEEL_EVENTS,
                    ..Default::default()
                });
                ScenarioState::DbScroll(DbScrollState {
                    phase: DbPhase::Start,
                    phase_started: process_start,
                    dest: None,
                    existing_path: existing_db.clone(),
                    page_size_requested: false,
                    layout_frames: 0,
                    next_step: 0,
                    wait_frames: 0,
                    tail_frames: 0,
                    finish_frames: 0,
                })
            }
            Scenario::Memory => {
                scenario_summary.memory = Some(MemoryScenarioSummary::default());
                ScenarioState::Memory(MemoryState {
                    phase: MemoryPhase::LaunchSettle,
                    phase_started: process_start,
                    engine_requested: false,
                    last_sample: process_start,
                    engine_pids: Vec::new(),
                    engine_peak_rss: 0,
                    total_peak_rss: 0,
                    samples: 0,
                    finish_frames: 0,
                })
            }
            Scenario::Autosave => {
                let mut summary = AutosaveSummary {
                    target_max_ms: AUTOSAVE_TARGET_MAX_MS,
                    ..Default::default()
                };
                if let Some(target) = &pgn_path {
                    summary.pgn_path = Some(target.display().to_string());
                } else {
                    summary.error = Some(
                        "no large PGN path provided (pass it on the command line or set EC_GPUI_PERF_PGN)"
                            .to_string(),
                    );
                }
                scenario_summary.autosave = Some(summary);
                ScenarioState::Autosave(AutosaveState {
                    phase: AutosavePhase::Opening,
                    phase_started: process_start,
                    target: pgn_path.clone(),
                    next_edit_ms: 0.0,
                    edits: 0,
                    finish_frames: 0,
                })
            }
        };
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
            baseline_animation: None,
            auto_drag,
            auto_engine_requested: false,
            flip_requested: std::env::var(ENV_FLIP).is_ok_and(|value| value.trim() == "1"),
            board_flipped: false,
            auto_gate_ms: 0.0,
            auto_seconds,
            auto_quit_requested: false,
            scenario,
            scenario_state,
            scenario_summary,
            scenario_error: None,
            scenario_finish_frames: 0,
            pgn_path,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record(
        &mut self,
        now: Instant,
        cpu_ns: u64,
        dragging: bool,
        analysing: bool,
        board_present: bool,
        scrolling: bool,
        saving: bool,
        work: WorkSample,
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
                scrolling,
                saving,
                engine_updates: work.engine_updates,
                engine_update_ms: round3(work.engine_update_ns as f64 / 1_000_000.0),
                session_writes: work.session_writes,
                session_write_ms: round3(work.session_write_ns as f64 / 1_000_000.0),
                autosave_events: work.autosave_events,
                autosave_ms: round3(work.autosave_ns as f64 / 1_000_000.0),
                notifies: work.notifies,
                main_work_ms: work.main_work_ms(),
            }
        });
        self.last_frame = Some((now, cpu_ns));
        self.frame_index += 1;
        if let Some(sample) = sample {
            // The first interval after window creation includes first-draw
            // startup; keep the baseline comparison in steady state, like the
            // drag gate window which starts after startup. `frame_index` is 1
            // for that first interval (frame 0 had no previous callback).
            if self.scenario == Scenario::BaselineAnimate && self.frame_index == 1 {
                return;
            }
            if self.auto_drag.is_some() && sample.dragging && sample.analysing {
                self.auto_gate_ms += sample.interval_ms;
            }
            self.frames.push(sample);
        }
    }

    fn fail_scenario(&mut self, message: impl Into<String>) {
        if self.scenario_error.is_some() {
            return;
        }
        let message = message.into();
        self.scenario_error = Some(message.clone());
        match self.scenario {
            Scenario::LargePgn => {
                if let Some(summary) = self.scenario_summary.large_pgn.as_mut() {
                    summary.error = Some(message);
                }
            }
            Scenario::DbScroll => {
                if let Some(summary) = self.scenario_summary.db_scroll.as_mut() {
                    summary.error = Some(message);
                }
            }
            Scenario::Memory => {
                if let Some(summary) = self.scenario_summary.memory.as_mut() {
                    summary.error = Some(message);
                }
            }
            Scenario::Autosave => {
                if let Some(summary) = self.scenario_summary.autosave.as_mut() {
                    summary.error = Some(message);
                }
            }
            Scenario::DragAnalysis | Scenario::BaselineAnimate | Scenario::Launch => {}
        }
    }

    fn mark_import_started(&mut self, dest: PathBuf) {
        if let ScenarioState::DbScroll(db) = &mut self.scenario_state {
            db.dest = Some(dest);
        }
    }

    fn scenario_directive(&mut self, now: Instant, obs: &Observation) -> Directive {
        let elapsed_ms = now.duration_since(self.process_start).as_secs_f64() * 1000.0;
        let mut directive = Directive::default();
        if self.scenario_error.is_some() {
            self.scenario_finish_frames += 1;
            if self.scenario_finish_frames >= SCENARIO_FINISH_FRAMES {
                directive.quit = true;
                directive.quit_reason = Some("scenario error");
            }
            return directive;
        }
        let state = std::mem::replace(&mut self.scenario_state, ScenarioState::DragAnalysis);
        match state {
            ScenarioState::DragAnalysis => {
                self.scenario_state = ScenarioState::DragAnalysis;
            }
            ScenarioState::BaselineAnimate => {
                let recorded_ms = self
                    .frames
                    .first()
                    .map(|frame| elapsed_ms - frame.t_ms)
                    .unwrap_or(0.0);
                if !self.frames.is_empty() && recorded_ms >= self.auto_seconds * 1000.0 {
                    directive.quit = true;
                    directive.quit_reason = Some("baseline-animate finished");
                }
                self.scenario_state = ScenarioState::BaselineAnimate;
            }
            ScenarioState::Launch(mut launch) => {
                if obs.board_present || self.first_board_ms.is_some() {
                    launch.settle_frames += 1;
                    if launch.settle_frames >= LAUNCH_SETTLE_FRAMES {
                        directive.quit = true;
                        directive.quit_reason = Some("launch settled");
                    }
                } else if elapsed_ms >= LAUNCH_MAX_WAIT_MS {
                    self.fail_scenario("timed out waiting for the first board");
                    directive.quit = true;
                    directive.quit_reason = Some("launch timeout");
                }
                self.scenario_state = ScenarioState::Launch(launch);
            }
            ScenarioState::LargePgn(mut large) => {
                let Some(target) = large.target.clone() else {
                    large.settle_frames += 1;
                    if large.settle_frames >= SCENARIO_FINISH_FRAMES {
                        directive.quit = true;
                        directive.quit_reason = Some("large-pgn missing path");
                    }
                    self.scenario_state = ScenarioState::LargePgn(large);
                    return directive;
                };
                let path_matches = obs
                    .active_path
                    .as_ref()
                    .is_some_and(|path| same_path(path, &target));
                let indexed_ready = path_matches && obs.source_games.is_some_and(|games| games > 0);
                if indexed_ready && !large.indexed_recorded {
                    large.indexed_recorded = true;
                    if let Some(summary) = self.scenario_summary.large_pgn.as_mut() {
                        summary.t_indexed_ms = Some(round3(elapsed_ms));
                        summary.games = obs.source_games;
                    }
                }
                if indexed_ready
                    && obs.board_present
                    && obs.board_probe
                    && obs.tree_nodes > 1
                    && !large.board_recorded
                {
                    large.board_recorded = true;
                    if let Some(summary) = self.scenario_summary.large_pgn.as_mut() {
                        summary.t_board_ms = Some(round3(elapsed_ms));
                        if summary.t_indexed_ms.is_none() {
                            summary.t_indexed_ms = Some(round3(elapsed_ms));
                            summary.games = obs.source_games;
                        }
                    }
                }
                if large.board_recorded {
                    large.settle_frames += 1;
                    if large.settle_frames >= 3 {
                        directive.quit = true;
                        directive.quit_reason = Some("large-pgn loaded");
                    }
                } else if elapsed_ms >= LARGE_PGN_TIMEOUT_MS {
                    self.fail_scenario("timed out waiting for the large PGN board");
                    directive.quit = true;
                    directive.quit_reason = Some("large-pgn timeout");
                }
                self.scenario_state = ScenarioState::LargePgn(large);
            }
            ScenarioState::DbScroll(mut db) => {
                let phase = std::mem::replace(&mut db.phase, DbPhase::Finish);
                match phase {
                    DbPhase::Start => {
                        if let Some(path) = db.existing_path.clone() {
                            if let Some(summary) = self.scenario_summary.db_scroll.as_mut() {
                                summary.database_path = Some(path.display().to_string());
                                summary.imported = false;
                            }
                            directive.add_existing_db = Some(path);
                            db.phase = DbPhase::WaitingEntry;
                            db.phase_started = now;
                        } else if let Some(pgn) = self.pgn_path.clone() {
                            directive.start_import = Some(pgn);
                            db.phase = DbPhase::Importing;
                            db.phase_started = now;
                            db.dest = None;
                        } else {
                            self.fail_scenario(
                                "no large PGN or existing database provided (set EC_GPUI_PERF_PGN or EC_GPUI_PERF_DB)",
                            );
                            directive.quit = true;
                            directive.quit_reason = Some("db-scroll missing input");
                        }
                    }
                    DbPhase::Importing => {
                        if let Some(dest) = db.dest.clone() {
                            let ready =
                                obs.db_ready_paths.iter().any(|path| same_path(path, &dest));
                            if ready && !obs.db_busy {
                                if let Some(summary) = self.scenario_summary.db_scroll.as_mut() {
                                    summary.database_path = Some(dest.display().to_string());
                                    summary.imported = true;
                                    summary.import_ms = Some(round3(
                                        now.duration_since(db.phase_started).as_secs_f64() * 1000.0,
                                    ));
                                }
                                directive.open_db_view = Some(dest);
                                db.phase = DbPhase::WaitingList;
                                db.phase_started = now;
                                db.page_size_requested = false;
                            } else if !obs.db_busy && !obs.db_error.is_empty() {
                                self.fail_scenario(format!(
                                    "database import failed: {}",
                                    obs.db_error
                                ));
                                directive.quit = true;
                                directive.quit_reason = Some("db import failed");
                            } else if now.duration_since(db.phase_started).as_secs_f64() * 1000.0
                                >= DB_IMPORT_TIMEOUT_MS
                            {
                                self.fail_scenario("timed out importing large PGN into DuckDB");
                                directive.quit = true;
                                directive.quit_reason = Some("db import timeout");
                            } else {
                                db.phase = DbPhase::Importing;
                            }
                        } else {
                            db.phase = DbPhase::Importing;
                        }
                    }
                    DbPhase::WaitingEntry => {
                        if let Some(path) = db.existing_path.clone() {
                            if obs
                                .db_ready_paths
                                .iter()
                                .any(|ready| same_path(ready, &path))
                            {
                                directive.open_db_view = Some(path);
                                db.phase = DbPhase::WaitingList;
                                db.phase_started = now;
                                db.page_size_requested = false;
                            } else if now.duration_since(db.phase_started).as_secs_f64() * 1000.0
                                >= DB_LIST_TIMEOUT_MS
                            {
                                self.fail_scenario(format!(
                                    "timed out opening database {}",
                                    path.display()
                                ));
                                directive.quit = true;
                                directive.quit_reason = Some("db open timeout");
                            } else {
                                db.phase = DbPhase::WaitingEntry;
                            }
                        } else {
                            self.fail_scenario("existing database path unavailable");
                            directive.quit = true;
                        }
                    }
                    DbPhase::WaitingList => {
                        if let Some((loading, loaded, total, error)) = obs.db_games.clone() {
                            if !error.is_empty() {
                                self.fail_scenario(format!("database games query failed: {error}"));
                                directive.quit = true;
                                directive.quit_reason = Some("db query failed");
                            } else if !db.page_size_requested {
                                directive.db_page_size = Some(DB_PAGE_SIZE);
                                db.page_size_requested = true;
                                db.phase = DbPhase::WaitingList;
                            } else if !loading && loaded > 0 && total > 0 {
                                if let Some(summary) = self.scenario_summary.db_scroll.as_mut() {
                                    summary.games = total;
                                    summary.page_size = DB_PAGE_SIZE as usize;
                                }
                                db.phase = DbPhase::WaitingLayout;
                                db.phase_started = now;
                                db.layout_frames = 0;
                            } else if now.duration_since(db.phase_started).as_secs_f64() * 1000.0
                                >= DB_LIST_TIMEOUT_MS
                            {
                                self.fail_scenario("timed out loading database games table");
                                directive.quit = true;
                                directive.quit_reason = Some("db games timeout");
                            } else {
                                db.phase = DbPhase::WaitingList;
                            }
                        } else if now.duration_since(db.phase_started).as_secs_f64() * 1000.0
                            >= DB_LIST_TIMEOUT_MS
                        {
                            self.fail_scenario("timed out waiting for database view");
                            directive.quit = true;
                            directive.quit_reason = Some("db view timeout");
                        } else {
                            db.phase = DbPhase::WaitingList;
                        }
                    }
                    DbPhase::WaitingLayout => {
                        db.layout_frames += 1;
                        if obs.scroll_center.is_some() && db.layout_frames >= 3 {
                            db.phase = DbPhase::Scrolling;
                            db.next_step = 0;
                            db.wait_frames = 0;
                            db.tail_frames = DB_SCROLL_TAIL_FRAMES;
                        } else if db.layout_frames > 180 {
                            self.fail_scenario("database games table bounds unavailable");
                            directive.quit = true;
                            directive.quit_reason = Some("db bounds timeout");
                        } else {
                            db.phase = DbPhase::WaitingLayout;
                        }
                    }
                    DbPhase::Scrolling => {
                        directive.scrolling = true;
                        if db.next_step < DB_WHEEL_EVENTS {
                            if db.wait_frames == 0 {
                                if let Some(center) = obs.scroll_center {
                                    let down = db.next_step < DB_SCROLL_PAGES;
                                    let dy = if down {
                                        -DB_SCROLL_DELTA_PX
                                    } else {
                                        DB_SCROLL_DELTA_PX
                                    };
                                    directive.scroll_event =
                                        Some(PlatformInput::Scroll(ScrollEvent {
                                            position: center,
                                            delta: ScrollDelta::Pixels(point(px(0.0), px(dy))),
                                            modifiers: Modifiers::default(),
                                            touch_phase: TouchPhase::Ended,
                                            source: ScrollSource::Pointer,
                                        }));
                                    db.next_step += 1;
                                    db.wait_frames = DB_SCROLL_STEP_FRAMES - 1;
                                    db.phase = DbPhase::Scrolling;
                                } else {
                                    self.fail_scenario("database games table bounds unavailable");
                                    directive.scrolling = false;
                                    directive.quit = true;
                                    directive.quit_reason = Some("db bounds lost");
                                }
                            } else {
                                db.wait_frames -= 1;
                                db.phase = DbPhase::Scrolling;
                            }
                        } else if db.tail_frames == 0 {
                            db.phase = DbPhase::Finish;
                            db.finish_frames = 0;
                            directive.scrolling = false;
                        } else {
                            db.tail_frames -= 1;
                            db.phase = DbPhase::Scrolling;
                        }
                    }
                    DbPhase::Finish => {
                        db.finish_frames += 1;
                        if db.finish_frames >= SCENARIO_FINISH_FRAMES {
                            directive.quit = true;
                            directive.quit_reason = Some("db-scroll finished");
                        }
                        db.phase = DbPhase::Finish;
                    }
                }
                self.scenario_state = ScenarioState::DbScroll(db);
            }
            ScenarioState::Autosave(mut auto) => {
                let Some(target) = auto.target.clone() else {
                    auto.finish_frames += 1;
                    if auto.finish_frames >= SCENARIO_FINISH_FRAMES {
                        directive.quit = true;
                        directive.quit_reason = Some("autosave missing path");
                    }
                    self.scenario_state = ScenarioState::Autosave(auto);
                    return directive;
                };
                match auto.phase {
                    AutosavePhase::Opening => {
                        let path_matches = obs
                            .active_path
                            .as_ref()
                            .is_some_and(|path| same_path(path, &target));
                        let loaded = path_matches
                            && obs.source_games.is_some_and(|games| games > 0)
                            && obs.tree_nodes > 1
                            && obs.board_present
                            && obs.board_probe;
                        if loaded {
                            if !obs.auto_save {
                                self.fail_scenario("auto-save is disabled");
                                directive.quit = true;
                                directive.quit_reason = Some("autosave disabled");
                            } else {
                                directive.set_autosave_panel = true;
                                if let Some(summary) = self.scenario_summary.autosave.as_mut() {
                                    summary.games = obs.source_games;
                                    if summary.pgn_bytes.is_none()
                                        && let Ok(metadata) = fs::metadata(&target)
                                    {
                                        summary.pgn_bytes = Some(metadata.len());
                                    }
                                }
                                auto.phase = AutosavePhase::Editing;
                                auto.phase_started = now;
                                auto.next_edit_ms = 0.0;
                                auto.edits = 0;
                            }
                        } else if elapsed_ms >= LARGE_PGN_TIMEOUT_MS {
                            self.fail_scenario("timed out waiting for the large PGN board");
                            directive.quit = true;
                            directive.quit_reason = Some("autosave timeout");
                        }
                    }
                    AutosavePhase::Editing => {
                        let elapsed = now.duration_since(auto.phase_started).as_secs_f64() * 1000.0;
                        let duration_ms = self.auto_seconds * 1000.0;
                        let target_edits =
                            ((duration_ms / AUTOSAVE_EDIT_INTERVAL_MS).floor().max(1.0)) as usize;
                        if auto.edits < target_edits && elapsed >= auto.next_edit_ms {
                            directive.synthetic_move = true;
                            auto.edits += 1;
                            auto.next_edit_ms += AUTOSAVE_EDIT_INTERVAL_MS;
                        }
                        if elapsed >= duration_ms
                            && auto.edits >= target_edits
                            && !obs.saving
                            && !obs.dirty
                        {
                            auto.phase = AutosavePhase::Finish;
                            auto.finish_frames = 0;
                        } else if elapsed >= duration_ms + AUTOSAVE_TIMEOUT_MS {
                            self.fail_scenario("timed out waiting for auto-save edits to settle");
                            directive.quit = true;
                            directive.quit_reason = Some("autosave settle timeout");
                        }
                        if let Some(summary) = self.scenario_summary.autosave.as_mut() {
                            summary.edits = auto.edits;
                            summary.duration_ms = round3(elapsed.min(duration_ms));
                        }
                    }
                    AutosavePhase::Finish => {
                        auto.finish_frames += 1;
                        if auto.finish_frames >= SCENARIO_FINISH_FRAMES {
                            directive.quit = true;
                            directive.quit_reason = Some("autosave finished");
                        }
                    }
                }
                self.scenario_state = ScenarioState::Autosave(auto);
            }
            ScenarioState::Memory(mut memory) => {
                let phase = std::mem::replace(&mut memory.phase, MemoryPhase::Finish);
                match phase {
                    MemoryPhase::LaunchSettle => {
                        if now.duration_since(memory.phase_started).as_secs_f64() * 1000.0
                            >= MEMORY_SETTLE_LAUNCH_MS
                        {
                            let checkpoint = memory_checkpoint(elapsed_ms);
                            if let Some(summary) = self.scenario_summary.memory.as_mut() {
                                summary.after_launch = Some(checkpoint);
                            }
                            if let Some(pgn) = self.pgn_path.clone() {
                                directive.open_pgn = Some(pgn);
                                memory.phase = MemoryPhase::OpeningPgn;
                            } else {
                                memory.phase = MemoryPhase::WaitingEngine;
                                memory.engine_requested = false;
                            }
                            memory.phase_started = now;
                        } else {
                            memory.phase = MemoryPhase::LaunchSettle;
                        }
                    }
                    MemoryPhase::OpeningPgn => {
                        let loaded = self.pgn_path.as_ref().is_some_and(|pgn| {
                            obs.active_path
                                .as_ref()
                                .is_some_and(|path| same_path(path, pgn))
                        }) && obs.source_games.is_some_and(|games| games > 0)
                            && obs.tree_nodes > 1
                            && obs.board_present;
                        if loaded {
                            memory.phase = MemoryPhase::SettlingPgn;
                            memory.phase_started = now;
                        } else if now.duration_since(memory.phase_started).as_secs_f64() * 1000.0
                            >= LARGE_PGN_TIMEOUT_MS
                        {
                            self.fail_scenario("timed out opening large PGN for memory scenario");
                            directive.quit = true;
                            directive.quit_reason = Some("memory pgn timeout");
                        } else {
                            memory.phase = MemoryPhase::OpeningPgn;
                        }
                    }
                    MemoryPhase::SettlingPgn => {
                        if now.duration_since(memory.phase_started).as_secs_f64() * 1000.0
                            >= MEMORY_SETTLE_PGN_MS
                        {
                            let checkpoint = memory_checkpoint(elapsed_ms);
                            if let Some(summary) = self.scenario_summary.memory.as_mut() {
                                summary.after_large_pgn = Some(checkpoint);
                            }
                            if obs.loaded_engine {
                                directive.start_engine = true;
                                memory.phase = MemoryPhase::WaitingEngine;
                                memory.engine_requested = true;
                                memory.phase_started = now;
                            } else {
                                self.fail_scenario(
                                    "no loaded engine available for memory analysis",
                                );
                                directive.quit = true;
                                directive.quit_reason = Some("memory no engine");
                            }
                        } else {
                            memory.phase = MemoryPhase::SettlingPgn;
                        }
                    }
                    MemoryPhase::WaitingEngine => {
                        if obs.analysing {
                            memory.phase = MemoryPhase::Analysing;
                            memory.phase_started = now;
                            memory.last_sample = now
                                .checked_sub(Duration::from_millis(
                                    MEMORY_SAMPLE_INTERVAL_MS as u64,
                                ))
                                .unwrap_or(now);
                            memory.engine_pids.clear();
                            memory.engine_peak_rss = 0;
                            memory.total_peak_rss = 0;
                            memory.samples = 0;
                        } else if !memory.engine_requested {
                            directive.start_engine = true;
                            memory.engine_requested = true;
                            memory.phase = MemoryPhase::WaitingEngine;
                        } else if now.duration_since(memory.phase_started).as_secs_f64() * 1000.0
                            >= MEMORY_ENGINE_START_TIMEOUT_MS
                        {
                            self.fail_scenario("timed out waiting for engine analysis to start");
                            directive.quit = true;
                            directive.quit_reason = Some("memory engine timeout");
                        } else {
                            memory.phase = MemoryPhase::WaitingEngine;
                        }
                    }
                    MemoryPhase::Analysing => {
                        if now.duration_since(memory.last_sample).as_secs_f64() * 1000.0
                            >= MEMORY_SAMPLE_INTERVAL_MS
                        {
                            let children = child_process_pids();
                            let mut engine_rss = 0u64;
                            for pid in &children {
                                if let Some(rss) = process_rss_bytes(*pid) {
                                    engine_rss = engine_rss.saturating_add(rss);
                                }
                                if !memory.engine_pids.contains(pid) {
                                    memory.engine_pids.push(*pid);
                                }
                            }
                            memory.engine_pids.sort_unstable();
                            if engine_rss > 0 {
                                memory.engine_peak_rss = memory.engine_peak_rss.max(engine_rss);
                            }
                            let app_current = current_rss_bytes().unwrap_or(0);
                            let total = app_current.saturating_add(engine_rss);
                            memory.total_peak_rss = memory.total_peak_rss.max(total);
                            memory.samples += 1;
                            memory.last_sample = now;
                        }
                        let duration_ms =
                            now.duration_since(memory.phase_started).as_secs_f64() * 1000.0;
                        let target_ms = self.auto_seconds * 1000.0;
                        let app_peak = sys::peak_rss_bytes();
                        let analysis = MemoryAnalysisSummary {
                            duration_ms: round3(duration_ms),
                            target_ms: round3(target_ms),
                            samples: memory.samples,
                            engine_pids: memory.engine_pids.clone(),
                            app_peak_rss_bytes: app_peak,
                            app_peak_rss_mb: app_peak.map(rss_mb),
                            engine_peak_rss_bytes: (memory.engine_peak_rss > 0)
                                .then_some(memory.engine_peak_rss),
                            engine_peak_rss_mb: (memory.engine_peak_rss > 0)
                                .then(|| rss_mb(memory.engine_peak_rss)),
                            total_peak_rss_bytes: (memory.total_peak_rss > 0)
                                .then_some(memory.total_peak_rss),
                            total_peak_rss_mb: (memory.total_peak_rss > 0)
                                .then(|| rss_mb(memory.total_peak_rss)),
                        };
                        if let Some(summary) = self.scenario_summary.memory.as_mut() {
                            summary.analysis = Some(analysis);
                        }
                        if duration_ms >= target_ms {
                            memory.phase = MemoryPhase::Finish;
                            memory.phase_started = now;
                            memory.finish_frames = 0;
                        } else {
                            memory.phase = MemoryPhase::Analysing;
                        }
                    }
                    MemoryPhase::Finish => {
                        memory.finish_frames += 1;
                        if memory.finish_frames >= SCENARIO_FINISH_FRAMES {
                            directive.quit = true;
                            directive.quit_reason = Some("memory finished");
                        }
                        memory.phase = MemoryPhase::Finish;
                    }
                }
                self.scenario_state = ScenarioState::Memory(memory);
            }
        }
        directive
    }

    fn finalize_scenario_summary(&mut self, frame_summary: &Summary, peak: Option<u64>) {
        match self.scenario {
            Scenario::DragAnalysis => {
                let gate = &frame_summary.dragging_and_analysing;
                let (pass, criterion) = gate_verdict(gate);
                self.scenario_summary.drag_analysis = Some(DragAnalysisSummary {
                    dragging_and_analysing_p95_ms: gate.p95_ms,
                    dragging_and_analysing_count: gate.count,
                    gate_pass: (gate.count > 0).then_some(pass),
                    gate_criterion: Some(criterion.to_string()),
                });
            }
            Scenario::BaselineAnimate => {
                let frames = frame_summary.all.clone();
                let (pass, criterion) = gate_verdict(&frames);
                self.scenario_summary.baseline_animate = Some(BaselineAnimateSummary {
                    p95_ms: frames.p95_ms,
                    p95_paced_ms: frames.p95_paced_ms,
                    missed_frames: frames.missed_frames,
                    count: frames.count,
                    gate_pass: (frames.count > 0).then_some(pass),
                    gate_criterion: Some(criterion.to_string()),
                    frames,
                });
            }
            Scenario::Launch => {
                self.scenario_summary.launch = Some(LaunchSummary {
                    first_frame_ms: self.first_frame_ms,
                    first_board_ms: self.first_board_ms,
                    first_board_frame: self.first_board_frame,
                });
            }
            Scenario::LargePgn => {
                let pgn_path = self.pgn_path.clone();
                if let Some(summary) = self.scenario_summary.large_pgn.as_mut() {
                    summary.peak_rss_bytes = peak;
                    summary.peak_rss_mb = peak.map(rss_mb);
                    if summary.pgn_path.is_none() {
                        summary.pgn_path = pgn_path.as_ref().map(|path| path.display().to_string());
                    }
                    if let Some(path) = pgn_path {
                        match fs::read(&path) {
                            Ok(bytes) => {
                                summary.pgn_bytes = Some(bytes.len() as u64);
                                summary.pgn_sha256 = Some(sha256_hex(&bytes));
                            }
                            Err(error) => {
                                if summary.error.is_none() {
                                    summary.error =
                                        Some(format!("failed to read {}: {error}", path.display()));
                                }
                            }
                        }
                    }
                }
            }
            Scenario::DbScroll => {
                if let Some(summary) = self.scenario_summary.db_scroll.as_mut() {
                    summary.scroll = frame_summary.scrolling.clone();
                    summary.peak_rss_bytes = peak;
                    summary.peak_rss_mb = peak.map(rss_mb);
                }
            }
            Scenario::Memory => {
                if let Some(summary) = self.scenario_summary.memory.as_mut() {
                    if let Some(analysis) = &mut summary.analysis {
                        analysis.app_peak_rss_bytes = peak;
                        analysis.app_peak_rss_mb = peak.map(rss_mb);
                    }
                    if summary.error.is_none() {
                        summary.error = self.scenario_error.clone();
                    }
                }
            }
            Scenario::Autosave => {
                if let Some(summary) = self.scenario_summary.autosave.as_mut() {
                    summary.saving = frame_summary.saving.clone();
                    summary.target_max_ms = AUTOSAVE_TARGET_MAX_MS;
                    summary.target_pass = (summary.saving.count > 0)
                        .then_some(summary.saving.max_ms <= AUTOSAVE_TARGET_MAX_MS);
                    summary.peak_rss_bytes = peak;
                    summary.peak_rss_mb = peak.map(rss_mb);
                    if summary.pgn_bytes.is_none()
                        && let Some(path) = &self.pgn_path
                        && let Ok(metadata) = fs::metadata(path)
                    {
                        summary.pgn_bytes = Some(metadata.len());
                    }
                    if summary.error.is_none() {
                        summary.error = self.scenario_error.clone();
                    }
                }
            }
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
    let _ = work_mutex();
    if let Ok(mut accum) = work_mutex().lock() {
        *accum = WorkAccum::default();
    }
    BACKGROUND_SESSION_WRITES.store(0, Ordering::Relaxed);
    BACKGROUND_SESSION_NS.store(0, Ordering::Relaxed);
    let recorder = Recorder::new(PathBuf::from(trimmed), start, auto_drag);
    BASELINE_ANIMATE.store(
        recorder.scenario == Scenario::BaselineAnimate,
        Ordering::Release,
    );
    if RECORDER.set(Mutex::new(recorder)).is_ok() {
        ACTIVE.store(true, Ordering::Release);
    }
}

pub(crate) fn enabled() -> bool {
    ACTIVE.load(Ordering::Acquire)
}

pub(crate) fn baseline_mode() -> bool {
    BASELINE_ANIMATE.load(Ordering::Acquire)
}

/// Minimal animated view for the `baseline-animate` perf scenario. It does not
/// load a workspace, board, engine or profile data; it only repaints a square
/// moving across the window every frame.
pub(crate) struct BaselineAnimation {
    frame: u64,
}

impl BaselineAnimation {
    pub(crate) fn new(_cx: &mut Context<Self>) -> Self {
        Self { frame: 0 }
    }
}

impl Render for BaselineAnimation {
    fn render(&mut self, window: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        let viewport = window.viewport_size();
        let width = f32::from(viewport.width).max(1.0);
        let height = f32::from(viewport.height).max(1.0);
        let travel_x = (width - 96.0).max(1.0);
        let travel_y = (height - 160.0).max(1.0);
        let x = (self.frame as f32 * 7.0) % travel_x;
        let y = 40.0 + (self.frame as f32 * 3.0) % travel_y;
        gpui::div()
            .size_full()
            .relative()
            .bg(gpui::rgb(0x111111))
            .child(
                gpui::div()
                    .absolute()
                    .left(px(x))
                    .top(px(y))
                    .size(px(64.))
                    .rounded(px(8.))
                    .bg(gpui::rgb(0x339AF0)),
            )
    }
}

fn display_info(window: &Window, cx: &App) -> DisplayInfo {
    let refresh = window.refresh_interval(cx);
    let viewport = window.viewport_size();
    DisplayInfo {
        scale_factor: Some(window.scale_factor()),
        refresh_hz: refresh.map(|interval| {
            let seconds = interval.as_secs_f64();
            if seconds > 0.0 { 1.0 / seconds } else { 0.0 }
        }),
        refresh_interval_ms: refresh.map(|interval| interval.as_secs_f64() * 1000.0),
        viewport_width: Some(f32::from(viewport.width)),
        viewport_height: Some(f32::from(viewport.height)),
    }
}

/// Starts the per-frame callback chain for the minimal baseline window.
pub(crate) fn attach_baseline(
    window: &mut Window,
    cx: &mut Context<BaselineAnimation>,
    animation: WeakEntity<BaselineAnimation>,
) {
    if !enabled() {
        return;
    }
    let Some(recorder) = RECORDER.get() else {
        return;
    };
    if let Ok(mut slot) = SCROLL_BOUNDS.lock() {
        *slot = None;
    }
    if let Ok(mut recorder) = recorder.lock() {
        recorder.workspace = None;
        recorder.baseline_animation = Some(animation);
        recorder.display = display_info(window, cx);
    }
    window.on_next_frame(baseline_frame_tick);
}

fn baseline_frame_tick(window: &mut Window, cx: &mut App) {
    if !enabled() {
        return;
    }
    let now = Instant::now();
    let cpu_ns = thread_cpu_ns();
    let work = take_work();
    let Some(recorder) = RECORDER.get() else {
        return;
    };
    let animation = match recorder.lock() {
        Ok(recorder) => recorder.baseline_animation.clone(),
        Err(_) => return,
    };
    if let Some(animation) = animation.as_ref() {
        let _ = animation.update(cx, |view, cx| {
            view.frame = view.frame.wrapping_add(1);
            cx.notify();
        });
    }
    let directive = match recorder.lock() {
        Ok(mut recorder) => {
            recorder.record(now, cpu_ns, false, false, false, false, false, work);
            recorder.scenario_directive(now, &Observation::default())
        }
        Err(_) => return,
    };
    let (quit, reason) = (directive.quit, directive.quit_reason);
    if quit {
        if let Some(reason) = reason {
            eprintln!("perf: {reason}, quitting to write the report");
        }
        cx.quit();
        return;
    }
    window.on_next_frame(baseline_frame_tick);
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
    if let Ok(mut slot) = SCROLL_BOUNDS.lock() {
        *slot = None;
    }
    if let Ok(mut recorder) = recorder.lock() {
        recorder.workspace = Some(workspace);
        recorder.baseline_animation = None;
        recorder.display = display_info(window, cx);
    }
    window.on_next_frame(frame_tick);
}

fn frame_tick(window: &mut Window, cx: &mut App) {
    if !enabled() {
        return;
    }
    let now = Instant::now();
    let cpu_ns = thread_cpu_ns();
    let work = take_work();
    let viewport = window.viewport_size();
    let Some(recorder) = RECORDER.get() else {
        return;
    };
    let (weak, auto_needs_move, auto_drag_enabled, auto_engine_requested) = match recorder.lock() {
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
    let observation = weak
        .as_ref()
        .and_then(|weak| {
            weak.read_with(cx, |view, cx| observe(view, cx, viewport, auto_needs_move))
                .ok()
        })
        .unwrap_or_default();
    let flip_pending = observation.board_present
        && recorder
            .lock()
            .is_ok_and(|recorder| recorder.flip_requested && !recorder.board_flipped);
    if flip_pending && let Some(weak) = weak.as_ref() {
        let flipped = weak.update(cx, |view, cx| {
            view.documents[view.game].update(cx, |doc, _| doc.flipped = true);
            cx.notify();
        });
        if flipped.is_ok()
            && let Ok(mut recorder) = recorder.lock()
        {
            recorder.board_flipped = true;
        }
    }
    let directive = match recorder.lock() {
        Ok(mut recorder) => recorder.scenario_directive(now, &observation),
        Err(_) => return,
    };
    if let Some(weak) = weak.as_ref() {
        if let Some(path) = directive.open_pgn.clone() {
            let _ = weak.update(cx, |view, cx| view.open_in_current_tab(path, cx));
        }
        if let Some(path) = directive.start_import.clone() {
            let result = weak.update(cx, |view, cx| view.perf_start_import(path, cx));
            if let Ok(mut recorder) = recorder.lock() {
                match result {
                    Ok(Ok(dest)) => recorder.mark_import_started(dest),
                    Ok(Err(error)) => {
                        recorder.fail_scenario(format!("failed to start database import: {error}"))
                    }
                    Err(_) => recorder.fail_scenario("workspace closed during database import"),
                }
            }
        }
        if let Some(path) = directive.add_existing_db.clone() {
            let _ = weak.update(cx, |view, cx| view.database_add_existing(path, cx));
        }
        if let Some(path) = directive.open_db_view.clone() {
            let _ = weak.update(cx, |view, cx| view.database_open_view(path, cx));
        }
        if let Some(size) = directive.db_page_size {
            let _ = weak.update(cx, |view, cx| view.database_games_page_size(size, cx));
        }
        if directive.start_engine {
            start_first_engine(Some(weak), cx);
            if let Ok(mut recorder) = recorder.lock() {
                recorder.auto_engine_requested = true;
            }
        }
    }
    // Autodrag starts the first loaded engine itself (explicit opt-in), but
    // only for the default drag-analysis scenario.
    if auto_drag_enabled
        && observation.board_present
        && !observation.analysing
        && !auto_engine_requested
    {
        start_first_engine(weak.as_ref(), cx);
        if let Ok(mut recorder) = recorder.lock() {
            recorder.auto_engine_requested = true;
        }
    }
    if let Some(event) = directive.scroll_event {
        let _ = window.dispatch_event(event, cx);
    }
    if directive.synthetic_move
        && let Some(weak) = weak.as_ref()
    {
        let _ = weak.update(cx, |view, cx| {
            let tree = view.tree(cx).clone();
            let legal = tree.legal_moves();
            // Choose a legal move that adds a new child so every synthetic
            // move changes the document revision and triggers auto-save.
            let mv = legal.into_iter().find(|mv| {
                let mut probe = tree.clone();
                probe.play(mv).is_ok() && probe.nodes().len() > tree.nodes().len()
            });
            if let Some(mv) = mv {
                view.play(&mv, cx);
            }
        });
    }
    if directive.set_autosave_panel
        && let Some(weak) = weak.as_ref()
    {
        let _ = weak.update(cx, |view, cx| {
            if view.panel_tab != crate::PanelTab::Annotate {
                view.panel_tab = crate::PanelTab::Annotate;
                view.sync_database_panel(cx);
                cx.notify();
            }
        });
    }
    let auto_event = match recorder.lock() {
        Ok(mut recorder) => recorder.auto_drag.as_mut().and_then(|auto| {
            auto.next_event(observation.geometry, observation.legal_move, viewport)
        }),
        Err(_) => None,
    };
    if let Some(event) = auto_event {
        let _ = window.dispatch_event(event, cx);
    }
    let dragging = cx.has_active_drag();
    let (quit, reason) = match recorder.lock() {
        Ok(mut recorder) => {
            recorder.record(
                now,
                cpu_ns,
                dragging,
                observation.analysing,
                observation.board_present,
                directive.scrolling,
                observation.saving,
                work,
            );
            let auto_due = recorder.auto_drag.is_some()
                && !recorder.auto_quit_requested
                && recorder.auto_gate_ms >= recorder.auto_seconds * 1000.0;
            if auto_due {
                recorder.auto_quit_requested = true;
            }
            let due = directive.quit || auto_due;
            let reason = if directive.quit {
                Some(directive.quit_reason.unwrap_or("scenario finished"))
            } else if auto_due {
                Some("autodrag finished")
            } else {
                None
            };
            (due, reason)
        }
        Err(_) => (false, None),
    };
    if quit {
        if let Some(reason) = reason {
            eprintln!("perf: {reason}, quitting to write the report");
        }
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
    let peak = sys::peak_rss_bytes();
    let state = match recorder.lock() {
        Ok(mut recorder) => {
            let display = recorder.display.clone();
            let frames = std::mem::take(&mut recorder.frames);
            let summary = Summary::from_frames_with_refresh(&frames, display.refresh_interval_ms);
            let diagnostics = DiagnosticsSummary {
                engine_updates: frames.iter().map(|f| u64::from(f.engine_updates)).sum(),
                engine_update_ms: round3(frames.iter().map(|f| f.engine_update_ms).sum()),
                session_writes: frames.iter().map(|f| u64::from(f.session_writes)).sum(),
                session_write_ms: round3(frames.iter().map(|f| f.session_write_ms).sum()),
                session_background_writes: BACKGROUND_SESSION_WRITES.load(Ordering::Relaxed),
                session_background_ms: round3(
                    BACKGROUND_SESSION_NS.load(Ordering::Relaxed) as f64 / 1_000_000.0,
                ),
                autosave_events: frames.iter().map(|f| u64::from(f.autosave_events)).sum(),
                autosave_ms: round3(frames.iter().map(|f| f.autosave_ms).sum()),
                notifies: frames.iter().map(|f| u64::from(f.notifies)).sum(),
            };
            recorder.finalize_scenario_summary(&summary, peak);
            let first_frame_ms = recorder.first_frame_ms;
            let first_board_ms = recorder.first_board_ms;
            let first_board_frame = recorder.first_board_frame;
            let duration_ms = round3(recorder.process_start.elapsed().as_secs_f64() * 1000.0);
            let path = recorder.path.clone();
            let started_at = recorder.started_at.clone();
            let synthetic_autodrag = recorder.auto_drag.is_some();
            let board_flipped = recorder.board_flipped;
            let scenario = recorder.scenario.as_str().to_string();
            let scenario_summary = recorder.scenario_summary.clone();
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
                board_flipped,
                scenario,
                summary,
                diagnostics,
                scenario_summary,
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
        board_flipped,
        scenario,
        summary,
        diagnostics,
        scenario_summary,
    ) = state;
    let report = Report {
        schema_version: SCHEMA_VERSION,
        scenario,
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
            peak_rss_mb: peak.map(rss_mb),
        },
        synthetic_autodrag,
        board_flipped,
        diagnostics,
        summary: summary.clone(),
        scenario_summary,
        frames,
    };
    match write_report(&path, &report) {
        Ok(()) => {
            eprintln!(
                "perf: wrote {} (scenario {}, {} frames, {:.1}s; dragging+analysing p95={:.2} ms [n={}], scrolling p95={:.2} ms [n={}], idle p95={:.2} ms [n={}])",
                path.display(),
                report.scenario,
                report.frames.len(),
                report.duration_ms / 1000.0,
                report.summary.dragging_and_analysing.p95_ms,
                report.summary.dragging_and_analysing.count,
                report.summary.scrolling.p95_ms,
                report.summary.scrolling.count,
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
            ..Default::default()
        }
    }

    fn scroll_sample(interval_ms: f64, cpu_ms: f64) -> FrameSample {
        FrameSample {
            t_ms: 0.0,
            interval_ms,
            cpu_ms,
            scrolling: true,
            ..Default::default()
        }
    }

    fn saving_sample(interval_ms: f64, cpu_ms: f64) -> FrameSample {
        FrameSample {
            t_ms: 0.0,
            interval_ms,
            cpu_ms,
            saving: true,
            ..Default::default()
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
        assert_eq!(summary.scrolling.count, 0);
        assert_eq!(summary.saving.count, 0);

        let empty = Summary::from_frames(&[]);
        assert_eq!(empty.all.count, 0);
        assert_eq!(empty.dragging_and_analysing.count, 0);
        assert_eq!(empty.dragging.count, 0);
        assert_eq!(empty.analysing.count, 0);
        assert_eq!(empty.idle.count, 0);
        assert_eq!(empty.scrolling.count, 0);
        assert_eq!(empty.saving.count, 0);
    }

    #[test]
    fn summary_scrolling_category_reports_percentiles() {
        let frames = vec![
            sample(50.0, 5.0, false, false),
            scroll_sample(10.0, 1.0),
            scroll_sample(20.0, 2.0),
            scroll_sample(30.0, 3.0),
            scroll_sample(40.0, 4.0),
            sample(50.0, 5.0, false, false),
        ];
        let summary = Summary::from_frames(&frames);
        assert_eq!(summary.scrolling.count, 4);
        assert_eq!(summary.scrolling.mean_ms, 25.0);
        assert_eq!(summary.scrolling.p50_ms, 25.0);
        assert_eq!(summary.scrolling.p95_ms, 38.5);
        assert_eq!(summary.scrolling.p99_ms, 39.7);
        assert_eq!(summary.scrolling.max_ms, 40.0);
        assert_eq!(summary.scrolling.cpu_mean_ms, 2.5);
        assert_eq!(summary.all.count, 6);
    }

    #[test]
    fn summary_saving_category_reports_percentiles() {
        let frames = vec![
            sample(50.0, 5.0, false, false),
            saving_sample(10.0, 1.0),
            saving_sample(20.0, 2.0),
            saving_sample(30.0, 3.0),
            saving_sample(40.0, 4.0),
            sample(50.0, 5.0, false, false),
        ];
        let summary = Summary::from_frames(&frames);
        assert_eq!(summary.saving.count, 4);
        assert_eq!(summary.saving.p95_ms, 38.5);
        assert_eq!(summary.saving.max_ms, 40.0);
        assert_eq!(summary.saving.cpu_mean_ms, 2.5);
        assert_eq!(summary.all.count, 6);
    }

    fn timing_sequence(intervals: &[f64]) -> Vec<FrameSample> {
        intervals
            .iter()
            .map(|interval| FrameSample {
                t_ms: 0.0,
                interval_ms: *interval,
                dragging: true,
                analysing: true,
                ..Default::default()
            })
            .collect()
    }

    fn stats_with_refresh(intervals: &[f64], refresh_ms: f64) -> CategoryStats {
        let frames = timing_sequence(intervals);
        Summary::from_frames_with_refresh(&frames, Some(refresh_ms)).dragging_and_analysing
    }

    #[test]
    fn pacing_stats_pure_60hz_has_no_missed_frames() {
        let refresh = 1000.0 / 60.0;
        let stats = stats_with_refresh(&vec![refresh; 120], refresh);
        assert_eq!(stats.count, 120);
        assert_eq!(stats.refresh_interval_ms, Some(16.667));
        let expected = stats.expected_frames.unwrap();
        assert!((expected - 120.0).abs() < 0.01, "expected={expected}");
        assert_eq!(stats.missed_frames, Some(0));
        assert_eq!(stats.missed_pct, Some(0.0));
        assert!((stats.p95_ms - 16.667).abs() < 0.001);
        assert!((stats.p95_paced_ms.unwrap() - 16.667).abs() < 0.001);
        let (pass, criterion) = gate_verdict(&stats);
        assert!(pass);
        assert_eq!(criterion, "raw p95 <= 16.7 ms");
    }

    #[test]
    fn pacing_stats_merge_jitter_pairs_without_counting_missed_frames() {
        let refresh = 1000.0 / 60.0;
        let mut intervals = Vec::new();
        for _ in 0..60 {
            intervals.push(22.0);
            intervals.push(33.333 - 22.0);
        }
        let stats = stats_with_refresh(&intervals, refresh);
        assert_eq!(stats.count, 120);
        assert_eq!(stats.missed_frames, Some(0));
        assert_eq!(stats.missed_pct, Some(0.0));
        assert!((stats.p95_ms - 22.0).abs() < 0.001);
        let paced = stats.p95_paced_ms.unwrap();
        assert!((paced - refresh).abs() < 0.01, "paced={paced}");
        let (pass, criterion) = gate_verdict(&stats);
        assert!(pass, "jitter pairs should pass the jitter criterion");
        assert_eq!(
            criterion,
            "0 missed frames and p95_paced <= refresh + 0.5 ms"
        );
    }

    #[test]
    fn pacing_stats_keep_genuine_33ms_drops() {
        let refresh = 1000.0 / 60.0;
        let mut intervals = vec![refresh; 90];
        for _ in 0..10 {
            intervals.push(2.0 * refresh);
        }
        let stats = stats_with_refresh(&intervals, refresh);
        assert_eq!(stats.count, 100);
        assert_eq!(stats.missed_frames, Some(10));
        assert_eq!(stats.missed_pct, Some(10.0));
        assert!((stats.p95_ms - 2.0 * refresh).abs() < 0.01);
        let paced = stats.p95_paced_ms.unwrap();
        assert!(
            (paced - 2.0 * refresh).abs() < 0.01,
            "paced={paced} refresh={refresh}"
        );
        let (pass, criterion) = gate_verdict(&stats);
        assert!(!pass);
        assert_eq!(criterion, "raw p95 > 16.7 ms and jitter criterion failed");

        // A 2R drop followed by a normal frame is not merged either.
        assert_eq!(
            paced_intervals(&[2.0 * refresh, refresh], refresh),
            vec![2.0 * refresh, refresh]
        );
        let stats = stats_with_refresh(&[2.0 * refresh, refresh], refresh);
        assert_eq!(stats.count, 2);
        assert_eq!(stats.missed_frames, Some(1));
        assert!(stats.p95_paced_ms.unwrap() > refresh + 0.5);
    }

    #[test]
    fn pacing_stats_work_at_120hz() {
        let refresh = 1000.0 / 120.0;
        let pure = stats_with_refresh(&vec![refresh; 120], refresh);
        assert_eq!(pure.missed_frames, Some(0));
        assert!((pure.p95_paced_ms.unwrap() - refresh).abs() < 0.001);

        let mut jitter = Vec::new();
        for _ in 0..60 {
            jitter.push(11.0);
            jitter.push(2.0 * refresh - 11.0);
        }
        let stats = stats_with_refresh(&jitter, refresh);
        assert_eq!(stats.missed_frames, Some(0));
        assert!((stats.p95_ms - 11.0).abs() < 0.001);
        let paced = stats.p95_paced_ms.unwrap();
        assert!((paced - refresh).abs() < 0.01, "paced={paced}");
    }

    #[test]
    fn gate_verdict_reports_no_samples() {
        let (pass, criterion) = gate_verdict(&CategoryStats::default());
        assert!(!pass);
        assert_eq!(criterion, "no samples");
    }

    #[test]
    fn sha256_matches_known_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn scenario_names_parse_and_serialize() {
        assert_eq!(Scenario::parse(""), Some(Scenario::DragAnalysis));
        assert_eq!(
            Scenario::parse("drag-analysis"),
            Some(Scenario::DragAnalysis)
        );
        assert_eq!(
            Scenario::parse("baseline-animate"),
            Some(Scenario::BaselineAnimate)
        );
        assert_eq!(Scenario::parse("large-pgn"), Some(Scenario::LargePgn));
        assert_eq!(Scenario::parse("db-scroll"), Some(Scenario::DbScroll));
        assert_eq!(Scenario::parse("memory"), Some(Scenario::Memory));
        assert_eq!(Scenario::parse("autosave"), Some(Scenario::Autosave));
        assert_eq!(Scenario::parse("launch"), Some(Scenario::Launch));
        assert_eq!(Scenario::parse("nope"), None);
        assert_eq!(
            serde_json::to_string(&Scenario::LargePgn).unwrap(),
            "\"large-pgn\""
        );
        assert_eq!(
            serde_json::to_string(&Scenario::Autosave).unwrap(),
            "\"autosave\""
        );
        assert_eq!(
            serde_json::to_string(&Scenario::BaselineAnimate).unwrap(),
            "\"baseline-animate\""
        );
    }

    #[test]
    fn scenario_summaries_serialize_per_scenario() {
        let drag = ScenarioSummary {
            drag_analysis: Some(DragAnalysisSummary {
                dragging_and_analysing_p95_ms: 8.5,
                dragging_and_analysing_count: 120,
                gate_pass: Some(true),
                gate_criterion: Some("raw p95 <= 16.7 ms".into()),
            }),
            ..Default::default()
        };
        let value = serde_json::to_value(&drag).unwrap();
        assert!(value["drag_analysis"]["gate_pass"].as_bool().unwrap());
        assert!(value.get("baseline_animate").is_none());
        assert!(value.get("large_pgn").is_none());

        let frames =
            CategoryStats::from_frames([scroll_sample(16.0, 2.0)].iter(), Some(1000.0 / 60.0));
        let baseline = ScenarioSummary {
            baseline_animate: Some(BaselineAnimateSummary {
                frames: frames.clone(),
                p95_ms: frames.p95_ms,
                p95_paced_ms: frames.p95_paced_ms,
                missed_frames: frames.missed_frames,
                count: frames.count,
                gate_pass: Some(true),
                gate_criterion: Some("raw p95 <= 16.7 ms".into()),
            }),
            ..Default::default()
        };
        let value = serde_json::to_value(&baseline).unwrap();
        assert_eq!(value["baseline_animate"]["frames"]["count"], 1);
        assert_eq!(value["baseline_animate"]["missed_frames"], 0);
        let parsed: ScenarioSummary = serde_json::from_value(value).unwrap();
        assert_eq!(parsed, baseline);

        let large = ScenarioSummary {
            large_pgn: Some(LargePgnSummary {
                pgn_path: Some("/tmp/large.pgn".into()),
                pgn_sha256: Some("deadbeef".into()),
                pgn_bytes: Some(9_000_000),
                games: Some(10_000),
                t_board_ms: Some(12.0),
                t_indexed_ms: Some(10.0),
                peak_rss_bytes: Some(200 * 1024 * 1024),
                peak_rss_mb: Some(200.0),
                error: None,
            }),
            ..Default::default()
        };
        let value = serde_json::to_value(&large).unwrap();
        assert_eq!(value["large_pgn"]["games"], 10_000);
        assert_eq!(value["large_pgn"]["t_board_ms"], 12.0);
        let parsed: ScenarioSummary = serde_json::from_value(value).unwrap();
        assert_eq!(parsed, large);

        let scroll = ScenarioSummary {
            db_scroll: Some(DbScrollSummary {
                database_path: Some("/tmp/perf.duckdb".into()),
                imported: true,
                import_ms: Some(1234.5),
                games: 10_000,
                page_size: DB_PAGE_SIZE as usize,
                wheel_events: DB_WHEEL_EVENTS,
                scroll: CategoryStats::from_frames(
                    [scroll_sample(16.0, 2.0)].iter(),
                    Some(1000.0 / 60.0),
                ),
                peak_rss_bytes: Some(300 * 1024 * 1024),
                peak_rss_mb: Some(300.0),
                error: None,
            }),
            ..Default::default()
        };
        let value = serde_json::to_value(&scroll).unwrap();
        assert_eq!(value["db_scroll"]["scroll"]["p95_ms"], 16.0);
        assert_eq!(value["db_scroll"]["wheel_events"], DB_WHEEL_EVENTS);

        let memory = ScenarioSummary {
            memory: Some(MemoryScenarioSummary {
                after_launch: Some(MemoryCheckpoint {
                    t_ms: 1000.0,
                    peak_rss_bytes: Some(100 * 1024 * 1024),
                    peak_rss_mb: Some(100.0),
                    current_rss_bytes: Some(80 * 1024 * 1024),
                    current_rss_mb: Some(80.0),
                }),
                after_large_pgn: None,
                analysis: Some(MemoryAnalysisSummary {
                    duration_ms: 30_000.0,
                    target_ms: 30_000.0,
                    samples: 150,
                    engine_pids: vec![4242],
                    app_peak_rss_bytes: Some(250 * 1024 * 1024),
                    app_peak_rss_mb: Some(250.0),
                    engine_peak_rss_bytes: Some(50 * 1024 * 1024),
                    engine_peak_rss_mb: Some(50.0),
                    total_peak_rss_bytes: Some(290 * 1024 * 1024),
                    total_peak_rss_mb: Some(290.0),
                }),
                error: None,
            }),
            ..Default::default()
        };
        let value = serde_json::to_value(&memory).unwrap();
        assert_eq!(value["memory"]["analysis"]["engine_pids"][0], 4242);
        assert_eq!(value["memory"]["analysis"]["total_peak_rss_mb"], 290.0);

        let autosave = ScenarioSummary {
            autosave: Some(AutosaveSummary {
                pgn_path: Some("/tmp/large.pgn".into()),
                pgn_bytes: Some(12_000_000),
                games: Some(10_000),
                edits: 10,
                duration_ms: 20_000.0,
                saving: CategoryStats::from_frames(
                    [saving_sample(18.0, 2.0), saving_sample(42.0, 3.0)].iter(),
                    Some(1000.0 / 60.0),
                ),
                target_max_ms: AUTOSAVE_TARGET_MAX_MS,
                target_pass: Some(true),
                peak_rss_bytes: Some(200 * 1024 * 1024),
                peak_rss_mb: Some(200.0),
                error: None,
            }),
            ..Default::default()
        };
        let value = serde_json::to_value(&autosave).unwrap();
        assert_eq!(value["autosave"]["edits"], 10);
        assert_eq!(value["autosave"]["saving"]["max_ms"], 42.0);
        assert_eq!(value["autosave"]["saving"]["p95_ms"], 40.8);
        assert_eq!(value["autosave"]["target_pass"], true);
        let parsed: ScenarioSummary = serde_json::from_value(value).unwrap();
        assert_eq!(parsed, autosave);
    }

    #[test]
    fn frame_sample_serializes_with_expected_keys() {
        let value = serde_json::to_value(sample(16.667, 2.5, true, false)).unwrap();
        assert_eq!(value["interval_ms"], 16.667);
        assert_eq!(value["cpu_ms"], 2.5);
        assert_eq!(value["dragging"], true);
        assert_eq!(value["analysing"], false);
        assert_eq!(value["saving"], false);
    }

    #[test]
    fn report_roundtrips_through_json() {
        let frames = vec![
            sample(16.0, 1.0, true, true),
            sample(20.0, 2.0, false, false),
        ];
        let report = Report {
            schema_version: SCHEMA_VERSION,
            scenario: "drag-analysis".into(),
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
            board_flipped: false,
            diagnostics: DiagnosticsSummary {
                engine_updates: 3,
                engine_update_ms: 1.25,
                session_writes: 1,
                session_write_ms: 0.5,
                session_background_writes: 2,
                session_background_ms: 3.5,
                autosave_events: 0,
                autosave_ms: 0.0,
                notifies: 4,
            },
            summary: Summary::from_frames(&frames),
            scenario_summary: ScenarioSummary {
                drag_analysis: Some(DragAnalysisSummary {
                    dragging_and_analysing_p95_ms: 16.0,
                    dragging_and_analysing_count: 1,
                    gate_pass: Some(true),
                    gate_criterion: Some("raw p95 <= 16.7 ms".into()),
                }),
                ..Default::default()
            },
            frames,
        };
        let json = serde_json::to_string(&report).unwrap();
        let parsed: Report = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, report);
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["schema_version"], 2);
        assert_eq!(value["scenario"], "drag-analysis");
        assert!(value["summary"]["dragging_and_analysing"]["p95_ms"].is_number());
        assert!(value["scenario_summary"]["drag_analysis"]["gate_pass"].is_boolean());
        assert!(value["startup"]["first_board_ms"].is_number());
        assert_eq!(value["frames"][0]["scrolling"], false);
        assert_eq!(value["frames"][0]["saving"], false);
        assert_eq!(value["frames"][0]["engine_updates"], 0);
        assert_eq!(value["frames"][0]["main_work_ms"], 0.0);
        assert_eq!(value["diagnostics"]["engine_updates"], 3);
        assert_eq!(value["diagnostics"]["session_background_writes"], 2);
    }

    #[test]
    fn diagnostics_serialize_and_default_for_old_reports() {
        let mut value = serde_json::to_value(FrameSample {
            t_ms: 10.0,
            interval_ms: 33.3,
            cpu_ms: 1.1,
            dragging: true,
            analysing: true,
            engine_updates: 2,
            engine_update_ms: 0.4,
            session_writes: 1,
            session_write_ms: 0.2,
            autosave_events: 1,
            autosave_ms: 0.1,
            notifies: 3,
            main_work_ms: 0.7,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(value["engine_updates"], 2);
        assert_eq!(value["session_write_ms"], 0.2);
        assert_eq!(value["main_work_ms"], 0.7);
        value.as_object_mut().unwrap().remove("engine_updates");
        value.as_object_mut().unwrap().remove("main_work_ms");
        let parsed: FrameSample = serde_json::from_value(value).unwrap();
        assert_eq!(parsed.engine_updates, 0);
        assert_eq!(parsed.main_work_ms, 0.0);

        let old = serde_json::json!({
            "schema_version": 2,
            "scenario": "drag-analysis",
            "app_version": "test",
            "git_commit": "abc",
            "os": "linux",
            "os_version": null,
            "arch": "x86_64",
            "gpu": null,
            "started_at": "2026-01-01T00:00:00.000Z",
            "duration_ms": 1.0,
            "display": {},
            "startup": {},
            "memory": {},
            "synthetic_autodrag": true,
            "summary": Summary::from_frames(&[]),
            "scenario_summary": ScenarioSummary::default(),
            "frames": []
        });
        let report: Report = serde_json::from_value(old).unwrap();
        assert_eq!(report.diagnostics, DiagnosticsSummary::default());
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
