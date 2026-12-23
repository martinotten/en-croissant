# Phase 0 measurement protocol

This protocol measures the shipping Tauri app (baseline) and the GPUI preview
on fixed hardware and inputs. Run it only on **release** builds and record raw
values, not just summaries. Fill the result tables after the first GPUI
preview exists; the baseline side can be measured as soon as this protocol is
adopted.

## Metrics and definitions

| Metric                           | Start                                                                       | End                                                                                                                                  | Reported statistics                                                                                           |
| -------------------------------- | --------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------- |
| Cold launch                      | Launcher records monotonic `t0` immediately before spawning the executable  | First window is presented (`t_window`) and first frame with the board + notation ready is painted (`t_board`)                        | Median, p95, min, max over runs; also warm launch separately                                                  |
| Time to first board              | Same `t0`                                                                   | First frame containing a usable chessboard and loaded game/notation (`t_board`)                                                      | Median, p95, min, max                                                                                         |
| Large PGN open                   | Timestamp before invoking Open with the fixed PGN file                      | First game board and notation are interactive (`t_board`) and, if indexing is asynchronous, full file/game count ready (`t_indexed`) | Both `t_board` and `t_indexed`: median, p95, min, max; peak RSS                                               |
| Drag frame times during analysis | First pointer-down of scripted drag loop while engine analysis is streaming | Last pointer-up/frame of scripted loop                                                                                               | Frame interval p50, p95, p99, max; missed-frame count and drag-to-drop latency; target p95 ≤ 16.7 ms at 60 Hz |
| Database scrolling               | First wheel/keyboard scroll input on fixed query result                     | End of scripted scroll sequence                                                                                                      | Frame interval p50, p95, p99, max; visible-row update latency; peak RSS                                       |
| Peak memory                      | Process start                                                               | End of scenario                                                                                                                      | Peak resident set size (RSS) / OS high-water mark, plus engine-process RSS separately                         |

Frame times must be captured from presented frames (GPU/presentation
timestamp or the platform frame callback), not from a `setTimeout` timer. If
the framework exposes no presentation timestamp, record a documented proxy and
mark the result as such. Report both the board view at default orientation and
flipped orientation for the drag scenario; report display scales below.

## Fixed hardware and environment record

For every machine, record the following in the results file before testing:

- Machine ID / owner / location; laptop or desktop; power supply; thermal
  state (idle ≥ 10 minutes, no background load).
- CPU model, core count, RAM, GPU/driver version, storage type, OS build and
  version, compositor/window system (`X11` or `Wayland` on Linux).
- Display resolution, refresh rate (fixed at 60 Hz for the gate; **the 60 Hz
  frame-pacing gate is deferred to a later version as of 2026-12-21**, because
  GPUI 0.3 misses frames on forced 60 Hz even in the empty `baseline-animate`
  scenario; keep recording it, but it does not block the first stable
  release), and display
  scale (`1.00`, `1.50`, `2.00` where supported). Run the drag gate at minimum
  at `1.00` and `2.00`, and at `1.50` if the platform offers fractional
  scaling.
- App version/commit, build profile (`release`), bundling mode (installed app
  vs extracted preview), and whether the app is installed or portable.
- Engine binary path, exact version string (`uci` `id name`/hash of binary),
  options below.
- Disable telemetry/update checks/network during tests; start each scenario
  with a disposable profile containing only the seeded settings/files it
  needs. No debugger, profiler or extra instrumentation attached unless the
  measurement itself is the profiler; state this explicitly.

## Fixed inputs

Use the same inputs on both apps and record their SHA-256 and byte size:

1. **Analysis/board drags**: a fixed starting position (standard initial
   position or a recorded FEN) with a fixed legal move sequence. Start engine
   analysis of move 1 (`e4`) in infinite mode and wait for at least three
   stable engine lines/evaluation updates before dragging. The engine must stay
   analyzing throughout the drag loop.
2. **Large PGN**: deterministic generated PGN of 10,000 games (roughly
   8–15 MB; generate once from a fixed seed/template with headers, mixed move
   lengths, comments and a few variations, record the generator command/seed
   and SHA-256). Test opening the file from cold file cache and from warm file
   cache, and time to first board and full indexing/count if separate.
3. **Database scrolling**: import the same large PGN into a fresh disposable
   DuckDB database in each app (record import time separately, not part of
   scrolling metric), then open the games list sorted by date/name with a fixed
   filter/page size. Scroll with a scripted sequence of wheel/trackpad events
   or PageDown/keyboard steps covering 10 pages down and back up; record frame
   intervals throughout.
4. **Memory scenarios**: idle after launch, after large PGN open, after
   database scroll, and after analysis streaming for 30 seconds.

## Engine settings

Record per run (and keep identical between baseline and GPUI):

- Engine: Stockfish 17 (or the exact single local engine binary/version
  installed for the comparison); record `uci` identity and SHA-256.
- Explicit UCI options: `Threads=1`, `Hash=64` (MB), `MultiPV=1`, `Ponder=false`,
  no opening book, no Syzygy path/tablebases, no limit strength, default
  Skill Level, default Contempt. Do not inherit user engine settings from a
  shared profile.
- Start command: `uci`, `isready`, wait for `readyok`, `ucinewgame`,
  `position startpos moves e4`, `go infinite`; wait for at least three
  evaluation updates then start the drag/scroll measurement. Send `stop`/`quit`
  and reap the engine after the scenario; verify no orphan process remains.
- If a second engine setting is needed to reproduce a regression, log it as a
  separate series; do not mix settings in one table row.

## Run protocol

1. Build release artifacts from the same commit for both apps (or record both
   commits and note any difference). Install/seed disposable profiles.
2. Warm the OS/filesystem where the scenario is defined as warm; for cold runs
   reboot the machine or use the platform's equivalent clean-cache snapshot
   (document which). Do not reuse a process between cold runs.
3. For each metric run **10 cold runs** (20 if variance > 15%) and **20 warm
   runs** for launch/board timing. For drag/scroll, run the scripted loop 10
   times per environment after one warm-up loop, and discard the warm-up.
4. Order runs to reduce drift: alternate Tauri/GPUI or randomized balanced
   order; keep thermal/power conditions equal. Record outliers rather than
   deleting them; report median and p95, and note any run where the engine
   failed/reconnected or the app dropped frames due to a crash.
5. Capture raw samples to JSON/CSV separately from the summary. Preserve app
   logs and engine logs for failed runs. Check process cleanup after every
   scenario (`pgrep`/Task Manager/Activity Monitor) and record orphan
   processes as failures.

## Result tables

Fill one block per platform/scale. Mark unmeasured cells `TBD`; do not compare
missing rows as zero.

### Environment block

| Field                                    | Value                                                           |
| ---------------------------------------- | --------------------------------------------------------------- |
| Date / operator                          | TBD                                                             |
| App / commit (Tauri baseline)            | TBD                                                             |
| App / commit (GPUI candidate)            | TBD                                                             |
| Platform / OS build                      | TBD                                                             |
| CPU / GPU / RAM / storage                | TBD                                                             |
| Display resolution / refresh / scale     | TBD                                                             |
| Engine binary + version + SHA-256        | TBD                                                             |
| Engine options                           | Threads=1, Hash=64, MultiPV=1, Ponder=false, no book/tablebases |
| Large PGN fixture SHA-256 / size / games | TBD                                                             |
| Warm/cold cache method                   | TBD                                                             |

### Summary block

| Metric                                           | Tauri baseline | GPUI candidate | Delta | Status / notes                 |
| ------------------------------------------------ | -------------- | -------------- | ----- | ------------------------------ |
| Cold launch to window (ms, median / p95)         | TBD            | TBD            | TBD   |                                |
| Cold launch to first board (ms, median / p95)    | TBD            | TBD            | TBD   |                                |
| Warm launch to first board (ms, median / p95)    | TBD            | TBD            | TBD   |                                |
| Large PGN open to board (ms, median / p95)       | TBD            | TBD            | TBD   |                                |
| Large PGN full index/count (ms, median / p95)    | TBD            | TBD            | TBD   |                                |
| Drag frame time p95 at 100% scale (ms)           | TBD            | TBD            | TBD   | Gate: ≤16.7 ms at 60 Hz        |
| Drag frame time p95 at 200% scale (ms)           | TBD            | TBD            | TBD   | Gate: ≤16.7 ms at 60 Hz        |
| Drag frame time p99/max (ms)                     | TBD            | TBD            | TBD   |                                |
| Database scroll frame p95 (ms)                   | TBD            | TBD            | TBD   |                                |
| Peak app RSS after launch (MB)                   | TBD            | TBD            | TBD   |                                |
| Peak app RSS after large PGN (MB)                | TBD            | TBD            | TBD   |                                |
| Peak app RSS after DB scroll (MB)                | TBD            | TBD            | TBD   |                                |
| Peak total RSS incl. engine during analysis (MB) | TBD            | TBD            | TBD   | Record engine + app separately |

### Raw capture template

```json
{
  "protocolVersion": 1,
  "environment": {
    "date": "",
    "operator": "",
    "app": "tauri|gpui",
    "commit": "",
    "buildProfile": "release",
    "platform": "",
    "os": "",
    "cpu": "",
    "gpuDriver": "",
    "ramGb": 0,
    "storage": "",
    "display": { "width": 0, "height": 0, "refreshHz": 60, "scale": 1.0 },
    "windowSystem": "x11|wayland|macos|windows",
    "engine": { "path": "", "version": "", "sha256": "", "options": {} },
    "largePgn": { "path": "", "sha256": "", "bytes": 0, "games": 10000 }
  },
  "runs": [
    {
      "id": "",
      "scenario": "cold-launch|first-board|large-pgn-open|drag-analysis|db-scroll|memory",
      "cache": "cold|warm",
      "samples": [],
      "summary": { "p50": null, "p95": null, "p99": null, "min": null, "max": null },
      "notes": ""
    }
  ]
}
```

## Recorded runs

Raw reports come from `apps/ec-gpui/scripts/perf-mac.sh` (`EC_GPUI_PERF`
recorder, see `apps/ec-gpui/README.md` → "Measuring performance") and stay in
the git-ignored `perf-results/` folder. Reports use `schema_version: 2` with a
`scenario` field and per-scenario `scenario_summary`; the v1 `startup`,
`memory`, `summary` and `frames` fields are retained. Frame intervals are
measured between GPUI next-frame callbacks on presented frames.

### Automated suite on the Mac

`apps/ec-gpui/scripts/perf-suite-mac.py` runs the whole protocol unattended
and is the recommended way to produce gate numbers. It drives
`perf-mac.sh` once per run and aggregates with
`apps/ec-gpui/scripts/perf_report.py`.

**One-time setup**

1. Rust toolchain and Xcode command-line tools (the suite builds the release
   binary once, like `perf-mac.sh`), `brew install stockfish`.
2. Tauri baseline (optional but needed for the summary's baseline column):
   install the Tauri app in `/Applications` (its bundle is `en-croissant.app`;
   `En Croissant.app` is also found, and `EC_GPUI_PERF_TAURI_APP=/path/to/app`
   overrides). The suite starts
   it with its own user profile, times the first visible window (the Tauri
   window starts hidden and is shown once the web UI has loaded) from the
   CoreGraphics window list, and samples app + WebKit RSS; it never changes
   that profile.
3. No Automation/Accessibility permission is needed for the window timing
   (it reads only window owner and layer, not titles). The preflight checks
   that the probe works; if a run can't time the window, the summary's
   "Still missing" list shows the reason.
4. Display modes (optional): `brew install jakehilborn/jakehilborn/displayplacer`,
   then `displayplacer list` shows each screen's `id` and available modes.

**Before a run:** plug in the charger, turn off Low Power Mode, quit other
apps (including Stockfish and any running En Croissant/GPUI), let the Mac
idle for 10 minutes, and don't touch it while the suite runs (it keeps the
Mac awake with `caffeinate`). Commit or stash changes first so the commit in
the report matches the build.

**Commands**

```sh
# Check the setup end to end (~10 min, 1 round, no cold launches)
apps/ec-gpui/scripts/perf-suite-mac.py --quick

# Full protocol on the current display mode (~1.5 h; asks for the sudo
# password once for `purge` before each cold launch)
apps/ec-gpui/scripts/perf-suite-mac.py

# Full protocol at both required scales, 60 Hz. Take <ID> and the modes from
# `displayplacer list`: a "scaling:on" mode gives scale 2.00 on a Retina
# display, a "scaling:off" mode scale 1.00 (pick one at least 1280x900 so the
# 1200x800 window fits).
apps/ec-gpui/scripts/perf-suite-mac.py \
  --display "id:<ID> res:<WxH> hz:60 scaling:on" \
  --display "id:<ID> res:<WxH> hz:60 scaling:off"

# Continue an interrupted suite (finished runs are skipped)
apps/ec-gpui/scripts/perf-suite-mac.py --resume perf-results/suite-<date>-<commit>

# Combine several suites (e.g. one per display) into one summary
apps/ec-gpui/scripts/perf_report.py perf-results/ --rows
```

Useful options: `--runs N` (default 10), `--warm-launches N` (20),
`--cold-launches N` (10; `0` skips `sudo purge`), `--memory-runs N` (3),
`--drag-seconds N` (30), `--only baseline,drag,db-scroll,autosave,large-pgn,memory,launch,tauri`,
`--no-tauri`, `--cooldown S`, `--timeout S`. Pass the Stockfish path as the
last argument if it is not on `PATH`.

**What a suite does**

- **Preflight**: refuses to start on battery, in Low Power Mode, with
  Stockfish/GPUI/Tauri already running, or without System Events access;
  warns about load, thermal throttling and uncommitted changes. Records the
  environment block (OS build, machine, CPU, RAM, GPU, displays, power, engine
  `id name` + path + SHA-256, large-PGN SHA-256, Tauri version, commit).
- **Per display mode**: one orientation-independent `baseline-animate` run
  (minimal animated window, no workspace/board/engine), one 10 s warm-up drag
  (discarded), then N rounds of drag under analysis in default and flipped
  orientation (`EC_GPUI_PERF_FLIP=1`), database scroll and auto-save. Display
  modes are restored afterwards, also when interrupted.
- **Then**: N rounds of large-PGN open, memory runs paired with Tauri idle
  memory, warm launches alternating GPUI/Tauri, and cold launches with
  `sudo purge` before each launch (GPUI and Tauri alternating).
- **Every run** has a watchdog (`--timeout`, default 600 s); afterwards the
  suite checks for leftover engine or app processes, kills them and marks the
  run invalid. Each run's report, log and status are recorded in
  `suite.json`, so `--resume` continues where it stopped.
- **Summary** (`summary.md`, `summary.json`): environment block; the drag gate
  per display mode and orientation (a configuration passes when all of its
  ≥ 10 runs pass the per-run gate below); the GPUI baseline (empty animation)
  row with missed frames and paced p95 plus the `drag misses X/N vs baseline
  Y/M` line; the summary block with median / p95 over runs and the Tauri
  baseline where it can be measured; invalid runs; and
  what is still missing for the full protocol (60 Hz at scale 1.00 and 2.00 in
  both orientations, cold/warm launch counts, Tauri baseline). `--rows` prints
  lines for the "Recorded runs" table below.

The installed Tauri app has no frame instrumentation, so its drag, scroll and
large-PGN cells stay "not instrumented"; its launch is measured to the first
visible window (CoreGraphics window list, ~10 ms resolution) and its memory as app +
WebKit processes started with it. Share `summary.md` and `suite.json`; raw
reports stay in the suite's `raw/` folder.

### Recording each scenario

To run a single scenario instead of the suite, use these on the Mac (release build; pass the Stockfish path if it is not on
`PATH`; add `--results-dir /tmp/...` for throwaway/CI runs so `perf-results/`
is not touched):

| Protocol metric                                        | Command                                                                                                                                                  | Report fields                                                                                                                                                          |
| ------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Drag frame times during analysis (manual or hands-off) | `apps/ec-gpui/scripts/perf-mac.sh /opt/homebrew/bin/stockfish` or `EC_GPUI_PERF_AUTODRAG=1 apps/ec-gpui/scripts/perf-mac.sh /opt/homebrew/bin/stockfish` | `summary.dragging_and_analysing` (raw p50/p95/p99/max, `p95_paced_ms`, `missed_frames`), `scenario_summary.drag_analysis`                                              |
| GPUI baseline (empty animation)                        | `apps/ec-gpui/scripts/perf-mac.sh --scenario baseline-animate`                                                                                           | `scenario_summary.baseline_animate` (`frames`, p95/paced/missed, `gate_pass`)                                                                                          |
| Large PGN open                                         | `apps/ec-gpui/scripts/perf-mac.sh --scenario large-pgn`                                                                                                  | `scenario_summary.large_pgn` (`t_board_ms`, `t_indexed_ms`, `games`, `pgn_sha256`, `pgn_bytes`, peak RSS)                                                              |
| Database scrolling                                     | `apps/ec-gpui/scripts/perf-mac.sh --scenario db-scroll` (or `--db /path/to/library.duckdb`)                                                              | `scenario_summary.db_scroll` (`scroll` p50/p95/p99/max/paced/missed, `import_ms`, `games`, peak RSS)                                                                   |
| Memory after launch / large PGN / analysis + engine    | `apps/ec-gpui/scripts/perf-mac.sh --scenario memory`                                                                                                     | `scenario_summary.memory` (`after_launch`, `after_large_pgn`, `analysis` app/engine/total peak RSS and PIDs)                                                           |
| Auto-save responsiveness                               | `apps/ec-gpui/scripts/perf-mac.sh --scenario autosave`                                                                                                   | `scenario_summary.autosave` (`edits`, `duration_ms`, `saving` p50/p95/p99/max interval and CPU time, `target_max_ms`, `target_pass`, peak RSS); frames tagged `saving` |
| Cold/warm launch (repeated fresh processes)            | `apps/ec-gpui/scripts/perf-mac.sh --scenario launch --runs 10`                                                                                           | `<report-prefix>-runs.json` (per-run `first_frame_ms`/`first_board_ms`, median/p95/min/max; Tauri window ms when alternating)                                          |

The summary also includes a **Missed-frame diagnostics** section: gate-window
misses (`dragging && analysing`) are counted and listed separately from
startup/outside-gate misses (the latter only appear as a count column). Each
listed gate miss shows `interval_ms`, `cpu_ms`, tracked main-thread work
(`engine_updates`, `session_writes`, `autosave_events`, `notifies`,
`main_work_ms`) and which kinds of work coincided. The summary block has a
separate **GPUI baseline (empty animation)** row with missed frames and paced
p95, plus a `drag misses X/N vs baseline Y/M` comparison line. Old reports
without work fields or baseline runs remain readable and are marked as
lacking diagnostics/baseline.

The large-PGN input is generated deterministically by
`apps/ec-gpui/scripts/gen-large-pgn.py --output perf-results/large-pgn-10000.pgn`
(10,000 games derived from `apps/ec-gpui/scripts/perf-sample.pgn`; the script
creates it automatically if missing). Record the report's `pgn_sha256` and
`pgn_bytes` in the environment block. The default generated file is 12,165,644
bytes with SHA-256
`1326a48e88d048fc8249000c5cdd536b6ee440c7e33a65205b2aa32b0c05d635`.
`db-scroll` imports that PGN into a disposable DuckDB database in the
temporary profile, opens Database → Games with page size 50, and dispatches a
fixed sequence of 20 synthetic wheel events (10 pages down, 10 pages up).
`memory` samples the engine child PID every 200 ms via `ps -o rss= -p` on
macOS (`/proc` on Linux) for `EC_GPUI_PERF_SECONDS` (default 30) and reports
app peak RSS separately from engine and concurrent total RSS. `autosave` copies
the large PGN into the isolated profile, opens it on the Board page, switches
the side panel to Annotate (so the unrelated 10,000-row Info games list does
not dominate repaint cost), and makes 10 synthetic move edits (each adding a
new variation) every 2 s for 20 s (`EC_GPUI_PERF_SECONDS` overrides). Frames
while a background save is in flight are tagged `saving`; `target_pass` is
`true` when the saving-frame maximum is ≤ 50 ms. For `--runs N`
each launch uses a fresh process and profile; when `/Applications/En
Croissant.app` is installed the script alternates the launch order between
GPUI and Tauri and writes the combined median/p95 summary. Reboot (or
`sudo purge` plus a fresh boot) before the first run for a cold series;
repeated runs without that are warm.

Every `CategoryStats` in `summary` now also carries `refresh_interval_ms`
(from the display), `expected_frames` = `sum(interval_ms) /
refresh_interval_ms`, `missed_frames` = `max(0, round(expected_frames -
count))`, `missed_pct`, and the jitter-tolerant `p95_paced_ms`; raw `p95_ms`
is kept. **Jitter rule:** a late interval (longer than one refresh period,
shorter than two periods minus 1.5 ms) is merged with the immediately
following fast interval (shorter than one refresh period) when their sum is
within ±1.5 ms of an integer multiple `k` of the refresh period; the pair
contributes `sum / k`. Genuine multi-refresh drops (for example 33 ms at
60 Hz) are not merged. The gate is **PASS** if raw `p95_ms ≤ 16.7 ms`, or if
`missed_frames == 0` and `p95_paced_ms ≤ refresh_interval_ms + 0.5 ms`;
otherwise **FAIL**. The script prints both p95 values, missed-frame counts and
the criterion that decided the verdict.

| Date       | Commit     | Platform / GPU                       | Display                    | Mode                                  | Drag + analysis p95 / p99 / max (ms) | n    | Analysis-only p95 | First board | Peak RSS | Gate                                  |
| ---------- | ---------- | ------------------------------------ | -------------------------- | ------------------------------------- | ------------------------------------ | ---- | ----------------- | ----------- | -------- | ------------------------------------- |
| 2026-12-20 | `e063c98f` | macOS 27.2.1, Apple M4 Max (aarch64) | 120 Hz, scale 2.0          | manual drag                           | 8.38 / 8.42 / 8.51                   | 321  | 8.38 ms           | 267 ms      | 180 MB   | PASS (single run)                     |
| 2026-12-20 | `b9dd9099` | macOS 27.2.1, Apple M4 Max (aarch64) | 120 Hz, scale 2.0          | autodrag 30 s                         | 8.49 / 13.53 / 16.67                 | 3599 | 11.67 ms          | 298 ms      | 181 MB   | PASS                                  |
| 2026-12-20 | `6950b4b2` | macOS 27.2.1, Apple M4 Max (aarch64) | 60 Hz, scale 2.0, 1200x800 | autodrag 30 s (p50 16.67, 4.9% >16.7) | 16.70 / 23.59 / 25.10                | 1800 | 22.22 ms          | 301.7 ms    | 208.4 MB | PASS (raw p95 16.70, 0 missed frames) |

Notes: the first manual run held a frame every 8.33 ms (120 Hz) throughout
dragging with Stockfish streaming. 3 of 6343 frames exceeded 16.7 ms, all
outside dragging (the first frame at startup, 55 ms). The hands-off autodrag
run (engine auto-enabled, 30 s of drag under analysis) had no drag frame above
16.7 ms (max 16.67 ms, p50 8.33 ms, UI-thread CPU p95 1.46 ms); the only slow
frames were 14 idle startup frames (p95 31.7 ms) and one 54 ms analysis-only
frame. Still outstanding for the full protocol: repeated runs (×10),
100% scale, Windows/Linux installs, and the Tauri baseline.

### GPUI 0.3 macOS frame scheduling note

On macOS 14+, GPUI 0.3 paces a window with a main-run-loop `CADisplayLink`
(`gpui_platform_apple::display_link`; older macOS uses the shared
`CVDisplayLink`). The display link only delivers vsync ticks. The Metal
renderer acquires a drawable from a `CAMetalLayer` configured with
`maximumDrawableCount = 3` and presents immediately with
`commandBuffer.presentDrawable` + `commit`, without queuing a target
presentation timestamp. `presentsWithTransaction` is off for normal frames and
is only switched on temporarily for synchronous native-view/display-layer/key
activation draws (`waitUntilScheduled` + `drawable.present()` inside the
AppKit transaction). GPUI does not set `displaySyncEnabled` (Metal defaults it
to true).

The 60 Hz drag misses are isolated single 2R (~33 ms) intervals with ~1 ms
UI-thread CPU, no engine/session/autosave work and `main_work_ms` ~0; the
`baseline-animate` scenario (a minimal animated window with no workspace,
board or engine) checks whether the same cadence appears with trivial app
work. Candidate causes are therefore in the GPUI/AppKit/WindowServer path: a
skipped main-run-loop display-link tick or a tick whose callback lands after
the next vsync, WindowServer/Metal not returning the next drawable/presenting
until a later refresh, a synchronous `presentsWithTransaction` path, or
60 Hz display-link/ProMotion/display-reconfiguration behavior. Candidate
fixes to evaluate (without vendoring GPUI): queue presents with an explicit
`CAMetalDisplayLink`/`targetPresentationTimestamp`, verify `displaySyncEnabled`
and `presentsWithTransaction` stay off during steady-state drags, keep enough
drawables (`maximumDrawableCount`), or decouple drawing from display-link
callbacks and present on vsync.

**60 Hz jitter note:** the `6950b4b2` run's 1800 drag frames span exactly
30.0 s = 1800 refresh periods, so no presentation was missed. Every slow
interval (~20–25 ms) is followed by a short one (~8–13 ms) and the pair sums
to two refresh periods: the next-frame callback was delayed (phase jitter)
while presentation stayed paced. Raw callback-interval p95 (16.70 ms) already
passed the gate; analysis-only p95 was 22.22 ms (n=621), CPU p95 1.53 ms,
first frame 266.7 ms, first board 301.7 ms, peak RSS 208.4 MB. This is why the
recorder now reports `p95_paced_ms` and `missed_frames` alongside raw `p95_ms`
and why the gate accepts `missed_frames == 0` with `p95_paced_ms ≤ refresh +
0.5 ms` as an alternative to raw p95 ≤ 16.7 ms.

### Indicative dev X11 run (not a gate)

On 2026-12-20, a debug build (`cargo build --manifest-path
apps/ec-gpui/Cargo.toml`) was run under Xvfb X11 (1200×800, software Vulkan
llvmpipe, disposable profile, 12,165,644-byte deterministic large PGN) with
`EC_GPUI_PERF_SCENARIO=autosave` for 20 s (10 synthetic move edits):

- `scenario_summary.autosave`: `edits=10`, `duration_ms=20000`, peak RSS
  419.7 MB.
- Frames tagged `saving` (n=204): p50 46.76 ms, p95 50.41 ms, p99 51.27 ms,
  max 51.37 ms; UI-thread CPU p95 6.86 ms, max 15.43 ms.
- All frames (n=461, excluding the initial large-PGN open spike): p50 46.81 ms,
  p95 50.33 ms, p99 51.37 ms. The ~47 ms cadence is the Xvfb X11 refresh
  baseline; the saving-frame max matches the all-frame p99 and the UI-thread
  CPU max is 15.4 ms, so no frame is attributable to the background save. The
  raw `target_pass` check (`max_ms <= 50`) is narrowly false only because of
  the Xvfb baseline cadence/jitter; these numbers are indicative and not a
  hardware gate.

## Acceptance and reporting

- Proposed phase 1 gate: p95 drag frame time **≤ 16.7 ms at 60 Hz under active
  analysis**, measured at the recorded display scale(s). Startup, large PGN,
  database scrolling and peak memory are compared with the Tauri baseline;
  record the delta and regression cause even before a target threshold is set.
- A run is invalid for the gate if the engine stream stalled, the wrong display
  scale/refresh was active, the profile contained unrelated user data, or an
  orphan engine remained. Re-run invalid runs and report them in notes.
- Report regressions with GPU/driver, scale, platform and engine settings
  attached; do not merge results across scales or platforms. Use these
  numbers in the phase 1 gate decision in `GPUI-MIGRATION.md`.
