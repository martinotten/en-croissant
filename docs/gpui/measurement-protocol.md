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
- Display resolution, refresh rate (fixed at 60 Hz for the gate), and display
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
the git-ignored `perf-results/` folder. Frame intervals are measured between
GPUI next-frame callbacks on presented frames.

| Date       | Commit     | Platform / GPU                      | Display          | Mode        | Drag + analysis p95 / p99 / max (ms) | n   | Analysis-only p95 | First board | Peak RSS | Gate |
| ---------- | ---------- | ----------------------------------- | ---------------- | ----------- | ------------------------------------ | --- | ----------------- | ----------- | -------- | ---- |
| 2026-12-20 | `e063c98f` | macOS 27.2.1, Apple M4 Max (aarch64) | 120 Hz, scale 2.0 | manual drag | 8.38 / 8.42 / 8.51                   | 321 | 8.38 ms           | 267 ms      | 180 MB   | PASS (single run) |
| 2026-12-20 | `b9dd9099` | macOS 27.2.1, Apple M4 Max (aarch64) | 120 Hz, scale 2.0 | autodrag 30 s | 8.49 / 13.53 / 16.67                 | 3599 | 11.67 ms         | 298 ms      | 181 MB   | PASS |

Notes: the first manual run held a frame every 8.33 ms (120 Hz) throughout
dragging with Stockfish streaming. 3 of 6343 frames exceeded 16.7 ms, all
outside dragging (the first frame at startup, 55 ms). The hands-off autodrag
run (engine auto-enabled, 30 s of drag under analysis) had no drag frame above
16.7 ms (max 16.67 ms, p50 8.33 ms, UI-thread CPU p95 1.46 ms); the only slow
frames were 14 idle startup frames (p95 31.7 ms) and one 54 ms analysis-only
frame. Still outstanding for the full protocol: repeated runs (×10),
60 Hz and 100% scale, Windows/Linux installs, and the Tauri baseline.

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
