#!/bin/bash
# Measure En Croissant GPUI (release build) performance on macOS.
#
# Usage:
#   apps/ec-gpui/scripts/perf-mac.sh [options] [path-to-stockfish]
#
# The script builds the release binary, creates an isolated profile per run,
# runs one of the hands-off perf scenarios and writes a schema-v2 JSON report
# under perf-results/ (or --results-dir). Scenarios:
#   drag-analysis  default: bundled sample PGN, manual drag under analysis
#                  (or EC_GPUI_PERF_AUTODRAG=1 for a hands-off synthetic drag)
#   baseline-animate  minimal animated window (no workspace, board or engine);
#                  measures the GPUI/macOS frame-scheduling baseline
#   large-pgn      open the deterministic 10,000-game PGN and auto-quit
#   db-scroll      import that PGN into a disposable DuckDB database and
#                  scroll the Database games table with synthetic wheel events
#   memory         measure launch / large-PGN / analysis+engine RSS and auto-quit
#   autosave       open the large PGN, make a synthetic move edit every 2 s for
#                  20 s, record frames while auto-save is in flight
#   launch         open the sample, wait for first board and auto-quit (used by
#                  --runs for cold/warm launch medians)
#
# For the full protocol (all scenarios, 10 rounds, both orientations, cold and
# warm launches, Tauri baseline) use perf-suite-mac.py, which calls this script
# once per run.
#
# Optional, best-effort: if the Tauri app is installed (/Applications/en-croissant.app,
# or EC_GPUI_PERF_TAURI_APP), a Tauri
# cold-start baseline is reported for single runs, and --runs alternates the
# launch order between GPUI and Tauri.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"
MANIFEST="$REPO_ROOT/apps/ec-gpui/Cargo.toml"
SAMPLE_PGN="$SCRIPT_DIR/perf-sample.pgn"
RESULTS_DIR="${EC_GPUI_PERF_RESULTS_DIR:-$REPO_ROOT/perf-results}"
# Tauri bundle: productName "en-croissant" in tauri.conf.json; older installs may be
# "En Croissant.app". EC_GPUI_PERF_TAURI_APP overrides.
TAURI_APP="${EC_GPUI_PERF_TAURI_APP:-}"
if [ -z "$TAURI_APP" ]; then
    TAURI_APP="/Applications/en-croissant.app"
    for candidate in "/Applications/en-croissant.app" "/Applications/En Croissant.app" \
        "$HOME/Applications/en-croissant.app" "$HOME/Applications/En Croissant.app"; do
        if [ -d "$candidate" ]; then TAURI_APP="$candidate"; break; fi
    done
fi
TAURI_PROCESS="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleName' "$TAURI_APP/Contents/Info.plist" 2>/dev/null || true)"
[ -n "$TAURI_PROCESS" ] || TAURI_PROCESS="$(basename "$TAURI_APP" .app)"

SCENARIO=""
SCENARIO_EXPLICIT=0
RUNS=1
DB_PATH=""
ENGINE=""
LARGE_PGN=""
RUNS_META=""
AUTODRAG_ORIG="${EC_GPUI_PERF_AUTODRAG:-}"

usage() {
    cat <<EOF
Usage: $(basename "$0") [options] [path-to-stockfish]

  path-to-stockfish   UCI engine used for analysis (default: \`which stockfish\`
                      or \$EC_UCI_ENGINE). Required for drag-analysis and memory;
                      optional for the other scenarios.

Options:
  --scenario <name>   drag-analysis (default), baseline-animate, large-pgn,
                      db-scroll, memory, autosave, launch (with --runs > 1 and
                      no --scenario, launch is used)
  --runs <N>          repeat launches N times in fresh processes/profiles;
                      prints median/p95 of first_frame/first_board
  --db <path>         existing .duckdb/.db3 file for db-scroll instead of importing
  --results-dir <dir> output directory (default: <repo>/perf-results)
  -h, --help          show this help

Environment:
  EC_GPUI_PERF_AUTODRAG=1   drag-analysis hands-off synthetic drag + auto-quit
  EC_GPUI_PERF_SECONDS=<n>  drag-under-analysis or memory-analysis seconds (default 30);
                            autosave scenario duration (default 20)
  EC_GPUI_PERF_KEEP_PROFILE=1  keep temporary isolated profiles
  EC_GPUI_PERF_GPU=<name>   override the recorded GPU name
  EC_GPUI_PERF_RESULTS_DIR=<dir>  same as --results-dir
  EC_GPUI_PERF_BIN=<path>   use an existing binary (skip the release build)
  EC_GPUI_PERF_OUT=<file>   exact report path for a single run (used by perf-suite-mac.py)
  EC_GPUI_PERF_NO_TAURI=1   never launch the installed Tauri app (the suite measures it itself)
  EC_GPUI_PERF_FLIP=1       flip the board before measuring (drag-analysis in flipped orientation)
  CARGO_TARGET_DIR=<dir>    cargo target directory
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        -h|--help)
            usage
            exit 0
            ;;
        --scenario)
            [ $# -ge 2 ] || { echo "error: --scenario needs a value" >&2; exit 1; }
            SCENARIO="$2"
            SCENARIO_EXPLICIT=1
            shift 2
            ;;
        --scenario=*)
            SCENARIO="${1#*=}"
            SCENARIO_EXPLICIT=1
            shift
            ;;
        --runs)
            [ $# -ge 2 ] || { echo "error: --runs needs a value" >&2; exit 1; }
            RUNS="$2"
            shift 2
            ;;
        --runs=*)
            RUNS="${1#*=}"
            shift
            ;;
        --db)
            [ $# -ge 2 ] || { echo "error: --db needs a value" >&2; exit 1; }
            DB_PATH="$2"
            shift 2
            ;;
        --db=*)
            DB_PATH="${1#*=}"
            shift
            ;;
        --results-dir)
            [ $# -ge 2 ] || { echo "error: --results-dir needs a value" >&2; exit 1; }
            RESULTS_DIR="$2"
            shift 2
            ;;
        --results-dir=*)
            RESULTS_DIR="${1#*=}"
            shift
            ;;
        --)
            shift
            if [ $# -gt 0 ]; then
                ENGINE="$1"
                shift
            fi
            if [ $# -gt 0 ]; then
                echo "error: unexpected argument: $1" >&2
                exit 1
            fi
            ;;
        -*)
            echo "error: unknown option: $1" >&2
            exit 1
            ;;
        *)
            if [ -n "$ENGINE" ]; then
                echo "error: unexpected argument: $1" >&2
                exit 1
            fi
            ENGINE="$1"
            shift
            ;;
    esac
done

case "$RUNS" in
    ''|*[!0-9]*)
        echo "error: --runs must be a positive integer" >&2
        exit 1
        ;;
esac
if [ "$RUNS" -lt 1 ]; then
    echo "error: --runs must be at least 1" >&2
    exit 1
fi

if [ -z "$SCENARIO" ]; then
    if [ "$RUNS" -gt 1 ]; then
        SCENARIO="launch"
    else
        SCENARIO="drag-analysis"
    fi
fi

case "$SCENARIO" in
    drag-analysis|baseline-animate|large-pgn|db-scroll|memory|autosave|launch) ;;
    *)
        echo "error: unknown scenario: $SCENARIO" >&2
        echo "       expected drag-analysis, baseline-animate, large-pgn, db-scroll, memory, autosave or launch" >&2
        exit 1
        ;;
esac

if [ ! -f "$SAMPLE_PGN" ]; then
    echo "error: bundled sample PGN not found: $SAMPLE_PGN" >&2
    exit 1
fi
if [ ! -f "$MANIFEST" ]; then
    echo "error: manifest not found: $MANIFEST" >&2
    exit 1
fi

if [ -n "$DB_PATH" ]; then
    if [ ! -f "$DB_PATH" ]; then
        echo "error: database not found: $DB_PATH" >&2
        exit 1
    fi
    DB_PATH="$(cd "$(dirname "$DB_PATH")" && pwd)/$(basename "$DB_PATH")"
fi

ENGINE="${ENGINE:-${EC_UCI_ENGINE:-}}"
if [ -z "$ENGINE" ]; then
    ENGINE="$(command -v stockfish || true)"
fi
NEEDS_ENGINE=0
case "$SCENARIO" in
    drag-analysis|memory) NEEDS_ENGINE=1 ;;
esac
if [ -n "$ENGINE" ]; then
    if [ ! -x "$ENGINE" ]; then
        echo "error: engine is not executable: $ENGINE" >&2
        exit 1
    fi
    ENGINE="$(cd "$(dirname "$ENGINE")" && pwd)/$(basename "$ENGINE")"
elif [ "$NEEDS_ENGINE" = "1" ]; then
    echo "error: Stockfish not found. Install it with 'brew install stockfish'" >&2
    echo "       or pass its path: $0 /opt/homebrew/bin/stockfish" >&2
    exit 1
fi

sha256_stdin() {
    if command -v shasum >/dev/null 2>&1; then
        shasum -a 256
    else
        sha256sum
    fi
}

json_escape() {
    printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'
}
ENGINE_JSON=""
if [ -n "$ENGINE" ]; then
    ENGINE_JSON="$(json_escape "$ENGINE")"
fi
SAMPLE_JSON="$(json_escape "$SAMPLE_PGN")"

# Embed the commit in the build and record it in the report.
if command -v git >/dev/null 2>&1; then
    GIT_COMMIT="$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || true)"
else
    GIT_COMMIT=""
fi
if [ -n "$GIT_COMMIT" ]; then
    export EC_GPUI_GIT_COMMIT="$GIT_COMMIT"
fi

BIN="${EC_GPUI_PERF_BIN:-}"
if [ -z "$BIN" ]; then
    echo "==> Building release binary (cargo build --release --locked)"
    (cd "$REPO_ROOT" && cargo build --release --locked --manifest-path "$MANIFEST")

    if [ -n "${CARGO_TARGET_DIR:-}" ]; then
        TARGET_DIR="$CARGO_TARGET_DIR"
        case "$TARGET_DIR" in
            /*) ;;
            *) TARGET_DIR="$REPO_ROOT/$TARGET_DIR" ;;
        esac
    else
        TARGET_DIR="$REPO_ROOT/apps/ec-gpui/target"
    fi
    BIN="$TARGET_DIR/release/ec-gpui"
fi
if [ ! -x "$BIN" ]; then
    echo "error: ec-gpui binary not found or not executable: $BIN" >&2
    exit 1
fi

mkdir -p "$RESULTS_DIR"
DATE_STAMP="$(date +%Y%m%d-%H%M%S)"
HOST_HASH="$(hostname | sha256_stdin | cut -c1-8)"
OUT_PREFIX="$RESULTS_DIR/gpui-$DATE_STAMP-$HOST_HASH"

ensure_large_pgn() {
    LARGE_PGN="$RESULTS_DIR/large-pgn-10000.pgn"
    if [ ! -s "$LARGE_PGN" ]; then
        if ! command -v python3 >/dev/null 2>&1; then
            echo "error: python3 is required to generate the large PGN fixture" >&2
            exit 1
        fi
        echo "==> Generating deterministic large PGN ($LARGE_PGN)"
        python3 "$SCRIPT_DIR/gen-large-pgn.py" --output "$LARGE_PGN"
    fi
}

case "$SCENARIO" in
    large-pgn|memory|autosave)
        ensure_large_pgn
        ;;
    db-scroll)
        if [ -z "$DB_PATH" ]; then
            ensure_large_pgn
        fi
        ;;
esac

cleanup() {
    if [ -n "${RUNS_META:-}" ] && [ -f "$RUNS_META" ]; then
        rm -f "$RUNS_META"
    fi
}
trap cleanup EXIT

seed_profile() {
    local profile_dir="$1"
    local engines_json="[]"
    if [ -n "$ENGINE" ]; then
        engines_json="[\"$ENGINE_JSON\"]"
    fi
    cat > "$profile_dir/preferences.json" <<EOF
{
  "version": 1,
  "engines": $engines_json,
  "recent": ["$SAMPLE_JSON"],
  "theme": "gray",
  "locale": "en",
  "shortcuts": {},
  "lines": 1,
  "depth": 10,
  "piece_set": "staunty",
  "notation": "symbols",
  "move_highlight": true,
  "show_dests": true,
  "show_sidebar": true,
  "show_tab_bar": true,
  "sound_collection": "standard",
  "sound_volume": 0.6,
  "report": {
    "novelty": true,
    "reversed": true,
    "variations": true,
    "go_mode": "time",
    "go_value": 500,
    "engine": ""
  },
  "auto_save": true,
  "network_enabled": false
}
EOF

    if [ -n "$ENGINE" ]; then
        cat > "$profile_dir/engines.json" <<EOF
{
  "version": 1,
  "engines": [
    {
      "type": "local",
      "id": "perf-stockfish",
      "name": "Stockfish (perf)",
      "version": "perf",
      "path": "$ENGINE_JSON",
      "elo": 3550,
      "loaded": true,
      "settings": [
        {"name": "MultiPV", "value": 1},
        {"name": "Threads", "value": 1},
        {"name": "Hash", "value": 64}
      ],
      "config": {
        "name": "Stockfish",
        "author": "",
        "options": [
          {"type": "spin", "value": {"name": "Threads", "default": 1, "min": 1, "max": 512}},
          {"type": "spin", "value": {"name": "Hash", "default": 16, "min": 1, "max": 131072}},
          {"type": "spin", "value": {"name": "MultiPV", "default": 1, "min": 1, "max": 500}}
        ]
      }
    }
  ]
}
EOF
    fi

    cat > "$profile_dir/window.json" <<EOF
{"version": 1, "x": 0, "y": 0, "width": 1200, "height": 800, "maximized": false}
EOF
}

run_gpui_once() {
    local label="$1"
    local out="$2"
    local profile_dir app_arg status
    profile_dir="$(mktemp -d "${TMPDIR:-/tmp}/ec-gpui-perf.XXXXXX")"
    seed_profile "$profile_dir"

    export EC_GPUI_PROFILE="$profile_dir"
    export EC_GPUI_PERF="$out"
    export EC_GPUI_PERF_SCENARIO="$SCENARIO"
    unset EC_GPUI_PERF_AUTODRAG || true
    unset EC_GPUI_PERF_PGN || true
    unset EC_GPUI_PERF_DB || true

    app_arg=""
    case "$SCENARIO" in
        drag-analysis)
            if [ "$AUTODRAG_ORIG" = "1" ]; then
                export EC_GPUI_PERF_AUTODRAG=1
            fi
            app_arg="$SAMPLE_PGN"
            ;;
        large-pgn)
            app_arg="$LARGE_PGN"
            ;;
        db-scroll)
            if [ -n "$DB_PATH" ]; then
                export EC_GPUI_PERF_DB="$DB_PATH"
            else
                export EC_GPUI_PERF_PGN="$LARGE_PGN"
            fi
            ;;
        memory)
            export EC_GPUI_PERF_PGN="$LARGE_PGN"
            ;;
        autosave)
            cp "$LARGE_PGN" "$profile_dir/autosave-large.pgn"
            app_arg="$profile_dir/autosave-large.pgn"
            ;;
        launch)
            app_arg="$SAMPLE_PGN"
            ;;
    esac

    echo
    echo "==> Starting En Croissant GPUI (release) [$label, scenario=$SCENARIO]"
    if [ -n "$ENGINE" ]; then
        echo "    Engine:  $ENGINE (Threads=1, Hash=64, MultiPV=1)"
    fi
    echo "    Sample:  $SAMPLE_PGN"
    if [ -n "$app_arg" ]; then
        echo "    Open:    $app_arg"
    fi
    if [ "$SCENARIO" = "db-scroll" ]; then
        if [ -n "$DB_PATH" ]; then
            echo "    DB:      $DB_PATH (existing)"
        else
            echo "    Import:  $LARGE_PGN -> disposable DuckDB"
        fi
    fi
    if [ "$SCENARIO" = "memory" ] || [ "$SCENARIO" = "autosave" ]; then
        echo "    Large PGN: $LARGE_PGN"
    fi
    echo "    Report:  $out"
    echo

    if [ "$SCENARIO" = "drag-analysis" ]; then
        if [ "$AUTODRAG_ORIG" = "1" ]; then
            echo "Hands-off run (EC_GPUI_PERF_AUTODRAG=1): the app starts the Stockfish (perf)"
            echo "engine itself, drags a piece back and forth only while analysis is streaming"
            echo "(released off the board, so the position does not change) and quits after"
            echo "${EC_GPUI_PERF_SECONDS:-30} s of dragging under analysis. Don't touch the mouse"
            echo "over the window meanwhile."
        else
            echo "Steps:"
            echo "  1. Wait for the sample game and board to appear."
            echo "  2. Start engine analysis: press A to open the Analysis panel, then click the"
            echo "     play button on the Stockfish (perf) engine card (Start engine). The PV"
            echo "     lines/eval bar should update. (Cmd+A pauses/resumes analysis for the tab.)"
            echo "  3. Drag pieces continuously on the board for ~30 seconds (press on a piece,"
            echo "     move it around, release on a different square or off the board). Keep the"
            echo "     analysis running while you drag."
            echo "  4. Scroll the move list/notation panel for a few seconds."
            echo "  5. Quit with Cmd+Q (or close the window) so the JSON report is written."
        fi
    else
        echo "Hands-off scenario: the app drives the scenario itself and quits automatically"
        echo "when done so the JSON report is written."
    fi
    echo

    set +e
    if [ -n "$app_arg" ]; then
        "$BIN" "$app_arg"
    else
        "$BIN"
    fi
    status=$?
    set -e

    if [ "$status" -ne 0 ]; then
        echo "warning: app exited with status $status" >&2
    fi
    if [ "${EC_GPUI_PERF_KEEP_PROFILE:-0}" = "1" ]; then
        echo "Profile kept at: $profile_dir"
    else
        rm -rf "$profile_dir"
    fi
    if [ ! -f "$out" ]; then
        echo "error: no perf report was written at $out" >&2
        echo "       (the app must quit cleanly so on_app_quit runs)" >&2
        return 1
    fi
}

print_single_report() {
    local out="$1"
    echo
    echo "==> GPUI perf summary ($out)"
    if ! command -v python3 >/dev/null 2>&1; then
        echo "python3 not available; raw report is at $out"
        return
    fi
    python3 - "$out" <<'PY'
import json
import sys

path = sys.argv[1]
with open(path, encoding="utf-8") as handle:
    report = json.load(handle)

scenario = report.get("scenario", "drag-analysis")
scenario_summary = report.get("scenario_summary") or {}

def mb(value):
    if value is None:
        return "unknown"
    return "{:.1f} MB".format(float(value))

print(
    "app {}  commit {}  {} {} ({})  gpu={}".format(
        report.get("app_version"),
        report.get("git_commit"),
        report.get("os"),
        report.get("arch"),
        report.get("os_version") or "?",
        report.get("gpu") or "unknown",
    )
)
display = report.get("display", {})
print(
    "display: scale={} refresh_hz={} viewport={}x{}".format(
        display.get("scale_factor"),
        (
            "{:.2f}".format(display["refresh_hz"])
            if display.get("refresh_hz")
            else "unknown"
        ),
        display.get("viewport_width"),
        display.get("viewport_height"),
    )
)
startup = report.get("startup", {})
memory = report.get("memory", {})
print(
    "startup: first_frame={} ms  first_board={} ms (frame {})  peak_rss={}".format(
        startup.get("first_frame_ms"),
        startup.get("first_board_ms"),
        startup.get("first_board_frame"),
        mb(memory.get("peak_rss_mb")),
    )
)
print("schema_version={}  scenario={}".format(report.get("schema_version"), scenario))
print("frames={}  duration={:.1f} s".format(
    len(report.get("frames", [])), report.get("duration_ms", 0) / 1000.0
))

if scenario == "large-pgn":
    summary = scenario_summary.get("large_pgn") or {}
    print("large-pgn: path={} games={} bytes={} sha256={}".format(
        summary.get("pgn_path") or "?",
        summary.get("games"),
        summary.get("pgn_bytes"),
        summary.get("pgn_sha256") or "?",
    ))
    print("large-pgn timing: t_board={} ms  t_indexed={} ms  peak_rss={}".format(
        summary.get("t_board_ms"),
        summary.get("t_indexed_ms"),
        mb(summary.get("peak_rss_mb")),
    ))
    if summary.get("error"):
        print("large-pgn error: {}".format(summary["error"]))
elif scenario == "autosave":
    summary = scenario_summary.get("autosave") or {}
    saving = summary.get("saving") or {}
    print("autosave: pgn={} games={} bytes={} edits={} duration={} ms".format(
        summary.get("pgn_path") or "?",
        summary.get("games"),
        summary.get("pgn_bytes"),
        summary.get("edits"),
        summary.get("duration_ms"),
    ))
    print(
        "autosave saving frames: count={} p50={} ms p95={} ms p99={} ms max={} ms target_max={} ms pass={} peak_rss={}".format(
            saving.get("count"),
            saving.get("p50_ms"),
            saving.get("p95_ms"),
            saving.get("p99_ms"),
            saving.get("max_ms"),
            summary.get("target_max_ms"),
            summary.get("target_pass"),
            mb(summary.get("peak_rss_mb")),
        )
    )
    if summary.get("error"):
        print("autosave error: {}".format(summary["error"]))
elif scenario == "db-scroll":
    summary = scenario_summary.get("db_scroll") or {}
    scroll = summary.get("scroll") or {}
    print("db-scroll: db={} imported={} import_ms={} games={} page_size={} wheel_events={}".format(
        summary.get("database_path") or "?",
        summary.get("imported"),
        summary.get("import_ms"),
        summary.get("games"),
        summary.get("page_size"),
        summary.get("wheel_events"),
    ))
    print(
        "scroll frames: count={} p50={} ms p95={} ms p95_paced={} ms p99={} ms max={} ms >16.7={}% missed={}  peak_rss={}".format(
            scroll.get("count"),
            scroll.get("p50_ms"),
            scroll.get("p95_ms"),
            scroll.get("p95_paced_ms"),
            scroll.get("p99_ms"),
            scroll.get("max_ms"),
            scroll.get("pct_over_16_7"),
            scroll.get("missed_frames"),
            mb(summary.get("peak_rss_mb")),
        )
    )
    if summary.get("error"):
        print("db-scroll error: {}".format(summary["error"]))
elif scenario == "memory":
    summary = scenario_summary.get("memory") or {}
    def checkpoint(label, value):
        if not value:
            print("memory {}: not recorded".format(label))
            return
        print(
            "memory {}: peak={} current={} at {} ms".format(
                label,
                mb(value.get("peak_rss_mb")),
                mb(value.get("current_rss_mb")),
                value.get("t_ms"),
            )
        )
    checkpoint("after launch", summary.get("after_launch"))
    checkpoint("after large PGN", summary.get("after_large_pgn"))
    analysis = summary.get("analysis")
    if analysis:
        print(
            "memory analysis: app_peak={} engine_peak={} total_peak={} pids={} samples={} duration={} ms (target {} ms)".format(
                mb(analysis.get("app_peak_rss_mb")),
                mb(analysis.get("engine_peak_rss_mb")),
                mb(analysis.get("total_peak_rss_mb")),
                analysis.get("engine_pids"),
                analysis.get("samples"),
                analysis.get("duration_ms"),
                analysis.get("target_ms"),
            )
        )
    else:
        print("memory analysis: not recorded")
    if summary.get("error"):
        print("memory error: {}".format(summary["error"]))
elif scenario == "launch":
    summary = scenario_summary.get("launch") or {}
    print("launch: first_frame={} ms  first_board={} ms (frame {})".format(
        summary.get("first_frame_ms"),
        summary.get("first_board_ms"),
        summary.get("first_board_frame"),
    ))
elif scenario == "baseline-animate":
    summary = scenario_summary.get("baseline_animate") or {}
    stats = summary.get("frames") or report["summary"]["all"]
    print(
        "baseline-animate: frames={} p50={} ms p95={} ms p99={} ms max={} ms missed={} p95_paced={} ms gate_pass={} ({})".format(
            stats.get("count"),
            stats.get("p50_ms"),
            stats.get("p95_ms"),
            stats.get("p99_ms"),
            stats.get("max_ms"),
            stats.get("missed_frames"),
            stats.get("p95_paced_ms"),
            summary.get("gate_pass"),
            summary.get("gate_criterion"),
        )
    )
elif scenario == "drag-analysis":
    print("synthetic_autodrag={}".format(report.get("synthetic_autodrag")))
    print()
    print("{:<24} {:>7} {:>8} {:>8} {:>8} {:>8} {:>8} {:>9} {:>7} {:>7} {:>9} {:>9}".format(
        "category", "frames", "mean ms", "p50 ms", "p95 raw", "p99 ms", "max ms",
        ">16.7 ms", "missed", "miss %", "p95 paced", "cpu p95"
    ))
    for key, label in [
        ("dragging_and_analysing", "dragging + analysing"),
        ("dragging", "dragging (no analysis)"),
        ("analysing", "analysing (no drag)"),
        ("idle", "idle"),
        ("scrolling", "scrolling"),
        ("all", "all frames"),
    ]:
        stats = report["summary"][key]
        missed = stats.get("missed_frames")
        missed_pct = stats.get("missed_pct")
        paced = stats.get("p95_paced_ms")
        print("{:<24} {:>7d} {:>8.2f} {:>8.2f} {:>8.2f} {:>8.2f} {:>8.2f} {:>8.1f}% {:>7} {:>6} {:>9} {:>9.2f}".format(
            label,
            stats["count"],
            stats["mean_ms"],
            stats["p50_ms"],
            stats["p95_ms"],
            stats["p99_ms"],
            stats["max_ms"],
            stats["pct_over_16_7"],
            "n/a" if missed is None else missed,
            "n/a" if missed_pct is None else "{:.1f}%".format(missed_pct),
            "n/a" if paced is None else "{:.2f}".format(paced),
            stats["cpu_p95_ms"],
        ))
    gate = report["summary"]["dragging_and_analysing"]
    print()
    if gate["count"] == 0:
        print("Release gate (dragging + analysing): NO SAMPLES")
    else:
        raw_pass = gate["p95_ms"] <= 16.7
        missed = gate.get("missed_frames")
        paced = gate.get("p95_paced_ms")
        refresh = gate.get("refresh_interval_ms")
        jitter_pass = (
            missed == 0
            and paced is not None
            and refresh is not None
            and paced <= refresh + 0.5
        )
        if raw_pass:
            verdict = "PASS"
            criterion = "raw p95 <= 16.7 ms"
        elif jitter_pass:
            verdict = "PASS"
            criterion = "0 missed frames and p95_paced <= refresh + 0.5 ms"
        else:
            verdict = "FAIL"
            criterion = "raw p95 > 16.7 ms and jitter criterion failed"
        print(
            "Release gate (dragging + analysing): {} (raw p95={:.2f} ms, p95_paced={} ms, missed={}, refresh={} ms, n={}; decided by: {})".format(
                verdict,
                gate["p95_ms"],
                "n/a" if paced is None else "{:.2f}".format(paced),
                "n/a" if missed is None else missed,
                "n/a" if refresh is None else "{:.3f}".format(refresh),
                gate["count"],
                criterion,
            )
        )
else:
    all_stats = report["summary"]["all"]
    print("all frames: count={} p50={} ms p95={} ms p99={} ms max={} ms".format(
        all_stats.get("count"),
        all_stats.get("p50_ms"),
        all_stats.get("p95_ms"),
        all_stats.get("p99_ms"),
        all_stats.get("max_ms"),
    ))
PY
}

now_ms() {
    if command -v python3 >/dev/null 2>&1; then
        python3 -c 'import time; print(int(time.time() * 1000))'
    else
        perl -MTime::HiRes=time -e 'printf "%.0f\n", time * 1000' 2>/dev/null \
            || echo $(( $(date +%s) * 1000 ))
    fi
}

tauri_present() {
    [ "${EC_GPUI_PERF_NO_TAURI:-0}" != "1" ] && [ -d "$TAURI_APP" ] && ! pgrep -f "$TAURI_APP/Contents/MacOS/" >/dev/null 2>&1
}

measure_tauri_window_ms() {
    local start_ms window_ms pid count i
    start_ms="$(now_ms)"
    set +e
    open -a "$TAURI_APP"
    window_ms=""
    pid=""
    i=0
    while [ "$i" -lt 400 ]; do
        if [ -z "$pid" ]; then
            pid="$(pgrep -f "$TAURI_APP/Contents/MacOS/" | head -1 || true)"
        fi
        count="$(osascript -e "tell application \"System Events\" to tell process \"$TAURI_PROCESS\" to count windows" 2>/dev/null | tr -d '[:space:]' || true)"
        if [ -n "$count" ] && [ "$count" -gt 0 ] 2>/dev/null; then
            window_ms="$(( $(now_ms) - start_ms ))"
            break
        fi
        sleep 0.05
        i=$((i + 1))
    done
    osascript -e "tell application \"$TAURI_APP\" to quit" >/dev/null 2>&1 || true
    i=0
    while [ "$i" -lt 100 ]; do
        if ! pgrep -f "$TAURI_APP/Contents/MacOS/" >/dev/null 2>&1; then
            break
        fi
        sleep 0.05
        i=$((i + 1))
    done
    set -e
    if [ -n "$window_ms" ]; then
        printf '%s\n' "$window_ms"
    fi
}

report_tauri_baseline_single() {
    echo
    echo "==> Tauri baseline (best effort, informational only)"
    if ! tauri_present; then
        echo "    $(basename "$TAURI_APP") is already running; skipping cold-start baseline."
        return
    fi
    local start_ms window_ms pid count rss peak_kb i j
    start_ms="$(now_ms)"
    set +e
    open -a "$TAURI_APP"
    window_ms=""
    pid=""
    i=0
    while [ "$i" -lt 400 ]; do
        if [ -z "$pid" ]; then
            pid="$(pgrep -f "$TAURI_APP/Contents/MacOS/" | head -1 || true)"
        fi
        count="$(osascript -e "tell application \"System Events\" to tell process \"$TAURI_PROCESS\" to count windows" 2>/dev/null | tr -d '[:space:]' || true)"
        if [ -n "$count" ] && [ "$count" -gt 0 ] 2>/dev/null; then
            window_ms="$(( $(now_ms) - start_ms ))"
            break
        fi
        sleep 0.05
        i=$((i + 1))
    done
    if [ -n "$window_ms" ]; then
        echo "    cold start to window: ${window_ms} ms (open -a + AppleScript window poll)"
    elif [ -n "$pid" ]; then
        echo "    window poll unavailable (System Events permission?); process started, PID $pid"
    else
        echo "    could not detect $(basename "$TAURI_APP") startup"
    fi
    if [ -n "$pid" ]; then
        peak_kb=0
        j=0
        while [ "$j" -lt 60 ]; do
            rss="$(ps -o rss= -p "$pid" 2>/dev/null | tr -d '[:space:]' || true)"
            if [ -n "$rss" ] && [ "$rss" -gt "$peak_kb" ] 2>/dev/null; then
                peak_kb="$rss"
            fi
            if ! kill -0 "$pid" 2>/dev/null; then
                break
            fi
            sleep 0.1
            j=$((j + 1))
        done
        if [ "$peak_kb" -gt 0 ]; then
            echo "    sampled peak RSS over ~6 s: $(( peak_kb / 1024 )) MB (ps -o rss, 100 ms polling)"
        fi
    fi
    osascript -e "tell application \"$TAURI_APP\" to quit" >/dev/null 2>&1 || true
    set -e
    echo "    (Tauri numbers are best-effort: cold start poll depends on Accessibility"
    echo "     permission and RSS is sampled, not getrusage.)"
}

if [ "$RUNS" -eq 1 ]; then
    OUT="${EC_GPUI_PERF_OUT:-$OUT_PREFIX.json}"
    mkdir -p "$(dirname "$OUT")"
    run_gpui_once "single run" "$OUT"
    print_single_report "$OUT"
    if [ "${EC_GPUI_PERF_NO_TAURI:-0}" != "1" ] && [ -d "$TAURI_APP" ]; then
        report_tauri_baseline_single
    fi
else
    RUNS_META="$(mktemp "${TMPDIR:-/tmp}/ec-gpui-perf-runs.XXXXXX")"
    echo "==> Repeating $SCENARIO $RUNS times (fresh process and profile per run)"
    i=1
    while [ "$i" -le "$RUNS" ]; do
        OUT_I="$OUT_PREFIX-run$(printf '%02d' "$i").json"
        TAURI_MS=""
        if tauri_present; then
            if [ $((i % 2)) -eq 0 ]; then
                TAURI_MS="$(measure_tauri_window_ms || true)"
                run_gpui_once "run $i/$RUNS" "$OUT_I"
            else
                run_gpui_once "run $i/$RUNS" "$OUT_I"
                TAURI_MS="$(measure_tauri_window_ms || true)"
            fi
        else
            run_gpui_once "run $i/$RUNS" "$OUT_I"
        fi
        printf '%s\t%s\t%s\n' "$i" "$OUT_I" "$TAURI_MS" >> "$RUNS_META"
        i=$((i + 1))
    done
    RUNS_SUMMARY="$OUT_PREFIX-runs.json"
    echo
    echo "==> GPUI repeated-run summary ($RUNS_SUMMARY)"
    if command -v python3 >/dev/null 2>&1; then
        python3 - "$RUNS_META" "$RUNS_SUMMARY" "$SCENARIO" <<'PY'
import json
import sys

meta_path, summary_path, scenario = sys.argv[1:4]
runs = []
with open(meta_path, encoding="utf-8") as handle:
    for line in handle:
        line = line.rstrip("\n")
        if not line:
            continue
        parts = line.split("\t")
        index = int(parts[0])
        report_path = parts[1]
        tauri_ms = float(parts[2]) if len(parts) > 2 and parts[2] else None
        with open(report_path, encoding="utf-8") as report_handle:
            report = json.load(report_handle)
        startup = report.get("startup", {})
        runs.append({
            "run": index,
            "report": report_path,
            "first_frame_ms": startup.get("first_frame_ms"),
            "first_board_ms": startup.get("first_board_ms"),
            "tauri_window_ms": tauri_ms,
        })

def stats(values):
    values = sorted(float(value) for value in values if value is not None)
    if not values:
        return None
    def percentile(p):
        if len(values) == 1:
            return values[0]
        rank = p / 100.0 * (len(values) - 1)
        low = int(rank)
        high = min(low + 1, len(values) - 1)
        return values[low] + (values[high] - values[low]) * (rank - low)
    return {
        "count": len(values),
        "min_ms": round(values[0], 3),
        "median_ms": round(percentile(50.0), 3),
        "p95_ms": round(percentile(95.0), 3),
        "max_ms": round(values[-1], 3),
    }

summary = {
    "schema_version": 2,
    "scenario": scenario,
    "runs": runs,
    "summary": {
        "first_frame_ms": stats([run["first_frame_ms"] for run in runs]),
        "first_board_ms": stats([run["first_board_ms"] for run in runs]),
        "tauri_window_ms": stats([run["tauri_window_ms"] for run in runs]),
    },
}
with open(summary_path, "w", encoding="utf-8") as handle:
    json.dump(summary, handle, indent=2)
    handle.write("\n")

for run in runs:
    tauri = "{} ms".format(run["tauri_window_ms"]) if run["tauri_window_ms"] is not None else "n/a"
    print("run {:>2}: first_frame={} ms  first_board={} ms  tauri_window={}".format(
        run["run"], run["first_frame_ms"], run["first_board_ms"], tauri
    ))
print()
for key, label in [
    ("first_frame_ms", "first_frame"),
    ("first_board_ms", "first_board"),
    ("tauri_window_ms", "tauri_window"),
]:
    entry = summary["summary"][key]
    if not entry:
        continue
    print("{}: median={} ms  p95={} ms  min={} ms  max={} ms  (n={})".format(
        label,
        entry["median_ms"],
        entry["p95_ms"],
        entry["min_ms"],
        entry["max_ms"],
        entry["count"],
    ))
PY
    else
        echo "python3 not available; raw run reports are under $OUT_PREFIX-run*.json"
    fi
fi
