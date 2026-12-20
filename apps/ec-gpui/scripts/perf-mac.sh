#!/bin/bash
# Measure En Croissant GPUI (release build) frame times on macOS.
#
# Usage:
#   apps/ec-gpui/scripts/perf-mac.sh [path-to-stockfish]
#
# The script builds the release binary, creates an isolated profile seeded
# with Stockfish and a bundled annotated sample PGN, runs the app with
# EC_GPUI_PERF=<repo>/perf-results/gpui-<date>-<host-hash>.json, and prints
# step-by-step instructions plus the resulting summary. Set
# EC_GPUI_PERF_AUTODRAG=1 for a hands-off run: the app enables the Stockfish
# card itself, drags only while analysis is streaming and quits after
# EC_GPUI_PERF_SECONDS (default 30) seconds of drag-under-analysis.
#
# Optional, best-effort: if /Applications/En Croissant.app exists (and is not
# already running) the installed Tauri app's cold start and sampled RSS are
# measured after the GPUI run and clearly labelled as informational only.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"
MANIFEST="$REPO_ROOT/apps/ec-gpui/Cargo.toml"
SAMPLE_PGN="$SCRIPT_DIR/perf-sample.pgn"
RESULTS_DIR="$REPO_ROOT/perf-results"

usage() {
    cat <<EOF
Usage: $(basename "$0") [path-to-stockfish]

  path-to-stockfish   UCI engine used for analysis (default: \`which stockfish\`
                      or \$EC_UCI_ENGINE).

Environment:
  EC_GPUI_PERF_AUTODRAG=1   hands-off run: auto-start engine, synthetic drag, auto-quit
  EC_GPUI_PERF_SECONDS=<n>  drag-under-analysis seconds before auto-quit (default 30)
  EC_GPUI_PERF_KEEP_PROFILE=1  keep the temporary isolated profile
  EC_GPUI_PERF_GPU=<name>   override the recorded GPU name
  CARGO_TARGET_DIR=<dir>    cargo target directory
EOF
}

if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
    usage
    exit 0
fi

if [ ! -f "$SAMPLE_PGN" ]; then
    echo "error: bundled sample PGN not found: $SAMPLE_PGN" >&2
    exit 1
fi
if [ ! -f "$MANIFEST" ]; then
    echo "error: manifest not found: $MANIFEST" >&2
    exit 1
fi

ENGINE="${1:-${EC_UCI_ENGINE:-}}"
if [ -z "$ENGINE" ]; then
    ENGINE="$(command -v stockfish || true)"
fi
if [ -z "$ENGINE" ] || [ ! -x "$ENGINE" ]; then
    echo "error: Stockfish not found. Install it with 'brew install stockfish'" >&2
    echo "       or pass its path: $0 /opt/homebrew/bin/stockfish" >&2
    exit 1
fi
ENGINE="$(cd "$(dirname "$ENGINE")" && pwd)/$(basename "$ENGINE")"

json_escape() {
    printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'
}
ENGINE_JSON="$(json_escape "$ENGINE")"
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
if [ ! -x "$BIN" ]; then
    echo "error: release binary not found: $BIN" >&2
    exit 1
fi

mkdir -p "$RESULTS_DIR"
DATE_STAMP="$(date +%Y%m%d-%H%M%S)"
HOST_HASH="$(hostname | shasum -a 256 | cut -c1-8)"
OUT="$RESULTS_DIR/gpui-$DATE_STAMP-$HOST_HASH.json"

PROFILE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/ec-gpui-perf.XXXXXX")"
cleanup() {
    if [ "${EC_GPUI_PERF_KEEP_PROFILE:-0}" = "1" ]; then
        echo "Profile kept at: $PROFILE_DIR"
    else
        rm -rf "$PROFILE_DIR"
    fi
}
trap cleanup EXIT

# Seed an isolated profile: Stockfish saved/loaded, sample PGN recent, fixed
# window size for reproducible layout and synthetic-drag coordinates.
cat > "$PROFILE_DIR/preferences.json" <<EOF
{
  "version": 1,
  "engines": ["$ENGINE_JSON"],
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
  "network_enabled": false
}
EOF

cat > "$PROFILE_DIR/engines.json" <<EOF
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

cat > "$PROFILE_DIR/window.json" <<EOF
{"version": 1, "x": 0, "y": 0, "width": 1200, "height": 800, "maximized": false}
EOF

export EC_GPUI_PROFILE="$PROFILE_DIR"
export EC_GPUI_PERF="$OUT"
if [ "${EC_GPUI_PERF_AUTODRAG:-}" = "1" ]; then
    export EC_GPUI_PERF_AUTODRAG=1
fi

echo
echo "==> Starting En Croissant GPUI (release)"
echo "    Engine:  $ENGINE (Threads=1, Hash=64, MultiPV=1)"
echo "    Sample:  $SAMPLE_PGN"
echo "    Report:  $OUT"
echo
echo "Steps:"
if [ "${EC_GPUI_PERF_AUTODRAG:-}" = "1" ]; then
    echo "  Hands-off run (EC_GPUI_PERF_AUTODRAG=1): the app starts the Stockfish (perf)"
    echo "  engine itself, drags a piece back and forth only while analysis is streaming"
    echo "  (released off the board, so the position does not change) and quits after"
    echo "  ${EC_GPUI_PERF_SECONDS:-30} s of dragging under analysis. Don't touch the mouse"
    echo "  over the window meanwhile."
else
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
echo
echo "Running: $BIN \"$SAMPLE_PGN\""
echo

set +e
"$BIN" "$SAMPLE_PGN"
APP_STATUS=$?
set -e
if [ "$APP_STATUS" -ne 0 ]; then
    echo "warning: app exited with status $APP_STATUS" >&2
fi

if [ ! -f "$OUT" ]; then
    echo "error: no perf report was written at $OUT" >&2
    echo "       (quit the app with Cmd+Q / close the window so on_app_quit runs)" >&2
    exit 1
fi

echo
echo "==> GPUI perf summary ($OUT)"
if command -v python3 >/dev/null 2>&1; then
    python3 - "$OUT" <<'PY'
import json
import sys

path = sys.argv[1]
with open(path, encoding="utf-8") as handle:
    report = json.load(handle)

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
    "startup: first_frame={} ms  first_board={} ms (frame {})  peak_rss={} MB".format(
        startup.get("first_frame_ms"),
        startup.get("first_board_ms"),
        startup.get("first_board_frame"),
        (
            "{:.1f}".format(memory["peak_rss_mb"])
            if memory.get("peak_rss_mb") is not None
            else "unknown"
        ),
    )
)
print("synthetic_autodrag={}  frames={}  duration={:.1f} s".format(
    report.get("synthetic_autodrag"), len(report.get("frames", [])), report.get("duration_ms", 0) / 1000.0
))
print()
print("{:<24} {:>7} {:>8} {:>8} {:>8} {:>8} {:>8} {:>9} {:>9}".format(
    "category", "frames", "mean ms", "p50 ms", "p95 ms", "p99 ms", "max ms", ">16.7 ms", "cpu p95"
))
for key, label in [
    ("dragging_and_analysing", "dragging + analysing"),
    ("dragging", "dragging (no analysis)"),
    ("analysing", "analysing (no drag)"),
    ("idle", "idle"),
    ("all", "all frames"),
]:
    stats = report["summary"][key]
    print("{:<24} {:>7d} {:>8.2f} {:>8.2f} {:>8.2f} {:>8.2f} {:>8.2f} {:>8.1f}% {:>8.2f}".format(
        label,
        stats["count"],
        stats["mean_ms"],
        stats["p50_ms"],
        stats["p95_ms"],
        stats["p99_ms"],
        stats["max_ms"],
        stats["pct_over_16_7"],
        stats["cpu_p95_ms"],
    ))
gate = report["summary"]["dragging_and_analysing"]
print()
if gate["count"] == 0:
    print("Release gate (dragging + analysing p95 <= 16.7 ms): NO SAMPLES")
else:
    verdict = "PASS" if gate["p95_ms"] <= 16.7 else "FAIL"
    print("Release gate (dragging + analysing p95 <= 16.7 ms): {} (p95={:.2} ms, n={})".format(
        verdict, gate["p95_ms"], gate["count"]
    ))
PY
else
    echo "python3 not available; raw report is at $OUT"
fi

# ---------------------------------------------------------------------------
# Optional best-effort Tauri baseline (informational only)
# ---------------------------------------------------------------------------
TAURI_APP="/Applications/En Croissant.app"
if [ -d "$TAURI_APP" ]; then
    echo
    echo "==> Tauri baseline (best effort, informational only)"
    if pgrep -f "$TAURI_APP/Contents/MacOS/" >/dev/null 2>&1; then
        echo "    En Croissant.app is already running; skipping cold-start baseline."
    else
        now_ms() {
            if command -v python3 >/dev/null 2>&1; then
                python3 -c 'import time; print(int(time.time() * 1000))'
            else
                perl -MTime::HiRes=time -e 'printf "%.0f\n", time * 1000' 2>/dev/null \
                    || echo $(( $(date +%s) * 1000 ))
            fi
        }
        START_MS="$(now_ms)"
        set +e
        open -a "$TAURI_APP"
        WINDOW_MS=""
        PID=""
        i=0
        while [ "$i" -lt 400 ]; do
            if [ -z "$PID" ]; then
                PID="$(pgrep -f "$TAURI_APP/Contents/MacOS/" | head -1 || true)"
            fi
            COUNT="$(osascript -e 'tell application "System Events" to tell process "En Croissant" to count windows' 2>/dev/null | tr -d '[:space:]' || true)"
            if [ -n "$COUNT" ] && [ "$COUNT" -gt 0 ] 2>/dev/null; then
                WINDOW_MS="$(( $(now_ms) - START_MS ))"
                break
            fi
            sleep 0.05
            i=$((i + 1))
        done
        if [ -n "$WINDOW_MS" ]; then
            echo "    cold start to window: ${WINDOW_MS} ms (open -a + AppleScript window poll)"
        elif [ -n "$PID" ]; then
            echo "    window poll unavailable (System Events permission?); process started, PID $PID"
        else
            echo "    could not detect En Croissant.app startup"
        fi
        if [ -n "$PID" ]; then
            PEAK_KB=0
            j=0
            while [ "$j" -lt 60 ]; do
                RSS="$(ps -o rss= -p "$PID" 2>/dev/null | tr -d '[:space:]' || true)"
                if [ -n "$RSS" ] && [ "$RSS" -gt "$PEAK_KB" ] 2>/dev/null; then
                    PEAK_KB="$RSS"
                fi
                if ! kill -0 "$PID" 2>/dev/null; then
                    break
                fi
                sleep 0.1
                j=$((j + 1))
            done
            if [ "$PEAK_KB" -gt 0 ]; then
                echo "    sampled peak RSS over ~6 s: $(( PEAK_KB / 1024 )) MB (ps -o rss, 100 ms polling)"
            fi
        fi
        osascript -e 'tell application "En Croissant" to quit' >/dev/null 2>&1 || true
        set -e
    fi
    echo "    (Tauri numbers are best-effort: cold start poll depends on Accessibility"
    echo "     permission and RSS is sampled, not getrusage.)"
fi
