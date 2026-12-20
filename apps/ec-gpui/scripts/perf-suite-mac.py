#!/usr/bin/env python3
"""Run the full GPUI measurement protocol on a Mac, hands-off.

Usage:
  apps/ec-gpui/scripts/perf-suite-mac.py [options] [path-to-stockfish]

What it does (docs/gpui/measurement-protocol.md):
  1. Preflight: macOS, mains power, Low Power Mode, load, no stray engine or
     app processes, Accessibility permission for the Tauri window poll; writes
     an environment record (OS, machine, CPU/GPU/RAM, displays, engine identity
     and SHA-256, Tauri version, commit).
  2. Keeps the Mac awake (caffeinate), builds the release binary once.
  3. Per display mode (current mode, or each --display via displayplacer):
     one baseline-animate run (orientation-independent), one discarded warm-up
     drag, then N rounds of drag under analysis (default and flipped
     orientation), database scroll and auto-save.
  4. N rounds of large-PGN open, memory runs, warm launches alternating GPUI
     and the installed Tauri app, Tauri idle memory, and cold launches with
     `sudo purge` before each (GPUI and Tauri alternating).
  5. Every run has a watchdog and an orphan-engine check; results, logs and
     suite.json go to perf-results/suite-<date>-<commit>/ and the aggregated
     summary.md is written at the end (apps/ec-gpui/scripts/perf_report.py).

Interrupted? Rerun with --resume <suite dir>; finished runs are skipped.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import platform
import plistlib
import re
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[2]
PERF_MAC = SCRIPT_DIR / "perf-mac.sh"
REPORT = SCRIPT_DIR / "perf_report.py"
# The Tauri bundle is named after tauri.conf.json `productName` ("en-croissant");
# older or renamed installs may be "En Croissant.app". EC_GPUI_PERF_TAURI_APP overrides.
TAURI_APP_CANDIDATES = [
    Path("/Applications/en-croissant.app"),
    Path("/Applications/En Croissant.app"),
    Path.home() / "Applications" / "en-croissant.app",
    Path.home() / "Applications" / "En Croissant.app",
]


def find_tauri_app():
    override = os.environ.get("EC_GPUI_PERF_TAURI_APP", "").strip()
    if override:
        return Path(override).expanduser()
    for candidate in TAURI_APP_CANDIDATES:
        if candidate.is_dir():
            return candidate
    return TAURI_APP_CANDIDATES[0]


def tauri_process_name(app):
    """Process name System Events uses: CFBundleName, else the bundle stem."""
    try:
        with open(app / "Contents" / "Info.plist", "rb") as handle:
            name = plistlib.load(handle).get("CFBundleName")
        if isinstance(name, str) and name.strip():
            return name.strip()
    except (OSError, ValueError, plistlib.InvalidFileException):
        pass
    return app.stem


TAURI_APP = find_tauri_app()
TAURI_PROCESS = tauri_process_name(TAURI_APP)

sys.path.insert(0, str(SCRIPT_DIR))
import perf_report  # noqa: E402  (sibling module)


def log(message=""):
    print(message, flush=True)


def run(cmd, **kwargs):
    return subprocess.run(cmd, capture_output=True, text=True, **kwargs)


def out(cmd):
    try:
        result = run(cmd, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return ""
    return result.stdout.strip() if result.returncode == 0 else ""


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def processes():
    """(pid, executable, command line) for every process, via ps."""
    rows = []
    listing = out(["ps", "-axo", "pid=,command="]) or out(["ps", "-o", "pid=,args="])  # BusyBox
    for line in listing.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2 and parts[0].isdigit():
            rows.append((int(parts[0]), parts[1].split(" ", 1)[0], parts[1]))
    return rows


def pids_running(executable):
    """Processes whose executable is exactly `executable` (absolute path)."""
    return [pid for pid, exe, _ in processes() if exe == executable and pid != os.getpid()]


def app_pids():
    """Running GPUI app binaries (any build), never this script."""
    return [pid for pid, exe, _ in processes() if os.path.basename(exe) == "ec-gpui"]


def pids_in(directory):
    """Processes whose executable lives in `directory` (the Tauri bundle)."""
    prefix = directory.rstrip("/") + "/"
    return [pid for pid, _, command in processes() if command.startswith(prefix)]


# Waits for an on-screen, normal-layer window owned by one of `pids` using the
# CoreGraphics window list (no Accessibility permission needed, unlike
# System Events' `count windows`; window titles aren't read, so no Screen
# Recording permission either). Prints the epoch time in ms when the window is
# visible, or "timeout". kCGWindowListOptionOnScreenOnly (1) |
# kCGWindowListExcludeDesktopElements (16); kCGNullWindowID is 0.
WINDOW_PROBE_JXA = """
function run(argv) {
    ObjC.import("CoreGraphics");
    var pids = argv[0].split(",").map(function (v) { return parseInt(v, 10); });
    var deadline = Date.now() + parseFloat(argv[1]);
    while (true) {
        var ref = $.CGWindowListCopyWindowInfo(17, 0);
        var windows = ObjC.deepUnwrap(ObjC.castRefToObject(ref)) || [];
        for (var i = 0; i < windows.length; i++) {
            var w = windows[i];
            if (pids.indexOf(w.kCGWindowOwnerPID) >= 0 && w.kCGWindowLayer === 0) {
                return String(Date.now());
            }
        }
        if (Date.now() >= deadline) {
            return "timeout";
        }
        delay(0.01);
    }
}
"""


def window_probe(pids, timeout_ms):
    """Returns (epoch_ms or None, error or None) for the first visible window."""
    try:
        result = run(
            ["osascript", "-l", "JavaScript", "-e", WINDOW_PROBE_JXA, ",".join(str(p) for p in pids), str(int(timeout_ms))],
            timeout=timeout_ms / 1000.0 + 15,
        )
    except (OSError, subprocess.SubprocessError) as error:
        return None, str(error)
    text = result.stdout.strip()
    if result.returncode == 0 and text.isdigit():
        return int(text), None
    if result.returncode == 0 and text == "timeout":
        return None, "no visible window within {} ms".format(int(timeout_ms))
    return None, (result.stderr.strip() or text or "osascript exit {}".format(result.returncode))[:300]


# ---------------------------------------------------------------------------
# Suite state
# ---------------------------------------------------------------------------


class Suite:
    def __init__(self, directory: Path):
        self.dir = directory
        self.raw = directory / "raw"
        self.logs = directory / "logs"
        self.raw.mkdir(parents=True, exist_ok=True)
        self.logs.mkdir(parents=True, exist_ok=True)
        self.path = directory / "suite.json"
        if self.path.exists():
            self.data = json.loads(self.path.read_text(encoding="utf-8"))
        else:
            self.data = {"kind": "ec-gpui-perf-suite", "version": 1, "runs": [], "tauri": []}

    def save(self):
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.data, indent=2) + "\n", encoding="utf-8")
        tmp.replace(self.path)

    def done(self, run_id):
        return any(r["id"] == run_id and r.get("status") == "ok" for r in self.data["runs"]) or any(
            s.get("id") == run_id for s in self.data["tauri"]
        )

    def record(self, entry):
        self.data["runs"] = [r for r in self.data["runs"] if r["id"] != entry["id"]]
        self.data["runs"].append(entry)
        self.save()

    def record_tauri(self, sample):
        self.data["tauri"] = [s for s in self.data["tauri"] if s.get("id") != sample["id"]]
        self.data["tauri"].append(sample)
        self.save()


# ---------------------------------------------------------------------------
# Preflight and environment record
# ---------------------------------------------------------------------------


def engine_identity(engine):
    try:
        proc = subprocess.Popen(
            [engine], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True
        )
        stdout, _ = proc.communicate("uci\nquit\n", timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    for line in stdout.splitlines():
        if line.startswith("id name "):
            return line[len("id name ") :].strip()
    return None


def displays():
    text = out(["system_profiler", "SPDisplaysDataType", "-json"])
    gpus, screens = [], []
    try:
        for gpu in json.loads(text).get("SPDisplaysDataType", []):
            gpus.append(gpu.get("sppci_model") or gpu.get("_name"))
            for screen in gpu.get("spdisplays_ndrvs", []):
                screens.append(
                    "{} {} ({})".format(
                        screen.get("_name", "display"),
                        screen.get("_spdisplays_resolution", "?"),
                        screen.get("spdisplays_resolution", screen.get("_spdisplays_pixels", "")),
                    ).strip()
                )
    except ValueError:
        pass
    return ", ".join(g for g in gpus if g), "; ".join(screens)


def tauri_version():
    info = TAURI_APP / "Contents" / "Info.plist"
    try:
        with open(info, "rb") as handle:
            return plistlib.load(handle).get("CFBundleShortVersionString")
    except (OSError, ValueError):
        return None


def environment(args, engine, large_pgn):
    gpu, screens = displays()
    commit = out(["git", "-C", str(REPO_ROOT), "rev-parse", "HEAD"])
    dirty = bool(out(["git", "-C", str(REPO_ROOT), "status", "--porcelain", "--untracked-files=no"]))
    mem = out(["sysctl", "-n", "hw.memsize"])
    return {
        "date": dt.date.today().isoformat(),
        "commit": commit[:8] + (" (uncommitted changes)" if dirty else ""),
        "os": "macOS {} ({})".format(out(["sw_vers", "-productVersion"]), out(["sw_vers", "-buildVersion"]))
        if sys.platform == "darwin"
        else platform.platform(),
        "machine": out(["sysctl", "-n", "hw.model"]) or platform.machine(),
        "cpu": "{} ({} cores)".format(
            out(["sysctl", "-n", "machdep.cpu.brand_string"]) or platform.processor(),
            out(["sysctl", "-n", "hw.ncpu"]) or os.cpu_count(),
        ),
        "ram_gb": round(int(mem) / 2**30) if mem.isdigit() else None,
        "gpu": gpu,
        "displays": screens,
        "power": "AC" if "AC Power" in out(["pmset", "-g", "batt"]) else out(["pmset", "-g", "batt"]).split("\n")[0],
        "engine": "{} | {} | sha256 {}".format(engine_identity(engine), engine, sha256(engine)),
        "engine_options": "Threads=1, Hash=64, MultiPV=1 (seeded by perf-mac.sh)",
        "large_pgn": "{} | {} bytes | sha256 {}".format(large_pgn.name, large_pgn.stat().st_size, sha256(large_pgn)),
        "tauri": "En Croissant {} (installed, own user profile)".format(tauri_version()) if TAURI_APP.exists() else "not installed",
        "cold_cache_method": "sudo purge before each cold launch" if args.cold_launches else "not measured",
        "build": "release (cargo build --release --locked)",
    }


def preflight(args, engine):
    problems, warnings = [], []
    if sys.platform != "darwin" and not args.allow_non_mac:
        problems.append("this suite is for macOS (use --allow-non-mac only for testing the tooling)")
    if sys.platform == "darwin":
        batt = out(["pmset", "-g", "batt"])
        if "AC Power" not in batt and not args.allow_battery:
            problems.append("on battery power; connect the charger (or pass --allow-battery)")
        if re.search(r"lowpowermode\s+1", out(["pmset", "-g"])):
            problems.append("Low Power Mode is on; turn it off in System Settings → Battery")
        therm = out(["pmset", "-g", "therm"])
        limit = re.search(r"CPU_Speed_Limit\s*=\s*(\d+)", therm)
        if limit and int(limit.group(1)) < 100:
            warnings.append("CPU is thermally limited (CPU_Speed_Limit = {}); let the Mac cool down".format(limit.group(1)))
    load = os.getloadavg()[0] if hasattr(os, "getloadavg") else 0.0
    if load > args.max_load:
        warnings.append("1-minute load average is {:.1f}; close other apps and let the Mac idle".format(load))
    if pids_running(engine):
        problems.append("{} is already running; quit it so orphan checks are reliable".format(engine))
    if app_pids():
        problems.append("an ec-gpui process is already running; quit it first")
    if TAURI_APP.exists() and not args.no_tauri:
        if pids_in(str(TAURI_APP / "Contents" / "MacOS")):
            problems.append("{} (Tauri) is running; quit it first".format(TAURI_APP.name))
        _, probe_error = window_probe([os.getpid()], 0)
        if probe_error and not probe_error.startswith("no visible window"):
            problems.append(
                "the window-list probe used to time the Tauri window failed ({}); pass --no-tauri "
                "to skip the Tauri baseline".format(probe_error)
            )
    elif not TAURI_APP.exists():
        warnings.append("{} not installed: no Tauri baseline this time".format(TAURI_APP))
    if out(["git", "-C", str(REPO_ROOT), "status", "--porcelain", "--untracked-files=no"]):
        warnings.append("the working tree has uncommitted changes; results are labelled accordingly")
    if args.display and not shutil.which("displayplacer"):
        problems.append("--display needs displayplacer: brew install jakehilborn/jakehilborn/displayplacer")
    return problems, warnings


# ---------------------------------------------------------------------------
# Running scenarios
# ---------------------------------------------------------------------------


class Runner:
    def __init__(self, args, suite, engine, binary):
        self.args = args
        self.suite = suite
        self.engine = engine
        self.binary = binary
        self.count = 0

    def gpui(self, run_id, scenario, *, flip=False, cache="warm", display=None, warmup=False, seconds=None):
        if self.suite.done(run_id):
            log("    skip {} (already recorded)".format(run_id))
            return
        report = self.suite.raw / "{}.json".format(run_id)
        report.unlink(missing_ok=True)
        env = dict(os.environ)
        env.update(
            {
                "EC_GPUI_PERF_BIN": str(self.binary),
                "EC_GPUI_PERF_OUT": str(report),
                "EC_GPUI_PERF_NO_TAURI": "1",
                "EC_GPUI_PERF_FLIP": "1" if flip else "0",
            }
        )
        env.pop("EC_GPUI_PERF_AUTODRAG", None)
        if scenario == "drag-analysis":
            env["EC_GPUI_PERF_AUTODRAG"] = "1"
        if seconds:
            env["EC_GPUI_PERF_SECONDS"] = str(seconds)
        cmd = [
            "bash",
            str(PERF_MAC),
            "--scenario",
            scenario,
            "--results-dir",
            str(self.suite.dir),
            self.engine,
        ]
        self.count += 1
        log("==> [{}] {} ({}{}{})".format(
            self.count, run_id, scenario, ", flipped" if flip else "", ", cold cache" if cache == "cold" else ""
        ))
        started = time.monotonic()
        status = "ok"
        with open(self.suite.logs / "{}.log".format(run_id), "w", encoding="utf-8") as handle:
            proc = subprocess.Popen(
                cmd, env=env, stdout=handle, stderr=subprocess.STDOUT, start_new_session=True, cwd=REPO_ROOT
            )
            try:
                code = proc.wait(timeout=self.args.timeout)
                if code != 0:
                    status = "exit {}".format(code)
            except subprocess.TimeoutExpired:
                status = "timeout after {} s".format(self.args.timeout)
                os.killpg(proc.pid, signal.SIGTERM)
                time.sleep(3)
                if proc.poll() is None:
                    os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
        time.sleep(1)
        orphans = pids_running(self.engine)
        for pid in orphans:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
        for pid in app_pids():
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
            status = status if status != "ok" else "app still running after the run"
        if status == "ok" and not report.exists():
            status = "no report written"
        if orphans and status == "ok":
            status = "orphan engine"
        entry = {
            "id": run_id,
            "scenario": scenario,
            "flipped": flip,
            "cache": cache,
            "display": display,
            "warmup": warmup,
            "status": status,
            "orphans": orphans,
            "seconds": round(time.monotonic() - started, 1),
            "report": str(report) if report.exists() else None,
            "log": str(self.suite.logs / "{}.log".format(run_id)),
        }
        self.suite.record(entry)
        log("    {} in {} s{}".format(status, entry["seconds"], self.short(report, scenario)))
        time.sleep(self.args.cooldown)

    @staticmethod
    def short(report, scenario):
        try:
            data = json.loads(report.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return ""
        if scenario == "drag-analysis":
            cat = data["summary"]["dragging_and_analysing"]
            verdict, _ = perf_report.drag_gate(cat)
            return " | drag p95 {} ms, paced {}, missed {}, n={} → {}".format(
                cat.get("p95_ms"), cat.get("p95_paced_ms"), cat.get("missed_frames"), cat.get("count"), verdict
            )
        if scenario == "baseline-animate":
            summary = (data.get("scenario_summary") or {}).get("baseline_animate") or {}
            cat = summary.get("frames") or data["summary"].get("all", {})
            return " | baseline p95 {} ms, paced {}, missed {}, n={}".format(
                cat.get("p95_ms"), cat.get("p95_paced_ms"), cat.get("missed_frames"), cat.get("count")
            )
        if scenario == "launch":
            return " | first board {} ms".format(data["startup"].get("first_board_ms"))
        return ""

    # -- Tauri baseline ------------------------------------------------------

    def tauri(self, run_id, kind, cache="warm"):
        if self.args.no_tauri or not TAURI_APP.exists() or self.suite.done(run_id):
            return
        self.count += 1
        log("==> [{}] {} (Tauri {}{})".format(self.count, run_id, kind, ", cold cache" if cache == "cold" else ""))
        macos_dir = str(TAURI_APP / "Contents" / "MacOS")
        start = time.monotonic()
        start_wall = time.time()
        subprocess.run(["open", "-a", str(TAURI_APP)], check=False)
        window_ms = None
        probe_error = None
        deadline = start + 30
        pids = []
        while time.monotonic() < deadline and not pids:
            pids = pids_in(macos_dir)
            if not pids:
                time.sleep(0.01)
        if not pids:
            probe_error = "Tauri process did not start within 30 s"
        else:
            # The Tauri window is created hidden and shown once the web UI has
            # loaded, so "visible on screen" is the user-facing first window.
            remaining_ms = max(0.0, (deadline - time.monotonic()) * 1000.0)
            visible_epoch_ms, probe_error = window_probe(pids, remaining_ms)
            if visible_epoch_ms is not None:
                window_ms = round(visible_epoch_ms - start_wall * 1000.0, 1)
        sample = {"id": run_id, "kind": kind, "cache": cache, "window_ms": window_ms, "app_version": tauri_version()}
        if probe_error:
            sample["window_probe_error"] = probe_error
            log("    window not timed: {}".format(probe_error))
        if kind == "memory":
            time.sleep(10)
            sample.update(self.tauri_rss(macos_dir, start_wall))
        self.quit_tauri(macos_dir)
        self.suite.record_tauri(sample)
        log("    window {} ms{}".format(window_ms, ", RSS {} MB".format(sample.get("total_rss_mb")) if kind == "memory" else ""))
        time.sleep(self.args.cooldown)

    @staticmethod
    def tauri_rss(macos_dir, start_wall):
        """App process plus the WebKit processes started with it (approximate)."""
        app_kb = webkit_kb = 0
        listing = out(["ps", "-axo", "pid=,rss=,etime=,command="])
        age_limit = time.time() - start_wall + 2
        for line in listing.splitlines():
            parts = line.split(None, 3)
            if len(parts) < 4:
                continue
            _, rss, etime, command = parts
            if macos_dir in command:
                app_kb += int(rss)
            elif "com.apple.WebKit" in command and elapsed_seconds(etime) <= age_limit:
                webkit_kb += int(rss)
        return {
            "app_rss_mb": round(app_kb / 1024, 1),
            "webkit_rss_mb": round(webkit_kb / 1024, 1),
            "total_rss_mb": round((app_kb + webkit_kb) / 1024, 1),
        }

    @staticmethod
    def quit_tauri(macos_dir):
        run(["osascript", "-e", 'tell application "{}" to quit'.format(TAURI_PROCESS)], timeout=30)
        for _ in range(200):
            if not pids_in(macos_dir):
                return
            time.sleep(0.05)
        for pid in pids_in(macos_dir):
            os.kill(pid, signal.SIGKILL)

    # -- cold cache ----------------------------------------------------------

    def purge(self):
        result = run(["sudo", "-n", "purge"], timeout=120)
        if result.returncode != 0:
            raise SystemExit("`sudo purge` failed; rerun and enter your password when asked, or pass --cold-launches 0")
        time.sleep(5)


def elapsed_seconds(etime):
    """Parse ps etime ([[dd-]hh:]mm:ss) to seconds."""
    days = 0
    if "-" in etime:
        d, etime = etime.split("-", 1)
        days = int(d)
    parts = [int(p) for p in etime.split(":")]
    while len(parts) < 3:
        parts.insert(0, 0)
    h, m, s = parts
    return days * 86400 + h * 3600 + m * 60 + s


# ---------------------------------------------------------------------------
# Displays
# ---------------------------------------------------------------------------


def current_display_command():
    lines = [l for l in out(["displayplacer", "list"]).splitlines() if l.startswith('displayplacer "')]
    return lines[-1] if lines else None


def set_display(args_string):
    cmd = ["displayplacer"] + shlex.split(args_string)
    log("==> Display: displayplacer {}".format(args_string))
    subprocess.run(cmd, check=False)
    time.sleep(5)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def build_release():
    target = Path(os.environ.get("CARGO_TARGET_DIR") or (REPO_ROOT / "apps/ec-gpui/target"))
    if not target.is_absolute():
        target = REPO_ROOT / target
    env = dict(os.environ)
    commit = out(["git", "-C", str(REPO_ROOT), "rev-parse", "HEAD"])
    if commit:
        env["EC_GPUI_GIT_COMMIT"] = commit
    log("==> Building release binary (cargo build --release --locked)")
    subprocess.run(
        ["cargo", "build", "--release", "--locked", "--manifest-path", str(REPO_ROOT / "apps/ec-gpui/Cargo.toml")],
        check=True,
        env=env,
        cwd=REPO_ROOT,
    )
    return target / "release" / "ec-gpui"


def keep_sudo_alive(stop):
    while not stop.wait(60):
        subprocess.run(["sudo", "-n", "-v"], check=False, capture_output=True)


def plan(args):
    """Estimated minutes, printed before starting."""
    per_round = 2 * (args.drag_seconds + 25) + 60 + 45  # drag ×2, db-scroll, autosave
    minutes = len(args.display or [None]) * (args.runs * per_round + 2 * args.drag_seconds + 50) / 60
    minutes += args.runs * 20 / 60 + args.memory_runs * 75 / 60
    minutes += (args.warm_launches + args.cold_launches) * 2 * 12 / 60 + 3 * 25 / 60
    return round(minutes)


def main():
    parser = argparse.ArgumentParser(
        description=__doc__.split("\n\n")[0], formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__
    )
    parser.add_argument("engine", nargs="?", help="UCI engine (default: stockfish on PATH or $EC_UCI_ENGINE)")
    parser.add_argument("--quick", action="store_true", help="1 round, 2 warm launches, no cold launches: checks the setup in ~10 min")
    parser.add_argument("--runs", type=int, default=10, help="rounds for drag/db-scroll/autosave/large-pgn (default 10)")
    parser.add_argument("--memory-runs", type=int, default=3)
    parser.add_argument("--warm-launches", type=int, default=20)
    parser.add_argument("--cold-launches", type=int, default=10, help="needs sudo for `purge`; 0 skips")
    parser.add_argument("--drag-seconds", type=int, default=30, help="seconds of drag under analysis per run")
    parser.add_argument(
        "--display",
        action="append",
        metavar="ARGS",
        help='displayplacer arguments for one display mode, e.g. \'"id:<id> res:1512x982 hz:60 scaling:on"\'; '
        "repeat for several modes (scale 2.0 and 1.0, 60 Hz). Without it the current mode is measured.",
    )
    parser.add_argument("--only", help="comma list of: baseline,drag,db-scroll,autosave,large-pgn,memory,launch,tauri")
    parser.add_argument("--cooldown", type=float, default=5.0, help="seconds between runs")
    parser.add_argument("--timeout", type=int, default=600, help="watchdog per run (s)")
    parser.add_argument("--max-load", type=float, default=3.0)
    parser.add_argument("--no-tauri", action="store_true", help="skip the installed Tauri baseline")
    parser.add_argument("--allow-battery", action="store_true")
    parser.add_argument("--allow-non-mac", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--yes", action="store_true", help="don't ask before starting")
    parser.add_argument("--resume", metavar="DIR", help="continue an interrupted suite")
    parser.add_argument("--out", metavar="DIR", help="suite folder (default perf-results/suite-<date>-<commit>)")
    args = parser.parse_args()

    if args.quick:
        args.runs, args.memory_runs, args.warm_launches, args.cold_launches = 1, 1, 2, 0
    only = set((args.only or "baseline,drag,db-scroll,autosave,large-pgn,memory,launch,tauri").split(","))
    if "tauri" not in only:
        args.no_tauri = True

    engine = args.engine or os.environ.get("EC_UCI_ENGINE") or shutil.which("stockfish")
    if not engine or not os.access(engine, os.X_OK):
        raise SystemExit("Stockfish not found: brew install stockfish, or pass its path")
    engine = str(Path(engine).resolve())

    problems, warnings = preflight(args, engine)
    for warning in warnings:
        log("warning: " + warning)
    if problems:
        for problem in problems:
            log("error: " + problem)
        raise SystemExit(1)

    commit = out(["git", "-C", str(REPO_ROOT), "rev-parse", "--short=8", "HEAD"]) or "nocommit"
    if args.resume:
        directory = Path(args.resume).resolve()
    elif args.out:
        directory = Path(args.out).resolve()
    else:
        directory = REPO_ROOT / "perf-results" / "suite-{}-{}".format(dt.datetime.now().strftime("%Y%m%d-%H%M"), commit)
    log("Suite folder: {}".format(directory))
    log("Engine:       {}".format(engine))
    log("Displays:     {}".format(", ".join(args.display) if args.display else "current mode"))
    log("Estimated:    ~{} minutes. Don't use the Mac meanwhile; it stays awake.".format(plan(args)))
    if args.cold_launches:
        log("Cold launches run `sudo purge` before each launch; you'll be asked for your password once.")
    if not args.yes:
        try:
            input("Press Enter to start (Ctrl+C to cancel) ")
        except (EOFError, KeyboardInterrupt):
            raise SystemExit(1)

    stop = threading.Event()
    if args.cold_launches and "launch" in only:
        if subprocess.run(["sudo", "-v"]).returncode != 0:
            raise SystemExit("sudo is needed for cold launches (or pass --cold-launches 0)")
        threading.Thread(target=keep_sudo_alive, args=(stop,), daemon=True).start()
    if shutil.which("caffeinate"):
        subprocess.Popen(["caffeinate", "-dimsu", "-w", str(os.getpid())])

    binary = Path(os.environ["EC_GPUI_PERF_BIN"]) if os.environ.get("EC_GPUI_PERF_BIN") else build_release()
    if not os.access(binary, os.X_OK):
        raise SystemExit("binary not found: {}".format(binary))

    # Created only once the run really starts, so a cancelled prompt, a failed
    # sudo or a failed build leaves no empty suite folder behind.
    suite = Suite(directory)
    large_pgn = directory / "large-pgn-10000.pgn"
    if not large_pgn.exists():
        subprocess.run([sys.executable, str(SCRIPT_DIR / "gen-large-pgn.py"), "--output", str(large_pgn)], check=True)
    if "environment" not in suite.data:
        suite.data["environment"] = environment(args, engine, large_pgn)
        suite.save()

    runner = Runner(args, suite, engine, binary)
    original_display = current_display_command() if args.display else None
    try:
        modes = args.display or [None]
        for index, mode in enumerate(modes):
            if mode:
                set_display(mode)
            tag = "d{}".format(index)
            if "baseline" in only:
                runner.gpui(
                    "{}-baseline-animate".format(tag),
                    "baseline-animate",
                    display=mode,
                    seconds=args.drag_seconds,
                )
            if "drag" in only:
                runner.gpui("{}-warmup-drag".format(tag), "drag-analysis", display=mode, warmup=True, seconds=10)
            for r in range(1, args.runs + 1):
                if "drag" in only:
                    runner.gpui("{}-r{:02d}-drag".format(tag, r), "drag-analysis", display=mode, seconds=args.drag_seconds)
                    runner.gpui("{}-r{:02d}-drag-flipped".format(tag, r), "drag-analysis", flip=True, display=mode, seconds=args.drag_seconds)
                if "db-scroll" in only:
                    runner.gpui("{}-r{:02d}-db-scroll".format(tag, r), "db-scroll", display=mode)
                if "autosave" in only:
                    runner.gpui("{}-r{:02d}-autosave".format(tag, r), "autosave", display=mode)
        if original_display:
            set_display(original_display[len("displayplacer ") :])
            original_display = None

        for r in range(1, args.runs + 1):
            if "large-pgn" in only:
                runner.gpui("r{:02d}-large-pgn".format(r), "large-pgn")
            if "memory" in only and r <= args.memory_runs:
                runner.gpui("r{:02d}-memory".format(r), "memory")
                runner.tauri("r{:02d}-tauri-memory".format(r), "memory")
        if "launch" in only:
            for r in range(1, args.warm_launches + 1):
                pair = [
                    lambda r=r: runner.gpui("w{:02d}-launch".format(r), "launch"),
                    lambda r=r: runner.tauri("w{:02d}-tauri-launch".format(r), "launch"),
                ]
                for step in pair if r % 2 else reversed(pair):
                    step()
            for r in range(1, args.cold_launches + 1):
                runner.purge()
                runner.gpui("c{:02d}-launch".format(r), "launch", cache="cold")
                if not args.no_tauri and TAURI_APP.exists():
                    runner.purge()
                    runner.tauri("c{:02d}-tauri-launch".format(r), "launch", cache="cold")
    except KeyboardInterrupt:
        log("\nInterrupted. Continue later with:\n  {} --resume {}".format(Path(sys.argv[0]), directory))
        raise SystemExit(130)
    finally:
        stop.set()
        if original_display:
            set_display(original_display[len("displayplacer ") :])

    summary = directory / "summary.md"
    perf_report.main([str(directory), "--out", str(summary), "--json", str(directory / "summary.json"), "--rows"])
    failed = [r for r in suite.data["runs"] if r.get("status") != "ok"]
    log("")
    log("Done. Summary: {}".format(summary))
    if failed:
        log("{} run(s) need attention (see summary.md → Invalid runs; logs in {}).".format(len(failed), suite.logs))
    log("Share summary.md and suite.json (raw reports stay in {}).".format(suite.raw))


if __name__ == "__main__":
    main()
