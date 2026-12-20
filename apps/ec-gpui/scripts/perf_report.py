#!/usr/bin/env python3
"""Aggregate GPUI perf reports into the measurement-protocol tables.

Usage:
  perf_report.py [--out summary.md] [--json summary.json] [--rows] DIR_OR_FILE...

Reads every schema-v2 report (``perf-mac.sh`` / ``EC_GPUI_PERF`` output) under
the given folders, plus ``suite.json`` files written by ``perf-suite-mac.py``
(environment record, run log, Tauri baseline samples). Prints a Markdown
summary that follows docs/gpui/measurement-protocol.md: environment block,
release gate per display configuration and orientation, summary block (GPUI vs
Tauri), invalid runs and what is still missing for the full protocol.
``--rows`` additionally prints rows for the "Recorded runs" table.

Only the Python standard library is used.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path

GATE_MS = 16.7
# Protocol: run the drag gate at 60 Hz, at scale 1.00 and 2.00 (macOS has no
# fractional scale), in default and flipped orientation, 10 runs each.
REQUIRED_DRAG_RUNS = 10
REQUIRED_SCALES = (1.0, 2.0)
REQUIRED_COLD_LAUNCHES = 10
REQUIRED_WARM_LAUNCHES = 20


# ---------------------------------------------------------------------------
# Statistics
# ---------------------------------------------------------------------------


def percentile(values, p):
    values = sorted(values)
    if not values:
        return None
    if len(values) == 1:
        return values[0]
    rank = p / 100.0 * (len(values) - 1)
    low = int(rank)
    high = min(low + 1, len(values) - 1)
    return values[low] + (values[high] - values[low]) * (rank - low)


def stats(values):
    values = [float(v) for v in values if v is not None]
    if not values:
        return None
    return {
        "n": len(values),
        "median": round(percentile(values, 50), 2),
        "p95": round(percentile(values, 95), 2),
        "min": round(min(values), 2),
        "max": round(max(values), 2),
    }


def fmt(entry, key="median"):
    if not entry:
        return "TBD"
    return "{:g}".format(entry[key])


def fmt_mp(entry):
    """`median / p95` for a stats entry."""
    if not entry:
        return "TBD"
    return "{:g} / {:g} (n={})".format(entry["median"], entry["p95"], entry["n"])


# ---------------------------------------------------------------------------
# Gate (identical to perf-mac.sh)
# ---------------------------------------------------------------------------


def drag_gate(category):
    """Return (verdict, criterion) for a dragging_and_analysing category."""
    if not category or not category.get("count"):
        return "INVALID", "no dragging+analysing samples (engine not streaming?)"
    if category["p95_ms"] <= GATE_MS:
        return "PASS", "raw p95 <= 16.7 ms"
    missed = category.get("missed_frames")
    paced = category.get("p95_paced_ms")
    refresh = category.get("refresh_interval_ms")
    if missed == 0 and paced is not None and refresh is not None and paced <= refresh + 0.5:
        return "PASS", "0 missed frames and p95_paced <= refresh + 0.5 ms"
    return "FAIL", "raw p95 > 16.7 ms and jitter criterion failed"


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------


def iter_json(paths):
    for raw in paths:
        path = Path(raw)
        if path.is_file():
            yield path
        elif path.is_dir():
            yield from sorted(path.rglob("*.json"))


def load(paths):
    reports, suites = [], []
    for path in iter_json(paths):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(data, dict):
            continue
        if data.get("kind") == "ec-gpui-perf-suite":
            data["_path"] = str(path)
            suites.append(data)
        elif "frames" in data and "summary" in data and "scenario" in data:
            data["_path"] = str(path)
            reports.append(data)
    return reports, suites


def display_refresh_ms(report):
    display = report.get("display") or {}
    interval = display.get("refresh_interval_ms")
    if interval is not None:
        try:
            value = float(interval)
        except (TypeError, ValueError):
            value = 0.0
        if value > 0:
            return value
    hz = display.get("refresh_hz")
    if hz is not None:
        try:
            value = float(hz)
        except (TypeError, ValueError):
            value = 0.0
        if value > 0:
            return 1000.0 / value
    return None


def missed_frame_details(report):
    """Frames whose interval is at least 2 refresh periods minus the pacing
    tolerance (genuine multi-refresh drops).

    Sub-frame phase jitter (for example 20 + 12 ms or 26.7 + 6.7 ms at 60 Hz)
    is merged by the paced rule and stays out of the missed-frame attribution;
    2R/3R gaps are caught. Missing diagnostic fields in older reports default
    to zero.
    """
    refresh = display_refresh_ms(report)
    if not refresh:
        return []
    threshold = refresh * 2.0 - 1.5
    details = []
    for index, frame in enumerate(report.get("frames") or []):
        interval = frame.get("interval_ms")
        if interval is None or float(interval) < threshold:
            continue
        details.append(
            {
                "index": index,
                "t_ms": frame.get("t_ms"),
                "interval_ms": frame.get("interval_ms"),
                "cpu_ms": frame.get("cpu_ms"),
                "dragging": bool(frame.get("dragging")),
                "analysing": bool(frame.get("analysing")),
                "engine_updates": int(frame.get("engine_updates") or 0),
                "engine_update_ms": float(frame.get("engine_update_ms") or 0.0),
                "session_writes": int(frame.get("session_writes") or 0),
                "session_write_ms": float(frame.get("session_write_ms") or 0.0),
                "autosave_events": int(frame.get("autosave_events") or 0),
                "autosave_ms": float(frame.get("autosave_ms") or 0.0),
                "notifies": int(frame.get("notifies") or 0),
                "main_work_ms": float(frame.get("main_work_ms") or 0.0),
            }
        )
    return details


def missed_diagnostics_summary(details):
    if not details:
        return None
    work = [frame["main_work_ms"] for frame in details]
    return {
        "count": len(details),
        "with_engine_updates": sum(1 for f in details if f["engine_updates"] > 0),
        "with_session_writes": sum(1 for f in details if f["session_writes"] > 0),
        "with_autosave_events": sum(1 for f in details if f["autosave_events"] > 0),
        "with_notifies": sum(1 for f in details if f["notifies"] > 0),
        "main_work_median_ms": round(percentile(work, 50), 3),
        "main_work_max_ms": round(max(work), 3),
        "engine_updates": sum(f["engine_updates"] for f in details),
        "engine_update_ms": round(sum(f["engine_update_ms"] for f in details), 3),
        "session_writes": sum(f["session_writes"] for f in details),
        "session_write_ms": round(sum(f["session_write_ms"] for f in details), 3),
        "autosave_events": sum(f["autosave_events"] for f in details),
        "autosave_ms": round(sum(f["autosave_ms"] for f in details), 3),
        "notifies": sum(f["notifies"] for f in details),
    }


def display_key(report):
    display = report.get("display") or {}
    hz = display.get("refresh_hz")
    scale = display.get("scale_factor")
    return (
        None if hz is None else int(round(hz)),
        None if scale is None else round(float(scale), 2),
    )


def display_label(key):
    hz, scale = key
    return "{} Hz, scale {}".format(
        "?" if hz is None else hz, "?" if scale is None else "{:.2f}".format(scale)
    )


def run_log_index(suites):
    """Map report path -> suite run-log entry (status, orphan, timeout...)."""
    index = {}
    for suite in suites:
        for entry in suite.get("runs", []):
            if entry.get("report"):
                index[str(Path(entry["report"]).resolve())] = entry
    return index


# ---------------------------------------------------------------------------
# Aggregation
# ---------------------------------------------------------------------------


def aggregate(reports, suites):
    log = run_log_index(suites)
    problems = []
    by_scenario = defaultdict(list)
    for report in reports:
        entry = log.get(str(Path(report["_path"]).resolve()), {})
        if entry.get("warmup"):
            continue
        issues = []
        if entry.get("status") not in (None, "ok"):
            issues.append("suite status {}".format(entry.get("status")))
        if entry.get("orphans"):
            issues.append("orphan engine process(es) {}".format(entry["orphans"]))
        summary = report.get("scenario_summary") or {}
        for value in summary.values():
            if isinstance(value, dict) and value.get("error"):
                issues.append("scenario error: {}".format(value["error"]))
        if report["scenario"] == "drag-analysis":
            verdict, _ = drag_gate(report["summary"].get("dragging_and_analysing"))
            if verdict == "INVALID":
                issues.append("no drag samples under analysis")
        if issues:
            problems.append((report["_path"], issues))
            continue
        by_scenario[report["scenario"]].append(report)

    result = {"problems": problems, "commits": sorted({r.get("git_commit", "")[:8] for r in reports})}

    # Drag gate per display configuration and orientation.
    drag = defaultdict(list)
    for report in by_scenario["drag-analysis"]:
        orientation = "flipped" if report.get("board_flipped") else "default"
        drag[(display_key(report), orientation)].append(report)
    gates = []
    for (key, orientation), runs in sorted(drag.items(), key=lambda item: str(item[0])):
        verdicts = [drag_gate(r["summary"]["dragging_and_analysing"]) for r in runs]
        cats = [r["summary"]["dragging_and_analysing"] for r in runs]
        passed = sum(1 for v, _ in verdicts if v == "PASS")
        gates.append(
            {
                "display": display_label(key),
                "hz": key[0],
                "scale": key[1],
                "orientation": orientation,
                "runs": len(runs),
                "passed": passed,
                "verdict": (
                    "PASS"
                    if passed == len(runs) and len(runs) >= REQUIRED_DRAG_RUNS
                    else "FAIL"
                    if passed < len(runs)
                    else "PASS ({} of {} required runs)".format(len(runs), REQUIRED_DRAG_RUNS)
                ),
                "p95": stats([c["p95_ms"] for c in cats]),
                "p95_paced": stats([c.get("p95_paced_ms") for c in cats]),
                "p99": stats([c["p99_ms"] for c in cats]),
                "max": stats([c["max_ms"] for c in cats]),
                "missed": sum(c.get("missed_frames") or 0 for c in cats),
                "frames": sum(c["count"] for c in cats),
                "analysis_only_p95": stats([r["summary"]["analysing"]["p95_ms"] for r in runs]),
            }
        )
    result["drag"] = gates

    missed_diagnostics = []
    for report in reports:
        entry = log.get(str(Path(report["_path"]).resolve()), {})
        if entry.get("warmup"):
            continue
        details = missed_frame_details(report)
        if not details:
            continue
        gate_details = [f for f in details if f["dragging"] and f["analysing"]]
        startup_details = [f for f in details if not (f["dragging"] and f["analysing"])]
        summary = missed_diagnostics_summary(gate_details) or {
            "count": 0,
            "with_engine_updates": 0,
            "with_session_writes": 0,
            "with_autosave_events": 0,
            "with_notifies": 0,
            "main_work_median_ms": 0.0,
            "main_work_max_ms": 0.0,
            "engine_updates": 0,
            "engine_update_ms": 0.0,
            "session_writes": 0,
            "session_write_ms": 0.0,
            "autosave_events": 0,
            "autosave_ms": 0.0,
            "notifies": 0,
        }
        missed_diagnostics.append(
            {
                "path": report["_path"],
                "scenario": report.get("scenario"),
                "display": display_label(display_key(report)),
                "orientation": "flipped" if report.get("board_flipped") else "default",
                "has_diagnostics": "diagnostics" in report,
                "frames": gate_details,
                "startup_frames": startup_details,
                "startup_count": len(startup_details),
                "summary": summary,
            }
        )
    result["missed_diagnostics"] = missed_diagnostics

    def scen(name, getter):
        return stats([getter(r) for r in by_scenario[name]])

    def sub(r, *keys):
        value = r.get("scenario_summary") or {}
        for key in keys:
            if not isinstance(value, dict):
                return None
            value = value.get(key)
        return value

    launches = by_scenario["launch"]
    cold = [r for r in launches if log.get(str(Path(r["_path"]).resolve()), {}).get("cache") == "cold"]
    warm = [r for r in launches if r not in cold]
    result["gpui"] = {
        "cold_first_frame": stats([r["startup"].get("first_frame_ms") for r in cold]),
        "cold_first_board": stats([r["startup"].get("first_board_ms") for r in cold]),
        "warm_first_frame": stats([r["startup"].get("first_frame_ms") for r in warm]),
        "warm_first_board": stats([r["startup"].get("first_board_ms") for r in warm]),
        "large_pgn_board": scen("large-pgn", lambda r: sub(r, "large_pgn", "t_board_ms")),
        "large_pgn_indexed": scen("large-pgn", lambda r: sub(r, "large_pgn", "t_indexed_ms")),
        "large_pgn_rss": scen("large-pgn", lambda r: sub(r, "large_pgn", "peak_rss_mb")),
        "db_scroll_p95": scen("db-scroll", lambda r: sub(r, "db_scroll", "scroll", "p95_ms")),
        "db_scroll_paced": scen("db-scroll", lambda r: sub(r, "db_scroll", "scroll", "p95_paced_ms")),
        "db_scroll_max": scen("db-scroll", lambda r: sub(r, "db_scroll", "scroll", "max_ms")),
        "db_import": scen("db-scroll", lambda r: sub(r, "db_scroll", "import_ms")),
        "db_scroll_rss": scen("db-scroll", lambda r: sub(r, "db_scroll", "peak_rss_mb")),
        "rss_after_launch": scen("memory", lambda r: sub(r, "memory", "after_launch", "peak_rss_mb")),
        "rss_after_large_pgn": scen(
            "memory", lambda r: sub(r, "memory", "after_large_pgn", "peak_rss_mb")
        ),
        "rss_analysis_app": scen("memory", lambda r: sub(r, "memory", "analysis", "app_peak_rss_mb")),
        "rss_analysis_engine": scen(
            "memory", lambda r: sub(r, "memory", "analysis", "engine_peak_rss_mb")
        ),
        "rss_analysis_total": scen(
            "memory", lambda r: sub(r, "memory", "analysis", "total_peak_rss_mb")
        ),
        "autosave_max": scen("autosave", lambda r: sub(r, "autosave", "saving", "max_ms")),
        "autosave_p95": scen("autosave", lambda r: sub(r, "autosave", "saving", "p95_ms")),
        "autosave_pass": [sub(r, "autosave", "target_pass") for r in by_scenario["autosave"]],
        "cold_runs": len(cold),
        "warm_runs": len(warm),
    }

    tauri = defaultdict(list)
    for suite in suites:
        for sample in suite.get("tauri", []):
            tauri[(sample.get("kind"), sample.get("cache", "warm"))].append(sample)
    result["tauri"] = {
        "cold_window": stats([s.get("window_ms") for s in tauri[("launch", "cold")]]),
        "warm_window": stats([s.get("window_ms") for s in tauri[("launch", "warm")]]),
        "rss_after_launch": stats([s.get("total_rss_mb") for s in tauri[("memory", "warm")]]),
        "version": next(
            (s.get("app_version") for samples in tauri.values() for s in samples if s.get("app_version")),
            None,
        ),
        "samples": sum(len(samples) for samples in tauri.values()),
        "window_errors": [
            s.get("window_probe_error") for samples in tauri.values() for s in samples
        ],
    }
    baseline = defaultdict(list)
    for report in by_scenario["baseline-animate"]:
        summary = (report.get("scenario_summary") or {}).get("baseline_animate") or {}
        cat = summary.get("frames") or (report.get("summary") or {}).get("all") or {}
        missed = cat.get("missed_frames")
        if missed is None:
            missed = summary.get("missed_frames")
        paced = cat.get("p95_paced_ms")
        if paced is None:
            paced = summary.get("p95_paced_ms")
        p95 = cat.get("p95_ms")
        if p95 is None:
            p95 = summary.get("p95_ms")
        baseline[display_key(report)].append(
            {
                "missed": int(missed or 0),
                "frames": int(cat.get("count") or summary.get("count") or 0),
                "paced": paced,
                "p95": p95,
            }
        )
    baseline_rows = []
    for key, runs in sorted(baseline.items(), key=lambda item: str(item[0])):
        baseline_rows.append(
            {
                "display": display_label(key),
                "hz": key[0],
                "scale": key[1],
                "runs": len(runs),
                "missed": sum(r["missed"] for r in runs),
                "frames": sum(r["frames"] for r in runs),
                "p95_paced": stats([r["paced"] for r in runs]),
                "p95": stats([r["p95"] for r in runs]),
            }
        )
    result["baseline"] = baseline_rows
    all_baseline = [r for runs in baseline.values() for r in runs]
    result["baseline_totals"] = {
        "runs": len(all_baseline),
        "missed": sum(r["missed"] for r in all_baseline),
        "frames": sum(r["frames"] for r in all_baseline),
        "p95_paced": stats([r["paced"] for r in all_baseline]),
        "p95": stats([r["p95"] for r in all_baseline]),
    }
    result["environment"] = next((s.get("environment") for s in reversed(suites) if s.get("environment")), None)
    result["missing"] = missing(result)
    return result


def missing(result):
    todo = []
    for scale in REQUIRED_SCALES:
        for orientation in ("default", "flipped"):
            runs = sum(
                g["runs"]
                for g in result["drag"]
                if g["hz"] == 60 and g["scale"] == scale and g["orientation"] == orientation
            )
            if runs < REQUIRED_DRAG_RUNS:
                todo.append(
                    "drag gate at 60 Hz, scale {:.2f}, {} orientation: {}/{} runs".format(
                        scale, orientation, runs, REQUIRED_DRAG_RUNS
                    )
                )
    gpui = result["gpui"]
    if gpui["cold_runs"] < REQUIRED_COLD_LAUNCHES:
        todo.append("cold launches: {}/{}".format(gpui["cold_runs"], REQUIRED_COLD_LAUNCHES))
    if gpui["warm_runs"] < REQUIRED_WARM_LAUNCHES:
        todo.append("warm launches: {}/{}".format(gpui["warm_runs"], REQUIRED_WARM_LAUNCHES))
    for key, label in [
        ("large_pgn_board", "large PGN open"),
        ("db_scroll_p95", "database scroll"),
        ("rss_analysis_total", "memory scenario"),
        ("autosave_max", "auto-save responsiveness"),
    ]:
        entry = gpui[key]
        if not entry or entry["n"] < 3:
            todo.append("{}: {} runs".format(label, entry["n"] if entry else 0))
    if not result["tauri"]["warm_window"]:
        if result["tauri"].get("samples"):
            errors = sorted({e for e in result["tauri"].get("window_errors", []) if e})
            todo.append(
                "Tauri window time not measured{}".format(": " + "; ".join(errors) if errors else "")
            )
        else:
            todo.append("Tauri baseline (install the Tauri app as /Applications/en-croissant.app, or set EC_GPUI_PERF_TAURI_APP, and rerun the suite)")
    return todo


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------


def delta(gpui, tauri):
    if not gpui or not tauri:
        return "TBD"
    return "{:+g}".format(round(gpui["median"] - tauri["median"], 1))


def render(result):
    lines = ["# GPUI perf summary", ""]
    env = result["environment"]
    lines += ["Commits: " + ", ".join("`{}`".format(c) for c in result["commits"] if c), ""]
    if env:
        lines += ["## Environment block", "", "| Field | Value |", "| --- | --- |"]
        for key, value in env.items():
            lines.append("| {} | {} |".format(key, str(value).replace("|", "\\|")))
        lines.append("")

    lines += [
        "## Release gate: drag under analysis",
        "",
        "Gate per run: raw p95 ≤ 16.7 ms, or 0 missed frames and paced p95 ≤ refresh + 0.5 ms. "
        "A configuration passes when all of its ≥ {} runs pass.".format(REQUIRED_DRAG_RUNS),
        "",
        "| Display | Orientation | Runs passed | p95 median / p95 (ms) | paced p95 median | p99 median | max (worst) | missed frames | analysis-only p95 median | Verdict |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for g in result["drag"]:
        lines.append(
            "| {} | {} | {}/{} | {} | {} | {} | {} | {} / {} | {} | {} |".format(
                g["display"],
                g["orientation"],
                g["passed"],
                g["runs"],
                fmt_mp(g["p95"]),
                fmt(g["p95_paced"]),
                fmt(g["p99"]),
                fmt(g["max"], "max"),
                g["missed"],
                g["frames"],
                fmt(g["analysis_only_p95"]),
                g["verdict"],
            )
        )
    if not result["drag"]:
        lines.append("| TBD | | | | | | | | | |")
    lines.append("")
    baseline_totals = result.get("baseline_totals") or {}
    if result["drag"]:
        drag_missed = sum(g["missed"] for g in result["drag"])
        drag_frames = sum(g["frames"] for g in result["drag"])
        if baseline_totals.get("runs"):
            lines.append(
                "drag misses {}/{} vs baseline {}/{}".format(
                    drag_missed,
                    drag_frames,
                    baseline_totals["missed"],
                    baseline_totals["frames"],
                )
            )
        else:
            lines.append("drag misses {}/{} vs baseline not recorded".format(drag_missed, drag_frames))
        lines.append("")
    for row in result.get("baseline") or []:
        lines.append(
            "GPUI baseline (empty animation): {} — runs={} missed {}/{} paced p95 median {} ms, p95 median {} ms".format(
                row["display"],
                row["runs"],
                row["missed"],
                row["frames"],
                fmt(row["p95_paced"]),
                fmt(row["p95"]),
            )
        )
    if result.get("baseline"):
        lines.append("")

    diagnostics = result.get("missed_diagnostics") or []
    lines += ["## Missed-frame diagnostics", ""]
    if not diagnostics:
        lines.append("No missed frames in the loaded runs.")
    else:
        lines += [
            "A missed frame is an interval of at least 2 refresh periods minus the 1.5 ms pacing tolerance (genuine 2R+ drop). "
            "Known main-thread work is the per-frame sum of engine-update, session-snapshot and "
            "auto-save callback wall time; `cpu_ms` is UI-thread CPU time.",
            "",
            "Gate-window misses are frames with `dragging && analysing`; startup/outside-gate misses are counted separately and not attributed to the drag gate.",
            "",
            "| Run | Display | Orientation | Gate misses | Startup misses | main work median / max (ms) | with engine updates | with session writes | with auto-save | with notifies |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
        for item in diagnostics:
            s = item["summary"]
            run_note = "" if item.get("has_diagnostics") else " (no work diagnostics: older report)"
            lines.append(
                "| `{}`{} | {} | {} | {} | {} | {:g} / {:g} | {} | {} | {} | {} |".format(
                    Path(item["path"]).name,
                    run_note,
                    item["display"],
                    item["orientation"],
                    s["count"],
                    item.get("startup_count", 0),
                    s["main_work_median_ms"],
                    s["main_work_max_ms"],
                    s["with_engine_updates"],
                    s["with_session_writes"],
                    s["with_autosave_events"],
                    s["with_notifies"],
                )
            )
        lines.append("")
        for item in diagnostics:
            if not item["frames"]:
                continue
            note = "" if item.get("has_diagnostics") else " (no work diagnostics: older report)"
            lines.append("`{}`{}".format(item["path"], note))
            for frame in item["frames"]:
                lines.append(
                    "  - t={} ms, interval={} ms, cpu={} ms, main_work={} ms, "
                    "dragging={}, analysing={}, "
                    "engine_updates={} ({} ms), session_writes={} ({} ms), "
                    "autosave_events={} ({} ms), notifies={}".format(
                        frame["t_ms"],
                        frame["interval_ms"],
                        frame["cpu_ms"],
                        frame["main_work_ms"],
                        frame["dragging"],
                        frame["analysing"],
                        frame["engine_updates"],
                        frame["engine_update_ms"],
                        frame["session_writes"],
                        frame["session_write_ms"],
                        frame["autosave_events"],
                        frame["autosave_ms"],
                        frame["notifies"],
                    )
                )
        lines.append("")

    gpui, tauri = result["gpui"], result["tauri"]
    not_instr = "not instrumented"
    rows = [
        ("Cold launch to window/first frame (ms, median / p95)", gpui["cold_first_frame"], tauri["cold_window"], "Tauri: first visible window (window list)"),
        ("Cold launch to first board (ms, median / p95)", gpui["cold_first_board"], None, ""),
        ("Warm launch to window/first frame (ms, median / p95)", gpui["warm_first_frame"], tauri["warm_window"], "Tauri: first visible window (window list)"),
        ("Warm launch to first board (ms, median / p95)", gpui["warm_first_board"], None, ""),
        ("Large PGN open to board (ms, median / p95)", gpui["large_pgn_board"], None, ""),
        ("Large PGN full index/count (ms, median / p95)", gpui["large_pgn_indexed"], None, ""),
        ("Database import of large PGN (ms, median / p95)", gpui["db_import"], None, "not part of the scroll metric"),
        ("Database scroll frame p95 (ms, median / p95)", gpui["db_scroll_p95"], None, "paced p95 median {}".format(fmt(gpui["db_scroll_paced"]))),
        ("Peak app RSS after launch (MB)", gpui["rss_after_launch"], tauri["rss_after_launch"], "Tauri: app + WebKit processes"),
        ("Peak app RSS after large PGN (MB)", gpui["rss_after_large_pgn"], None, ""),
        ("Peak app RSS after DB scroll (MB)", gpui["db_scroll_rss"], None, ""),
        ("Peak total RSS incl. engine during analysis (MB)", gpui["rss_analysis_total"], None, "app {} + engine {}".format(fmt(gpui["rss_analysis_app"]), fmt(gpui["rss_analysis_engine"]))),
        ("Auto-save: frame max while saving (ms)", gpui["autosave_max"], None, "target ≤ 50 ms; per-run pass {}".format(gpui["autosave_pass"])),
    ]
    lines += [
        "## Summary block",
        "",
        "| Metric | Tauri baseline | GPUI candidate | Delta (median) | Notes |",
        "| --- | --- | --- | --- | --- |",
    ]
    for label, g, t, note in rows:
        tauri_cell = fmt_mp(t) if t else ("TBD" if "Tauri" in note else not_instr)
        lines.append("| {} | {} | {} | {} | {} |".format(label, tauri_cell, fmt_mp(g), delta(g, t), note))
    baseline_totals = result.get("baseline_totals") or {}
    if baseline_totals.get("runs"):
        baseline_note = "minimal animated window; missed {}/{}; paced p95 median {} ms".format(
            baseline_totals["missed"],
            baseline_totals["frames"],
            fmt(baseline_totals.get("p95_paced")),
        )
        baseline_cell = "missed {}/{}, paced p95 {}".format(
            baseline_totals["missed"],
            baseline_totals["frames"],
            fmt(baseline_totals.get("p95_paced")),
        )
    else:
        baseline_note = "minimal animated window"
        baseline_cell = "TBD"
    lines.append(
        "| GPUI baseline (empty animation) | not instrumented | {} | | {} |".format(
            baseline_cell, baseline_note
        )
    )
    if tauri["version"]:
        lines.append("")
        lines.append("Tauri baseline: installed En Croissant {} (its own user profile).".format(tauri["version"]))
    lines.append("")

    lines += ["## Invalid runs", ""]
    if result["problems"]:
        for path, issues in result["problems"]:
            lines.append("- `{}`: {}".format(path, "; ".join(issues)))
    else:
        lines.append("None.")
    lines += ["", "## Still missing for the full protocol", ""]
    lines += ["- " + item for item in result["missing"]]
    if not result["missing"]:
        lines.append("Nothing: every protocol metric has enough runs.")
    lines.append("")
    return "\n".join(lines)


def protocol_rows(result):
    """Rows for docs/gpui/measurement-protocol.md "Recorded runs"."""
    env = result["environment"] or {}
    platform = "{}, {}".format(env.get("os", "?"), env.get("gpu", env.get("cpu", "?")))
    commit = ", ".join("`{}`".format(c) for c in result["commits"] if c)
    date = env.get("date", "TBD")
    rows = []
    for g in result["drag"]:
        rows.append(
            "| {} | {} | {} | {} | suite ×{} ({}) | {} / {} / {} | {} | {} ms | {} | {} | {} |".format(
                date,
                commit,
                platform,
                g["display"],
                g["runs"],
                g["orientation"],
                fmt(g["p95"]),
                fmt(g["p99"]),
                fmt(g["max"], "max"),
                g["frames"],
                fmt(g["analysis_only_p95"]),
                fmt(result["gpui"]["warm_first_board"]),
                fmt(result["gpui"]["rss_analysis_app"]),
                "{} ({}/{} runs, {} missed)".format(g["verdict"], g["passed"], g["runs"], g["missed"]),
            )
        )
    return "\n".join(rows)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("paths", nargs="+", help="report files or folders (searched recursively)")
    parser.add_argument("--out", help="write the Markdown summary here")
    parser.add_argument("--json", help="write the aggregated numbers as JSON here")
    parser.add_argument("--rows", action="store_true", help="also print measurement-protocol rows")
    args = parser.parse_args(argv)

    reports, suites = load(args.paths)
    if not reports:
        print("no perf reports found under: " + ", ".join(args.paths), file=sys.stderr)
        return 1
    result = aggregate(reports, suites)
    text = render(result)
    print(text)
    if args.rows:
        print("## Rows for measurement-protocol.md\n")
        print(protocol_rows(result))
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
    if args.json:
        Path(args.json).write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
