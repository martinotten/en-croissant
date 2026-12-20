#!/usr/bin/env python3
"""Tests for perf_report.py: python3 apps/ec-gpui/scripts/test_perf_report.py"""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import perf_report  # noqa: E402


def category(p95, count=1800, missed=0, paced=16.67, refresh=16.667):
    return {
        "count": count,
        "p50_ms": 16.67,
        "p95_ms": p95,
        "p99_ms": p95 + 5,
        "max_ms": p95 + 8,
        "missed_frames": missed,
        "p95_paced_ms": paced,
        "refresh_interval_ms": refresh,
    }


def report(scenario="drag-analysis", p95=16.0, flipped=False, hz=60.0, scale=2.0, **extra):
    empty = category(0, count=0)
    data = {
        "schema_version": 2,
        "scenario": scenario,
        "git_commit": "abcdef1234",
        "display": {"refresh_hz": hz, "scale_factor": scale},
        "startup": {"first_frame_ms": 250.0, "first_board_ms": 300.0},
        "board_flipped": flipped,
        "summary": {
            "dragging_and_analysing": category(p95) if scenario == "drag-analysis" else empty,
            "analysing": category(20.0),
        },
        "scenario_summary": extra,
        "frames": [],
    }
    return data


class GateTests(unittest.TestCase):
    def test_raw_p95_passes(self):
        self.assertEqual(perf_report.drag_gate(category(16.0))[0], "PASS")

    def test_jitter_criterion_passes_with_no_missed_frames(self):
        verdict, criterion = perf_report.drag_gate(category(16.9, missed=0, paced=16.8))
        self.assertEqual(verdict, "PASS")
        self.assertIn("missed", criterion)

    def test_missed_frames_fail(self):
        self.assertEqual(perf_report.drag_gate(category(25.0, missed=40, paced=25.0))[0], "FAIL")

    def test_no_samples_is_invalid(self):
        self.assertEqual(perf_report.drag_gate(category(0, count=0))[0], "INVALID")


class AggregateTests(unittest.TestCase):
    def write(self, folder, name, data):
        path = Path(folder) / name
        path.write_text(json.dumps(data), encoding="utf-8")
        return path

    def test_groups_by_display_and_orientation_and_requires_ten_runs(self):
        with tempfile.TemporaryDirectory() as folder:
            for i in range(10):
                self.write(folder, "d{}.json".format(i), report(p95=16.0 + i * 0.01))
                self.write(folder, "f{}.json".format(i), report(p95=16.0, flipped=True, scale=1.0))
            self.write(folder, "one.json", report(p95=16.0, hz=120.0))
            reports, suites = perf_report.load([folder])
            result = perf_report.aggregate(reports, suites)
        gates = {(g["hz"], g["scale"], g["orientation"]): g for g in result["drag"]}
        self.assertEqual(gates[(60, 2.0, "default")]["verdict"], "PASS")
        self.assertEqual(gates[(60, 1.0, "flipped")]["runs"], 10)
        self.assertTrue(gates[(120, 2.0, "default")]["verdict"].startswith("PASS (1 of 10"))
        self.assertIn("drag gate at 60 Hz, scale 1.00, default orientation: 0/10 runs", result["missing"])
        self.assertNotIn("drag gate at 60 Hz, scale 2.00, default orientation: 0/10 runs", result["missing"])

    def test_one_failing_run_fails_the_configuration(self):
        with tempfile.TemporaryDirectory() as folder:
            for i in range(9):
                self.write(folder, "ok{}.json".format(i), report(p95=16.0))
            bad = report(p95=30.0)
            bad["summary"]["dragging_and_analysing"].update(missed_frames=40, p95_paced_ms=30.0)
            self.write(folder, "bad.json", bad)
            result = perf_report.aggregate(*perf_report.load([folder]))
        self.assertEqual(result["drag"][0]["verdict"], "FAIL")
        self.assertEqual(result["drag"][0]["passed"], 9)

    def test_suite_log_marks_warmups_cold_runs_orphans_and_tauri(self):
        with tempfile.TemporaryDirectory() as folder:
            warm = self.write(folder, "warm.json", report("launch"))
            cold = self.write(folder, "cold.json", report("launch"))
            warmup = self.write(folder, "warmup.json", report(p95=99.0))
            orphan = self.write(folder, "orphan.json", report(p95=16.0))
            suite = {
                "kind": "ec-gpui-perf-suite",
                "environment": {"date": "2026-12-20", "os": "macOS"},
                "runs": [
                    {"id": "w", "report": str(warm), "status": "ok", "cache": "warm"},
                    {"id": "c", "report": str(cold), "status": "ok", "cache": "cold"},
                    {"id": "u", "report": str(warmup), "status": "ok", "warmup": True},
                    {"id": "o", "report": str(orphan), "status": "orphan engine", "orphans": [42]},
                ],
                "tauri": [
                    {"id": "t1", "kind": "launch", "cache": "warm", "window_ms": 900.0, "app_version": "0.16.1"},
                    {"id": "t2", "kind": "memory", "cache": "warm", "total_rss_mb": 400.0},
                ],
            }
            self.write(folder, "suite.json", suite)
            result = perf_report.aggregate(*perf_report.load([folder]))
            text = perf_report.render(result)
        self.assertEqual(result["gpui"]["cold_runs"], 1)
        self.assertEqual(result["gpui"]["warm_runs"], 1)
        self.assertEqual(result["drag"], [])  # warm-up skipped, orphan run invalid
        self.assertEqual(len(result["problems"]), 1)
        self.assertEqual(result["tauri"]["warm_window"]["median"], 900.0)
        self.assertIn("orphan engine", text)
        self.assertIn("En Croissant 0.16.1", text)


if __name__ == "__main__":
    unittest.main()
