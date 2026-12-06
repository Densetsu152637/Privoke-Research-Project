"""Tests of the E2EOVH report builder and its ``--check`` (Stage 13f-1, S13-G6): synthetic samples only."""

import contextlib
import copy
import io
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "evaluation")]

import e2e_overhead as ovh  # noqa: E402
import e2e_overhead_report as rep  # noqa: E402

LOAD = {"cpu_pct": 4.5, "gpu_pct": 2.0, "gpu_checked": True, "foreign_workloads": 0, "window_s": 3, "at_utc": "2026-12-08T01:00:00Z",
        "enforced": True, "probe": "pre-subblock"}
EXTRA = {"A0": 0.0, "A1": 2.0, "A2": 20.0, "A3": 60.0, "A4": 70.0}
RESAMPLES = 40


def make_samples():
    rows = []
    for browser in ("chrome", "edge"):
        for interface in ("chatgpt-conversation", "claude-completion"):
            for arm, config in ovh.ARMS.items():
                for repeat in (1, 2):
                    for number in range(6):
                        klass = "benign" if number % 2 else "sensitive"
                        base = 40.0 + number + repeat + EXTRA[arm]
                        rows.append({
                            "arm": arm, "browser": browser, "platform": "windows", "interface": interface, "repeat": repeat,
                            "attended": False, "prompt_id": f"p{number}", "prompt_class": klass, "t_submit_ms": 1000.0,
                            "t_receiver_ms": 1000.0 + base, "t_decision_ms": None, "latency_ms": round(base, 3),
                            "latency_kind": "receiver", "decision": None if arm == "A0" else "ALLOW",
                            "layers_executed": {l: "ok" for l in config["layers"]}, "request_sent": bool(config["request"]),
                            "cpu_pct": 10.0 + number, "rss_mb": 900.0, "cpu_pct_runtime": 3.0 + number / 2, "rss_mb_runtime": 500.0,
                            "host_load_before": dict(LOAD), "error": None, "block": 0, "scope_label": config["scope_label"]})
    return rows


def make_meta():
    return {"schema": ovh.SCHEMA, "kind": "run_meta", "status": "completed", "smoke": False, "seed": 7, "repeats": 2,
            "interfaces": ["chatgpt-conversation", "claude-completion"], "commands": ["e2e_overhead.py run"],
            "started_utc": "2026-12-08T00:00:00Z", "finished_utc": "2026-12-08T03:00:00Z", "revision": "abc", "branch": "b",
            "worktree_dirty": False, "host": {"platform": "Windows"}, "lane": 1, "cpu_cap": {"applied": True},
            "clock_note": "clock", "cpu_pct_definition": "def", "guard": {"cpu_max_pct": 25.0, "gpu_max_pct": 15.0},
            "stack": None, "prompt_classes": {f"p{i}": "benign" for i in range(6)}, "pauses": [], "blocks_completed": 40,
            "browsers": [{"key": "chrome", "platform": "windows", "status": "run"},
                         {"key": "firefox", "platform": "windows", "status": "not_run", "reason": "Firefox 134.0.2 older than 142.0"}],
            "lock": {"stage": "13f-1", "acquired_utc": "2026-12-08T00:00:00Z", "released_utc": "2026-12-08T03:00:00Z"},
            "previous_sessions": []}


class ReportCheckTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = rep.build_record(make_samples(), make_meta(), "20261208", RESAMPLES)
        cls.markdown = rep.render_markdown(cls.record)

    def problems(self, record, markdown=True, **kwargs):
        return rep.check_record(record, self.markdown if markdown is True else markdown, **kwargs)

    def test_a_clean_record_passes(self):
        self.assertEqual(self.problems(self.record), [])

    def test_the_header_and_cells_are_present(self):
        for field in rep.HEADER_FIELDS:
            self.assertIn(field, self.record)
        cells = self.record["aggregates"]["latency"]
        self.assertEqual(len([c for c in cells if c["prompt_class"] == "all"]), 5 * 2 * 2)
        sample_cell = next(c for c in cells if (c["arm"], c["browser"], c["interface"], c["prompt_class"]) ==
                           ("A4", "chrome", "claude-completion", "all"))
        self.assertEqual(sample_cell["n"], 12)
        self.assertLessEqual(sample_cell["ci95"]["p50"][0], sample_cell["p50"])
        self.assertGreaterEqual(sample_cell["ci95"]["p50"][1], sample_cell["p50"])
        delta = next(d for d in self.record["aggregates"]["delta_to_a0"] if (d["arm"], d["browser"], d["interface"], d["prompt_class"]) ==
                     ("A4", "chrome", "claude-completion", "all"))
        self.assertAlmostEqual(delta["p50"], 70.0, places=1)

    def test_aggregates_are_deterministic(self):
        again = rep.build_record(make_samples(), make_meta(), "20261208", RESAMPLES)
        self.assertEqual(again["aggregates"], self.record["aggregates"])

    def test_tampering_with_a_sample_fails(self):
        bad = copy.deepcopy(self.record)
        bad["samples"][3]["latency_ms"] += 5.0
        self.assertTrue(any("aggregates differ" in p for p in self.problems(bad)))

    def test_tampering_with_an_aggregate_fails(self):
        bad = copy.deepcopy(self.record)
        bad["aggregates"]["latency"][0]["p95"] += 1.0
        self.assertTrue(any("aggregates differ" in p for p in self.problems(bad)))

    def test_tampering_with_the_markdown_fails(self):
        self.assertTrue(any("Markdown" in p for p in self.problems(self.record, markdown=self.markdown.replace("p50", "p51", 1))))

    def test_host_load_above_the_cpu_threshold_fails(self):
        bad = copy.deepcopy(self.record)
        bad["samples"][10]["host_load_before"]["cpu_pct"] = 26.0
        self.assertTrue(any("host_load_before cpu 26.0% > 25%" in p for p in rep.check_record(bad)))

    def test_host_load_above_the_gpu_threshold_fails_only_when_the_gpu_was_checked(self):
        bad = copy.deepcopy(self.record)
        bad["samples"][10]["host_load_before"]["gpu_pct"] = 40.0
        self.assertTrue(any("gpu 40.0% > 15%" in p for p in rep.check_record(bad)))
        bad["samples"][10]["host_load_before"].update(gpu_checked=False, gpu_pct=None)
        self.assertFalse(any("gpu" in p for p in rep.check_record(bad)))

    def test_a_foreign_workload_or_an_unenforced_guard_fails(self):
        bad = copy.deepcopy(self.record)
        bad["samples"][0]["host_load_before"]["foreign_workloads"] = 1
        bad["samples"][1]["host_load_before"]["enforced"] = False
        problems = rep.check_record(bad)
        self.assertTrue(any("foreign workload" in p for p in problems))
        self.assertTrue(any("not enforced" in p for p in problems))

    def test_overlapping_lock_intervals_fail(self):
        bad = copy.deepcopy(self.record)
        bad["sessions"] = [bad["sessions"][0],
                           dict(bad["sessions"][0], lock={"stage": "13f-1", "acquired_utc": "2026-12-08T02:00:00Z",
                                                          "released_utc": "2026-12-08T04:00:00Z"})]
        self.assertTrue(any("lock intervals overlap" in p for p in rep.check_record(bad)))
        bad["sessions"][1]["lock"] = {"stage": "13f-1", "acquired_utc": "2026-12-08T03:00:01Z", "released_utc": "2026-12-08T04:00:00Z"}
        self.assertFalse(any("overlap" in p for p in rep.check_record(bad)))

    def test_an_overlap_with_another_stage_fails(self):
        other = {"stage": "13b-2", "started_utc": "2026-12-08T01:00:00Z", "finished_utc": "2026-12-08T02:00:00Z"}
        self.assertTrue(any("overlap" in p for p in self.problems(self.record, against_meta=[other])))
        later = {"stage": "13b-2", "started_utc": "2026-12-08T03:30:00Z", "finished_utc": "2026-12-08T04:00:00Z"}
        self.assertEqual(self.problems(self.record, against_meta=[later]), [])

    def test_a_missing_or_open_lock_interval_fails(self):
        bad = copy.deepcopy(self.record)
        bad["sessions"][0]["lock"]["released_utc"] = None
        self.assertTrue(any("lock interval is missing" in p for p in rep.check_record(bad)))

    def test_smoke_sessions_are_refused(self):
        bad = copy.deepcopy(self.record)
        bad["sessions"][0]["smoke"] = True
        self.assertTrue(any("smoke" in p for p in rep.check_record(bad)))

    def test_arm_assertions_must_hold_in_the_samples(self):
        bad = copy.deepcopy(self.record)
        a1 = next(s for s in bad["samples"] if s["arm"] == "A1")
        a1["request_sent"] = True
        a2 = next(s for s in bad["samples"] if s["arm"] == "A2")
        a2["layers_executed"] = {"regex": "ok"}
        problems = rep.check_record(bad)
        self.assertTrue(any("must send no request" in p for p in problems))
        self.assertTrue(any("executed ['regex'], expected ['regex', 'ner']" in p for p in problems))

    def test_prompt_text_in_a_sample_fails(self):
        bad = copy.deepcopy(self.record)
        bad["samples"][0]["text"] = "leak"
        self.assertTrue(any("fields differ" in p for p in rep.check_record(bad)))

    def test_a_missing_header_field_fails(self):
        bad = copy.deepcopy(self.record)
        del bad["not_established"]
        self.assertTrue(any("not_established" in p for p in rep.check_record(bad)))

    def test_errors_are_excluded_from_the_statistics_but_counted(self):
        samples = make_samples()
        samples[0]["error"] = "driver_error"
        record = rep.build_record(samples, make_meta(), "20261208", RESAMPLES)
        self.assertEqual(record["aggregates"]["samples_excluded"], 1)
        self.assertEqual(rep.check_record(record, rep.render_markdown(record)), [])


class ReportCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.samples = self.tmp / "samples.jsonl"
        self.samples.write_text("".join(json.dumps(s) + "\n" for s in make_samples()), encoding="utf-8")
        self.meta = self.tmp / "run_meta.json"
        self.meta.write_text(json.dumps(make_meta()), encoding="utf-8")
        self.out = self.tmp / "research"

    def run_cli(self, *argv):
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            code = rep.main(list(argv))
        return code, err.getvalue()

    def test_build_then_check_round_trips_and_detects_edits(self):
        code, _ = self.run_cli("build", "--samples", str(self.samples), "--meta", str(self.meta), "--out-dir", str(self.out),
                               "--date", "20261208", "--resamples", str(RESAMPLES))
        self.assertEqual(code, 0)
        record = self.out / "e2e-overhead-20261208.json"
        self.assertEqual(self.run_cli("check", "--record", str(record))[0], 0)
        record.write_text(record.read_text(encoding="utf-8").replace('"cpu_pct": 10.0', '"cpu_pct": 11.0', 1), encoding="utf-8")
        code, err = self.run_cli("check", "--record", str(record))
        self.assertEqual(code, 1)
        self.assertIn("FAIL", err)

    def test_build_refuses_to_overwrite_a_record(self):
        args = ("build", "--samples", str(self.samples), "--meta", str(self.meta), "--out-dir", str(self.out),
                "--date", "20261208", "--resamples", str(RESAMPLES))
        self.assertEqual(self.run_cli(*args)[0], 0)
        self.assertEqual(self.run_cli(*args)[0], 2)

    def test_the_committed_record_passes_when_present(self):
        records = sorted((ROOT / "paper" / "research").glob("e2e-overhead-*.json"))
        if not records:
            self.skipTest("no committed E2EOVH record yet")
        for record in records:
            self.assertEqual(self.run_cli("check", "--record", str(record))[0], 0, record.name)


if __name__ == "__main__":
    unittest.main()
