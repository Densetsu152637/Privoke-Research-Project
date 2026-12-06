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

LOAD = {"cpu_pct": 4.5, "gpu_pct": 2.0, "gpu_checked": True, "docker_checked": True, "foreign_workloads": 0, "window_s": 3,
        "at_utc": "2026-12-08T01:00:00Z", "enforced": True, "probe": "pre-subblock"}
EXTRA = {"A0": 0.0, "A1": 2.0, "A2": 20.0, "A3": 60.0, "A4": 70.0}
RESAMPLES = 40
BROWSERS = ("chrome", "edge")
INTERFACES = ("chatgpt-conversation", "claude-completion")
PROMPTS = [f"p{i}" for i in range(6)]


def make_plan():
    plan = []
    for repeat in (1, 2):
        for browser in BROWSERS:
            for arm in ovh.ARM_ORDER:
                plan.append({"index": len(plan), "repeat": repeat, "browser": browser, "arm": arm})
    return plan


def make_samples():
    rows = []
    for blk in make_plan():
        arm, config = blk["arm"], ovh.ARMS[blk["arm"]]
        for interface in INTERFACES:
            for number, prompt in enumerate(PROMPTS):
                klass = "benign" if number % 2 else "sensitive"
                base = 40.0 + number + blk["repeat"] + EXTRA[arm]
                blocked = arm in ("A3", "A4") and number == 0 and blk["repeat"] == 1
                rows.append({
                    "arm": arm, "browser": blk["browser"], "platform": "windows", "interface": interface, "repeat": blk["repeat"],
                    "attended": False, "prompt_id": prompt, "prompt_class": klass, "t_submit_ms": 1000.0,
                    "t_receiver_ms": None if blocked else 1000.0 + base, "t_decision_ms": 1000.0 + base - 20 if blocked else None,
                    "latency_ms": round(base - 20, 3) if blocked else round(base, 3),
                    "latency_kind": "decision" if blocked else "receiver", "decision": "BLOCK" if blocked else (None if arm == "A0" else "ALLOW"),
                    "layers_executed": {l: "ok" for l in config["layers"]}, "request_sent": bool(config["request"]),
                    "cpu_pct": 10.0 + number, "rss_mb": 900.0, "cpu_pct_browser": 6.0, "rss_mb_browser": 300.0,
                    "cpu_pct_runtime": None if arm in ("A0", "A1") else 3.0 + number / 2,
                    "rss_mb_runtime": None if arm in ("A0", "A1") else 500.0,
                    "host_load_before": dict(LOAD), "error": None, "block": blk["index"], "scope_label": config["scope_label"],
                    "layer_selection": config["layer_selection"]})
    return rows


def make_blocks():
    return [{"block": b["index"], "calibrations": [
        {"interface": i, "offset_before_ms": 1.0, "offset_after_ms": 1.4, "drift_ms": 0.4, "rtt_ms": 0.9} for i in INTERFACES]}
        for b in make_plan()]


def make_meta():
    return {"schema": ovh.SCHEMA, "kind": "run_meta", "status": "completed", "smoke": False, "seed": 7, "repeats": 2,
            "interfaces": list(INTERFACES), "commands": ["e2e_overhead.py run"],
            "started_utc": "2026-12-08T00:00:00Z", "finished_utc": "2026-12-08T03:00:00Z", "revision": "abc", "branch": "b",
            "worktree_dirty": False, "host": {"platform": "Windows", "gpu_present": True}, "lane": 1, "cpu_cap": {"applied": True},
            "clock_note": "clock", "cpu_pct_definition": "def", "guard": {"cpu_max_pct": 25.0, "gpu_max_pct": 15.0, "ignore_names": []},
            "clock": {"python": "3.13.2", "time_resolution_s": 1e-07},
            "stack": None, "prompt_classes": {p: "benign" for p in PROMPTS}, "mix_sha256": "m", "pauses": [], "blocks_completed": 20,
            "plan": make_plan(),
            "browsers": [{"key": "chrome", "platform": "windows", "status": "run"},
                         {"key": "firefox", "platform": "windows", "status": "not_run", "reason": "Firefox 134.0.2 older than 142.0"}],
            "lock": {"stage": "13f-1", "acquired_utc": "2026-12-08T00:00:00Z", "released_utc": "2026-12-08T03:00:00Z"},
            "previous_sessions": []}


def make_record():
    return rep.build_record(make_samples(), make_meta(), "20261208", RESAMPLES, make_blocks())


class ReportCheckTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = make_record()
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
        cell = next(c for c in cells if (c["arm"], c["browser"], c["interface"], c["prompt_class"]) ==
                    ("A4", "chrome", "claude-completion", "all"))
        self.assertEqual((cell["n"], cell["n_receiver"], cell["n_decision"]), (12, 11, 1))
        self.assertAlmostEqual(cell["blocked_fraction"], 1 / 12, places=3)
        st = cell["receiver"]
        self.assertLessEqual(st["ci95"]["p50"][0], st["p50"])
        self.assertGreaterEqual(st["ci95"]["p50"][1], st["p50"])
        self.assertEqual(cell["decision"]["n"], 1)
        delta = next(d for d in self.record["aggregates"]["delta_to_a0"] if (d["arm"], d["browser"], d["interface"], d["prompt_class"]) ==
                     ("A4", "chrome", "claude-completion", "all"))
        self.assertEqual(delta["endpoint"], "receiver")
        self.assertAlmostEqual(delta["p50"], 70.0, places=1)

    def test_receiver_and_decision_latencies_are_never_pooled(self):
        cell = next(c for c in self.record["aggregates"]["latency"] if (c["arm"], c["browser"], c["interface"], c["prompt_class"]) ==
                    ("A4", "chrome", "claude-completion", "all"))
        receiver_values = sorted(s["latency_ms"] for s in self.record["samples"] if s["arm"] == "A4" and s["browser"] == "chrome"
                                 and s["interface"] == "claude-completion" and s["latency_kind"] == "receiver")
        self.assertEqual(cell["receiver"]["p50"], round(rep.percentile(receiver_values, 0.5), 3))
        self.assertNotEqual(cell["decision"]["p50"], cell["receiver"]["p50"])

    def test_the_bootstrap_resamples_clusters_of_repeat_and_prompt(self):
        rows = [s for s in self.record["samples"] if s["arm"] == "A2" and s["browser"] == "chrome"
                and s["interface"] == "claude-completion"]
        clusters = rep.clusters_of(rows)
        self.assertEqual(len(clusters), 12)
        self.assertTrue(all(len(v) == 1 for v in clusters.values()))
        both = rep.clusters_of(rows + rows)
        self.assertEqual(len(both), 12)
        self.assertTrue(all(len(v) == 2 for v in both.values()))

    def test_aggregates_are_deterministic(self):
        again = make_record()
        self.assertEqual(again["aggregates"], self.record["aggregates"])

    def test_tampering_with_a_sample_fails(self):
        bad = copy.deepcopy(self.record)
        bad["samples"][3]["latency_ms"] += 5.0
        self.assertTrue(any("aggregates differ" in p for p in self.problems(bad)))

    def test_tampering_with_an_aggregate_fails(self):
        bad = copy.deepcopy(self.record)
        bad["aggregates"]["latency"][0]["receiver"]["p95"] += 1.0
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
        bad["host"]["gpu_present"] = False  # no GPU on the host: the check is legitimately skipped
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

    def test_errors_are_excluded_from_the_statistics_counted_and_capped(self):
        samples = make_samples()
        samples[0]["error"] = "driver_error"  # 1 of 12 in its cell: above the 2 % cap
        record = rep.build_record(samples, make_meta(), "20261208", RESAMPLES, make_blocks())
        self.assertEqual(record["aggregates"]["samples_excluded"], 1)
        problems = rep.check_record(record, rep.render_markdown(record))
        self.assertTrue(any("excluded rows exceed 2%" in p for p in problems), problems)

    def mutated(self, fn):
        bad = copy.deepcopy(self.record)
        fn(bad)
        return rep.check_record(bad)

    def test_docker_and_gpu_checks_may_not_have_been_skipped(self):
        problems = self.mutated(lambda r: r["samples"][0]["host_load_before"].update(docker_checked=False))
        self.assertTrue(any("did not check Docker" in p for p in problems))
        problems = self.mutated(lambda r: r["samples"][0]["host_load_before"].update(gpu_checked=False, gpu_pct=None))
        self.assertTrue(any("gpu_checked false" in p for p in problems))
        problems = self.mutated(lambda r: (r["samples"][0]["host_load_before"].update(gpu_checked=False, gpu_pct=None),
                                           r["host"].update(gpu_present=False)))
        self.assertFalse(any("gpu_checked" in p for p in problems))

    def test_a_relaxed_guard_or_an_unfinished_run_fails(self):
        self.assertTrue(any("ignore_names" in p for p in self.mutated(lambda r: r["guard"].update(ignore_names=["python"]))))
        self.assertTrue(any("not 'completed'" in p for p in self.mutated(lambda r: r["sessions"][-1].update(status="stopped_at_deadline"))))

    def test_counts_must_equal_the_plan(self):
        self.assertTrue(any("sample counts differ" in p for p in self.mutated(lambda r: r["samples"].pop(5))))
        self.assertTrue(any("sample counts differ" in p for p in self.mutated(lambda r: r["samples"].append(dict(r["samples"][0])))))

    def test_clock_drift_above_two_ms_or_a_missing_calibration_fails(self):
        self.assertTrue(any("clock drift 2.5 ms" in p for p in self.mutated(lambda r: r["calibrations"][3].update(drift_ms=2.5))))
        self.assertTrue(any("no clock calibration" in p for p in self.mutated(lambda r: r["calibrations"].pop())))
        self.assertTrue(any("clock resolution" in p for p in self.mutated(lambda r: r["clock"].update(python=None))))

    def test_enforced_intervals_need_a_foreign_sum_estimate_within_the_threshold(self):
        def interval(**kw):
            return lambda rec: rec.update(intervals=[{"block": 0, "interface": "i", "enforced": True,
                                                      "external_cpu_estimate": "foreign_sum", "cpu_external_pct": 3.0, **kw}])
        self.assertFalse(any("external load" in p for p in self.mutated(interval())))
        self.assertTrue(any("exceeds 25%" in p for p in self.mutated(interval(cpu_external_pct=31.0))))
        self.assertTrue(any("is not 'foreign_sum'" in p for p in self.mutated(interval(external_cpu_estimate="lower_bound"))))
        self.assertTrue(any("is not 'foreign_sum'" in p for p in self.mutated(interval(external_cpu_estimate=None))))
        # unreadable processes are listed, not a failure
        self.assertFalse(any("external load" in p for p in self.mutated(interval(unreadable=["vmmem", "System"]))))
        # an unenforced (smoke-style) interval is not judged here
        self.assertFalse(any("external load" in p for p in self.mutated(interval(enforced=False, cpu_external_pct=90.0))))

    def test_layer_selection_must_match_the_arm(self):
        self.assertTrue(any("layer_selection" in p for p in self.mutated(lambda r: r["samples"][0].update(layer_selection="x"))))


class ReportCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.samples = self.tmp / "samples.jsonl"
        self.samples.write_text("".join(json.dumps(s) + "\n" for s in make_samples()), encoding="utf-8")
        (self.tmp / "blocks.jsonl").write_text("".join(json.dumps(b) + "\n" for b in make_blocks()), encoding="utf-8")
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
