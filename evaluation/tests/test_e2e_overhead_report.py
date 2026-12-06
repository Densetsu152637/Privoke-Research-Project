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
    orders = {1: ovh.ARM_ORDER, 2: ("A0", "A2", "A1", "A4", "A3")}  # repeat 2: A2 and A4 follow a runtime restart
    for repeat in (1, 2):
        for browser in BROWSERS:
            for arm in orders[repeat]:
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


MIX = [{"id": pid, "class": "benign", "text": "a real sentence 42"} for pid in PROMPTS[:-1]] + [
    {"id": PROMPTS[-1], "class": "sensitive", "text": "| --- | --- |\n|-----|-----|"}]   # the last prompt has no letter or number


MIX_OK = [{"id": pid, "class": "benign", "text": f"a real sentence number {n}"} for n, pid in enumerate(PROMPTS)]
ENUM = {"regex": 2, "ner": 3, "semantic": 4}


def make_tap(samples, mix_rows, wrong=lambda s: False, extras=0):
    """One tap entry per request-sending sample, in order, plus warm-up entries and leftovers from discarded attempts."""
    mixh = rep.intended_hashes(mix_rows)
    out = []

    def entry(text_hash, arm, action):
        return {"seq": len(out), "request": {"layer_values": [ENUM[l] for l in ovh.ARMS[arm]["layers"]], "text_sha256": text_hash},
                "response": {"action": action}}
    for s in samples:
        if s["arm"] in ("A2", "A3", "A4") and (s["block"], s["interface"]) not in {(o["block"], o["interface"]) for o in out if "block" in o}:
            out.append(dict(entry(rep.sha(ovh.WARMUP_TEXT), s["arm"], "ALLOW"), block=s["block"], interface=s["interface"]))
        if s["request_sent"]:
            h = rep.sha("UTC") if wrong(s) else mixh[s["prompt_id"]][0]
            out.append(entry(h, s["arm"], s["decision"] or "ALLOW"))
    for _ in range(extras):  # entries of a discarded attempt: same content as a real one, no sample
        out.insert(len(out) // 2, entry(mixh[PROMPTS[0]][0], "A2", "ALLOW"))
    for k, e in enumerate(out):
        e["seq"] = k
        e.pop("block", None), e.pop("interface", None)
    return out


def make_record(mix_rows=MIX_OK, samples=None, tap=None, wrong=lambda s: False):
    samples = samples or make_samples()
    if tap is None and mix_rows is not None:
        tap = make_tap(samples, mix_rows, wrong)
    return rep.build_record(samples, make_meta(), "20261208", RESAMPLES, make_blocks(), mix_rows,
                            {"notes": ["a finding"], "not_established_extra": ["an extra line"]}, tap)


def check_record(record, markdown=None, against_meta=None, mix_rows=MIX_OK, **kw):
    return rep.check_record(record, markdown, against_meta, mix_rows=mix_rows, **kw)


def skipping_samples(interface="chatgpt-conversation"):
    """Samples in which the content-free prompt was never analysed on one interface (A2-A4), as in the real run."""
    rows = make_samples()
    for s in rows:
        if s["prompt_id"] == PROMPTS[-1] and s["interface"] == interface and ovh.ARMS[s["arm"]]["request"]:
            s.update(error="no_bridge_request", request_sent=False, layers_executed={}, decision=None)
    return rows


class ReportCheckTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = make_record()
        cls.markdown = rep.render_markdown(cls.record)

    def problems(self, record, markdown=True, **kwargs):
        return check_record(record, self.markdown if markdown is True else markdown, **kwargs)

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
        self.assertTrue(any("host_load_before cpu 26.0% > 25%" in p for p in check_record(bad)))

    def test_host_load_above_the_gpu_threshold_fails_only_when_the_gpu_was_checked(self):
        bad = copy.deepcopy(self.record)
        bad["samples"][10]["host_load_before"]["gpu_pct"] = 40.0
        self.assertTrue(any("gpu 40.0% > 15%" in p for p in check_record(bad)))
        bad["samples"][10]["host_load_before"].update(gpu_checked=False, gpu_pct=None)
        bad["host"]["gpu_present"] = False  # no GPU on the host: the check is legitimately skipped
        self.assertFalse(any("gpu" in p for p in check_record(bad)))

    def test_a_foreign_workload_or_an_unenforced_guard_fails(self):
        bad = copy.deepcopy(self.record)
        bad["samples"][0]["host_load_before"]["foreign_workloads"] = 1
        bad["samples"][1]["host_load_before"]["enforced"] = False
        problems = check_record(bad)
        self.assertTrue(any("foreign workload" in p for p in problems))
        self.assertTrue(any("not enforced" in p for p in problems))

    def test_overlapping_lock_intervals_fail(self):
        bad = copy.deepcopy(self.record)
        bad["sessions"] = [bad["sessions"][0],
                           dict(bad["sessions"][0], lock={"stage": "13f-1", "acquired_utc": "2026-12-08T02:00:00Z",
                                                          "released_utc": "2026-12-08T04:00:00Z"})]
        self.assertTrue(any("lock intervals overlap" in p for p in check_record(bad)))
        bad["sessions"][1]["lock"] = {"stage": "13f-1", "acquired_utc": "2026-12-08T03:00:01Z", "released_utc": "2026-12-08T04:00:00Z"}
        self.assertFalse(any("overlap" in p for p in check_record(bad)))

    def test_an_overlap_with_another_stage_fails(self):
        other = {"stage": "13b-2", "started_utc": "2026-12-08T01:00:00Z", "finished_utc": "2026-12-08T02:00:00Z"}
        self.assertTrue(any("overlap" in p for p in self.problems(self.record, against_meta=[other])))
        later = {"stage": "13b-2", "started_utc": "2026-12-08T03:30:00Z", "finished_utc": "2026-12-08T04:00:00Z"}
        self.assertEqual(self.problems(self.record, against_meta=[later]), [])

    def test_a_missing_or_open_lock_interval_fails(self):
        bad = copy.deepcopy(self.record)
        bad["sessions"][0]["lock"]["released_utc"] = None
        self.assertTrue(any("lock interval is missing" in p for p in check_record(bad)))

    def test_smoke_sessions_are_refused(self):
        bad = copy.deepcopy(self.record)
        bad["sessions"][0]["smoke"] = True
        self.assertTrue(any("smoke" in p for p in check_record(bad)))

    def test_arm_assertions_must_hold_in_the_samples(self):
        bad = copy.deepcopy(self.record)
        a1 = next(s for s in bad["samples"] if s["arm"] == "A1")
        a1["request_sent"] = True
        a2 = next(s for s in bad["samples"] if s["arm"] == "A2")
        a2["layers_executed"] = {"regex": "ok"}
        problems = check_record(bad)
        self.assertTrue(any("must send no request" in p for p in problems))
        self.assertTrue(any("executed ['regex'], expected ['regex', 'ner']" in p for p in problems))

    def test_prompt_text_in_a_sample_fails(self):
        bad = copy.deepcopy(self.record)
        bad["samples"][0]["text"] = "leak"
        self.assertTrue(any("fields differ" in p for p in check_record(bad)))

    def test_a_missing_header_field_fails(self):
        bad = copy.deepcopy(self.record)
        del bad["not_established"]
        self.assertTrue(any("not_established" in p for p in check_record(bad)))

    def test_errors_are_excluded_from_the_statistics_counted_and_capped(self):
        samples = make_samples()
        samples[0]["error"] = "driver_error"  # 1 of 12 in its cell: above the 2 % cap
        record = rep.build_record(samples, make_meta(), "20261208", RESAMPLES, make_blocks())
        self.assertEqual(record["aggregates"]["samples_excluded"], 1)
        problems = check_record(record, rep.render_markdown(record))
        self.assertTrue(any("excluded rows exceed 2%" in p for p in problems), problems)

    def mutated(self, fn):
        bad = copy.deepcopy(self.record)
        fn(bad)
        return check_record(bad)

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


class PostRunRuleTests(unittest.TestCase):
    def test_the_port_of_the_extensions_prompt_filter(self):
        for text in ("| --- | --- |", "|-----|", "   ", "", "----------", "\u2014\u2014 | \u00a0"):
            self.assertTrue(rep.not_a_prompt(text), repr(text))
        for text in ("a", "7", "| a |", "\u0663", "\u4f60\u597d", "x\u200b", "\u2160 | ---"):  # letter, digit, Arabic-Indic digit, CJK, roman numeral
            self.assertFalse(rep.not_a_prompt(text), repr(text))

    def test_only_a_content_free_prompt_with_no_bridge_request_is_skipped(self):
        rows = skipping_samples()
        record = make_record(mix_rows=MIX, samples=rows)
        agg = record["aggregates"]
        cells = [c for c in agg["latency"] if c["prompt_class"] == "all"]
        skipped = {(c["arm"], c["browser"], c["interface"]): c["n_skipped_not_a_prompt"] for c in cells}
        self.assertEqual(skipped[("A4", "chrome", "chatgpt-conversation")], 2)
        self.assertEqual(skipped[("A4", "chrome", "claude-completion")], 0)
        self.assertEqual(skipped[("A0", "chrome", "chatgpt-conversation")], 0)
        self.assertEqual(agg["samples_skipped_not_a_prompt"], 2 * 3 * 2)  # repeats x request arms x browsers (one prompt, one interface)
        self.assertEqual(agg["samples_excluded"], 0)
        cell = next(c for c in cells if (c["arm"], c["browser"], c["interface"]) == ("A2", "edge", "chatgpt-conversation"))
        self.assertEqual((cell["n_samples"], cell["n_excluded"], cell["n"]), (10, 0, 10))  # skipped rows leave the statistics
        self.assertEqual(record["post_run_rule"]["affected_rows"], agg["samples_skipped_not_a_prompt"])
        self.assertIn("added 7 Dec 2026 after the run, before any result was used", record["post_run_rule"]["heading"])
        self.assertEqual(rep.check_record(record, rep.render_markdown(record), mix_rows=MIX), [])

    def test_any_other_no_bridge_request_stays_an_error_and_counts_toward_the_cap(self):
        rows = skipping_samples()
        victim = next(s for s in rows if s["prompt_id"] == PROMPTS[0] and s["arm"] == "A2")
        victim.update(error="no_bridge_request", request_sent=False, layers_executed={})
        record = make_record(mix_rows=MIX, samples=rows)
        self.assertEqual(record["aggregates"]["samples_excluded"], 1)
        problems = rep.check_record(record, mix_rows=MIX)
        self.assertTrue(any("excluded rows exceed 2%" in p for p in problems))
        both = skipping_samples()
        both[0].update(error="no_bridge_request;driver_error")
        self.assertFalse(rep.is_skipped(dict(both[0], prompt_id=PROMPTS[-1], arm="A2"), {PROMPTS[-1]}))
        self.assertFalse(rep.is_skipped(dict(both[0], error="no_bridge_request", prompt_id=PROMPTS[-1], arm="A1"), {PROMPTS[-1]}))

    def test_the_check_needs_the_mix_and_verifies_the_flags_against_it(self):
        record = make_record(mix_rows=MIX, samples=skipping_samples())
        self.assertTrue(any("pass --mix" in p for p in rep.check_record(record)))
        tampered = [dict(r) for r in MIX]
        tampered[-1]["text"] = "now it has words"
        self.assertTrue(any("differs from the flags recomputed" in p for p in rep.check_record(record, mix_rows=tampered)))
        bad = copy.deepcopy(record)
        bad["prompt_mix"]["not_a_prompt"][PROMPTS[0]] = True  # a forged flag would hide a real error
        self.assertTrue(rep.check_record(bad, mix_rows=MIX))
        self.assertNotIn("text", json.dumps(record["prompt_mix"]))

    def test_the_markdown_carries_the_rule_the_notes_and_the_extra_not_established_line(self):
        record = make_record(mix_rows=MIX, samples=skipping_samples())
        md = rep.render_markdown(record)
        self.assertIn("Post-run classification rule (added 7 Dec 2026 after the run, before any result was used)", md)
        self.assertIn("prompt-interception.js", md)
        self.assertIn("a finding", md)
        self.assertIn("an extra line", md)
        self.assertIn(PROMPTS[-1], md)


class WrongInputAndPairingTests(unittest.TestCase):
    @staticmethod
    def wrong(s):  # claude-completion analysed the timezone value instead of the third prompt in A3 and A4
        return s["prompt_id"] == PROMPTS[2] and s["interface"] == "claude-completion" and s["arm"] in ("A3", "A4")

    @classmethod
    def setUpClass(cls):
        cls.samples = make_samples()
        cls.record = make_record(samples=cls.samples, wrong=cls.wrong)

    def test_the_join_survives_warmups_and_entries_of_discarded_attempts(self):
        samples = make_samples()
        tap = make_tap(samples, MIX_OK, extras=9)
        extras = rep.join_tap(samples, tap, MIX_OK)
        mixh = rep.intended_hashes(MIX_OK)
        for s, e in zip(samples, extras):
            if s["request_sent"]:
                self.assertEqual(e["analysed_sha256"], mixh[s["prompt_id"]][0])
            else:
                self.assertIsNone(e)
        self.assertEqual(len({e["tap_seq"] for e in extras if e}), sum(1 for s in samples if s["request_sent"]))

    def test_the_join_finds_the_wrong_input_rows_by_position_not_by_name(self):
        samples = make_samples()
        tap = make_tap(samples, MIX_OK, wrong=self.wrong, extras=5)
        extras = rep.join_tap(samples, tap, MIX_OK)
        flagged = [i for i, e in enumerate(extras) if e and e["analysed_sha256"] == rep.sha("UTC")]
        self.assertEqual(flagged, [i for i, s in enumerate(samples) if s["request_sent"] and self.wrong(s)])
        with self.assertRaises(ovh.OverheadError):
            rep.join_tap(samples, tap[:-40], MIX_OK)

    def test_wrong_input_rows_are_a_separate_class_outside_every_statistic_and_the_cap(self):
        agg = self.record["aggregates"]
        self.assertEqual(agg["samples_skipped_wrong_input"], 2 * 2 * 2)  # repeats x arms x browsers
        cell = next(c for c in agg["latency"] if (c["arm"], c["browser"], c["interface"], c["prompt_class"]) ==
                    ("A4", "chrome", "claude-completion", "all"))
        self.assertEqual((cell["n_skipped_wrong_input"], cell["n_samples"]), (2, 10))
        self.assertEqual(self.record["post_run_rule_wrong_input"]["affected_rows"], 8)
        self.assertEqual(check_record(self.record, rep.render_markdown(self.record)), [])
        for s, e in zip(self.record["samples"], self.record["sample_extras"]):
            self.assertNotIn("text", s)
            self.assertTrue(all(len(v) == 64 for k, v in e.items() if k.endswith("sha256") and v))

    def test_the_markdown_states_the_second_rule_and_the_pairing_caveat(self):
        md = rep.render_markdown(self.record)
        self.assertIn("Post-run classification rule 2 (added 7 Dec 2026 after the run, before any result was used)", md)
        self.assertIn("timezone", md)
        self.assertGreaterEqual(md.count(rep.PAIRING_CAVEAT), 3)  # headline, latency table, secondary table
        self.assertIn(rep.PAIRING_CAVEAT, self.record["not_established"])
        self.assertLess(md.index("Paired overhead (headline)"), md.index("## Latency to the receiver"))
        self.assertIn("Secondary: receiver latency minus A0", md)

    def test_the_check_verifies_the_hashes_and_the_join(self):
        self.assertTrue(any("pass --mix" in p for p in rep.check_record(self.record)))
        forged = copy.deepcopy(self.record)
        first = next(i for i, e in enumerate(forged["sample_extras"]) if e.get("analysed_sha256") == rep.sha("UTC"))
        forged["sample_extras"][first]["analysed_sha256"] = forged["sample_extras"][first]["intended_sha256"]  # hide a wrong row
        self.assertTrue(any("aggregates differ" in p or "affected_rows" in p for p in check_record(forged)))
        bad = copy.deepcopy(self.record)
        bad["sample_extras"][first]["intended_sha256"] = rep.sha("something else")
        self.assertTrue(any("intended hashes differ from the mix" in p for p in check_record(bad)))
        tap = make_tap(self.samples, MIX_OK, wrong=self.wrong)
        self.assertEqual(check_record(self.record, tap=tap), [])
        moved = copy.deepcopy(self.record)
        moved["sample_extras"][first]["tap_seq"] += 1
        self.assertTrue(any("stored tap join differs" in p for p in check_record(moved, tap=tap)))
        dropped = copy.deepcopy(self.record)
        del dropped["sample_extras"]
        self.assertTrue(any("lacks sample_extras" in p for p in check_record(dropped)))

    def test_first_sends_after_a_runtime_start_are_flagged_from_the_plan(self):
        plan = [{"index": 0, "arm": "A2"}, {"index": 1, "arm": "A0"}, {"index": 2, "arm": "A3"}, {"index": 3, "arm": "A4"}, {"index": 4, "arm": "A1"}]
        samples = [{"block": b} for b in (0, 0, 1, 1, 2, 2, 3, 3, 4)]
        self.assertEqual(rep.first_sends(samples, plan), {0, 4})  # block 0, and the block after A0; not A1 (no runtime use)

    def test_the_paired_table_restricts_a0_to_the_prompts_the_arm_allowed(self):
        rows = {(d["arm"], d["browser"], d["interface"]): d for d in self.record["aggregates"]["paired"]}
        a4 = rows[("A4", "chrome", "chatgpt-conversation")]
        self.assertEqual(a4["p50"], 70.0)  # the fixture's arm cost is exactly 70 ms for every pair
        self.assertLess(a4["n_pairs"], 12)  # blocked sends are not paired
        self.assertEqual(a4["n_pairs"], a4["n_arm_receiver"])
        self.assertEqual(a4["ci95"]["p50"], [70.0, 70.0])
        self.assertEqual(self.record["aggregates"]["delta_to_a0"][0]["paired"], False)

    def test_both_sensitivity_tables_are_paired_and_the_headline_keeps_every_send(self):
        agg = self.record["aggregates"]
        self.assertEqual(agg["samples_first_send_after_runtime_start"], 2)  # only A2 follows A0 in repeat 2, one per browser
        self.assertEqual(agg["samples_first_send_of_subblock"], 20 * 2)     # 20 blocks x 2 interfaces (one browser pair of repeats)
        head = {(d["arm"], d["browser"], d["interface"]): d for d in agg["paired"]}
        runtime = {(d["arm"], d["browser"], d["interface"]): d for d in agg["paired_sensitivity_runtime_start"]}
        sub = {(d["arm"], d["browser"], d["interface"]): d for d in agg["paired_sensitivity_subblock_first"]}
        key = ("A2", "chrome", "chatgpt-conversation")
        self.assertEqual(head[key]["n_first_send_excluded"], 0)
        self.assertEqual(runtime[key]["n_first_send_excluded"], 1)
        self.assertEqual(runtime[key]["n_pairs"], head[key]["n_pairs"] - 1)
        # (b): every sub-block loses its first send, in every arm and interface
        self.assertEqual(sub[key]["n_first_send_excluded"], 2)  # one per repeat
        self.assertEqual(sub[key]["n_pairs"], head[key]["n_pairs"] - 2)
        self.assertTrue(all(d["excluded_sends"] == "subblock_first" for d in sub.values()))
        self.assertIn("ci95", sub[key])
        self.assertEqual(check_record(self.record), [])

    def test_the_first_send_flags_and_medians(self):
        extras, samples = self.record["sample_extras"], self.record["samples"]
        firsts = [i for i, e in enumerate(extras) if e["first_send_of_subblock"]]
        self.assertEqual(len(firsts), len({(s["block"], s["interface"]) for s in samples}))
        self.assertTrue(all(extras[i]["first_send_of_subblock"] for i in rep.subblock_firsts(samples)))
        med = self.record["aggregates"]["first_send_medians"]
        self.assertEqual(set(med), set(ovh.ARM_ORDER))
        self.assertGreater(med["A4"]["first"]["n"], 0)
        self.assertEqual(set(self.record["aggregates"]["tail_first_share"]), {"A1", "A2", "A3", "A4", "A0"} & set(self.record["aggregates"]["tail_first_share"]))
        bad = copy.deepcopy(self.record)
        bad["sample_extras"][firsts[1]]["first_send_of_subblock"] = False
        self.assertTrue(any("first_send_of_subblock differs" in p for p in check_record(bad)))

    def test_notes_get_their_numbers_from_the_data(self):
        record = make_record(samples=self.samples, wrong=self.wrong)
        record2 = rep.build_record(self.samples, make_meta(), "20261208", RESAMPLES, make_blocks(), MIX_OK,
                                   {"notes": ["first sends: @FIRST_SEND_MEDIANS@ | tail: @TAIL_FIRST_SHARE@"]},
                                   make_tap(self.samples, MIX_OK, self.wrong))
        self.assertNotIn("@", record2["notes"][0])
        self.assertIn("first sends", record2["notes"][0])
        self.assertIn("A4: first sends", record2["notes"][0])
        del record


class TapReconciliationTests(unittest.TestCase):
    @staticmethod
    def with_discard(k=7, block_index=2):
        samples = make_samples()
        meta = make_meta()
        meta["pauses"] = [{"block": block_index, "attempt": 1, "phase": "during_subblock", "reasons": ["x"], "discarded_samples": k,
                           "at_utc": "t"}]
        tap = make_tap(samples, MIX_OK, extras=k)
        return samples, meta, tap

    def test_the_unmatched_entries_equal_the_replayed_discarded_sends(self):
        plan = make_plan()
        block = next(b for b in plan if ovh.ARMS[b["arm"]]["request"])
        samples, meta, tap = self.with_discard(7, block["index"])
        record = rep.build_record(samples, meta, "20261208", RESAMPLES, make_blocks(), MIX_OK, None, tap)
        rec = record["tap_reconciliation"]
        self.assertEqual((rec["unmatched_entries"], rec["discarded_entries_expected"], rec["discarded_samples_in_request_arms"]), (7, 7, 7))
        self.assertTrue(rec["holds"])
        self.assertEqual(rec["entries_total"], rec["warmup_entries"] + rec["joined_to_samples"] + rec["unmatched_entries"])
        self.assertEqual(rep.check_record(record, mix_rows=MIX_OK, tap=tap), [])
        self.assertIn("Tap reconciliation", rep.render_markdown(record))

    def test_discards_in_arms_that_send_no_request_leave_no_entries_and_the_check_catches_a_mismatch(self):
        a1 = next(b for b in make_plan() if b["arm"] == "A1")
        samples, meta, tap = self.with_discard(60, a1["index"])
        tap = make_tap(samples, MIX_OK)  # no entries for the discarded A1 attempt
        record = rep.build_record(samples, meta, "20261208", RESAMPLES, make_blocks(), MIX_OK, None, tap)
        self.assertEqual(record["tap_reconciliation"]["discarded_samples_total"], 60)
        self.assertEqual(record["tap_reconciliation"]["discarded_entries_expected"], 0)
        self.assertTrue(record["tap_reconciliation"]["holds"])
        short = copy.deepcopy(record)
        short["pauses"][0]["discarded_samples"] = 0  # forget a discarded attempt: the stored numbers no longer re-derive
        short["tap_reconciliation"]["discarded_entries_expected"] = 3
        self.assertTrue(any("tap_reconciliation" in p for p in rep.check_record(short, mix_rows=MIX_OK, tap=tap)))

    def test_a_tap_with_unexplained_entries_does_not_reconcile(self):
        samples = make_samples()
        tap = make_tap(samples, MIX_OK, extras=4)  # four entries, but no pause explains them
        record = rep.build_record(samples, make_meta(), "20261208", RESAMPLES, make_blocks(), MIX_OK, None, tap)
        self.assertFalse(record["tap_reconciliation"]["holds"])
        self.assertTrue(any("tap_reconciliation does not hold" in p for p in rep.check_record(record, mix_rows=MIX_OK, tap=tap)))


class ReportCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.samples = self.tmp / "samples.jsonl"
        self.samples.write_text("".join(json.dumps(s) + "\n" for s in make_samples()), encoding="utf-8")
        (self.tmp / "blocks.jsonl").write_text("".join(json.dumps(b) + "\n" for b in make_blocks()), encoding="utf-8")
        self.meta = self.tmp / "run_meta.json"
        self.out = self.tmp / "research"
        self.mix = self.tmp / "mix.jsonl"
        self.mix.write_text("".join(json.dumps(r) + "\n" for r in MIX_OK), encoding="utf-8")
        meta = make_meta()
        meta["mix_sha256"] = rep.hashlib.sha256(self.mix.read_bytes()).hexdigest()
        self.meta.write_text(json.dumps(meta), encoding="utf-8")
        self.tap = self.tmp / "tap.jsonl"
        self.tap.write_text("".join(json.dumps(e) + "\n" for e in make_tap(make_samples(), MIX_OK)), encoding="utf-8")

    def run_cli(self, *argv):
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            code = rep.main(list(argv))
        return code, err.getvalue()

    def test_build_then_check_round_trips_and_detects_edits(self):
        code, _ = self.run_cli("build", "--samples", str(self.samples), "--meta", str(self.meta), "--out-dir", str(self.out),
                               "--date", "20261208", "--resamples", str(RESAMPLES), "--mix", str(self.mix), "--tap", str(self.tap))
        self.assertEqual(code, 0)
        record = self.out / "e2e-overhead-20261208.json"
        self.assertEqual(self.run_cli("check", "--record", str(record), "--mix", str(self.mix), "--tap", str(self.tap))[0], 0)
        record.write_text(record.read_text(encoding="utf-8").replace('"cpu_pct": 10.0', '"cpu_pct": 11.0', 1), encoding="utf-8")
        code, err = self.run_cli("check", "--record", str(record), "--mix", str(self.mix), "--tap", str(self.tap))
        self.assertEqual(code, 1)
        self.assertIn("FAIL", err)

    def test_build_refuses_to_overwrite_a_record(self):
        args = ("build", "--samples", str(self.samples), "--meta", str(self.meta), "--out-dir", str(self.out),
                "--date", "20261208", "--resamples", str(RESAMPLES), "--mix", str(self.mix), "--tap", str(self.tap))
        self.assertEqual(self.run_cli(*args)[0], 0)
        self.assertEqual(self.run_cli(*args)[0], 2)

    def test_the_committed_record_passes_when_present(self):
        records = sorted((ROOT / "paper" / "research").glob("e2e-overhead-*.json"))
        if not records:
            self.skipTest("no committed E2EOVH record yet")
        mix = ovh.local_root() / "s13f" / "prompt_mix.jsonl"  # the Git-ignored mix; needed to verify the not-a-prompt flags
        if not mix.is_file():
            self.skipTest("the prompt mix is not on this host")
        for record in records:
            self.assertEqual(self.run_cli("check", "--record", str(record), "--mix", str(mix))[0], 0, record.name)


if __name__ == "__main__":
    unittest.main()
