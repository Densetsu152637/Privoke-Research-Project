"""Mechanics tests for the E2EOVH harness (Stage 13f-1): fakes only, no browser, no runtime, no real timing.

Covers the host guard (CPU, GPU, foreign workload), the wait-for-idle rule on a fake clock, the discard
and pause on a mid-run guard failure, the deadline record, the A1 no-request rule, the A2-A4 layer
assertions, the refusal of an empty layer list, arm-order reproducibility and the receiver timestamps.
"""

import datetime as dt
import hashlib
import json
import os
import shutil
import sys
import tempfile
import threading
import types
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "evaluation")]

import e2e_evasion as e2e  # noqa: E402
import e2e_overhead as ovh  # noqa: E402
from cross_platform_probes import Capture  # noqa: E402

BLOCK = {"index": 0, "repeat": 1, "browser": "chrome", "arm": "A4"}


def block(arm, index=0, repeat=1, browser="chrome"):
    return {"index": index, "repeat": repeat, "browser": browser, "arm": arm}


def layers_payload(names, statuses=None):
    statuses = statuses or ["ok"] * len(names)
    return [{"layer": n, "status": s, "error": "", "results": [{"action": "ALLOW"}]} for n, s in zip(names, statuses)]


def tap_entry(text, requested=(2, 3, 4), names=("regex", "ner", "semantic"), action="ALLOW", statuses=None, executed=None):
    return {"path": "/AnalyzePrompt", "http_status": 200, "grpc_status": 0, "error": None,
            "request": {"request_id": "r", "layer_values": list(requested), "layers": [], "text_sha256": "x", "text_chars": len(text)},
            "response": {"request_id": "r", "action": action, "metadata": {e2e.SEMANTIC_CHECKSUM_KEY: "good"},
                         "layers": layers_payload(executed or names, statuses), "error": "", "evidence": None}}


def measurement(arm_block, entries=(), submit=1000.0, receiver=1050.0, decision=None, disposition="ORIGINAL_REQUEST_HANDED_OFF"):
    messages = []
    if decision is not None:
        messages = [{"type": "ANALYZE_RESULT", "action": "BLOCK", "t": decision}]
    if disposition:
        messages.append({"type": "ANALYZE_OUTCOME", "disposition": disposition})
    return {"reply": {"outcome": {"messages": messages, "tSubmitMs": submit}}, "tap_entries": list(entries),
            "receiver_ms": [] if receiver is None else [receiver], "cpu_pct": 12.0, "rss_mb": 900.0,
            "cpu_pct_browser": 5.0, "rss_mb_browser": 300.0, "cpu_pct_runtime": 7.0, "rss_mb_runtime": 600.0}


PROMPT = {"id": "p1", "class": "benign", "text": "synthetic"}
LOAD = {"cpu_pct": 3.0, "gpu_pct": 1.0, "gpu_checked": True, "docker_checked": True, "foreign_workloads": 0, "window_s": 3, "at_utc": "t",
        "enforced": True, "probe": "pre-subblock"}


class FakeProbe:
    """Scripted host: ``cpu`` and ``gpu`` are the busy percentages the next windows will read."""

    def __init__(self, cpu=3.0, gpu=1.0, procs=None, containers=(), step=1000):
        self.cpu, self.gpu, self.containers, self.step = cpu, gpu, list(containers), step
        self.procs, self.total, self.idle = procs or [], 0, 0

    def cpu_times(self):
        self.total += self.step
        self.idle += int(self.step * (1 - self.cpu / 100.0))
        return self.idle, self.total

    def gpu_util(self):
        return self.gpu

    def processes(self):
        return list(self.procs)

    def docker_containers(self):
        return [dict(c) for c in self.containers]


class FakeClock:
    def __init__(self, start=1_000_000.0):
        self.t = start

    def now(self):
        return self.t

    def sleep(self, seconds):
        self.t += seconds


def guard_for(probe, clock=None, roots=(100,), **kwargs):
    clock = clock or FakeClock()
    return HostGuardFactory(probe, clock, set(roots), **kwargs), clock


def HostGuardFactory(probe, clock, roots, **kwargs):
    return ovh.HostGuard(probe, lambda: roots, sleep=clock.sleep, clock=clock.now, **kwargs)


class GuardTests(unittest.TestCase):
    def test_idle_host_passes(self):
        guard, _ = guard_for(FakeProbe())
        result = guard.check(5)
        self.assertTrue(result["passed"])
        self.assertTrue(result["gpu_checked"])
        self.assertEqual(result["reasons"], [])

    def test_cpu_above_25_percent_fails(self):
        result = guard_for(FakeProbe(cpu=40.0))[0].check(5)
        self.assertFalse(result["passed"])
        self.assertIn("system cpu", result["reasons"][0])

    def test_cpu_exactly_at_the_limit_passes(self):
        self.assertTrue(guard_for(FakeProbe(cpu=25.0))[0].check(4)["passed"])

    def test_gpu_above_15_percent_fails(self):
        result = guard_for(FakeProbe(gpu=60.0))[0].check(5)
        self.assertFalse(result["passed"])
        self.assertTrue(any("gpu" in r for r in result["reasons"]))

    def test_missing_gpu_is_skipped_and_recorded(self):
        result = guard_for(FakeProbe(gpu=None))[0].check(3)
        self.assertTrue(result["passed"])
        self.assertFalse(result["gpu_checked"])
        self.assertFalse(ovh.HostGuard.load_record(result, "x")["gpu_checked"])

    def test_active_foreign_python_fails_but_an_idle_one_and_our_own_do_not(self):
        clock = FakeClock()
        busy = {"pid": 500, "ppid": 1, "name": "python.exe"}

        class Probe(FakeProbe):
            calls = 0

            def processes(self):
                self.calls += 1
                grown = 10.0 * self.calls  # ten cpu seconds per call: busy all through the window
                return [ovh.ProcInfo(500, 1, "python.exe", grown, 1),       # foreign and active
                        ovh.ProcInfo(501, 1, "python.exe", 0.0, 1),         # foreign and idle
                        ovh.ProcInfo(100, 1, "python.exe", grown, 1),       # the harness itself
                        ovh.ProcInfo(101, 100, "python.exe", grown, 1)]     # its child (supervisor)
        result = guard_for(Probe(), clock)[0].check(5)
        self.assertFalse(result["passed"])
        self.assertEqual([f["pid"] for f in result["foreign_workloads"]], [500])
        quiet = guard_for(FakeProbe(procs=[ovh.ProcInfo(501, 1, "python.exe", 0.0, 1)]))[0].check(5)
        self.assertTrue(quiet["passed"])
        del busy

    def test_cargo_and_docker_clients_fail(self):
        for name in ("cargo.exe", "rustc.exe", "docker.exe"):
            guard, _ = guard_for(FakeProbe(procs=[ovh.ProcInfo(700, 1, name, 0.0, 1)]))
            self.assertFalse(guard.check(3)["passed"], name)

    def test_a_same_name_foreign_container_blocks_and_the_recorded_own_id_passes(self):
        own, stale = "a" * 64, "b" * 64
        same_name_stale = {"id": stale, "name": "model-streaming-service"}
        own_container = {"id": own, "name": "s13f-model-streaming-service"}
        for kwargs in ({}, {"own_container_ids": lambda: {own}}):  # no recorded id, then the recorded one
            guard, _ = guard_for(FakeProbe(containers=[same_name_stale]), **kwargs)
            result = guard.check(3)
            self.assertFalse(result["passed"])
            self.assertEqual(result["other_containers"], ["model-streaming-service(" + "b" * 12 + ")"])
            self.assertIn("foreign docker containers", result["reasons"][-1])
            self.assertIn("same-named", result["reasons"][-1])
        guard, _ = guard_for(FakeProbe(containers=[own_container]), own_container_ids=lambda: {own})
        self.assertTrue(guard.check(3)["passed"])
        both, _ = guard_for(FakeProbe(containers=[own_container, same_name_stale]), own_container_ids=lambda: {own})
        self.assertFalse(both.check(3)["passed"])
        # even a container that happens to carry our name is foreign unless its id was recorded
        impostor, _ = guard_for(FakeProbe(containers=[{"id": stale, "name": "s13f-model-streaming-service"}]),
                                own_container_ids=lambda: {own})
        self.assertFalse(impostor.check(3)["passed"])

    def test_own_ids_come_from_explicit_values_or_compose_labels_only(self):
        probe = SimpleNamespace(compose_container_ids=lambda project, service: ["C" * 64] if project == ovh.STACK_PROJECT else [])
        args = SimpleNamespace(own_container_id=[], stack=True, stack_project=ovh.STACK_PROJECT)
        self.assertEqual(ovh.own_container_ids(probe, args), {"c" * 64})
        self.assertEqual(ovh.own_container_ids(probe, SimpleNamespace(own_container_id=["D" * 64], stack=True,
                                                                      stack_project="x")), {"d" * 64})
        self.assertEqual(ovh.own_container_ids(probe, SimpleNamespace(own_container_id=[], stack=False, stack_project="x")), set())
        self.assertEqual(ovh.own_container_ids(probe, SimpleNamespace(own_container_id=[], stack=True, stack_project="other")), set())

    def test_every_arm_uses_the_end_to_end_label_and_a3_selection_is_a_separate_field(self):
        self.assertTrue(all(a["scope_label"] == "product pipeline (installed extension, end to end)" for a in ovh.ARMS.values()))
        self.assertEqual(ovh.ARMS["A3"]["layer_selection"], "semantic layer only")
        sample = ovh.make_sample(block("A3"), "i1", PROMPT, measurement(None, [tap_entry("x", (4,), ("semantic",))]), LOAD, "good")
        self.assertEqual((sample["scope_label"], sample["layer_selection"]),
                         ("product pipeline (installed extension, end to end)", "semantic layer only"))

    def test_the_stack_commands_use_a_dedicated_project_and_container_name(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"S13_LOCAL_INPUTS_ROOT": tmp}):
            commands = ovh.stack_commands(Path(tmp) / "s13f" / "stack", Path(tmp) / "releases")
            self.assertIn("-p privoke-s13f-e2e", commands["up"])
            self.assertIn("compose.name.yml", commands["up"])
            self.assertEqual(commands["container_name"], "s13f-model-streaming-service")
            self.assertIn("container_name: s13f-model-streaming-service", (Path(tmp) / "s13f" / "stack" / "compose.name.yml").read_text())

    def test_ignored_names_are_recorded_exemptions(self):
        probe = FakeProbe(procs=[ovh.ProcInfo(700, 1, "cargo.exe", 0.0, 1)])
        guard, _ = guard_for(probe, ignore_names=("cargo",))
        self.assertTrue(guard.check(3)["passed"])

    def test_smoke_mode_records_but_does_not_enforce(self):
        guard, _ = guard_for(FakeProbe(cpu=90.0), enforce=False)
        result = guard.check(3)
        self.assertTrue(result["passed"])
        self.assertFalse(result["would_pass"])
        self.assertFalse(result["enforced"])

    def test_descendants_walk_the_process_tree(self):
        table = [ovh.ProcInfo(1, 0, "a", 0, 0), ovh.ProcInfo(2, 1, "b", 0, 0), ovh.ProcInfo(3, 2, "c", 0, 0),
                 ovh.ProcInfo(4, 9, "d", 0, 0)]
        self.assertEqual(ovh.descendants(table, {1}), {1, 2, 3})


class ScriptedGuard:
    """A guard whose successive judgements follow ``script`` (True passes); ticks advance nothing by themselves."""

    def __init__(self, script, clock, window=5.0):
        self.script, self.clock, self.window, self.calls, self.begins, self.ticks = list(script), clock, window, 0, 0, 0

    def _result(self, window_s):
        self.calls += 1
        passed = self.script.pop(0) if self.script else True
        return {"passed": passed, "reasons": [] if passed else ["system cpu 80.0% > 25%"], "cpu_pct": 1.0, "gpu_pct": 1.0,
                "gpu_checked": True, "docker_checked": True, "foreign_workloads": [], "other_containers": [],
                "window_s": window_s, "at_utc": "t", "enforced": True, "would_pass": passed}

    def begin(self):
        self.begins += 1

    def tick(self):
        self.ticks += 1

    def due(self):
        return False

    def collect(self, **options):
        return self._result(60.0)

    def check(self, window_s, **options):
        self.clock.sleep(window_s)
        return self._result(window_s)


class WaitForIdleTests(unittest.TestCase):
    def test_every_second_of_ten_consecutive_minutes_is_measured(self):
        clock = FakeClock()
        guard = ScriptedGuard([True] * 100, clock)
        result = ovh.wait_for_idle(guard, clock.now, clock.sleep, clock.now() + 3 * 3600)
        self.assertTrue(result["started"])
        self.assertEqual(result["polls"], 10)
        self.assertEqual(result["idle_for_s"], 600.0)
        self.assertEqual(result["waited_s"], 600.0)
        self.assertEqual(guard.begins, 10)
        self.assertEqual(guard.ticks, 10 * 12)  # a tick every 5 s inside each 60 s interval: no gap between intervals

    def test_a_failed_interval_resets_the_streak(self):
        clock = FakeClock()
        script = [True] * 5 + [False] + [True] * 100  # 5 passing minutes, a failure, then a full 10
        result = ovh.wait_for_idle(ScriptedGuard(script, clock), clock.now, clock.sleep, clock.now() + 3 * 3600)
        self.assertTrue(result["started"])
        self.assertEqual(result["failed_polls"], 1)
        self.assertEqual(result["waited_s"], 16 * 60.0)

    def test_deadline_gives_a_clean_not_started_record(self):
        clock = FakeClock()
        result = ovh.wait_for_idle(ScriptedGuard([False] * 10_000, clock), clock.now, clock.sleep, clock.now() + 3600)
        self.assertFalse(result["started"])
        self.assertIn("never idle", result["reason"])
        self.assertGreater(result["failed_polls"], 0)
        self.assertEqual(result["last_reasons"], ["system cpu 80.0% > 25%"])

    def test_default_deadline_is_nine_local_the_next_morning(self):
        evening = dt.datetime(2026, 12, 7, 22, 30)
        self.assertEqual(ovh.default_deadline(evening), dt.datetime(2026, 12, 8, 9, 0))
        early = dt.datetime(2026, 12, 8, 2, 0)
        self.assertEqual(ovh.default_deadline(early), dt.datetime(2026, 12, 8, 9, 0))
        self.assertEqual(ovh.default_deadline(dt.datetime(2026, 12, 8, 9, 0)), dt.datetime(2026, 12, 9, 9, 0))
        explicit = ovh.parse_deadline("2026-12-08T07:30:00", evening)
        self.assertEqual(explicit.replace(tzinfo=None), dt.datetime(2026, 12, 8, 7, 30))


class RunBlocksTests(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.written = []

    def sink(self, blk, samples, record):
        self.written.append((blk["index"], list(samples), record))

    def test_a_mid_block_guard_failure_discards_the_block_pauses_and_retries(self):
        blocks = [block("A2", 0), block("A3", 1)]
        attempts = []

        def execute(blk, pre, attempt):
            attempts.append((blk["index"], attempt))
            if blk["index"] == 0 and attempt == 1:
                raise ovh.GuardTripped("post_subblock", {"reasons": ["gpu 80.0% > 15%"]}, discarded=17)
            return [{"b": blk["index"], "attempt": attempt}], {"block": blk["index"]}
        state = {"pauses": []}
        idle_calls = []

        def wait_idle():
            idle_calls.append(1)
            self.clock.sleep(900)
            return {"started": True, "polls": 11, "failed_polls": 0, "waited_s": 900.0}
        guard = ScriptedGuard([True] * 20, self.clock)
        status = ovh.run_blocks(blocks, execute, guard, wait_idle, self.sink, state, self.clock.now, True, self.clock.now() + 1e6)
        self.assertEqual(status, "completed")
        self.assertEqual(attempts, [(0, 1), (0, 2), (1, 1)])
        self.assertEqual([w[1][0]["attempt"] for w in self.written], [2, 1])  # attempt 1's samples never reach the sink
        self.assertEqual(len(state["pauses"]), 1)
        pause = state["pauses"][0]
        self.assertEqual((pause["block"], pause["phase"], pause["discarded_samples"]), (0, "post_subblock", 17))
        self.assertEqual(pause["reasons"], ["gpu 80.0% > 15%"])
        self.assertTrue(pause["idle_wait"]["started"])
        self.assertEqual(len(idle_calls), 1)

    def test_a_failed_guard_before_a_block_pauses_and_gives_up_at_the_deadline(self):
        state = {"pauses": []}
        waits = []

        def wait_idle():
            waits.append(1)
            return {"started": False, "reason": "host never idle before the deadline", "polls": 3, "failed_polls": 3}
        guard = ScriptedGuard([False], self.clock)
        status = ovh.run_blocks([block("A2")], lambda *a: ([], {}), guard, wait_idle, self.sink, state, self.clock.now, True, 0)
        self.assertEqual(status, "deadline")
        self.assertEqual(self.written, [])
        self.assertEqual(state["pauses"][0]["phase"], "pre_block")

    def test_without_wait_for_idle_a_failure_stops_the_run(self):
        state = {"pauses": []}
        guard = ScriptedGuard([False], self.clock)
        with self.assertRaises(ovh.HostBusy):
            ovh.run_blocks([block("A2")], lambda *a: ([], {}), guard, lambda: {}, self.sink, state, self.clock.now, False, 0)
        self.assertEqual(len(state["pauses"]), 1)

    def test_completed_blocks_are_skipped_on_resume(self):
        ran = []
        blocks = [block("A2", 0), block("A3", 1)]
        ovh.run_blocks(blocks, lambda b, p, a: (ran.append(b["index"]) or [], {}), ScriptedGuard([True] * 5, self.clock),
                       lambda: {}, self.sink, {"pauses": []}, self.clock.now, False, 0, done={("chrome", "A2", 1)})
        self.assertEqual(ran, [1])


class FakeEnv:
    def __init__(self, entries_for=None, trip_after=None):
        self.opened, self.closed, self.sent = [], 0, 0
        self.entries_for = entries_for or (lambda arm, text: [])

    def launch(self, blk):
        return {"product": "Fake/1"}

    def warmup(self, blk):
        return {"ready": True}

    def open_page(self, interface):
        self.opened.append(interface)

    def calibrate(self, interface):
        self.calibrations = getattr(self, "calibrations", 0) + 1
        return {"offset_ms": 1.0 + 0.1 * self.calibrations, "rtt_ms": 0.8}

    def foreign(self):
        return {"measured": True, "requests": []}

    def send(self, blk, interface, prompt, send_id):
        self.sent += 1
        return measurement(blk, self.entries_for(blk["arm"], prompt["text"]))

    def close(self):
        self.closed += 1


class FakeSubGuard:
    """``results`` scripts the quiet probes (pre and post of each sub-block); ``interval`` the whole-sub-block judgement."""

    def __init__(self, results, interval=None, gpu_ticks=None):
        self.results, self.interval, self.calls, self.collected = list(results), list(interval or []), 0, []
        self.gpu_ticks, self.slept, self.enforce = list(gpu_ticks or []), [], True

    def _result(self, passed):
        return {"passed": passed, "reasons": [] if passed else ["gpu 90.0% > 15%"], "cpu_pct": 2.0, "cpu_external_pct": 1.0,
                "gpu_pct": 90.0 if not passed else 1.0, "gpu_checked": True, "docker_checked": True, "gpu_enforced": True,
                "foreign_workloads": [], "other_containers": [], "window_s": 3, "at_utc": "t", "enforced": True}

    def check(self, window_s, **options):
        self.calls += 1
        return self._result(self.results.pop(0) if self.results else True)

    def begin(self):
        pass

    def sleep(self, seconds):
        self.slept.append(seconds)

    def due(self):
        return bool(self.gpu_ticks)

    def tick(self):
        return self.gpu_ticks.pop(0) if self.gpu_ticks else None

    def collect(self, **options):
        self.collected.append(options)
        return self._result(self.interval.pop(0) if self.interval else True)


class ExecuteBlockTests(unittest.TestCase):
    PROMPTS = [{"id": f"p{i}", "class": "benign" if i % 2 else "sensitive", "text": f"synthetic {i}"} for i in range(4)]

    def test_a_block_yields_one_sample_per_prompt_and_interface_and_closes_the_browser(self):
        env = FakeEnv()
        samples, record = ovh.execute_block(block("A1"), env, FakeSubGuard([]), self.PROMPTS, ["i1", "i2"], 7, None)
        self.assertEqual(len(samples), 8)
        self.assertEqual(env.closed, 1)
        self.assertEqual(env.opened, ["i1", "i2"])
        self.assertTrue(all(s["host_load_before"]["probe"] == "pre-subblock" and s["host_load_before"]["enforced"] for s in samples))
        self.assertEqual(len(record["probes"]), 6)  # pre, interval, post per interface
        self.assertEqual([s["prompt_id"] for s in samples[:4]], ovh.prompt_order(7, "chrome", "A1", 1, "i1", [p["id"] for p in self.PROMPTS]))

    def test_the_interval_is_judged_per_subblock_and_gpu_is_enforced_in_every_arm(self):
        guard = FakeSubGuard([])
        ovh.execute_block(block("A1"), FakeEnv(), guard, self.PROMPTS, ["i1"], 7, None)
        ovh.execute_block(block("A3"), FakeEnv(entries_for=lambda arm, text: [tap_entry(text, (4,), ("semantic",))]), guard,
                          self.PROMPTS, ["i1"], 7, "good")
        self.assertEqual(guard.collected, [{"gpu_enforced": True, "subtract_own": True}] * 2)  # GPU is enforced in every arm

    def test_a_failed_interval_discards_the_subblock(self):
        env = FakeEnv()
        with self.assertRaises(ovh.GuardTripped) as caught:
            ovh.execute_block(block("A1"), env, FakeSubGuard([], interval=[False]), self.PROMPTS, ["i1"], 7, None)
        self.assertEqual((caught.exception.phase, caught.exception.discarded), ("during_subblock", 4))
        self.assertEqual(env.closed, 1)

    def test_each_subblock_records_clock_calibrations_and_the_foreign_requests(self):
        samples, record = ovh.execute_block(block("A1"), FakeEnv(), FakeSubGuard([]), self.PROMPTS, ["i1", "i2"], 7, None)
        self.assertEqual(len(record["calibrations"]), 2)
        self.assertAlmostEqual(record["calibrations"][0]["drift_ms"], 0.1, places=3)
        self.assertEqual(record["foreign"], {"measured": True, "requests": []})

    def test_a_failed_post_probe_trips_with_the_discard_count_and_still_closes_the_browser(self):
        env = FakeEnv()
        with self.assertRaises(ovh.GuardTripped) as caught:
            ovh.execute_block(block("A1"), env, FakeSubGuard([True, False]), self.PROMPTS, ["i1", "i2"], 7, None)
        self.assertEqual(caught.exception.phase, "post_subblock")
        self.assertEqual(caught.exception.discarded, 4)
        self.assertEqual(env.closed, 1)

    def test_a_layer_mismatch_aborts_the_run(self):
        env = FakeEnv(entries_for=lambda arm, text: [tap_entry(text, requested=(2, 3), names=("regex", "ner"))])
        with self.assertRaises(e2e.RunAborted):
            ovh.execute_block(block("A4"), env, FakeSubGuard([]), self.PROMPTS, ["i1"], 7, "good")
        self.assertEqual(env.closed, 1)

    def test_consecutive_error_rows_abort(self):
        env = FakeEnv()
        with self.assertRaises(e2e.RunAborted):
            ovh.execute_block(block("A2"), env, FakeSubGuard([]), self.PROMPTS, ["i1"], 7, None, max_consecutive_errors=3)


class SampleTests(unittest.TestCase):
    def test_a0_and_a1_send_no_request(self):
        for arm in ("A0", "A1"):
            sample = ovh.make_sample(block(arm), "i1", PROMPT, measurement(None, disposition=None), LOAD)
            self.assertFalse(sample["request_sent"])
            self.assertEqual(sample["layers_executed"], {})
            self.assertIsNone(sample["error"])
            self.assertEqual(sample["latency_ms"], 50.0)
            self.assertEqual(sample["latency_kind"], "receiver")
            with self.assertRaises(e2e.LayerMismatchError):
                ovh.make_sample(block(arm), "i1", PROMPT, measurement(None, [tap_entry("x")]), LOAD)

    def test_a0_with_extension_messages_is_an_error_row(self):
        m = measurement(None, disposition=None)
        m["reply"]["outcome"]["messages"].append({"type": "ANALYZE_PROMPT", "t": 1})
        self.assertIn("unexpected_page_messages", ovh.make_sample(block("A0"), "i1", PROMPT, m, LOAD)["error"])

    def test_the_arms_assert_exactly_their_layers(self):
        cases = {"A2": ((2, 3), ("regex", "ner")), "A3": ((4,), ("semantic",)), "A4": ((2, 3, 4), ("regex", "ner", "semantic"))}
        for arm, (requested, names) in cases.items():
            entry = tap_entry("x", requested, names)
            sample = ovh.make_sample(block(arm), "i1", PROMPT, measurement(None, [entry]), LOAD, "good")
            self.assertTrue(sample["request_sent"])
            self.assertEqual(list(sample["layers_executed"]), list(names))
            self.assertIsNone(sample["error"])
            wrong_request = tap_entry("x", (2,), ("regex",))
            with self.assertRaises(e2e.LayerMismatchError):
                ovh.make_sample(block(arm), "i1", PROMPT, measurement(None, [wrong_request]), LOAD, "good")
        full_but_asked_for_a2 = tap_entry("x", (2, 3), ("regex", "ner", "semantic"))
        with self.assertRaises(e2e.LayerMismatchError):
            ovh.make_sample(block("A2"), "i1", PROMPT, measurement(None, [full_but_asked_for_a2]), LOAD, "good")

    def test_semantic_only_may_not_skip_and_a_wrong_model_identity_aborts(self):
        skipped = tap_entry("x", (4,), ("semantic",), statuses=["skipped"])
        with self.assertRaises(e2e.LayerMismatchError):
            ovh.make_sample(block("A3"), "i1", PROMPT, measurement(None, [skipped]), LOAD, "good")
        with self.assertRaises(e2e.LayerMismatchError):
            ovh.make_sample(block("A3"), "i1", PROMPT, measurement(None, [tap_entry("x", (4,), ("semantic",))]), LOAD, "other")

    def test_regex_first_skip_is_allowed_for_a4(self):
        entry = tap_entry("x", (2, 3, 4), ("regex", "ner", "semantic"), statuses=["ok", "skipped", "skipped"])
        self.assertIsNone(ovh.make_sample(block("A4"), "i1", PROMPT, measurement(None, [entry]), LOAD, "good")["error"])

    def test_an_empty_layer_request_is_refused(self):
        with self.assertRaises(e2e.LayerConfigError):
            ovh.make_sample(block("A2"), "i1", PROMPT, measurement(None, [tap_entry("x", (), ("regex", "ner"))]), LOAD)
        with self.assertRaises(e2e.LayerConfigError):
            ovh.check_arm_config("A2", {"request": True, "extension": True, "layers": (), "toggles": {}})
        with self.assertRaises(e2e.LayerConfigError):
            ovh.check_arm_config("A1", {"request": False, "extension": True, "layers": ("regex",), "toggles": {}})
        with self.assertRaises(e2e.LayerConfigError):
            ovh.check_arm_config("A2", {"request": True, "extension": True, "layers": ("regex",),
                                        "toggles": {"regex": True, "ner": True, "llm": False}})
        for arm in ovh.ARMS:
            ovh.check_arm_config(arm)

    def test_blocked_sends_use_the_decision_time(self):
        entry = tap_entry("x", action="BLOCK")
        sample = ovh.make_sample(block("A4"), "i1", PROMPT, measurement(None, [entry], receiver=None, decision=1080.0,
                                                                         disposition="BLOCKED_LOCALLY"), LOAD, "good")
        self.assertEqual((sample["latency_ms"], sample["latency_kind"], sample["decision"]), (80.0, "decision", "BLOCK"))
        self.assertIsNone(sample["error"])

    def test_a_disposition_that_contradicts_the_receiver_is_an_error(self):
        sample = ovh.make_sample(block("A1"), "i1", PROMPT, measurement(None, disposition="BLOCKED_LOCALLY"), LOAD)
        self.assertIn("disposition_receiver_mismatch", sample["error"])

    def test_the_sample_has_exactly_the_documented_fields(self):
        sample = ovh.make_sample(block("A2"), "i1", PROMPT, measurement(None, [tap_entry("x", (2, 3), ("regex", "ner"))]), LOAD)
        self.assertEqual(set(sample), set(ovh.SAMPLE_FIELDS))
        self.assertNotIn("text", sample)


class PlanTests(unittest.TestCase):
    def test_arm_order_is_reproducible_from_the_seed(self):
        first = ovh.arm_order(20261207, "chrome", 1)
        self.assertEqual(first, ovh.arm_order(20261207, "chrome", 1))
        self.assertEqual(sorted(first), sorted(ovh.ARM_ORDER))
        orders = {tuple(ovh.arm_order(20261207, b, r)) for b in ("chrome", "edge") for r in range(1, 6)}
        self.assertGreater(len(orders), 3)
        self.assertNotEqual({tuple(ovh.arm_order(s, "chrome", 1)) for s in range(30)}, {tuple(first)})

    def test_the_plan_is_deterministic_and_covers_every_cell(self):
        plan = ovh.plan_blocks(5, ["chrome", "edge"], 5)
        self.assertEqual(plan, ovh.plan_blocks(5, ["chrome", "edge"], 5))
        self.assertEqual(len(plan), 50)
        self.assertEqual(len({ovh.block_key(b) for b in plan}), 50)
        self.assertEqual([b["index"] for b in plan], list(range(50)))
        self.assertNotEqual(plan, ovh.plan_blocks(6, ["chrome", "edge"], 5))

    def test_arms_parse_and_refuse_unknown(self):
        self.assertEqual(ovh.parse_arms("a4, A2"), ("A2", "A4"))
        with self.assertRaises(ovh.OverheadError):
            ovh.parse_arms("A9")


class ReceiverTimestampTests(unittest.TestCase):
    def test_arrivals_are_stamped_and_attributed_by_send_id(self):
        ticks = iter([5_000_000_000, 7_000_000_000])
        captures = ovh.TimedCaptures(clock_ns=lambda: next(ticks))
        receiver = SimpleNamespace(lock=threading.Lock(), captures=captures)
        captures.append(Capture("s1", "chatgpt.com", "POST", "/", "application/json", b"{}"))
        captures.append(Capture("s2", "chatgpt.com", "POST", "/", "application/json", b"{}"))
        self.assertEqual(ovh.arrivals_for(receiver, "s1"), [5000.0])
        self.assertEqual(ovh.arrivals_for(receiver, "s2"), [7000.0])
        captures.clear()
        self.assertEqual(ovh.arrivals_for(receiver, "s1"), [])


class ProcessSafetyTests(unittest.TestCase):
    def test_an_orphan_whose_dead_parents_pid_was_reused_is_not_a_descendant(self):
        harness = ovh.ProcInfo(100, 1, "python.exe", 0.0, 1, created=1000)
        child = ovh.ProcInfo(101, 100, "node.exe", 0.0, 1, created=1500)          # a real child, born after the harness
        orphan = ovh.ProcInfo(50, 100, "python.exe", 0.0, 1, created=500)        # older than pid 100's current owner
        grandchild = ovh.ProcInfo(51, 50, "x.exe", 0.0, 1, created=600)           # hangs off the orphan
        table = [harness, child, orphan, grandchild]
        self.assertEqual(ovh.descendants(table, {100}), {100, 101})

    def test_stop_children_never_terminates_the_orphan_or_a_changed_pid(self):
        me = os.getpid()
        table = [ovh.ProcInfo(me, 1, "python.exe", 0.0, 1, created=1000),
                 ovh.ProcInfo(201, me, "node.exe", 0.0, 1, created=1100),
                 ovh.ProcInfo(202, me, "chrome.exe", 0.0, 1, created=1200),
                 ovh.ProcInfo(203, me, "old.exe", 0.0, 1, created=10)]           # PID-reuse orphan
        terminated = []

        class Probe:
            def processes(self):
                return table

            def terminate(self, pid, created):
                if pid == 202:
                    return False  # its creation time changed between the snapshot and the kill
                terminated.append((pid, created))
                return True
        result = ovh.stop_children(Probe())
        self.assertEqual(terminated, [(201, 1100)])
        self.assertEqual([k["pid"] for k in result["terminated"]], [201])
        self.assertEqual([k["pid"] for k in result["skipped_changed_or_gone"]], [202])
        self.assertNotIn(203, [k["pid"] for k in result["terminated"] + result["skipped_changed_or_gone"]])

    def test_the_guards_own_tree_uses_the_same_creation_check(self):
        table = [ovh.ProcInfo(100, 1, "python.exe", 0.0, 1, created=1000), ovh.ProcInfo(50, 100, "python.exe", 50.0, 1, created=500)]
        clock = FakeClock()

        class Probe(FakeProbe):
            def processes(self):
                return [ovh.ProcInfo(p.pid, p.ppid, p.name, p.cpu_s * self.n, 1, p.created) for p in table]
            n = 0
            def cpu_times(self):
                self.n += 1
                return super().cpu_times()
        guard = ovh.HostGuard(Probe(), lambda: {100}, sleep=clock.sleep, clock=clock.now)
        result = guard.check(3)
        self.assertEqual([f["pid"] for f in result["foreign_workloads"]], [50])  # not ours, and busy python: foreign


class SupervisorStopTests(unittest.TestCase):
    class Sup:
        def __init__(self, process="p"):
            self.process, self.stopped = process, 0

        def stop(self, wait=True):
            self.stopped += 1
            self.process = None

    def test_a_runtime_that_does_not_stop_aborts_the_run(self):
        sup = self.Sup()
        with self.assertRaises(e2e.HarnessError) as caught:
            ovh.stop_supervisor(sup, lambda predicate, timeout: None, port_open=lambda port: port == ovh.e2e.DETECTOR_PORT, timeout=1)
        self.assertIn(str(ovh.e2e.DETECTOR_PORT), str(caught.exception))
        ovh.stop_supervisor(self.Sup(), lambda predicate, timeout: None, port_open=lambda port: False)

    def test_an_old_process_holding_the_ports_blocks_any_start_or_stop_without_a_process(self):
        with self.assertRaises(e2e.HarnessError):
            ovh.ensure_runtime_ports_free(lambda port: port == ovh.e2e.UPSTREAM_BRIDGE_PORT)
        ovh.ensure_runtime_ports_free(lambda port: False)
        with self.assertRaises(e2e.HarnessError):
            ovh.stop_supervisor(self.Sup(process=None), lambda p, t: None, port_open=lambda port: True)


class IntervalEvidenceTests(unittest.TestCase):
    STEP = 10_000_000  # one second of all-core time per probe call

    def interval(self, game_rate=0.0, infra_readable=False, user_name="game.exe", system_cpu=70.0):
        class Probe(FakeProbe):
            n = 0

            def processes(self):
                self.n += 1
                rows = [ovh.ProcInfo(100, 1, "python.exe", 0.6 * self.n, 1, 1000),                 # the harness: ours
                        ovh.ProcInfo(300, 1, "vmmem", 3.0 * self.n if infra_readable else 0.0, 1, 900, infra_readable),
                        ovh.ProcInfo(4, 0, "System", 0.0, 0, 0, False),                              # protected, unreadable
                        ovh.ProcInfo(400, 1, user_name, game_rate * self.n, 1, 950)]                 # a readable user process
                return rows
        guard = HostGuard_for(Probe(cpu=system_cpu, step=self.STEP))
        guard.begin()
        for _ in range(3):
            guard.sleep(1)
            guard.tick()
        return guard.collect(subtract_own=True)

    def test_external_load_is_the_sum_over_readable_foreign_processes(self):
        quiet = self.interval(game_rate=0.1)
        self.assertEqual(quiet["external_cpu_estimate"], "foreign_sum")
        self.assertAlmostEqual(quiet["cpu_external_pct"], 10.0, delta=2.5)
        self.assertGreater(quiet["cpu_pct"], 60.0)          # the whole system is busy (our own work) ...
        self.assertTrue(quiet["passed"], quiet["reasons"])  # ... and that is not enforced inside a sub-block
        busy = self.interval(game_rate=0.5)
        self.assertFalse(busy["passed"])
        self.assertIn("readable foreign processes", busy["reasons"][0])
        self.assertAlmostEqual(busy["cpu_external_pct"], 50.0, delta=5.0)

    def test_protected_processes_are_listed_but_neither_counted_nor_a_failure(self):
        result = self.interval(game_rate=0.0)
        self.assertIn("System", result["unreadable"])
        self.assertIn("vmmem", result["unreadable"])
        self.assertTrue(result["passed"])
        self.assertEqual(result["foreign_cpu_s"], 0.0)

    def test_infrastructure_and_our_own_tree_never_count_as_foreign(self):
        result = self.interval(game_rate=0.0, infra_readable=True)
        self.assertEqual(result["foreign_cpu_s"], 0.0)
        self.assertGreater(result["infra_cpu_s"], 0)
        self.assertGreater(result["harness_cpu_s"], 0)
        self.assertIn("cpu_subtraction_pct", result)  # the old subtraction stays as a diagnostic

    def test_a_known_game_or_launcher_is_reported_for_visibility_only(self):
        result = self.interval(game_rate=0.0, user_name="steam.exe")
        self.assertEqual(result["game_processes"], ["steam.exe"])
        self.assertTrue(result["passed"])
        self.assertEqual(self.interval(game_rate=0.0)["game_processes"], [])

    def test_quiet_probes_still_judge_the_whole_system(self):
        guard = HostGuard_for(FakeProbe(cpu=60.0))
        result = guard.check(3)
        self.assertFalse(result["passed"])
        self.assertEqual((result["cpu_judged"], result["external_cpu_estimate"]), ("system", "system"))

    def test_the_smoke_table_lists_cpu_and_infrastructure_readability(self):
        result = self.interval(game_rate=0.1, user_name="steam.exe")
        record = {"block": 0, "browser": "chrome", "arm": "A4", "probes": [
            ovh._probe_summary(result, "chatgpt-conversation", "interval")]}
        table = ovh.format_interval_table(record)
        self.assertIn("games: steam.exe", table)
        self.assertIn("unreadable: System,vmmem", table)
        self.assertIn("foreign_sum", table)
        self.assertIn("foreign%", table)

    def test_smoke_arms_are_parsed_and_named_arms_validated(self):
        self.assertEqual(ovh.parse_arms("A4"), ("A4",))
        with self.assertRaises(ovh.OverheadError):
            ovh.parse_arms("A7")

    def test_gpu_is_enforced_on_the_ticks_between_sends_in_every_arm(self):
        for arm, entries in (("A1", lambda a, t: []), ("A4", lambda a, t: [tap_entry(t)]), ("A3", lambda a, t: [tap_entry(t, (4,), ("semantic",))])):
            guard = FakeSubGuard([], gpu_ticks=[3.0, 4.0, 90.0])
            env = FakeEnv(entries_for=entries)
            with self.assertRaises(ovh.GuardTripped) as caught:
                ovh.execute_block(block(arm), env, guard, ExecuteBlockTests.PROMPTS, ["i1"], 7, "good")
            self.assertEqual(caught.exception.phase, "during_subblock")
            self.assertIn("gpu between sends: 90.0% > 15%", caught.exception.load["reasons"][0])
            self.assertEqual(caught.exception.discarded, 2)  # the third tick came before the third send
            self.assertEqual(guard.slept[:3], [ovh.GPU_SETTLE_SECONDS] * 3)  # read GPU_SETTLE_SECONDS after the send settled
            self.assertEqual(env.closed, 1)

    def test_the_per_tick_gpu_maximum_is_recorded_and_a_quiet_gpu_passes(self):
        guard = FakeSubGuard([], gpu_ticks=[3.0, 9.5])
        samples, record = ovh.execute_block(block("A4"), FakeEnv(entries_for=lambda a, t: [tap_entry(t)]), guard,
                                            ExecuteBlockTests.PROMPTS, ["i1"], 7, "good")
        interval = next(p for p in record["probes"] if p["phase"] == "interval")
        self.assertEqual((interval["gpu_tick_max"], interval["gpu_ticks_between_sends"]), (9.5, 2))
        self.assertEqual(len(samples), 4)

    def test_smoke_does_not_enforce_the_between_send_gpu(self):
        guard = FakeSubGuard([], gpu_ticks=[99.0])
        guard.enforce = False
        samples, _ = ovh.execute_block(block("A1"), FakeEnv(), guard, ExecuteBlockTests.PROMPTS, ["i1"], 7, None)
        self.assertEqual(len(samples), 4)

    def test_the_real_guard_tick_returns_the_gpu_reading(self):
        guard = HostGuard_for(FakeProbe(gpu=42.0))
        self.assertEqual(guard.tick(), 42.0)
        self.assertIsNone(HostGuard_for(FakeProbe(gpu=None)).tick())

    def test_drift_trips_retry_at_once_without_an_idle_wait_and_abort_after_three_in_a_row(self):
        clock = FakeClock()
        waits, attempts = [], []

        def drifting(blk, pre, attempt):
            attempts.append(attempt)
            raise ovh.GuardTripped("clock_drift", {"reasons": ["clock drift 3 ms exceeds 2 ms"]}, 4)
        state = {"pauses": []}
        with self.assertRaises(e2e.RunAborted) as caught:
            ovh.run_blocks([block("A1")], drifting, ScriptedGuard([True] * 9, clock), lambda: waits.append(1) or {"started": True},
                           lambda *a: None, state, clock.now, True, clock.now() + 1e6)
        self.assertEqual((attempts, waits), ([1, 2, 3], []))
        self.assertIn("clock drift", str(caught.exception))
        self.assertEqual([p["phase"] for p in state["pauses"]], ["clock_drift"] * 3)
        status, reason, code = ovh.classify_stop(caught.exception)
        self.assertEqual((status, code), ("aborted", 2))
        self.assertIn("clock drift", reason)

    def test_a_drift_trip_without_wait_for_idle_also_retries_and_other_trips_reset_the_count(self):
        clock = FakeClock()
        sequence = ["clock_drift", "clock_drift", "post_subblock", "clock_drift", "clock_drift"]
        attempts = []

        def execute(blk, pre, attempt):
            attempts.append(attempt)
            if sequence:
                raise ovh.GuardTripped(sequence.pop(0), {"reasons": ["x"]}, 1)
            return [{}], {}
        waits = []
        ovh.run_blocks([block("A1")], execute, ScriptedGuard([True] * 20, clock), lambda: waits.append(1) or {"started": True},
                       lambda *a: None, {"pauses": []}, clock.now, True, clock.now() + 1e6)
        self.assertEqual(len(attempts), 6)   # no abort: the count restarted after the other trip
        self.assertEqual(len(waits), 1)      # only the post_subblock trip waited for the idle host
        with self.assertRaises(ovh.HostBusy):
            ovh.run_blocks([block("A1")], lambda *a: (_ for _ in ()).throw(ovh.GuardTripped("post_subblock", {"reasons": ["x"]})),
                           ScriptedGuard([True] * 3, clock), lambda: {}, lambda *a: None, {"pauses": []}, clock.now, False, 0)

    def test_drift_above_the_limit_discards_the_block_with_phase_clock_drift(self):
        class DriftEnv(FakeEnv):
            def calibrate(self, interface):
                self.calibrations = getattr(self, "calibrations", 0) + 1
                return {"offset_ms": 0.0 if self.calibrations % 2 else ovh.MAX_CLOCK_DRIFT_MS + 0.5, "rtt_ms": 0.8}
        env = DriftEnv()
        with self.assertRaises(ovh.GuardTripped) as caught:
            ovh.execute_block(block("A1"), env, FakeSubGuard([]), ExecuteBlockTests.PROMPTS, ["i1"], 7, None)
        self.assertEqual((caught.exception.phase, caught.exception.discarded), ("clock_drift", 4))
        self.assertEqual(env.closed, 1)
        clock = FakeClock()
        state = {"pauses": []}
        attempts = []

        def execute(blk, pre, attempt):
            attempts.append(attempt)
            if attempt == 1:
                raise ovh.GuardTripped("clock_drift", {"reasons": ["clock drift 3 ms exceeds 2 ms"]}, 4)
            return [{}], {}
        ovh.run_blocks([block("A1")], execute, ScriptedGuard([True] * 5, clock), lambda: {"started": True}, lambda *a: None,
                       state, clock.now, True, clock.now() + 1e6)
        self.assertEqual(attempts, [1, 2])
        self.assertEqual(state["pauses"][0]["phase"], "clock_drift")


class HardeningTests(unittest.TestCase):
    def test_empty_executed_layers_on_a_request_arm_abort(self):
        for error in ("", "layer failed"):
            entry = tap_entry("x", (2, 3), ("regex", "ner"))
            entry["response"].update(layers=[], error=error)
            with self.assertRaises(e2e.LayerMismatchError):
                ovh.make_sample(block("A2"), "i1", PROMPT, measurement(None, [entry]), LOAD)

    def test_a_reply_for_another_send_aborts(self):
        m = measurement(None, disposition=None)
        m["send_id"] = "o0000001"
        m["reply"]["url"] = "https://chatgpt.com/backend-api/conversation?xp=o0000002"
        with self.assertRaises(e2e.RunAborted):
            ovh.make_sample(block("A0"), "i1", PROMPT, m, LOAD)
        m["reply"]["url"] = "https://chatgpt.com/backend-api/conversation?xp=o0000001"
        self.assertIsNone(ovh.make_sample(block("A0"), "i1", PROMPT, m, LOAD)["error"])

    def test_a_driver_reply_with_the_wrong_id_aborts(self):
        driver = object.__new__(ovh.OverheadDriver)
        driver.next_id = 5
        with mock.patch.object(e2e.E2EDriver, "request", return_value={"id": 4, "ok": True}):
            with self.assertRaises(e2e.RunAborted):
                driver.request("send")
        with mock.patch.object(e2e.E2EDriver, "request", return_value={"id": 5, "ok": True}):
            self.assertTrue(driver.request("send")["ok"])
        with mock.patch.object(e2e.E2EDriver, "request", return_value={"error": "driver did not answer send within 3s"}):
            self.assertIn("did not answer", driver.request("send")["error"])

    def test_the_clock_offset_uses_the_probe_with_the_smallest_round_trip(self):
        probes = [{"id": "a", "t0": 100.0, "t1": 110.0}, {"id": "b", "t0": 200.0, "t1": 201.0}]
        gets = ["chatgpt.com/__clock?c=a", "chatgpt.com/__clock?c=b"]
        offset = ovh.clock_offset(probes, gets, [106.0, 201.5])
        self.assertEqual(offset, {"offset_ms": 1.0, "rtt_ms": 1.0})
        with self.assertRaises(e2e.HarnessError):
            ovh.clock_offset(probes, [], [])

    def test_the_tap_forwards_first_and_records_afterwards(self):
        recorded, release = [], threading.Event()

        def slow_record(self, path, body, status, data, upstream_ms=None):
            release.wait(5)
            recorded.append(path)
        with mock.patch.object(e2e.BridgeTap, "_record", slow_record):
            tap = ovh.DeferredTap(1, 0)
            tap.start()
            try:
                tap._record("/AnalyzePrompt", b"", 200, b"", 1.0)  # returns at once: the handler is not held up
                self.assertEqual(recorded, [])
                threading.Timer(0.2, release.set).start()
                tap.drain()  # begin/end/mark/since wait for the recording
                self.assertEqual(recorded, ["/AnalyzePrompt"])
            finally:
                release.set()
                tap.stop()

    def test_resume_refuses_a_different_seed_mix_or_interface_set(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            args = SimpleNamespace(seed=1)
            key = ovh.resume_key(args, ("A2",), ["a", "b"], 5, "mix1")
            ovh.check_resume(out, key)  # nothing to resume
            (out / "samples.jsonl").write_text("{}\n")
            (out / "run_meta.json").write_text(json.dumps({"resume_key": key}))
            ovh.check_resume(out, ovh.resume_key(args, ("A2",), ["b", "a"], 5, "mix1"))
            for other in (ovh.resume_key(SimpleNamespace(seed=2), ("A2",), ["a", "b"], 5, "mix1"),
                          ovh.resume_key(args, ("A2",), ["a", "b"], 5, "mix2"),
                          ovh.resume_key(args, ("A2",), ["a"], 5, "mix1")):
                with self.assertRaises(ovh.OverheadError):
                    ovh.check_resume(out, other)

    def test_stops_are_classified_with_their_reason_and_exit_code(self):
        self.assertEqual(ovh.classify_stop(KeyboardInterrupt())[0::2], ("interrupted", 130))
        status, reason, code = ovh.classify_stop(ovh.HostBusy("host guard failed before a block: gpu"))
        self.assertEqual((status, code), ("aborted", 2))
        self.assertIn("HostBusy", reason)
        self.assertEqual((ovh.EXIT_NOT_STARTED, ovh.EXIT_DEADLINE), (3, 4))

    def test_a_mid_run_host_busy_propagates_from_run_blocks(self):
        clock = FakeClock()
        with self.assertRaises(ovh.HostBusy):
            ovh.run_blocks([block("A2")], lambda *a: (_ for _ in ()).throw(ovh.GuardTripped("during_subblock", {"reasons": ["x"]})),
                           ScriptedGuard([True], clock), lambda: {}, lambda *a: None, {"pauses": []}, clock.now, False, 0)

    def test_the_interval_cpu_subtracts_the_harnesss_own_tree_only_when_asked(self):
        step = 10_000_000  # one second of all-core time per probe call
        class Probe(FakeProbe):
            n = 0
            def processes(self):
                self.n += 1
                return [ovh.ProcInfo(100, 1, "python.exe", 0.6 * self.n, 1)]  # the harness: 60% of the machine
        guard = HostGuard_for(Probe(cpu=60.0, step=step))
        guard.begin()
        for _ in range(3):
            guard.sleep(1)
            guard.tick()
        raw = guard.collect()
        self.assertFalse(raw["passed"])
        guard2 = HostGuard_for(Probe(cpu=60.0, step=step))
        guard2.begin()
        for _ in range(3):
            guard2.sleep(1)
            guard2.tick()
        inner = guard2.collect(subtract_own=True)
        self.assertTrue(inner["passed"], inner["reasons"])
        self.assertEqual(inner["cpu_judged"], "external")
        self.assertGreater(inner["cpu_pct"], 50.0)

    def test_gpu_is_a_diagnostic_when_not_enforced(self):
        guard = guard_for(FakeProbe(gpu=90.0))[0]
        result = guard.check(3, gpu_enforced=False)
        self.assertTrue(result["passed"])
        self.assertEqual((result["gpu_pct"], result["gpu_enforced"]), (90.0, False))
        self.assertFalse(guard_for(FakeProbe(gpu=90.0))[0].check(3)["passed"])

    def test_a_foreign_tool_that_appears_and_leaves_inside_the_interval_is_still_seen(self):
        class Probe(FakeProbe):
            n = 0
            def processes(self):
                self.n += 1
                return [ovh.ProcInfo(900, 1, "cargo.exe", 0.0, 1)] if self.n == 3 else []
        result = guard_for(Probe())[0].check(5)
        self.assertFalse(result["passed"])
        self.assertTrue(any("cargo" in r for r in result["reasons"]))


def HostGuard_for(probe):
    clock = FakeClock()
    return ovh.HostGuard(probe, lambda: {100}, sleep=clock.sleep, clock=clock.now)


class TapAbortTests(unittest.TestCase):
    def test_a_client_that_closes_while_the_tap_replies_is_counted_not_printed(self):
        tap = ovh.DeferredTap(1, 0)
        try:
            for exc in (ConnectionAbortedError("x"), ConnectionResetError("y"), BrokenPipeError("z")):
                try:
                    raise exc
                except OSError:
                    tap.server.handle_error(None, ("127.0.0.1", 5555))
            self.assertEqual([a["type"] for a in tap.aborts], ["ConnectionAbortedError", "ConnectionResetError", "BrokenPipeError"])
            self.assertEqual(tap.aborts[0]["port"], 5555)
            self.assertIn("t_ms", tap.aborts[0])
        finally:
            tap.server.server_close()

    def test_a_block_record_carries_its_abort_events(self):
        class AbortEnv(FakeEnv):
            def tap_aborts(self):
                return [{"t_ms": 1.0, "port": 9, "type": "ConnectionAbortedError"}]
        _, record = ovh.execute_block(block("A1"), AbortEnv(), FakeSubGuard([]), ExecuteBlockTests.PROMPTS, ["i1"], 7, None)
        self.assertEqual(len(record["tap_aborts"]), 1)
        _, plain = ovh.execute_block(block("A1"), FakeEnv(), FakeSubGuard([]), ExecuteBlockTests.PROMPTS, ["i1"], 7, None)
        self.assertEqual(plain["tap_aborts"], [])


class MixAndPathTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.local = self.tmp / "local"
        patcher = mock.patch.dict(os.environ, {"S13_LOCAL_INPUTS_ROOT": str(self.local)})
        patcher.start()
        self.addCleanup(patcher.stop)
        rows = [{"id": f"r{i}", "text": f"synthetic row number {i} for the mix", "expected_has_pii": bool(i % 2)} for i in range(60)]
        self.source = self.tmp / "development.jsonl"
        self.source.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")

    def test_the_mix_is_seeded_balanced_and_refuses_to_change(self):
        out = self.local / "s13f" / "mix"
        manifest = ovh.build_mix(out, 5, self.source)
        self.assertEqual({k: len(v) for k, v in manifest["ids"].items()}, {"benign": 5, "sensitive": 5})
        again = ovh.build_mix(out, 5, self.source)
        self.assertEqual(manifest["mix_sha256"], again["mix_sha256"])
        with self.assertRaises(ovh.OverheadError):
            ovh.build_mix(out, 6, self.source)
        self.assertEqual(len(ovh.load_mix(out / "prompt_mix.jsonl")), 10)

    def test_output_outside_the_git_ignored_folder_is_refused(self):
        with self.assertRaises(ovh.OverheadError):
            ovh.ensure_out_dir(self.tmp / "elsewhere")
        with self.assertRaises(ovh.OverheadError):
            ovh.ensure_out_dir("relative/path")
        self.assertTrue(ovh.ensure_out_dir(self.local / "s13f" / "x").is_dir())


class FakeTime:
    """Replaces ``ovh.time`` so a whole run can wait on a fake clock."""

    def __init__(self):
        self.clock = FakeClock()
        import time as real
        self.strftime, self.gmtime, self.monotonic = real.strftime, real.gmtime, real.monotonic
        self.time_ns = real.time_ns

    def time(self):
        return self.clock.now()

    def sleep(self, seconds):
        self.clock.sleep(seconds)


class NotStartedRunTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.local = self.tmp / "local"
        self.mix = self.tmp / "mix.jsonl"
        self.mix.write_text(json.dumps(PROMPT) + "\n", encoding="utf-8")
        self.out = self.local / "s13f" / "run"

    def args(self, **over):
        base = dict(mix=str(self.mix), out=str(self.out), runtime_python=sys.executable, browsers="chrome", arms="A2",
                    interfaces="chatgpt-conversation", repeats=1, seed=1, wait_for_idle=True, deadline=None, smoke=False,
                    guard_ignore_name=[], own_container_id=[], game_name=[], stack_project="p", smoke_arms=None, extension_root=None, runtime_env=[], receiver_port=443, openssl="openssl",
                    workdir=None, keep_workdir=False, lock_held=False, stack=False, stack_target="127.0.0.1:50051",
                    release_root=str(self.tmp / "rel"), expected_checksum="x", max_consecutive_errors=10)
        base.update(over)
        return SimpleNamespace(**base)

    def run_it(self, probe, **over):
        fake = FakeTime()
        xp = types.ModuleType("cross_platform_study")
        xp.git = lambda *a: "abc123"
        xp.BROWSERS = {"chrome": {"label": "Chrome", "family": "chromium", "dist": "dist", "exe": []}}
        deadline = dt.datetime.fromtimestamp(fake.clock.now() + 3600).astimezone().isoformat()
        with mock.patch.dict(os.environ, {"S13_LOCAL_INPUTS_ROOT": str(self.local)}), \
                mock.patch.dict(sys.modules, {"cross_platform_study": xp}), \
                mock.patch.object(ovh, "time", fake), mock.patch.object(ovh, "SystemProbe", lambda: probe), \
                mock.patch.object(ovh, "apply_cpu_caps", return_value={"applied": False}):
            return ovh.execute_run(self.args(deadline=deadline, **over)), fake

    def test_a_host_that_never_idles_gives_a_clean_not_started_record_and_releases_the_lock(self):
        code, _ = self.run_it(FakeProbe(cpu=90.0, gpu=95.0))
        self.assertEqual(code, 3)
        meta = json.loads((self.out / "run_meta.json").read_text(encoding="utf-8"))
        self.assertEqual(meta["status"], "not_started")
        self.assertIn("never idle", meta["reason"])
        self.assertFalse((self.out / "samples.jsonl").exists())
        self.assertFalse((self.local / "s13-host.lock").exists())
        self.assertIsNotNone(meta["lock"]["released_utc"])
        self.assertEqual(meta["initial_idle_wait"]["started"], False)

    def test_without_wait_for_idle_a_busy_host_refuses_to_start(self):
        code, _ = self.run_it(FakeProbe(gpu=95.0), wait_for_idle=False)
        self.assertEqual(code, 2)
        meta = json.loads((self.out / "run_meta.json").read_text(encoding="utf-8"))
        self.assertEqual(meta["status"], "not_started")
        self.assertFalse((self.local / "s13-host.lock").exists())

    def test_an_unexpected_exception_is_recorded_as_aborted_with_its_type_and_then_raised(self):
        with mock.patch.object(ovh.HostGuard, "check", side_effect=RuntimeError("boom")):
            with self.assertRaises(RuntimeError):
                self.run_it(FakeProbe(), wait_for_idle=False)
        meta = json.loads((self.out / "run_meta.json").read_text(encoding="utf-8"))
        self.assertEqual(meta["status"], "aborted")
        self.assertIn("RuntimeError", meta["reason"])
        self.assertFalse((self.local / "s13-host.lock").exists())

    def test_a_held_host_lock_refuses_the_run(self):
        self.local.mkdir(parents=True)
        (self.local / "s13-host.lock").write_text(json.dumps({"stage": "13e"}), encoding="utf-8")
        with self.assertRaises(e2e.HostLockHeld):
            self.run_it(FakeProbe())


if __name__ == "__main__":
    unittest.main()
