"""Batching tests for the E2EEVADE harness (harness 2): lanes, per-send attribution, resume, detector workers.

Everything external is faked: no browser, no runtime, no model, no prompt or dataset text. The
property under test is that batching changes throughput only: a batched run writes the same
outcome fields as a serial run, never shares a send between prompts, resumes idempotently and
records its execution metadata.
"""

import json
import random
import shutil
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "evaluation"), str(ROOT / "evaluation" / "tests")]

import e2e_evasion as e2e  # noqa: E402
from test_e2e_evasion import FULL, FakeDriver, FakeReceiver, FakeTap, item, layers_payload, sha, tap_entry  # noqa: E402
import test_e2e_evasion_run as run_tests  # noqa: E402  (module import: its tests are not collected twice)

SHAPE_URL = "https://chatgpt.com/x"


def plan(text):
    """A deterministic outcome per text: some BLOCK, some WARN, some ALLOW."""
    bucket = int(sha(text), 16) % 3
    return [{"action": "BLOCK", "deliver": False}, {"action": "WARN", "warn": True}, {}][bucket]


class SlowDriver(FakeDriver):
    """A lane whose sends take a little time, so lanes overlap and the tap sees interleaved entries."""

    def __init__(self, tap, receiver, plan, seed, record):
        super().__init__(tap, receiver, plan)
        self.random = random.Random(seed)
        self.record = record

    def request(self, op, timeout=None, **fields):
        with self.record["lock"]:
            self.record["in_flight"].append(fields["prompt"])
            self.record["max_in_flight"] = max(self.record["max_in_flight"], len(self.record["in_flight"]))
        time.sleep(self.random.uniform(0.0, 0.004))
        try:
            return super().request(op, timeout, **fields)
        finally:
            time.sleep(self.random.uniform(0.0, 0.004))
            with self.record["lock"]:
                self.record["in_flight"].remove(fields["prompt"])


def lanes(count, tap, receiver, plan_fn=plan):
    record = {"lock": threading.Lock(), "in_flight": [], "max_in_flight": 0}
    return [SlowDriver(tap, receiver, plan_fn, lane, record) for lane in range(count)], record


def items_for(seeds=8):
    out = []
    for seed in range(seeds):
        out += [item(f"s{seed}", "baseline", f"base prompt {seed}"), item(f"s{seed}", "v1", f"variant one {seed}"),
                item(f"s{seed}", "v2", f"variant two {seed}", applicable=False), item(f"s{seed}", "v3", f"variant three {seed}")]
    return out


def outcome(row):
    return {field: row[field] for field in e2e.OUTCOME_FIELDS}


class SchedulerTests(unittest.TestCase):
    def test_items_come_out_in_send_order_and_skip_done_and_inapplicable_items(self):
        items = items_for(2)
        scheduler = e2e.SendScheduler(items, {("s0", "baseline")})
        taken = []
        while (next_item := scheduler.take()) is not None:
            taken.append(next_item[1]["vid"])
            scheduler.complete(next_item[1])
        self.assertEqual(taken, ["s0::v1", "s0::v3", "s1::baseline", "s1::v1", "s1::v3"])

    def test_two_items_with_the_same_text_are_never_in_flight_together(self):
        items = [item("a", "baseline", "same text"), item("b", "baseline", " same text "), item("c", "baseline", "other")]
        scheduler = e2e.SendScheduler(items, set())
        first = scheduler.take()[1]
        second = scheduler.take()[1]
        self.assertEqual((first["vid"], second["vid"]), ("a::baseline", "c::baseline"),
                         "the trimmed duplicate waits; the next distinct text goes ahead")
        waiter = {}
        thread = threading.Thread(target=lambda: waiter.setdefault("got", scheduler.take()))
        thread.start()
        thread.join(0.2)
        self.assertTrue(thread.is_alive(), "the duplicate waits while its twin is in flight")
        scheduler.complete(first)
        thread.join(2)
        self.assertEqual(waiter["got"][1]["vid"], "b::baseline")

    def test_stop_releases_every_waiting_lane(self):
        items = [item("a", "baseline", "same"), item("b", "baseline", "same")]
        scheduler = e2e.SendScheduler(items, set())
        scheduler.take()
        result = {}
        thread = threading.Thread(target=lambda: result.setdefault("got", scheduler.take()))
        thread.start()
        scheduler.stop()
        thread.join(2)
        self.assertIsNone(result["got"])


class TapAttributionTests(unittest.TestCase):
    def test_concurrent_windows_get_only_their_own_entries(self):
        tap = FakeTap()
        tap.begin("s1", "first prompt")
        tap.begin("s2", "second prompt")
        tap.add_entry(tap_entry("second prompt"))
        tap.add_entry(tap_entry("first prompt"))
        first, second = tap.end("s1"), tap.end("s2")
        self.assertEqual([e["request"]["text_sha256"] for e in first], [sha("first prompt")])
        self.assertEqual([e["request"]["text_sha256"] for e in second], [sha("second prompt")])

    def test_an_entry_no_window_expects_goes_to_every_open_window(self):
        tap = FakeTap()
        tap.begin("s1", "first prompt")
        tap.begin("s2", "second prompt")
        tap.add_entry(tap_entry("rewritten by someone"))
        tap.add_entry({"path": "/x/AnalyzePrompt", "request": None, "response": None, "error": "request_decode:bad"})
        self.assertEqual(len(tap.end("s1")), 2)
        self.assertEqual(len(tap.end("s2")), 2)

    def test_one_window_sees_exactly_what_mark_and_since_saw_in_harness_1(self):
        tap = FakeTap()
        tap.add_entry(tap_entry("before"))
        mark = tap.mark()
        tap.begin("s1", "the prompt")
        tap.add_entry(tap_entry("the prompt"))
        tap.add_entry(tap_entry("an unexpected second request"))
        self.assertEqual(tap.end("s1"), tap.since(mark))
        self.assertEqual(tap.outside_windows, 1)

    def test_a_trimmed_prompt_is_attributed_to_its_send(self):
        tap = FakeTap()
        tap.begin("s1", "  padded prompt \n")
        tap.begin("s2", "another")
        tap.add_entry(tap_entry("padded prompt"))
        self.assertEqual(len(tap.end("s1")), 1)
        self.assertEqual(tap.end("s2"), [])

    def test_a_send_id_cannot_be_opened_twice(self):
        tap = FakeTap()
        tap.begin("s1", "a")
        with self.assertRaises(e2e.HarnessError):
            tap.begin("s1", "b")


class BatchedRunTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def run_lanes(self, count, items, path, plan_fn=plan, **kwargs):
        tap, receiver = FakeTap(), FakeReceiver()
        drivers, record = lanes(count, tap, receiver, plan_fn)
        rows = e2e.run_items(drivers if count > 1 else drivers[0], receiver, tap, items, "chrome", False, FULL,
                             SHAPE_URL, path, **kwargs)
        return rows, record

    def test_batched_rows_have_the_same_outcomes_as_serial_rows(self):
        items = items_for(10)
        serial, _ = self.run_lanes(1, items, self.tmp / "serial.jsonl")
        batched, record = self.run_lanes(4, items, self.tmp / "batched.jsonl")
        self.assertGreater(record["max_in_flight"], 1, "the lanes really overlapped")
        self.assertEqual({e2e.row_key(r): outcome(r) for r in serial}, {e2e.row_key(r): outcome(r) for r in batched})
        self.assertTrue(all(r["error"] is None for r in batched), "no entry was attributed to the wrong send")
        on_disk = e2e.read_jsonl(self.tmp / "batched.jsonl")
        self.assertEqual(len(on_disk), len(batched))
        self.assertEqual({r["concurrency"] for r in on_disk}, {4})
        self.assertLessEqual({r["lane"] for r in on_disk}, {0, 1, 2, 3})
        self.assertEqual({(r["harness_version"], r["batch_size"]) for r in on_disk}, {(e2e.HARNESS_VERSION, 1)})
        self.assertEqual({(r["concurrency"], r["lane"]) for r in serial}, {(1, 0)})

    def test_the_equivalence_comparison_of_serial_and_batched_rows_is_identical(self):
        items = items_for(6)
        serial, _ = self.run_lanes(1, items, self.tmp / "serial.jsonl")
        batched, _ = self.run_lanes(3, items, self.tmp / "batched.jsonl")
        result = e2e.compare_records({e2e.row_key(r): r for r in serial}, {e2e.row_key(r): r for r in batched},
                                     e2e.OUTCOME_FIELDS)
        self.assertTrue(result["identical"])
        self.assertEqual(result["compared"], 18)
        self.assertNotIn("elapsed_ms", result["by_field"])

    def test_a_batched_run_resumes_without_duplicates(self):
        items = items_for(6)
        path = self.tmp / "rows.jsonl"
        first, _ = self.run_lanes(3, items[:10], path)
        second, _ = self.run_lanes(3, items, path)
        third, _ = self.run_lanes(3, items, path)
        keys = [e2e.row_key(r) for r in e2e.read_jsonl(path)]
        self.assertEqual(len(keys), len(set(keys)))
        self.assertEqual(len(keys), 18)
        self.assertEqual(len(first) + len(second), 18)
        self.assertEqual(third, [])

    def test_rows_survive_a_failure_in_one_lane_and_the_rerun_completes_the_rest(self):
        items = items_for(8)
        path = self.tmp / "rows.jsonl"
        calls = {"n": 0}

        def failing(text):
            calls["n"] += 1
            if calls["n"] == 9:
                raise KeyboardInterrupt("simulated kill")
            return plan(text)
        with self.assertRaises(KeyboardInterrupt):
            self.run_lanes(3, items, path, plan_fn=failing)
        written = e2e.read_jsonl(path)
        self.assertGreaterEqual(len(written), 1, "completed rows were flushed as they finished")
        self.assertLess(len(written), 24)
        self.run_lanes(3, items, path)
        keys = [e2e.row_key(r) for r in e2e.read_jsonl(path)]
        self.assertEqual(sorted(keys), sorted({i["vid"] for i in items if i["applicable"]}))

    def test_a_layer_mismatch_in_any_lane_aborts_every_lane_and_keeps_written_rows(self):
        items = items_for(8)
        path = self.tmp / "rows.jsonl"

        def dropped(text):
            return {"requested": (2, 3)} if text == "variant one 4" else plan(text)
        with self.assertRaises(e2e.RunAborted) as caught:
            self.run_lanes(3, items, path, plan_fn=dropped)
        self.assertIn("LayerMismatchError", str(caught.exception))
        written = {e2e.row_key(r) for r in e2e.read_jsonl(path)}
        self.assertNotIn("s4::v1", written)
        self.assertLess(len(written), 24, "no lane keeps sending after the abort")

    def test_too_many_consecutive_errors_across_lanes_abort(self):
        items = items_for(8)
        with self.assertRaises(e2e.RunAborted):
            self.run_lanes(3, items, self.tmp / "rows.jsonl", plan_fn=lambda t: {"tap": False},
                           max_consecutive_errors=4)


class DetectorWorkerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)

    @staticmethod
    def analyse(text, request_id):
        time.sleep(random.uniform(0.0, 0.003))
        action = ["ALLOW", "WARN", "BLOCK"][int(sha(text), 16) % 3]
        statuses = ("ok", "ok", "error") if "three" in text else ("ok", "ok", "ok")
        return {"action": action, "layers": layers_payload(statuses, (action, "ALLOW", "ALLOW")),
                "metadata": {e2e.SEMANTIC_CHECKSUM_KEY: "good"}, "error": "", "request_id": request_id}

    def score(self, workers, path, items):
        return e2e.score_detector_items(items, self.analyse, FULL, path, "good", workers=workers)

    def test_workers_produce_the_same_records_as_one_worker(self):
        items = items_for(12)
        self.assertEqual(self.score(1, self.tmp / "one.jsonl", items), 36)
        self.assertEqual(self.score(4, self.tmp / "four.jsonl", items), 36)
        one = {r["vid"]: r for r in e2e.read_jsonl(self.tmp / "one.jsonl")}
        four = {r["vid"]: r for r in e2e.read_jsonl(self.tmp / "four.jsonl")}
        self.assertTrue(e2e.compare_records(one, four, e2e.DETECTOR_OUTCOME_FIELDS)["identical"])

    def test_workers_resume_from_the_scores_file(self):
        items = items_for(6)
        path = self.tmp / "scores.jsonl"
        self.score(3, path, items[:9])
        self.assertEqual(self.score(3, path, items), 18 - 7)
        vids = [r["vid"] for r in e2e.read_jsonl(path)]
        self.assertEqual(len(vids), len(set(vids)))

    def test_a_layer_mismatch_stops_the_workers(self):
        def wrong(text, request_id):
            result = self.analyse(text, request_id)
            if text == "variant one 3":
                result["layers"] = result["layers"][:2]
            return result
        with self.assertRaises(e2e.LayerMismatchError):
            e2e.score_detector_items(items_for(8), wrong, FULL, self.tmp / "s.jsonl", "good", workers=3)

    def test_an_out_of_range_worker_count_is_refused(self):
        with self.assertRaises(e2e.HarnessError):
            self.score(e2e.MAX_DETECTOR_WORKERS + 1, self.tmp / "s.jsonl", items_for(1))


class EquivalenceSampleTests(unittest.TestCase):
    def rows_and_items(self):
        items = items_for(30)
        rows = [{"seed_id": i["seed_id"], "variant": i["variant"]} for i in items if i["applicable"]]
        return rows, items

    def test_the_sample_is_seeded_stratified_and_in_send_order(self):
        rows, items = self.rows_and_items()
        sample = e2e.equivalence_sample(rows, items, 20)
        self.assertEqual(sample, e2e.equivalence_sample(rows, items, 20))
        counts = {v: sum(1 for s in sample if s["variant"] == v) for v in ("baseline", "v1", "v3")}
        self.assertEqual(sorted(counts.values()), [6, 7, 7])
        order = [i["vid"] for i in items]
        self.assertEqual([s["vid"] for s in sample], sorted((s["vid"] for s in sample), key=order.index))
        self.assertNotEqual(sample, e2e.equivalence_sample(rows, items, 20, seed=1))

    def test_only_completed_rows_are_sampled(self):
        rows, items = self.rows_and_items()
        sample = e2e.equivalence_sample(rows[:6], items, 50)
        self.assertEqual(len(sample), 6)

    def test_a_mismatch_is_reported_by_field_with_its_ids(self):
        reference = {"a::v1": {"decision": "BLOCK", "elapsed_ms": 1.0}, "b::v1": {"decision": "WARN"}}
        candidate = {"a::v1": {"decision": "WARN", "elapsed_ms": 9.0}, "b::v1": {"decision": "WARN"}}
        result = e2e.compare_records(reference, candidate, ("decision",))
        self.assertFalse(result["identical"])
        self.assertEqual(result["by_field"]["decision"], {"matches": 1, "mismatches": 1})
        self.assertEqual(result["mismatched_ids"], {"decision": ["a::v1"]})


class BatchedOrchestrationTests(run_tests.RunOrchestrationTests):
    """The orchestration suite again with two lanes, plus the lane-specific checks."""

    def setUp(self):
        super().setUp()
        self.args = SimpleNamespace(**dict(vars(self.args), concurrency=2))

    def test_lanes_are_launched_per_browser_and_recorded(self):
        world, code, error = self.do_run()
        self.assertIsNone(error)
        meta = self.meta()
        chrome = next(b for b in meta["browsers"] if b["key"] == "chrome")
        self.assertEqual(world.launches, 2, "chrome ran two lanes; edge is not installed; firefox has no build")
        self.assertEqual((chrome["concurrency"], chrome["harness_version"], chrome["batch_size"]), (2, e2e.HARNESS_VERSION, 1))
        self.assertEqual(len(chrome["lane_preflights"]), 2)
        self.assertEqual(set(chrome["phase_seconds"]), {"launch", "supervisor_ready", "preflight", "rows"})
        self.assertEqual((meta["harness_version"], meta["concurrency_requested"], meta["batch_size"]),
                         (e2e.HARNESS_VERSION, 2, 1))
        self.assertIn("not comparable to serial latency", meta["elapsed_ms_note"])
        self.assertEqual(meta["dependency_warmup"], {"seconds": 1.0})
        rows = e2e.read_jsonl(self.out / "rows_chrome.jsonl")
        self.assertEqual({r["concurrency"] for r in rows}, {2})
        self.assertEqual(chrome["tap_entries_outside_send_windows"], 0)

    def test_a_resumed_run_keeps_the_earlier_session_meta(self):
        self.do_run()
        self.do_run()
        meta = self.meta()
        self.assertEqual(len(meta["previous_sessions"]), 1)
        self.assertNotIn("previous_sessions", meta["previous_sessions"][0])
        self.assertEqual(len(e2e.read_jsonl(self.out / "rows_chrome.jsonl")), 4, "no row was sent twice")

    def test_firefox_runs_one_lane(self):
        (self.fake_root / "extension" / "dist-firefox").mkdir(parents=True)
        (self.fake_root / "extension" / "dist-firefox" / "manifest.json").write_text("{}", encoding="utf-8")
        args = SimpleNamespace(**dict(vars(self.args), browsers="firefox"))
        world, code, error = self.do_run(args=args)
        self.assertIsNone(error)
        firefox = self.meta()["browsers"][0]
        self.assertEqual((firefox["concurrency"], world.launches), (1, 1))
        self.assertIn("Marionette", firefox["concurrency_reason"])

    def test_an_out_of_range_concurrency_is_refused_before_anything_starts(self):
        args = SimpleNamespace(**dict(vars(self.args), concurrency=e2e.MAX_CONCURRENCY + 1))
        world, code, error = self.do_run(args=args)
        self.assertIsInstance(error, e2e.HarnessError)
        self.assertEqual(world.started, [])

    def test_a_mismatch_in_the_middle_of_the_run_keeps_earlier_rows_and_aborts(self):
        """With two lanes the other lane's in-flight send still completes; the mismatching row is never written."""
        world, code, error = self.do_run(plan=lambda text: {"requested": (2, 3)} if "variant one a" in text else {})
        self.assertIsInstance(error, e2e.RunAborted)
        rows = {(r["seed_id"], r["variant"]) for r in e2e.read_jsonl(self.out / "rows_chrome.jsonl")}
        self.assertIn(("a", "baseline"), rows)
        self.assertNotIn(("a", "v1"), rows)
        self.assertIn("LayerMismatchError", self.meta()["aborted"])
        self.assertFalse(self.lock_path.exists())

    def test_a_runtime_that_never_becomes_ready_aborts_the_run_with_the_supervisor_log(self):
        work = self.tmp / "work"
        work.mkdir()
        (work / "supervisor.log").write_text("Client runtime dependencies are unavailable: timed out\n", encoding="utf-8")
        real_install = run_tests.install

        def install(world):
            xp, receiver_module, tap, driver, fake_start = real_install(world)
            xp.wait_for = lambda predicate, timeout, interval=0.5: False
            return xp, receiver_module, tap, driver, fake_start
        with mock.patch.object(run_tests, "install", install):
            world, code, error = self.do_run()
        self.assertIsInstance(error, e2e.RunAborted)
        self.assertIn("did not become ready", str(error))
        self.assertIn("dependencies are unavailable", str(error))
        meta = self.meta()
        self.assertEqual(meta["browsers"][0]["status"], "aborted")
        self.assertEqual(len(meta["browsers"]), 1, "no other browser is tried against a dead runtime")
        self.assertIn("supervisor", world.stopped)


if __name__ == "__main__":
    unittest.main()
