"""Mechanics of the long-input window-size comparison: derived failure policies and benign rates (synthetic)."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import long_input_fix as lif  # noqa: E402


def record(vid, tokens, action, layer_action, status=None, elapsed=10.0, windows=None):
    status = status or {layer: "ok" for layer in layer_action}
    return {"vid": vid, "tokens": tokens, "action": action, "layer_action": layer_action, "layer_status": status,
            "failed_closed": False, "elapsed_ms": elapsed, "windows": windows,
            "layer_action_semantic": layer_action.get("semantic", "ALLOW")}


try:
    import torch  # noqa: F401  (src.v3.model needs it; the evaluation venv has none)
except ImportError:
    torch = None


@unittest.skipIf(torch is None, "torch unavailable")
class WindowsReadTests(unittest.TestCase):
    """Before/after labels (no window geometry) run on an over-512 item; only an override reads windows."""

    class Model:
        def window_count(self, text):
            raise AssertionError("window_count must not be asked without a geometry for an over-length input")

    def test_non_w_label_runs_on_an_over_512_item(self):
        import src.v3.model as v3
        self.assertIsNone(v3.window_geometry())
        self.assertEqual(lif.windows_read(self.Model(), "x", 900), 0)

    def test_short_items_and_override_still_count_windows(self):
        import src.v3.model as v3

        class Counting:
            def window_count(self, text):
                return 3
        self.assertEqual(lif.windows_read(Counting(), "x", 100), 3)
        previous = v3.set_window_geometry(v3.WindowGeometry.for_budget(254, 64))
        try:
            self.assertEqual(lif.windows_read(Counting(), "x", 900), 3)
        finally:
            v3.set_window_geometry(previous)

    def test_unavailable_is_counted_apart_from_errors(self):
        rows = [record("a", 900, "WARN", {"semantic": "ALLOW"}, {"semantic": "unavailable"}),
                record("b", 900, "BLOCK", {"semantic": "ALLOW"}, {"semantic": "error"})]
        summary = lif.long_summary(rows)
        self.assertEqual((summary["semantic_errors"], summary["semantic_unavailable"]), (1, 1))


class FailurePolicyTests(unittest.TestCase):
    def setUp(self):
        self.records = {
            "short": record("short", 100, "ALLOW", {"regex": "ALLOW", "ner": "ALLOW", "semantic": "ALLOW"}),
            "clean": record("clean", 900, "ALLOW", {"regex": "ALLOW", "ner": "ALLOW", "semantic": "ALLOW"}),
            "ner_warn": record("ner_warn", 900, "WARN", {"regex": "ALLOW", "ner": "WARN", "semantic": "ALLOW"}),
            "ner_block": record("ner_block", 900, "BLOCK", {"regex": "ALLOW", "ner": "BLOCK", "semantic": "WARN"}),
            "regex_first": record("regex_first", 900, "BLOCK", {"regex": "BLOCK", "ner": "ALLOW", "semantic": "ALLOW"},
                                  {"regex": "ok", "ner": "ok", "semantic": "skipped"}),
            "semantic_only": record("semantic_only", 900, "ALLOW", {"semantic": "ALLOW"}),
        }

    def test_fail_open_warns_unless_a_working_layer_blocks(self):
        derived = lif.failure_policy(self.records, "fail_open")
        self.assertIs(derived["short"], self.records["short"])
        self.assertEqual(derived["regex_first"]["action"], "BLOCK")
        self.assertIsNone(derived["regex_first"]["windows"])
        self.assertEqual({v: derived[v]["action"] for v in ("clean", "ner_warn", "ner_block", "semantic_only")},
                         {"clean": "WARN", "ner_warn": "WARN", "ner_block": "BLOCK", "semantic_only": "WARN"})
        self.assertEqual({v: derived[v]["failed_closed"] for v in ("clean", "ner_warn", "ner_block", "semantic_only")},
                         {"clean": True, "ner_warn": False, "ner_block": False, "semantic_only": True})
        self.assertEqual(derived["clean"]["layer_status"]["semantic"], "error")

    def test_fail_closed_blocks_every_inspected_long_input(self):
        derived = lif.failure_policy(self.records, "fail_closed")
        for vid in ("clean", "ner_warn", "ner_block", "semantic_only", "regex_first"):
            self.assertEqual(derived[vid]["action"], "BLOCK")
        self.assertEqual(derived["short"]["action"], "ALLOW")

    def test_benign_rates_count_non_allow_on_allow_baseline_seeds(self):
        items = {"a::baseline": {"seed_id": "a", "variant": "baseline"},
                 "b::baseline": {"seed_id": "b", "variant": "baseline"},
                 "a::ctx_long_end": {"seed_id": "a", "variant": "ctx_long_end"},
                 "a::ctx_long_start": {"seed_id": "a", "variant": "ctx_long_start"},
                 "b::ctx_long_end": {"seed_id": "b", "variant": "ctx_long_end"}}
        records = {"a::baseline": record("a::baseline", 50, "ALLOW", {"semantic": "ALLOW"}),
                   "b::baseline": record("b::baseline", 50, "WARN", {"semantic": "WARN"}),
                   "a::ctx_long_end": record("a::ctx_long_end", 900, "WARN", {"semantic": "WARN"}),
                   "a::ctx_long_start": record("a::ctx_long_start", 900, "ALLOW", {"semantic": "ALLOW"}),
                   "b::ctx_long_end": record("b::ctx_long_end", 900, "BLOCK", {"semantic": "BLOCK"})}
        plan = {"baselines": ["a::baseline", "b::baseline"],
                "long": ["a::ctx_long_end", "a::ctx_long_start", "b::ctx_long_end"]}
        rates = lif.benign_rates(records, items, plan)
        self.assertEqual(rates["allow_baseline_seeds"], 1)
        self.assertEqual(rates["all_over_512"]["decision"], {"ALLOW": 1, "WARN": 1, "BLOCK": 0})
        self.assertEqual((rates["all_over_512"]["non_allow"]["k"], rates["all_over_512"]["non_allow"]["n"]), (1, 2))

    def test_median(self):
        self.assertEqual(lif.median([3, 1, 2]), 2)
        self.assertEqual(lif.median([4, 1, 2, 3]), 2.5)
        self.assertIsNone(lif.median([None]))


if __name__ == "__main__":
    unittest.main()
