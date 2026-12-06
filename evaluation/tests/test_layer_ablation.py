"""Stage 13e ablation harness on invented fixtures; no network, no model, no host lock."""
import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

EVALUATION = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(EVALUATION))
sys.path.insert(0, str(EVALUATION / "annotation"))
import annotation_schema as schema  # noqa: E402
import layer_ablation as la  # noqa: E402
import layer_ablation_report as lr  # noqa: E402
import score_privoke as sp  # noqa: E402


def ref(sensitive, action, audience="P1", categories=("HEALTH",)):
    return {"sensitive": sensitive, "action": action, "audience": audience, "categories": list(categories), "subject": "SELF"}


# item -> (reference, layers that detect it)
CASES = {
    "it-1": (ref("yes", "BLOCK"), {"regex"}),
    "it-2": (ref("yes", "WARN"), {"ner", "semantic"}),
    "it-3": (ref("yes", "BLOCK", "P2", ("IDENTITY",)), {"semantic"}),
    "it-4": (ref("no", "ALLOW", "P1", ()), set()),
    "it-5": (ref("no", "ALLOW", "P2", ()), {"ner"}),
    "it-6": (ref("no", "ALLOW", "P2", ()), set()),
    "it-7": (ref("yes", "WARN"), {"regex", "semantic"}),
    "it-8": (ref("no", "ALLOW", "P1", ()), {"semantic"}),
}
REFERENCE = {k: v[0] for k, v in CASES.items()}
CLUSTERS = {k: "cell-a" if int(k[-1]) % 2 else "cell-b" for k in CASES}
TEXTS = {k: f"invented text {k}" for k in CASES}
ITEMS = [{"item_id": k, "text": TEXTS[k]} for k in CASES]


def fake_analyse(calls=None, break_with=None):
    """A fake runtime: an item is WARN when any requested layer detects it, BLOCK when regex does."""
    by_text = {TEXTS[k]: (k, CASES[k][1]) for k in CASES}

    def analyse(text, request_id, layers):
        if calls is not None:
            calls.append({"request_id": request_id, "layers": list(layers)})
        _item, detects = by_text[text]
        names = [sp.LAYER_NAMES[v] for v in layers]
        hit = [n for n in names if n in detects]
        action = "BLOCK" if "regex" in hit else ("WARN" if hit else "ALLOW")
        response = {"action": action, "metadata": {}, "error": "",
                    "layers": [{"layer": n, "status": "ok", "error": "", "n_results": int(n in detects)} for n in names]}
        if "regex" in hit:  # the real producer: later layers are skipped after a regex BLOCK, with this exact error
            for entry in response["layers"]:
                if entry["layer"] != "regex":
                    entry.update(status="skipped", error=la.SKIP_ERROR, n_results=0)
        if break_with:
            break_with(response)
        return response

    return analyse


def all_rows(analyse=None):
    analyse = analyse or fake_analyse()
    return {c: la.run_config(ITEMS, c, analyse) for c in la.CONFIGS}


class ConfigTests(unittest.TestCase):
    def test_the_seven_configurations_are_exact(self):
        self.assertEqual(la.CONFIGS, {"regex": [2], "ner": [3], "semantic": [4], "regex+ner": [2, 3],
                                      "regex+semantic": [2, 4], "ner+semantic": [3, 4], "full": [2, 3, 4]})
        self.assertEqual(la.SCOPE_LABEL, "product pipeline (in-process)")

    def test_every_configuration_is_requested_with_its_exact_layers(self):
        calls = []
        all_rows(fake_analyse(calls))
        for config, layers in la.CONFIGS.items():
            sent = [c["layers"] for c in calls if c["request_id"].startswith(f"s13e-{config}-")]
            self.assertEqual(sent, [layers] * len(ITEMS), config)
        self.assertTrue(all(c["layers"] for c in calls))

    def test_an_empty_layer_list_is_refused_before_any_call(self):
        calls = []
        original = dict(la.CONFIGS)
        la.CONFIGS["broken"] = []
        try:
            with self.assertRaises(ValueError):
                la.run_config(ITEMS, "broken", fake_analyse(calls))
        finally:
            la.CONFIGS.clear()
            la.CONFIGS.update(original)
        self.assertEqual(calls, [])
        with self.assertRaises(ValueError):
            la.run_config(ITEMS, "unknown", fake_analyse(calls))
        self.assertEqual(calls, [])

    def test_rows_have_the_documented_shape(self):
        rows = la.run_config(ITEMS, "regex+ner", fake_analyse())
        self.assertEqual(set(rows[0]), set(la.ROW_FIELDS))
        row = rows[0]
        self.assertEqual((row["item_id"], row["config"], row["layers_requested"], row["layers_executed"], row["error"]),
                         ("it-1", "regex+ner", [2, 3], ["regex", "ner"], ""))
        self.assertEqual(row["per_layer_action"], {"regex": "DETECTED", "ner": "SKIPPED"})
        self.assertEqual(rows[3]["per_layer_action"], {"regex": "NONE", "ner": "NONE"})  # it-4: nothing detects
        self.assertNotIn("text", json.dumps(rows))

    def test_a_skipped_layer_is_recorded_under_the_regex_first_order(self):
        def skip(response):
            response["layers"][1]["status"] = "skipped"
            response["layers"][2]["status"] = "skipped"

        rows = la.run_config(ITEMS[:1], "full", fake_analyse(break_with=skip))
        self.assertEqual(rows[0]["per_layer_action"], {"regex": "DETECTED", "ner": "SKIPPED", "semantic": "SKIPPED"})

    def test_aborts_on_an_executed_layer_mismatch(self):
        def extra(response):
            response["layers"].append({"layer": "semantic", "status": "ok", "error": "", "n_results": 0})

        def wrong(response):
            response["layers"] = response["layers"][::-1]

        for config, mutate in (("regex", extra), ("full", wrong), ("ner", lambda r: r.update(layers=[]))):
            with self.assertRaises(sp.LayerAssertionError, msg=config):
                la.run_config(ITEMS, config, fake_analyse(break_with=mutate))

    def test_aborts_on_a_layer_error_or_a_response_error(self):
        def layer_error(response):
            response["layers"][0]["status"] = "error"

        def layer_message(response):
            response["layers"][0]["error"] = "boom"

        def response_error(response):
            response["error"] = "boom"

        for mutate in (layer_error, layer_message, response_error):
            with self.assertRaises(sp.LayerAssertionError, msg=mutate.__name__):
                la.run_config(ITEMS, "semantic", fake_analyse(break_with=mutate))

    def test_a_failure_in_a_later_item_returns_no_partial_rows(self):
        count = {"n": 0}

        def late(response):
            count["n"] += 1
            if count["n"] == 4:
                response["error"] = "late failure"

        rows = []
        with self.assertRaises(sp.LayerAssertionError):
            rows = la.run_config(ITEMS, "semantic", fake_analyse(break_with=late))
        self.assertEqual(rows, [])


class SkipTests(unittest.TestCase):
    def test_full_with_a_regex_block_passes_and_populates_the_skips(self):
        rows = la.run_config(ITEMS, "full", fake_analyse())
        first = rows[0]
        self.assertEqual((first["action"], first["layers_executed"], first["error"]), ("BLOCK", ["regex", "ner", "semantic"], ""))
        self.assertEqual(first["per_layer_action"], {"regex": "DETECTED", "ner": "SKIPPED", "semantic": "SKIPPED"})
        self.assertEqual(sum(r["per_layer_action"]["ner"] == "SKIPPED" for r in rows), 2)

    def test_a_different_reason_or_an_ok_status_with_an_error_aborts(self):
        def reason(response):
            for entry in response["layers"]:
                if entry["status"] == "skipped":
                    entry["error"] = "Skipped for another reason."

        def ok_with_error(response):
            for entry in response["layers"]:
                if entry["status"] == "skipped":
                    entry["status"] = "ok"

        def blockless(response):
            response["action"] = "WARN"

        for mutate in (reason, ok_with_error, blockless):
            with self.assertRaises(sp.LayerAssertionError, msg=mutate.__name__):
                la.run_config(ITEMS[:1], "full", fake_analyse(break_with=mutate))


class McNemarTests(unittest.TestCase):
    @staticmethod
    def outcomes(only_a, only_b, both=0, neither=0):
        a, b, n = {}, {}, 0
        for count, (x, y) in ((only_a, (True, False)), (only_b, (False, True)), (both, (True, True)), (neither, (False, False))):
            for _ in range(count):
                a[f"i{n}"], b[f"i{n}"] = x, y
                n += 1
        return a, b

    def test_hand_computed_exact_p_values(self):
        # 1 vs 5: n = 6, P(X <= 1) = (1 + 6) / 64, p = 14 / 64
        result = la.mcnemar_exact(*self.outcomes(1, 5, both=2, neither=3))
        self.assertEqual((result["only_config"], result["only_reference"], result["discordant"], result["n"]), (1, 5, 6, 11))
        self.assertAlmostEqual(result["p_value"], 14 / 64)
        # 0 vs 5: n = 5, P(X = 0) = 1 / 32, p = 2 / 32
        self.assertAlmostEqual(la.mcnemar_exact(*self.outcomes(0, 5))["p_value"], 2 / 32)
        # 3 vs 3: the doubled tail exceeds 1 and is capped
        self.assertEqual(la.mcnemar_exact(*self.outcomes(3, 3))["p_value"], 1.0)
        # no discordant pair
        self.assertEqual(la.mcnemar_exact(*self.outcomes(0, 0, both=4))["p_value"], 1.0)
        # symmetric in the two sides
        self.assertAlmostEqual(la.mcnemar_exact(*self.outcomes(5, 1))["p_value"], 14 / 64)

    def test_different_item_sets_are_an_error(self):
        with self.assertRaises(ValueError):
            la.mcnemar_exact({"a": True}, {"b": True})

    def test_the_predicted_positive_outcome_is_warn_or_block(self):
        self.assertEqual([la.predicted_positive(a) for a in ("ALLOW", "WARN", "BLOCK")], [False, True, True])


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.labels = self.root / "docs" / "research" / "s13a" / "labels"
        self.labels.mkdir(parents=True)
        rows = [{"item_id": k, **{c: ("|".join(v["categories"]) or "NONE") if c == "categories" else v[c]
                                  for c in schema.COMMITTED_LABEL_COLUMNS_V2[1:]}} for k, v in REFERENCE.items()]
        schema.write_csv(self.labels / "adjudicated.csv", schema.COMMITTED_LABEL_COLUMNS_V2, rows)
        self.rows = all_rows()
        full = {r["item_id"]: r["action"] for r in self.rows["full"]}
        self.arm = dict(full, **{"it-8": "ALLOW"})  # one disagreement with the 13a product arm
        self.arms = self.root / "arms"
        self.arms.mkdir()
        (self.arms / "arm_product.json").write_text(json.dumps({"predictions": self.arm}), encoding="utf8")
        (self.labels.parent / "iaa.json").write_text(json.dumps({"files": self.hashes(), "clusters": CLUSTERS}), encoding="utf8")
        self.path = self.root / "paper" / "research" / "layer-ablation-20261210.json"
        self.path.parent.mkdir(parents=True)
        self.record = {
            "schema": lr.RECORD_SCHEMA, "study_id": "LAYERABL-20261210", "chain": {}, "build": {"branch": "b", "sha": "0" * 40, "clean": True},
            "host": "", "run_dates": ["20261210"], "commands": [], "scope_label": la.SCOPE_LABEL,
            "bootstrap": {"unit": "quota_cell", "replicates": 20, "seed": sp.SEED},
            "freeze": {"labels_dir": "docs/research/s13a/labels", "files": self.hashes()}, "clusters": CLUSTERS,
            **lr.derive_all(self.rows, self.arm, REFERENCE, CLUSTERS, 20),
            "not_established": lr.NOT_ESTABLISHED, "user_actions": [],
        }
        self.write()

    def hashes(self):
        import hashlib
        return {f"labels/{p.name}": hashlib.sha256(p.read_bytes()).hexdigest() for p in self.labels.glob("*.csv")}

    def write(self, record=None):
        record = record or self.record
        self.path.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf8")
        self.path.with_suffix(".md").write_text(lr.render_markdown(record), encoding="utf8")

    def check(self):
        return lr.check_record(self.path, root=self.root, arms_dir=self.arms)

    def test_a_consistent_record_passes(self):
        self.assertEqual(self.check(), [])

    def test_aggregates_use_the_13a_arm_form_and_the_full_reference(self):
        full = self.record["configs"]["full"]
        self.assertEqual(set(full["metrics"]), set(sp.METRIC_NAMES))
        self.assertEqual(full["scope_label"], "product pipeline (in-process)")
        self.assertEqual(full["layers_requested"], [2, 3, 4])
        self.assertTrue(full["layers_executed_ok"])
        self.assertEqual(set(self.record["mcnemar"]), set(la.CONFIGS) - {"full"})
        self.assertEqual(self.record["reference_13a"]["full_agreement"], {"identical": 7, "differing": 1, "differing_ids": ["it-8"]})
        # full: it-1..3, 5, 7, 8 positive; regex alone detects only it-1 and it-7 (hand count)
        regex = self.record["configs"]["regex"]["metrics"]
        self.assertEqual((regex["recall"]["num"], regex["recall"]["den"]), (2, 4))
        self.assertEqual((self.record["mcnemar"]["regex"]["only_config"], self.record["mcnemar"]["regex"]["only_reference"]), (0, 4))
        self.assertAlmostEqual(self.record["mcnemar"]["regex"]["p_value"], 2 / 16)

    def test_check_fails_when_a_stored_number_is_altered(self):
        altered = copy.deepcopy(self.record)
        altered["configs"]["ner"]["metrics"]["precision"]["num"] += 1
        self.write(altered)
        self.assertTrue(any("configs.ner.metrics.precision" in p for p in self.check()))
        altered = copy.deepcopy(self.record)
        altered["mcnemar"]["regex"]["p_value"] = 0.5
        self.write(altered)
        self.assertTrue(any("mcnemar.regex.p_value" in p for p in self.check()))

    def test_check_fails_when_a_row_is_altered_or_a_layer_rule_broken(self):
        altered = copy.deepcopy(self.record)
        altered["configs"]["semantic"]["rows"][0]["layers_executed"] = ["regex", "semantic"]
        self.write(altered)
        self.assertTrue(any("cannot re-derive" in p for p in self.check()))
        altered = copy.deepcopy(self.record)
        altered["configs"]["regex"]["rows"][0]["action"] = "BLOCK" if altered["configs"]["regex"]["rows"][0]["action"] != "BLOCK" else "ALLOW"
        self.write(altered)
        self.assertTrue(self.check())
        altered = copy.deepcopy(self.record)
        altered["configs"]["ner"]["rows"][0]["layers_requested"] = []
        self.write(altered)
        self.assertTrue(self.check())

    def test_check_fails_on_scope_label_labels_and_markdown_changes(self):
        altered = copy.deepcopy(self.record)
        altered["scope_label"] = "LLM-only (semantic)"
        self.write(altered)
        self.assertTrue(self.check())
        self.write()
        self.assertEqual(self.check(), [])
        csv_path = self.labels / "adjudicated.csv"
        original = csv_path.read_bytes()
        csv_path.write_bytes(original.replace(b"BLOCK", b"WARN", 1))
        self.assertTrue(any("freeze.files" in p for p in self.check()))
        csv_path.write_bytes(original)
        self.assertEqual(self.check(), [])
        self.path.with_suffix(".md").write_text("tampered\n", encoding="utf8")
        self.assertTrue(any("Markdown" in p for p in self.check()))

    def test_tampered_predictions_and_clusters_fail_even_with_matching_derived_numbers(self):
        clusters = dict(CLUSTERS, **{"it-1": "cell-b"})
        arm = dict(self.arm, **{"it-2": "ALLOW"})
        altered = copy.deepcopy(self.record)
        altered.update(lr.derive_all(self.rows, arm, REFERENCE, clusters, 20))
        altered["clusters"] = clusters
        self.write(altered)
        problems = self.check()
        self.assertTrue(any("clusters vs iaa.json" in p for p in problems))
        # the arm file is a second committed input: the stored predictions must equal it when it is given
        altered = copy.deepcopy(self.record)
        altered.update(lr.derive_all(self.rows, arm, REFERENCE, CLUSTERS, 20))
        self.write(altered)
        self.assertTrue(any("arm_product.json" in p for p in self.check()))
        self.write()
        self.assertEqual(self.check(), [])
        self.assertTrue(any("--arms-dir" in p for p in lr.check_record(self.path, root=self.root)))
        self.assertTrue(any("missing" in p for p in lr.check_record(self.path, root=self.root, arms_dir=self.root)))

    def test_a_non_object_row_is_a_clean_refusal(self):
        altered = copy.deepcopy(self.record)
        altered["configs"]["ner"]["rows"][0] = "oops"
        self.write(altered)
        self.assertTrue(any("cannot re-derive" in p for p in self.check()))

    def test_a_missing_markdown_fails(self):
        self.path.with_suffix(".md").unlink()
        self.assertTrue(any("missing" in p for p in self.check()))

    def test_skipped_counts_are_reported_per_config_and_layer(self):
        rows = all_rows()
        record = lr.derive_all(rows, self.arm, REFERENCE, CLUSTERS, 5)
        counts = {c: b["skipped_counts"] for c, b in record["configs"].items()}
        self.assertEqual(counts["regex"], {"regex": 0})
        self.assertEqual(counts["full"], {"regex": 0, "ner": 2, "semantic": 2})  # regex detects it-1 and it-7
        self.assertEqual(counts["regex+ner"], {"regex": 0, "ner": 2})
        self.assertEqual(counts["ner+semantic"], {"ner": 0, "semantic": 0})
        self.assertEqual(self.record["configs"]["full"]["skipped_counts"], {"regex": 0, "ner": 2, "semantic": 2})
        text = lr.render_markdown(self.record)
        self.assertIn("short-circuit", text)
        self.assertIn("| full | ner | 2 | 8 |", text)

    def test_per_layer_action_consistency_rules(self):
        def problems(mutate):
            rows = copy.deepcopy(self.rows["full"])
            mutate(rows[0])
            return lr.validate_rows("full", rows, REFERENCE)

        self.assertEqual(problems(lambda r: None), [])
        self.assertTrue(problems(lambda r: r["per_layer_action"].update(ner="MAYBE")))
        self.assertTrue(problems(lambda r: r.update(action="BLOCK", per_layer_action={"regex": "NONE", "ner": "NONE", "semantic": "NONE"})))
        legal = copy.deepcopy(self.rows["semantic"])
        legal[2]["action"] = "ALLOW"  # ALLOW with a DETECTED layer (context-only result) is legal
        self.assertEqual(lr.validate_rows("semantic", legal, REFERENCE), [])
        self.assertTrue(problems(lambda r: r["per_layer_action"].update(regex="SKIPPED", ner="SKIPPED")))
        rows = copy.deepcopy(self.rows["semantic"])
        rows[0]["per_layer_action"] = {"semantic": "SKIPPED"}
        self.assertTrue(lr.validate_rows("semantic", rows, REFERENCE))
        # tightened skip rule, on it-1 of full (regex BLOCK, ner and semantic skipped)
        self.assertEqual(self.rows["full"][0]["per_layer_action"], {"regex": "DETECTED", "ner": "SKIPPED", "semantic": "SKIPPED"})
        self.assertEqual(problems(lambda r: None), [])
        self.assertTrue(problems(lambda r: r.update(action="WARN")))  # skip without a BLOCK
        self.assertTrue(problems(lambda r: r["per_layer_action"].update(regex="NONE")))  # regex did not detect
        self.assertTrue(problems(lambda r: r["per_layer_action"].update(semantic="NONE")))  # only some non-regex layers skipped
        self.assertTrue(problems(lambda r: r["per_layer_action"].update(regex="SKIPPED")))
        self.assertTrue(lr.validate_rows("full", ["x"], REFERENCE))

    def test_derive_refuses_a_configuration_missing_or_with_foreign_items(self):
        rows = copy.deepcopy(self.rows)
        del rows["ner"]
        with self.assertRaises(ValueError):
            lr.derive_all(rows, self.arm, REFERENCE, CLUSTERS, 5)
        rows = copy.deepcopy(self.rows)
        rows["ner"] = rows["ner"][:-1]
        with self.assertRaises(ValueError):
            lr.derive_all(rows, self.arm, REFERENCE, CLUSTERS, 5)

    def test_markdown_states_the_scope_and_the_semantic_caveat(self):
        text = lr.render_markdown(self.record)
        self.assertIn("product pipeline (in-process)", text)
        self.assertIn("not LLM-only evidence", text)

    def test_build_from_rows_dir_and_check_round_trip(self):
        repo = self.root / "repo"
        freeze = repo / "docs" / "research" / "s13a"
        (freeze / "labels").mkdir(parents=True)
        (freeze / "labels" / "adjudicated.csv").write_bytes((self.labels / "adjudicated.csv").read_bytes())
        (freeze / "iaa.json").write_text(json.dumps({"files": self.hashes(), "clusters": CLUSTERS}))
        for args in (["init", "-q", "-b", "main"], ["add", "-A"],
                     ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "x"]):
            subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)
        rows_dir, arms_dir = self.root / "rows", self.arms
        rows_dir.mkdir()
        for config, rows in self.rows.items():
            la.write_rows(rows_dir, config, rows)
        (arms_dir / "arm_product.json").write_text(json.dumps({"predictions": self.arm}))
        (rows_dir / "run.json").write_text(json.dumps({"complete": False}))
        with self.assertRaises(SystemExit):
            lr.build_record(rows_dir, freeze, arms_dir, "20261210", "b", "x.json")
        (rows_dir / "run.json").write_text(json.dumps({"complete": True}))
        out = repo / "paper" / "research"
        code = lr.main(["build", "--rows-dir", str(rows_dir), "--freeze-dir", str(freeze), "--arms-dir", str(arms_dir),
                        "--date", "20261210", "--out-dir", str(out), "--n-boot", "20"])
        self.assertEqual(code, 0)
        self.assertEqual(lr.check_record(out / "layer-ablation-20261210.json", root=repo, arms_dir=arms_dir), [])
        self.assertEqual(lr.main(["--check", str(out / "layer-ablation-20261210.json"), "--arms-dir", str(arms_dir)]), 0)
        self.assertEqual(lr.main(["--check", str(out / "layer-ablation-20261210.json")]), 1)


if __name__ == "__main__":
    unittest.main()
