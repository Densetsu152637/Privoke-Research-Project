"""The text-free contamination index decides exactly like the raw scan; invented placeholder text only."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import build_contamination_index  # noqa: E402
import contamination  # noqa: E402
import fresh_set  # noqa: E402
import s13_paths  # noqa: E402

LONG = "zzalpha zzbravo zzcharlie zzdelta zzecho zzfoxtrot zzgolf zzhotel zzindia zzjuliet zzkilo zzlima"
SHORT = "zzmike zznovember zzoscar zzpapa zzquebec"


def rows():
    return [
        {"id": "exact", "text": "zzone   zztwo zzthree zzfour"},
        {"id": "jaccard", "text": LONG},
        {"id": "containment", "text": LONG.replace("zzalpha", "zzsierra")},
        {"id": "short", "text": SHORT},
        {"id": "short-miss", "text": SHORT.replace("zzoscar", "zztango")},
        {"id": "far", "text": LONG.replace("zzalpha", "zzu").replace("zzbravo", "zzv").replace("zzcharlie", "zzw")
         .replace("zzdelta", "zzx").replace("zzecho", "zzy").replace("zzfoxtrot", "zzz")},
        {"id": "tiny", "text": "zzlonely zzpair"},
        {"id": "clean", "text": "zzfresh words that appear in no source anywhere at all today"},
    ]


class IndexEquivalenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.source = self.dir / "source"
        (self.source / "s13keep").mkdir(parents=True)
        padding = " ".join(f"pad{n}" for n in range(60))
        (self.source / "a.jsonl").write_text(
            json.dumps({"text": "ZZONE zztwo zzthree zzfour"}) + "\n"  # exact after normalisation
            + json.dumps({"nested": [{"x": LONG + " zzmore zzwords"}]}) + "\n"  # similar length: Jaccard and containment
            + json.dumps({"text": f"{padding} {LONG.replace('zzalpha', 'zzsierra')} {padding}"}) + "\n"  # containment only
            + json.dumps({"text": f"{padding} {SHORT} {padding}"}) + "\n"  # short prompt inside a long text
            + json.dumps({"text": "zzlonely zzpair"}) + "\n"  # under three tokens: ignored by the scan
            + "not json but zzfar zzaway zzline\n", encoding="utf8")
        (self.source / "b.csv").write_text("id,text\n1,an unrelated invented sentence about gardens and rain\n", encoding="utf8")
        (self.source / "s13keep" / "own.jsonl").write_text(json.dumps({"text": LONG}) + "\n", encoding="utf8")  # excluded dir
        (self.source / "big.txt").write_text("zzbig " * 20, encoding="utf8")
        self.addCleanup(setattr, s13_paths, "TESTING", False)
        s13_paths.TESTING = True

    def raw(self, max_bytes=contamination.DEFAULT_MAX_BYTES):
        return contamination.contamination_scan(rows(), {"src": self.source}, max_bytes=max_bytes)

    def indexed(self, max_bytes=contamination.DEFAULT_MAX_BYTES):
        index = contamination.build_index("src", self.source, max_bytes=max_bytes)
        path = self.dir / "src.index.json"
        contamination.write_index(index, path)
        return contamination.contamination_scan(rows(), {}, max_bytes=max_bytes, indexes={"src": path}), path

    def test_flagged_ids_and_reasons_are_identical(self):
        flagged_raw, _ = self.raw()
        (flagged_index, _), _ = self.indexed()
        self.assertEqual(flagged_raw, {"exact": "exact", "jaccard": "near", "containment": "near", "short": "near"})
        self.assertEqual(flagged_index, flagged_raw)

    def test_a_higher_threshold_gives_the_same_decisions(self):
        index = contamination.build_index("src", self.source)
        path = self.dir / "t.json"
        contamination.write_index(index, path)
        for threshold in (0.3, 0.5, 0.8, 1.0):
            raw, _ = contamination.contamination_scan(rows(), {"src": self.source}, threshold=threshold)
            idx, _ = contamination.contamination_scan(rows(), {}, threshold=threshold, indexes={"src": path})
            self.assertEqual(raw, idx, threshold)

    def test_counts_agree_and_the_index_entry_is_marked(self):
        _, checked_raw = self.raw()
        (_, checked_index), path = self.indexed()
        for key in ("files", "texts", "skipped_large_files"):
            self.assertEqual(checked_raw[0][key], checked_index[0][key], key)
        self.assertEqual((checked_raw[0]["kind"], checked_index[0]["kind"]), ("scan", "index"))
        self.assertEqual(checked_index[0]["sha256"], contamination.file_sha256(path))
        self.assertEqual(checked_raw[0]["files"], 3)  # a.jsonl, b.csv, big.txt; the s13 directory is excluded

    def test_the_size_limit_applies_to_both(self):
        flagged_raw, checked_raw = self.raw(max_bytes=200)
        (flagged_index, checked_index), _ = self.indexed(max_bytes=200)
        self.assertEqual(flagged_raw, flagged_index)
        self.assertGreater(checked_raw[0]["skipped_large_files"], 0)
        self.assertEqual(checked_raw[0]["skipped_large_files"], checked_index[0]["skipped_large_files"])

    def test_the_index_holds_no_source_text(self):
        _, path = self.indexed()
        blob = path.read_text(encoding="utf8")
        for word in ("zzalpha", "zzone", "zzfar", "gardens", "pad1", "zzmike"):
            self.assertNotIn(word, blob)
        self.assertEqual(json.loads(blob)["schema"], contamination.INDEX_SCHEMA)

    def test_the_index_is_the_same_in_every_process(self):
        probe = ("import sys; sys.path.insert(0, sys.argv[1]); import contamination as c; "
                 "print(c.gram_hash(['zzone', 'zztwo']), c.text_hash(['zzone', 'zztwo']))")
        outputs = {subprocess.run([sys.executable, "-c", probe, str(Path(contamination.__file__).parent)], capture_output=True,
                                  text=True, check=True, env={**os.environ, "PYTHONHASHSEED": seed}).stdout
                   for seed in ("1", "2")}
        self.assertEqual(len(outputs), 1)
        self.assertEqual(json.dumps(contamination.build_index("src", self.source)),
                         json.dumps(contamination.build_index("src", self.source)))

    def test_pack_round_trip(self):
        grams = {0, 1, 2 ** 64 - 1, 12345}
        self.assertEqual(contamination.unpack_grams(contamination.pack_grams(grams)), grams)
        self.assertEqual(contamination.unpack_grams(contamination.pack_grams(set())), set())

    def test_an_index_for_another_label_or_rules_is_refused(self):
        _, path = self.indexed()
        with self.assertRaises(SystemExit):
            contamination.load_index(path, "other")
        data = json.loads(path.read_text(encoding="utf8"))
        data["ngram"] = 5
        path.write_text(json.dumps(data), encoding="utf8")
        with self.assertRaises(SystemExit):
            contamination.load_index(path, "src")

    def test_an_index_built_with_another_size_limit_is_refused(self):
        _, path = self.indexed()
        self.assertEqual(json.loads(path.read_text(encoding="utf8"))["max_bytes"], contamination.DEFAULT_MAX_BYTES)
        contamination.load_index(path, "src")
        with self.assertRaises(SystemExit) as ctx:
            contamination.load_index(path, "src", contamination.DEFAULT_MAX_BYTES + 1)
        self.assertIn("max_bytes", str(ctx.exception))


class BuilderCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.source = self.dir / "source"
        self.source.mkdir()
        (self.source / "a.jsonl").write_text(json.dumps({"text": LONG}) + "\n", encoding="utf8")

    def test_it_refuses_an_output_that_is_not_git_ignored(self):
        with self.assertRaises(SystemExit):
            build_contamination_index.main(["--label", "x", "--source", str(self.source), "--out", str(self.dir / "i.json")])
        self.assertFalse((self.dir / "i.json").exists())

    def test_it_writes_the_index_and_never_scans_its_own_output(self):
        s13_paths.TESTING = True
        self.addCleanup(setattr, s13_paths, "TESTING", False)
        out = self.source / "x.index.json"
        argv = ["--label", "x", "--source", str(self.source), "--out", str(out)]
        build_contamination_index.main(argv)
        first = out.read_text(encoding="utf8")
        build_contamination_index.main(argv)
        self.assertEqual(out.read_text(encoding="utf8"), first)
        self.assertEqual(json.loads(first)["files"], 1)

    def test_labels_without_defaults_need_a_source_and_defaults_follow_the_resolver(self):
        s13_paths.TESTING = True
        self.addCleanup(setattr, s13_paths, "TESTING", False)
        with self.assertRaises(SystemExit):
            build_contamination_index.main(["--label", "custom", "--out", str(self.dir / "i.json")])
        with mock.patch.dict(os.environ, {s13_paths.MAIN_CHECKOUT_ENV: str(self.dir / "none")}):
            with self.assertRaises(SystemExit) as ctx:
                build_contamination_index.main(["--label", "results", "--out", str(self.dir / "i.json")])
        self.assertIn("PRIVOKE_MAIN_CHECKOUT", str(ctx.exception))


class FreshSetIndexTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.addCleanup(setattr, s13_paths, "TESTING", False)
        s13_paths.TESTING = True
        self.source = self.dir / "source"
        self.source.mkdir()
        (self.source / "leak.jsonl").write_text(json.dumps({"text": LONG}) + "\n", encoding="utf8")
        self.index = self.dir / "src.index.json"
        contamination.write_index(contamination.build_index("src", self.source), self.index)

    def freeze(self, **override):
        values = {"input": None, "source": [], "source_index": [], "dry_run": True, "check_quotas": False,
                  "source_kind": "writers", "marker_pattern": [], "id_salt": "t", "out": None, "no_default_sources": True}
        values.update(override)
        raw = self.dir / "raw"
        raw.mkdir(exist_ok=True)
        (raw / "w.jsonl").write_text("".join(json.dumps({"text": t, "category": "NONE", "audience": "P1", "sensitive": "no"}) + "\n"
                                             for t in (LONG, "zzquite different invented words for a clean prompt here")),
                                     encoding="utf8")
        values["input"] = str(raw)
        return fresh_set.freeze(type("A", (), values)())

    def test_an_index_gives_the_same_removals_as_the_raw_scan(self):
        by_scan = self.freeze(source=[f"src={self.source}"])["contamination"]
        by_index = self.freeze(source_index=[f"src={self.index}"])["contamination"]
        for key in ("exact", "near", "marker", "removed_ids"):
            self.assertEqual(by_scan[key], by_index[key], key)
        self.assertEqual(by_scan["exact"], 1)
        entry = by_index["sources_checked"][0]
        self.assertEqual((entry["kind"], entry["sha256"], entry["files"]), ("index", contamination.file_sha256(self.index), 1))
        self.assertEqual(by_scan["sources_checked"][0]["kind"], "scan")

    def test_an_index_replaces_the_default_source_of_its_label(self):
        datasets = self.dir / "repo" / "evaluation" / "datasets"
        datasets.mkdir(parents=True)
        (datasets / "d.jsonl").write_text(json.dumps({"text": "invented dataset line about harbours"}) + "\n", encoding="utf8")
        env = {s13_paths.MAIN_CHECKOUT_ENV: str(self.dir / "absent-main")}
        with mock.patch.dict(os.environ, env), mock.patch.object(fresh_set, "REPO_ROOT", self.dir / "repo"):
            with self.assertRaises(SystemExit) as ctx:
                self.freeze(no_default_sources=False, dry_run=False, out=str(self.dir / "o"))
            message = str(ctx.exception)
            self.assertIn("results", message)
            for fix in ("PRIVOKE_MAIN_CHECKOUT", "--source LABEL=PATH", "--source-index LABEL=PATH"):
                self.assertIn(fix, message)
            self.assertEqual(self.freeze(no_default_sources=False)["contamination"]["sources_missing"], ["results"])
            index = self.dir / "results.index.json"
            contamination.write_index(contamination.build_index("results", self.source), index)
            manifest = self.freeze(no_default_sources=False, source_index=[f"results={index}"])
            self.assertEqual(manifest["contamination"]["sources_missing"], [])
            self.assertEqual(sorted(c["source"] for c in manifest["contamination"]["sources_checked"]), ["datasets", "results"])
            self.assertEqual(manifest["contamination"]["exact"], 1)

    def test_a_missing_or_mislabelled_index_is_an_error(self):
        with self.assertRaises(SystemExit):
            self.freeze(source_index=[f"src={self.dir / 'nope.json'}"])
        with self.assertRaises(SystemExit):
            self.freeze(source_index=[f"other={self.index}"])
        with self.assertRaises(SystemExit):
            self.freeze(source_index=["no-equals-sign"])

    def test_an_index_with_no_scanned_file_is_an_error_on_a_real_freeze(self):
        empty = self.dir / "empty"
        empty.mkdir()
        index = self.dir / "empty.index.json"
        contamination.write_index(contamination.build_index("empty", empty), index)
        with self.assertRaises(SystemExit) as ctx:
            self.freeze(source_index=[f"empty={index}"], dry_run=False, out=str(self.dir / "o"))
        self.assertIn("no scanned file", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
