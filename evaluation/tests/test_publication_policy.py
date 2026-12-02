"""The publication policy (evaluation/publication_policy.json) agrees with the .gitignore files, and the size gate.

Withheld and published sample paths of the policy are checked with ``git check-ignore --no-index`` against this
checkout's ignore rules (global excludes switched off). When the main checkout's Git-ignored results are present, every
real file there is checked too: whatever the policy withholds must be ignored, and whatever is not ignored must match
a published glob.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

EVALUATION = Path(__file__).resolve().parents[1]
REPO_ROOT = EVALUATION.parent
sys.path.insert(0, str(EVALUATION))
import publication_policy as pp  # noqa: E402
from repo_paths import main_checkout  # noqa: E402

POLICY = pp.load_policy()
REAL_DATA_TOPS = ("evaluation/results", "models/experiments", "models/standard-releases")
REAL_DATA_ENV = "PRIVOKE_PUBLICATION_REAL_DATA"
# Withheld extensions and file names that no published directory may un-ignore.
WITHHELD_NAMES = [
    "x.safetensors", "x.onnx", "x.pt", "x.pth", "x.ckpt", "x.bin", "x.sqlite3", "x.sqlite3-journal", "x.sqlite",
    "x.npz", "x.pb", "x.parquet", "x.key", "x.pem", "x.p12", ".env", ".env.local", "x.tar", "x.tar.gz", "x.exe",
    "x.aux", "x.log", "x.body", "x.base64", "x.b64", "x-model.json", "tokenizer.json", "vocab.json",
    "gha-creds-x.json", "updates.jsonl", "update-audit-final.jsonl", "effective-containers.jsonl",
    "container-images.jsonl", "cells/c/summary.json", "state/manifest.json",
]


def ignored(paths: list[str]) -> set[str]:
    """The subset of ``paths`` that this checkout's .gitignore files ignore."""
    proc = subprocess.run(["git", "-C", str(REPO_ROOT), "-c", "core.excludesFile=", "check-ignore", "--no-index",
                           "--stdin", "-z"], input="\0".join(paths).encode() + b"\0", capture_output=True)
    if proc.returncode not in (0, 1):
        raise AssertionError(proc.stderr.decode(errors="replace"))
    return {p.decode() for p in proc.stdout.split(b"\0") if p}


class GlobTests(unittest.TestCase):
    def test_glob_semantics(self):
        cases = [
            ("evaluation/results/**/*.jsonl", "evaluation/results/a.jsonl", True),
            ("evaluation/results/**/*.jsonl", "evaluation/results/a/b/c.jsonl", True),
            ("evaluation/results/*.jsonl", "evaluation/results/a/c.jsonl", False),
            ("evaluation/results/**/cells/**", "evaluation/results/x/cells/c/summary.json", True),
            ("evaluation/results/**/cells/**", "evaluation/results/x/cells", False),
            ("**/*.key", "a.key", True),
            ("**/*.key", "deploy/x/a.key", True),
            ("evaluation/results/s13*/**/*.csv", "evaluation/results/s13a/returned/a.csv", True),
            ("evaluation/results/s13*/**/*.csv", "evaluation/results/x13a/a.csv", False),
            ("models/experiments/*/*/**", "models/experiments/a/b/c.json", True),
            ("models/experiments/*/*/**", "models/experiments/a/c.json", False),
        ]
        for glob, path, want in cases:
            with self.subTest(glob=glob, path=path):
                self.assertEqual(bool(pp.glob_regex(glob).fullmatch(path)), want)

    def test_policy_rejects_bad_shapes(self):
        good = json.loads((EVALUATION / "publication_policy.json").read_text(encoding="utf-8"))
        for mutate in (lambda d: d.update(version=2), lambda d: d.update(max_file_bytes=0),
                       lambda d: d["withheld"].append({"glob": "x", "category": "other"}),
                       lambda d: d["withheld"].append({"glob": "x", "category": "weights", "gram_source": True}),
                       lambda d: d["categories"].pop("secrets")):
            data = json.loads(json.dumps(good))
            mutate(data)
            with self.assertRaises(pp.UsageError):
                pp.Policy(data)


class PolicyMatchesGitignoreTests(unittest.TestCase):
    def test_policy_basics(self):
        self.assertEqual(POLICY.max_file_bytes, 50 * 1024 * 1024)
        self.assertEqual({e["category"] for e in POLICY.withheld}, pp.CATEGORIES)
        self.assertTrue(POLICY.gram_sources())
        self.assertTrue(all(e.get("sample") for e in POLICY.withheld + POLICY.published))

    def test_withheld_samples_match_their_glob_and_are_ignored(self):
        samples = [e["sample"] for e in POLICY.withheld]
        for e in POLICY.withheld:
            with self.subTest(glob=e["glob"]):
                self.assertRegex(e["sample"], e["rx"])
                self.assertIsNotNone(POLICY.withheld_entry(e["sample"]))
        self.assertEqual(sorted(set(samples) - ignored(samples)), [])

    def test_published_samples_match_and_are_not_ignored(self):
        samples = [e["sample"] for e in POLICY.published]
        for e in POLICY.published:
            with self.subTest(glob=e["glob"]):
                self.assertRegex(e["sample"], e["rx"])
                self.assertIsNone(POLICY.withheld_entry(e["sample"]))
        self.assertEqual(sorted(set(samples) & ignored(samples)), [])

    def test_e2e_evasion_records_are_published_as_gzip_json_only(self):
        record = "paper/research/e2e-evasion-20261202.json.gz"
        self.assertTrue(POLICY.is_published(record))
        self.assertIsNone(POLICY.withheld_entry(record))
        self.assertEqual(ignored([record, "paper/research/e2e-evasion-20261202.md"]), set())
        gz_globs = [e["glob"] for e in POLICY.published if e["glob"].startswith("paper/")]
        self.assertEqual(gz_globs, ["paper/research/e2e-evasion-*.json.gz"])
        for other in ("paper/research/e2e-evasion-20261202.json", "paper/research/other-20261202.json.gz",
                      "paper/research/sub/e2e-evasion-20261202.json.gz"):
            self.assertFalse(any(e["rx"].fullmatch(other) for e in POLICY.published), other)
        path = REPO_ROOT / record
        if path.is_file():
            self.assertEqual(path.read_bytes()[:2], b"\x1f\x8b")
            self.assertLess(path.stat().st_size, POLICY.max_file_bytes)

    def test_override_directories_cannot_publish_withheld_files(self):
        # Every directory a published entry opens, crossed with every withheld extension and file name.
        dirs = set()
        for e in POLICY.published:
            head = []
            for part in e["glob"].split("/"):
                if any(c in part for c in "*?"):
                    break
                head.append(part)
            if head and head[0] in ("evaluation", "models") and len(head) > 2:
                dirs.add("/".join(head))
        self.assertIn("evaluation/results/product_rerun_20261024_main", dirs)
        self.assertIn("evaluation/results/s13a/raw/final", dirs)
        paths = [f"{d}/{sub}{name}" for d in sorted(dirs) for sub in ("", "a/b/") for name in WITHHELD_NAMES]
        not_ignored = sorted(set(paths) - ignored(paths))
        self.assertEqual(not_ignored, [])
        self.assertEqual([p for p in paths if POLICY.withheld_entry(p) is None], [])

    def test_tracked_files_under_published_roots_are_published(self):
        out = subprocess.run(["git", "-C", str(REPO_ROOT), "ls-files", "-z", "--", *POLICY.published_roots],
                             capture_output=True, check=True).stdout
        tracked = [p.decode() for p in out.split(b"\0") if p]
        self.assertTrue(tracked)
        self.assertEqual([p for p in tracked if not POLICY.is_published(p)], [])

    def test_gram_sources_are_not_shadowed_by_earlier_entries(self):
        data = json.loads((EVALUATION / "publication_policy.json").read_text(encoding="utf-8"))
        data["withheld"] = [{"glob": "evaluation/results/**/*.jsonl", "category": "raw_state"},
                            {"glob": "evaluation/results/fresh_sets_*/**/*.jsonl", "category": "third_party_text",
                             "gram_source": True}] + data["withheld"]
        policy = pp.Policy(data)
        rows = "evaluation/results/fresh_sets_20261024/f1_piimb/rows.jsonl"
        self.assertEqual(policy.withheld_entry(rows)["category"], "raw_state")
        self.assertTrue(policy.is_gram_source(rows))
        self.assertTrue(POLICY.is_gram_source(rows))
        self.assertFalse(POLICY.is_gram_source("evaluation/results/audience_v3_20261013/eval/rows.jsonl"))

    def test_ledgers_are_never_gram_sources(self):
        for name in ("updates.jsonl", "update-audit-final.jsonl", "effective-containers.jsonl", "images.jsonl"):
            path = "evaluation/results/accelerated_all_surfaces_20261010/cells/c/update-state/" + name
            self.assertIsNotNone(POLICY.withheld_entry(path))
            self.assertFalse(POLICY.is_gram_source(path), name)

    def test_no_tracked_file_is_withheld(self):
        out = subprocess.run(["git", "-C", str(REPO_ROOT), "ls-files", "-z"], capture_output=True, check=True).stdout
        tracked = [p.decode() for p in out.split(b"\0") if p]
        self.assertEqual([p for p in tracked if POLICY.withheld_entry(p)], [])

    @unittest.skipUnless(os.environ.get(REAL_DATA_ENV), f"set {REAL_DATA_ENV}=1 to check every real file (slow)")
    def test_real_main_checkout_files(self):
        root = main_checkout()
        if not (root / "evaluation" / "results").is_dir():
            self.skipTest("main checkout results are not present")
        paths = []
        for top in REAL_DATA_TOPS:
            base = root / top
            for dirpath, _, names in os.walk(base):
                rel_dir = Path(dirpath).relative_to(root).as_posix()
                paths.extend(f"{rel_dir}/{n}" for n in names)
        got = ignored(paths)
        published = [p for p in paths if p not in got]
        withheld_not_ignored = [p for p in published if POLICY.withheld_entry(p)]
        self.assertEqual(withheld_not_ignored[:20], [])
        unlisted = [p for p in published if not any(e["rx"].fullmatch(p) for e in POLICY.published)]
        self.assertEqual(unlisted[:20], [])


class SizeGateTests(unittest.TestCase):
    def setUp(self):
        self.repo = tempfile.mkdtemp(prefix="pubpolicy-")
        self.addCleanup(shutil.rmtree, self.repo, True)
        for args in (["init", "-q"], ["config", "user.name", "Fixture"], ["config", "user.email", "f@example.invalid"],
                     ["config", "commit.gpgsign", "false"], ["config", "core.autocrlf", "false"]):
            self.git(*args)
        self.base = self.commit("base", {"README.md": b"x\n"})

    def git(self, *args):
        return subprocess.run(["git", "-C", self.repo, *args], capture_output=True, check=True).stdout.decode().strip()

    def commit(self, msg, files=None, remove=()):
        for rel, data in (files or {}).items():
            full = os.path.join(self.repo, rel)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "wb") as fh:
                fh.write(data)
        for rel in remove:
            os.remove(os.path.join(self.repo, rel))
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", msg)
        return self.git("rev-parse", "HEAD")

    def test_small_files_pass_and_limit_is_inclusive(self):
        self.commit("small", {"a.json": b"a" * 99})
        self.assertEqual(pp.oversized(self.repo, self.base, "HEAD", 100), [])
        self.commit("edge", {"b.json": b"b" * 100})
        found = pp.oversized(self.repo, self.base, "HEAD", 100)
        self.assertEqual([(v["file"], v["bytes"]) for v in found], [("b.json", 100)])

    def test_modified_and_added_then_removed_files_fail(self):
        self.commit("grow", {"README.md": b"r" * 500})
        self.commit("tmp", {"tmp.bin": b"t" * 500})
        self.commit("rm", remove=["tmp.bin"])
        found = pp.oversized(self.repo, self.base, "HEAD", 100)
        self.assertEqual(sorted(v["file"] for v in found), ["README.md", "tmp.bin"])

    def test_cli_exit_codes(self):
        self.commit("grow", {"big.json": b"g" * 500})
        small = pp.Policy({**json.loads((EVALUATION / "publication_policy.json").read_text(encoding="utf-8")),
                           "max_file_bytes": 100})
        with mock.patch.object(pp, "load_policy", return_value=small), mock.patch("sys.stdout"):
            self.assertEqual(pp.main(["size-gate", "--repo", self.repo, "--range", f"{self.base}..HEAD"]), 1)
            self.assertEqual(pp.main(["size-gate", "--repo", self.repo, "--range", "HEAD..HEAD"]), 0)
        with mock.patch("sys.stderr"):
            self.assertEqual(pp.main(["size-gate", "--repo", self.repo, "--range", "nope"]), 2)


if __name__ == "__main__":
    unittest.main()
