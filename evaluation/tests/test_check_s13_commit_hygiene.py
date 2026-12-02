"""Fixture tests for evaluation/check_s13_commit_hygiene.py (Stage 13-H).

Every test builds a throwaway git repository in a temp directory whose .gitignore
files are copies of this checkout's. Prompts are invented sentences. Secret-looking
strings are assembled at run time so this file never contains a literal key marker.
Withheld sources come from the publication policy (evaluation/publication_policy.json)
applied to a fixture results directory passed as S13_LOCAL_INPUTS_ROOT.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

EVALUATION = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO_ROOT = os.path.dirname(EVALUATION)
SCRIPT = os.path.join(EVALUATION, "check_s13_commit_hygiene.py")
sys.path.insert(0, EVALUATION)
import publication_policy  # noqa: E402

POLICY = publication_policy.load_policy()
WITHHELD_SAMPLES = [e["sample"] for e in POLICY.withheld if e.get("sample")]


def real_gitignores() -> dict[str, str]:
    out = {}
    for rel in (".gitignore", "evaluation/.gitignore"):
        with open(os.path.join(REPO_ROOT, *rel.split("/")), encoding="utf-8") as fh:
            out[rel] = fh.read()
    return out
PROMPT = "the quarterly lantern festival committee will review wooden boat rental prices on thursday morning"
OTHER = "seven grey herons crossed the frozen estuary before the lighthouse keeper woke up today"
ALLOWLIST = "evaluation/s13_allowlist.json"
GUIDE = "docs/research/annotation-guideline-v2-20261201.md"
BRIEF = "docs/research/s13a-writer-brief-20261201.md"
TRANSFORMS = "evaluation/e2e_evasion_transforms.py"


def check_weight_suffixes() -> tuple[str, ...]:
    """Weight suffixes the checker reports as weight_file instead of withheld_path."""
    import check_s13_commit_hygiene
    return check_s13_commit_hygiene.WEIGHT_SUFFIXES


def sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class Fixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="s13h-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.repo = os.path.join(self.tmp, "repo")
        os.makedirs(self.repo)
        self.empty_root = os.path.join(self.tmp, "no-inputs")
        os.makedirs(self.empty_root)
        for args in (["init", "-q"], ["config", "user.name", "Fixture"],
                     ["config", "user.email", "fixture@example.invalid"],
                     ["config", "core.autocrlf", "false"], ["config", "commit.gpgsign", "false"]):
            self.git(*args)
        self.write({"README.md": "fixture\n", **real_gitignores()})
        self.base = self.commit("base")

    def git(self, *args):
        out = subprocess.run(["git", "-C", self.repo, *args], capture_output=True, check=True)
        return out.stdout.decode().strip()

    def write(self, files):
        for rel, content in files.items():
            full = os.path.join(self.repo, rel)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            mode = "wb" if isinstance(content, bytes) else "w"
            kw = {} if mode == "wb" else {"encoding": "utf-8", "newline": "\n"}
            with open(full, mode, **kw) as fh:
                fh.write(content)

    def commit(self, msg, files=None):
        if files:
            self.write(files)
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", msg)
        return self.git("rev-parse", "HEAD")

    def local_dir(self, rel="inputs/s13a/raw", prompt=PROMPT):
        d = os.path.join(self.tmp, rel)
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "items.jsonl"), "w", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps({"id": 1, "label": "x", "content": prompt}) + "\n")
        return d

    def run_check(self, *extra, root=None, base=None):
        env = dict(os.environ, S13_LOCAL_INPUTS_ROOT=root or self.empty_root)
        proc = subprocess.run(
            [sys.executable, SCRIPT, "--repo", self.repo, "--range", f"{base or self.base}..HEAD", *extra],
            capture_output=True, text=True, env=env)
        try:
            report = json.loads(proc.stdout)
        except ValueError:
            report = None
        return proc.returncode, report, proc.stderr

    def rules(self, report):
        return sorted((v["file"], v["rule"]) for v in report["violations"])


class PathKeyWeightTests(Fixture):
    def test_prompt_bearing_fields_are_publishable(self):
        # Publishable prompt sets no longer trip the check: field names alone are not a violation.
        self.commit("add", {"paper/research/r.json": json.dumps({"rows": [{"id": 1, "text": "x", "prompt": PROMPT}]}),
                            "d/t.csv": "id,text,notes\n1,a,b\n",
                            "evaluation/results/s13a/raw/final/batch_99.jsonl": json.dumps({"prompt": OTHER}) + "\n"})
        rc, rep, _ = self.run_check()
        self.assertEqual((rc, rep["violations"]), (0, []))

    def test_withheld_path_fails_even_when_forced(self):
        for i, sample in enumerate(WITHHELD_SAMPLES):
            if sample.lower().endswith(check_weight_suffixes()):
                continue
            self.write({sample: f"{i}\n"})
            self.git("add", "-f", "--", sample)
        self.git("commit", "-q", "-m", "forced")
        rc, rep, _ = self.run_check()
        self.assertEqual(rc, 1)
        expected = sorted((s, "withheld_path") for s in WITHHELD_SAMPLES
                          if not s.lower().endswith(check_weight_suffixes()))
        self.assertEqual(self.rules(rep), expected)

    def test_published_override_is_not_withheld(self):
        self.commit("final", {"evaluation/results/s13a/raw/final/batch_11.jsonl": json.dumps({"id": 1}) + "\n",
                              "services/example/.env.example": "TOKEN=\n"})
        rc, rep, _ = self.run_check()
        self.assertEqual((rc, rep["violations"]), (0, []))

    def test_allowlisted_result_passes(self):
        self.commit("pub", {"evaluation/results/x_20261201/analysis_main.json": json.dumps({"rate": 0.5}),
                            "evaluation/results/x_20261201/run-summary.md": "# Summary\n"})
        rc, rep, _ = self.run_check()
        self.assertEqual((rc, rep["violations"]), (0, []))

    def test_file_at_size_limit_fails(self):
        path = os.path.join(self.repo, "docs", "big.json")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.truncate(POLICY.max_file_bytes)
        self.commit("big", {"docs/small.json": "{}"})
        rc, rep, _ = self.run_check()
        self.assertEqual((rc, self.rules(rep)), (1, [("docs/big.json", "file_size")]))

    def test_clean_json_passes(self):
        self.commit("ok", {"d/ok.json": json.dumps({"id": 1, "label": "pii", "sha256": "ab"})})
        rc, rep, _ = self.run_check()
        self.assertEqual((rc, rep["violations"]), (0, []))

    def test_safetensors_and_other_weights(self):
        files = {"m/a.safetensors": b"\x00\x01", "m/b.onnx": b"x", "m/c.bin": b"x", "m/d.pt": b"x", "m/e.pth": b"x"}
        self.write(files)
        self.git("add", "-f", "--", *files)  # most weight suffixes are Git-ignored; force them in
        self.git("commit", "-q", "-m", "w")
        rc, rep, _ = self.run_check()
        self.assertEqual(rc, 1)
        self.assertEqual({v["rule"] for v in rep["violations"]}, {"weight_file"})
        self.assertEqual(len(rep["violations"]), 5)

    def test_key_patterns(self):
        marker = "-----BEGIN " + "{}PRIVATE KEY-----"
        self.commit("k", {
            "k/openssh.txt": marker.format("OPENSSH ") + "\n",
            "k/enc.txt": marker.format("ENCRYPTED ") + "\n",
            "k/plain.txt": marker.format("") + "\n",
            "k/seed.md": "signing seed = " + "a1" * 32 + "\n",
            "k/py_secret.py": "PRIVATE = '" + "b2" * 32 + "'\n",
        })
        rc, rep, _ = self.run_check()
        self.assertEqual(rc, 1)
        self.assertEqual({v["rule"] for v in rep["violations"]}, {"key_pattern"})
        self.assertEqual(len(rep["violations"]), 5)

    def test_sha256_on_unrelated_line_passes(self):
        self.commit("h", {"docs/hash.md": "artifact digest: " + "c3" * 32 + "\n"})
        rc, rep, _ = self.run_check()
        self.assertEqual((rc, rep["violations"]), (0, []))

    def test_digests_named_after_seeds_or_private_files_pass(self):
        h = "d4" * 32
        self.commit("d", {"docs/m.json": json.dumps({"seed_file_sha256": h, "journal/seed-3042.sqlite3": h}, indent=1),
                          "docs/r.md": f"| compose.fixture-private-v1.yml | {h} |\nBoth private catalogs stay at sha256 {h}.\n"})
        rc, rep, _ = self.run_check()
        self.assertEqual((rc, rep["violations"]), (0, []))

    def test_user_home_paths_fail_in_every_form(self):
        drive = "C" + ":"
        home = "Us" + "ers"
        forms = {"docs/raw.md": drive + "\\" + home + "\\abc\\x\n",
                 "docs/escaped.json": '{"p": "' + drive + "\\\\" + home + "\\\\abc\\\\x" + '"}\n',
                 "docs/slash.txt": drive + "/" + home + "/abc/x\n",
                 "docs/mac.md": "see /" + home + "/abc/x\n"}
        self.commit("home", forms)
        rc, rep, _ = self.run_check()
        self.assertEqual(rc, 1)
        self.assertEqual(self.rules(rep), sorted((f, "user_home_path") for f in forms))

    def test_redacted_home_and_web_routes_pass(self):
        home = "Us" + "ers"
        self.commit("ok", {"docs/ok.md": "C" + ":/" + home + "/<user>/x and <home>/x and /api/users/me\n"})
        rc, rep, _ = self.run_check()
        self.assertEqual((rc, rep["violations"]), (0, []))

    def test_unlisted_file_under_a_published_root_fails(self):
        files = {"evaluation/results/x_20261201/raw-output.dat": "1\n", "models/notes.txt": "n\n"}
        self.write(files)
        self.git("add", "-f", "--", *files)
        self.git("commit", "-q", "-m", "unlisted")
        rc, rep, _ = self.run_check()
        self.assertEqual((rc, self.rules(rep)), (1, sorted((f, "unlisted_path") for f in files)))

    def test_forced_prompt_set_is_withheld(self):
        self.write({"evaluation/results/s13a/raw/n.jsonl": json.dumps({"id": 1}) + "\n"})
        self.git("add", "-f", "evaluation/results/s13a/raw/n.jsonl")
        self.git("commit", "-q", "-m", "forced")
        rc, rep, _ = self.run_check()
        self.assertEqual(rc, 1)
        self.assertEqual(self.rules(rep), [("evaluation/results/s13a/raw/n.jsonl", "withheld_path")])


class EightGramTests(Fixture):
    def test_planted_prompt_in_record_json_fails(self):
        d = self.local_dir()
        self.commit("rec", {"paper/research/rec.json": json.dumps({"id": 1, "label": PROMPT})})
        rc, rep, _ = self.run_check("--local-inputs", d)
        self.assertEqual(rc, 1)
        self.assertEqual(self.rules(rep), [("paper/research/rec.json", "withheld_8gram")])
        self.assertEqual(rep["withheld_sources"], 1)

    def test_numbers_digests_and_repeats_shared_with_a_source_pass(self):
        digest = "c3" * 32
        shared = [" ".join(str(i) for i in range(20)), " ".join([digest, "sha256"] * 6), " ".join(["er"] * 12)]
        d = self.local_dir(prompt="\n".join(shared))
        self.commit("data", {"docs/table.md": "\n".join(shared) + "\n"})
        rc, rep, _ = self.run_check("--local-inputs", d)
        self.assertEqual((rc, rep["violations"]), (0, []))

    def test_python_source_is_exempt(self):
        d = self.local_dir()
        self.commit("tpl", {"evaluation/tpl.py": f'T = "{PROMPT}"\n', "x/a.rs": f"// {PROMPT}\n",
                            "x/b.mjs": f"// {PROMPT}\n"})
        rc, rep, _ = self.run_check("--local-inputs", d)
        self.assertEqual((rc, rep["violations"]), (0, []))

    def test_markdown_and_tex_fail(self):
        d = self.local_dir()
        self.commit("m", {"docs/research/n.md": f"intro\n{PROMPT}\n", "paper/main.tex": f"a\n{PROMPT}\n"})
        rc, rep, _ = self.run_check("--local-inputs", d)
        self.assertEqual(rc, 1)
        self.assertEqual(self.rules(rep), [("docs/research/n.md", "withheld_8gram"),
                                           ("paper/main.tex", "withheld_8gram")])

    def test_old_line_passes_new_line_fails(self):
        d = self.local_dir()
        self.commit("old", {"docs/n.md": f"{PROMPT}\nplain\n"})
        base = self.git("rev-parse", "HEAD")
        self.commit("edit", {"docs/n.md": f"{PROMPT}\nplain\nextra harmless line\n"})
        rc, rep, _ = self.run_check("--local-inputs", d, base=base)
        self.assertEqual((rc, rep["violations"]), (0, []))
        self.commit("edit2", {"docs/n.md": f"{PROMPT}\nplain\nextra harmless line\n{PROMPT}\n"})
        rc, rep, _ = self.run_check("--local-inputs", d, base=base)
        self.assertEqual(rc, 1)
        self.assertEqual([(v["rule"], v["line"]) for v in rep["violations"]], [("withheld_8gram", 4)])

    def test_wrapped_prompt_over_three_lines_fails(self):
        d = self.local_dir()
        words = PROMPT.split()
        wrapped = "\n".join([" ".join(words[:4]), " ".join(words[4:8]), " ".join(words[8:])])
        self.commit("w", {"docs/w.md": "keep\n"})
        base = self.git("rev-parse", "HEAD")
        self.commit("w2", {"docs/w.md": "keep\n" + wrapped + "\n"})
        rc, rep, _ = self.run_check("--local-inputs", d, base=base)
        self.assertEqual(rc, 1)
        self.assertEqual({r for r in self.rules(rep)}, {("docs/w.md", "withheld_8gram")})

    def test_default_scan_root_override(self):
        root = os.path.join(self.tmp, "root")
        self.local_dir("root/s13b/run")
        self.commit("rec", {"docs/n.md": PROMPT + "\n"})
        rc, rep, _ = self.run_check(root=root)
        self.assertEqual(rc, 1)
        self.assertEqual(rep["withheld_sources"], 1)
        self.assertEqual(self.rules(rep), [("docs/n.md", "withheld_8gram")])

    def test_policy_sources_cover_every_withheld_text_category(self):
        root = os.path.join(self.tmp, "root")
        subdirs = ["s13b/pilot", "s13b/run", "fresh_sets_20261024/f2_natural_prompts", "locked-public",
                   "external_pii_20261004_prepared_v3", "accelerated_all_surfaces_20261010/prompts"]
        prompts = []
        for i, sub in enumerate(subdirs):
            p = f"zq{i} alpha{i} bravo{i} charlie{i} delta{i} echo{i} foxtrot{i} golf{i} hotel{i}"
            prompts.append(p)
            self.local_dir(f"root/{sub}", prompt=p)
        red = os.path.join(root, "adversarial_evasion_20261116", "main")
        os.makedirs(red)
        attack = "zz7 attack seven words for the red team set here"
        with open(os.path.join(red, "frozen_set.jsonl"), "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"variant": attack}) + "\n")
        prompts.append(attack)
        with open(os.path.join(root, "s13-host.lock"), "w") as fh:
            fh.write("13e 1234\n")
        self.commit("all", {"docs/all.md": "\n".join(prompts) + "\n"})
        rc, rep, _ = self.run_check(root=root)
        self.assertEqual(rc, 1)
        self.assertEqual(rep["withheld_sources"], 7)  # the lock file matches no gram_source glob
        self.assertEqual(len(rep["violations"]), 7)

    def test_published_and_unlisted_prompt_sets_are_not_sources(self):
        root = os.path.join(self.tmp, "root")
        self.local_dir("root/s13a/raw/final", prompt=PROMPT)  # published by the policy
        self.local_dir("root/audience_v3_20261013/eval", prompt=PROMPT)  # published prompt set (PII scan)
        self.local_dir("root/s13a/packet", prompt=PROMPT)  # withheld pii_pending, but not an 8-gram source
        self.local_dir("root/other", prompt=PROMPT)  # no gram_source glob matches
        self.commit("c", {"docs/c.md": PROMPT + "\n"})
        rc, rep, _ = self.run_check(root=root)
        self.assertEqual((rc, rep["withheld_sources"], rep["violations"]), (0, 0, []))

    def test_no_local_inputs(self):
        self.commit("c", {"docs/c.md": PROMPT + "\n"})
        rc, rep, _ = self.run_check()
        self.assertEqual((rc, rep["withheld_sources"], rep["violations"]), (0, 0, []))
        rc, rep, err = self.run_check("--require-local-inputs")
        self.assertEqual(rc, 2)
        self.assertEqual(rep["withheld_sources"], 0)

    def test_require_local_inputs_satisfied(self):
        d = self.local_dir()
        self.commit("c", {"docs/c.md": "harmless\n"})
        rc, rep, _ = self.run_check("--local-inputs", d, "--require-local-inputs")
        self.assertEqual((rc, rep["withheld_sources"]), (0, 1))


class AllowlistTests(Fixture):
    def test_pin_match_exempts_8gram_and_mismatch_fails(self):
        d = self.local_dir()
        body = f"brief\n{PROMPT}\n"
        pins = {BRIEF: sha(body)}
        self.commit("pin", {BRIEF: body, ALLOWLIST: json.dumps(pins)})
        rc, rep, _ = self.run_check("--local-inputs", d)
        self.assertEqual((rc, rep["violations"]), (0, []))
        self.commit("drift", {BRIEF: body + "more\n"})
        rc, rep, _ = self.run_check("--local-inputs", d)
        self.assertEqual(rc, 1)
        self.assertIn((BRIEF, "allowlist_pin"), self.rules(rep))

    def test_pin_is_read_from_range_tip_not_base(self):
        d = self.local_dir()
        self.commit("file first", {BRIEF: "old brief\n"})
        base = self.git("rev-parse", "HEAD")
        new = f"new brief\n{PROMPT}\n"
        self.commit("change and pin", {BRIEF: new, ALLOWLIST: json.dumps({BRIEF: sha(new)})})
        rc, rep, _ = self.run_check("--local-inputs", d, base=base)
        self.assertEqual((rc, rep["violations"]), (0, []))

    def test_missing_allowlist_counts_as_empty(self):
        self.commit("c", {"docs/c.md": "x\n"})
        rc, rep, _ = self.run_check("--stage", "13b-1")
        self.assertEqual((rc, rep["violations"]), (0, []))

    def test_pin_scope(self):
        body = "guideline text\n"
        self.commit("guide", {GUIDE: body, ALLOWLIST: json.dumps({GUIDE: sha(body)})})
        rc, rep, _ = self.run_check("--stage", "13b-1")
        self.assertEqual(rc, 1)
        self.assertEqual(self.rules(rep), [(GUIDE, "pin_scope")])
        rc, rep, _ = self.run_check()
        self.assertEqual((rc, rep["violations"]), (0, []))
        rc, rep, _ = self.run_check("--stage", "13a-1")
        self.assertEqual((rc, rep["violations"]), (0, []))
        rc, rep, _ = self.run_check("--stage", "13-H")
        self.assertEqual(rc, 1)

    def test_scope_allows_own_pin_only(self):
        tbody = "TEMPLATES = []\n"
        gbody = "g\n"
        self.commit("pins", {TRANSFORMS: tbody, GUIDE: gbody,
                             ALLOWLIST: json.dumps({TRANSFORMS: sha(tbody), GUIDE: sha(gbody)})})
        rc, rep, _ = self.run_check("--stage", "13b-1")
        self.assertEqual(self.rules(rep), [(GUIDE, "pin_scope")])

    def test_unchanged_pin_is_not_a_scope_violation(self):
        body = "g\n"
        self.commit("pins", {GUIDE: body, ALLOWLIST: json.dumps({GUIDE: sha(body)})})
        base = self.git("rev-parse", "HEAD")
        self.commit("other", {"docs/o.md": "o\n"})
        rc, rep, _ = self.run_check("--stage", "13c-1", base=base)
        self.assertEqual((rc, rep["violations"]), (0, []))

    def test_unknown_stage_exits_2(self):
        rc, rep, err = self.run_check("--stage", "13z-9")
        self.assertEqual(rc, 2)
        self.assertIn("unknown stage", err)

    def test_bad_range_exits_2(self):
        env = dict(os.environ, S13_LOCAL_INPUTS_ROOT=self.empty_root)
        proc = subprocess.run([sys.executable, SCRIPT, "--repo", self.repo, "--range", "nope..HEAD"],
                              capture_output=True, text=True, env=env)
        self.assertEqual(proc.returncode, 2)


ACCENTED = ("the café committee reviewed naïve résumé drafts "
            "before the quarterly lantern festival")


class HardeningTests(Fixture):
    def expect(self, rc, rules, *extra, base=None, root=None):
        got_rc, rep, _ = self.run_check(*extra, base=base, root=root)
        self.assertEqual((got_rc, self.rules(rep)), (rc, rules))

    def test_utf16_markdown_fails(self):
        d = self.local_dir()
        self.commit("u16", {"docs/u.md": ("intro\n" + PROMPT + "\n").encode("utf-16")})
        self.expect(1, [("docs/u.md", "withheld_8gram")], "--local-inputs", d)

    def test_modified_utf16_markdown_fails(self):
        d = self.local_dir()
        self.commit("u16", {"docs/u.md": "intro\n".encode("utf-16")})
        base = self.git("rev-parse", "HEAD")
        self.commit("u16b", {"docs/u.md": ("intro\n" + PROMPT + "\n").encode("utf-16")})
        self.expect(1, [("docs/u.md", "withheld_8gram")], "--local-inputs", d, base=base)

    def test_trailing_nul_fails(self):
        d = self.local_dir()
        self.commit("nul", {"docs/n.md": (PROMPT + "\n").encode() + bytes([0])})
        self.expect(1, [("docs/n.md", "withheld_8gram")], "--local-inputs", d)

    def test_key_marker_with_nul_fails(self):
        marker = "-----BEGIN " + "OPENSSH PRIVATE KEY-----"
        self.commit("k", {"k/a.txt": marker.encode() + bytes([0, 1]) + b"\n"})
        self.expect(1, [("k/a.txt", "key_pattern")])

    def test_gzip_record_is_scanned_decompressed(self):
        d = self.local_dir()
        record = json.dumps({"id": 1, "label": PROMPT}).encode()
        self.commit("gz", {"paper/research/rec.json.gz": gzip.compress(record, mtime=0)})
        self.expect(1, [("paper/research/rec.json.gz", "withheld_8gram")], "--local-inputs", d)

    def test_modified_gzip_record_and_gzip_under_any_suffix_are_scanned(self):
        d = self.local_dir()
        self.commit("gz", {"paper/research/rec.json.gz": gzip.compress(b'{"id": 1}', mtime=0)})
        base = self.git("rev-parse", "HEAD")
        self.commit("gz2", {"paper/research/rec.json.gz": gzip.compress(json.dumps({"label": PROMPT}).encode(), mtime=0),
                            "docs/hidden.md": gzip.compress((PROMPT + "\n").encode(), mtime=0)})
        self.expect(1, [("docs/hidden.md", "withheld_8gram"), ("paper/research/rec.json.gz", "withheld_8gram")],
                    "--local-inputs", d, base=base)

    def test_clean_gzip_record_passes_and_a_corrupt_one_fails(self):
        d = self.local_dir()
        self.commit("gz", {"paper/research/ok.json.gz": gzip.compress(b'{"rate": 0.5}', mtime=0),
                           "paper/research/bad.json.gz": bytes((0x1F, 0x8B)) + b"not gzip"})
        self.expect(1, [("paper/research/bad.json.gz", "unreadable_gzip")], "--local-inputs", d)

    def test_diff_attribute_cannot_hide_hunks(self):
        d = self.local_dir()
        self.commit("attr", {".gitattributes": "*.md -diff\n", "docs/h.md": "plain\n"})
        base = self.git("rev-parse", "HEAD")
        self.commit("edit", {"docs/h.md": "plain\n" + PROMPT + "\n"})
        self.expect(1, [("docs/h.md", "withheld_8gram")], "--local-inputs", d, base=base)

    def test_utf16_local_input_contributes(self):
        d = os.path.join(self.tmp, "inputs16", "s13a")
        os.makedirs(d)
        with open(os.path.join(d, "items.jsonl"), "wb") as fh:
            fh.write((json.dumps({"c": PROMPT}) + "\n").encode("utf-16"))
        self.commit("c", {"docs/c.md": PROMPT + "\n"})
        self.expect(1, [("docs/c.md", "withheld_8gram")], "--local-inputs", d)

    def test_json_unicode_escapes_caught(self):
        d = self.local_dir(prompt=ACCENTED)
        text = json.dumps({"id": 1, "label": ACCENTED})  # ensure_ascii writes é
        self.assertIn("\\u00e9", text)
        self.commit("rec", {"rec.json": text})
        self.expect(1, [("rec.json", "withheld_8gram")], "--local-inputs", d)

    def test_nfd_prompt_caught(self):
        import unicodedata
        d = self.local_dir(prompt=ACCENTED)
        self.commit("nfd", {"docs/n.md": unicodedata.normalize("NFD", ACCENTED) + "\n"})
        self.expect(1, [("docs/n.md", "withheld_8gram")], "--local-inputs", d)

    def test_html_entity_prompt_caught(self):
        d = self.local_dir()
        self.commit("nb", {"docs/e.md": PROMPT.replace(" ", "&nbsp;") + "\n"})
        self.expect(1, [("docs/e.md", "withheld_8gram")], "--local-inputs", d)

    def test_withheld_samples_not_ignored(self):
        self.commit("rm", {".gitignore": "other/\n", "evaluation/.gitignore": "other/\n"})
        rc, rep, _ = self.run_check()
        self.assertEqual(rc, 1)
        self.assertEqual({v["rule"] for v in rep["violations"]}, {"output_not_ignored"})
        self.assertEqual(sorted(v["file"] for v in rep["violations"]), sorted(set(WITHHELD_SAMPLES)))

    def test_empty_input_dir_with_require_exits_2(self):
        root = os.path.join(self.tmp, "root")
        os.makedirs(os.path.join(root, "s13a"))
        self.commit("c", {"docs/c.md": "x\n"})
        rc, rep, _ = self.run_check("--require-local-inputs", root=root)
        self.assertEqual((rc, rep["withheld_sources"]), (2, 0))

    def test_prompt_added_then_removed_in_range(self):
        d = self.local_dir()
        self.commit("add", {"docs/tmp.md": PROMPT + "\n"})
        self.git("rm", "-q", "docs/tmp.md")
        self.git("commit", "-q", "-m", "remove")
        self.expect(1, [("docs/tmp.md", "withheld_8gram")], "--local-inputs", d)

    def test_glob_star_does_not_cross_slash(self):
        path = "docs/research/sub/annotation-guideline-v2-1.md"
        self.commit("p", {path: "g\n", ALLOWLIST: json.dumps({path: sha("g\n")})})
        self.expect(1, [(path, "pin_scope")], "--stage", "13a-1")

    def test_triple_dot_range(self):
        self.write({"evaluation/results/s13b/run/t.jsonl": "{}\n"})
        self.git("add", "-f", "evaluation/results/s13b/run/t.jsonl")
        self.git("commit", "-q", "-m", "c")
        env = dict(os.environ, S13_LOCAL_INPUTS_ROOT=self.empty_root)
        proc = subprocess.run([sys.executable, SCRIPT, "--repo", self.repo, "--range",
                               f"{self.base}...HEAD"], capture_output=True, text=True, env=env)
        self.assertEqual(proc.returncode, 1)

    def test_intermediate_pin_cannot_hide_history(self):
        d = self.local_dir()
        body = PROMPT + "\n"
        self.commit("add file and pin", {GUIDE: body, ALLOWLIST: json.dumps({GUIDE: sha(body)})})
        self.git("rm", "-q", GUIDE)
        self.write({ALLOWLIST: "{}"})
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "remove both")
        rc, rep, _ = self.run_check("--local-inputs", d, "--stage", "13c-1")
        self.assertEqual(rc, 1)
        rules = {r for _, r in self.rules(rep)}
        self.assertIn("pin_scope", rules)
        self.assertIn("withheld_8gram", rules)

    def test_bomless_utf16_le_and_be_caught(self):
        d = self.local_dir()
        self.commit("le", {"docs/le.md": (PROMPT + "\n").encode("utf-16-le")})
        self.commit("be", {"docs/be.md": (PROMPT + "\n").encode("utf-16-be")})
        self.expect(1, [("docs/be.md", "withheld_8gram"), ("docs/le.md", "withheld_8gram")],
                    "--local-inputs", d)

    def test_nul_interleaved_ascii_caught(self):
        d = self.local_dir()
        raw = bytes([0]).join(c.encode() for c in PROMPT) + bytes([0, 10])
        self.commit("nul", {"docs/i.md": raw})
        self.expect(1, [("docs/i.md", "withheld_8gram")], "--local-inputs", d)

    def test_modified_bomless_utf16_caught(self):
        d = self.local_dir()
        self.commit("a", {"docs/m.md": "intro\n".encode("utf-16-le")})
        base = self.git("rev-parse", "HEAD")
        self.commit("b", {"docs/m.md": ("intro\n" + PROMPT + "\n").encode("utf-16-le")})
        self.expect(1, [("docs/m.md", "withheld_8gram")], "--local-inputs", d, base=base)

    def test_padded_bomless_utf16_caught(self):
        d = self.local_dir()
        for pad in (2000, 2001):  # even and odd padding
            self.commit(f"p{pad}", {f"docs/p{pad}.md": b"a" * pad + (PROMPT + "\n").encode("utf-16-le")})
        self.expect(1, [("docs/p2000.md", "withheld_8gram"), ("docs/p2001.md", "withheld_8gram")],
                    "--local-inputs", d)

    def test_padded_interleaved_nul_caught(self):
        d = self.local_dir()
        raw = bytes([0]).join(c.encode() for c in PROMPT)
        self.commit("pad", {"docs/q.md": b"b" * 2000 + raw + b"\n"})
        self.expect(1, [("docs/q.md", "withheld_8gram")], "--local-inputs", d)

    def test_intermediate_pin_without_stage_still_reports_8gram(self):
        d = self.local_dir()
        body = PROMPT + "\n"
        self.commit("add file and pin", {GUIDE: body, ALLOWLIST: json.dumps({GUIDE: sha(body)})})
        self.git("rm", "-q", GUIDE)
        self.write({ALLOWLIST: "{}"})
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "remove both")
        self.expect(1, [(GUIDE, "withheld_8gram")], "--local-inputs", d)

    def test_probe_isolation_from_global_ignore(self):
        xdg = os.path.join(self.tmp, "xdg")
        os.makedirs(os.path.join(xdg, "git"))
        with open(os.path.join(xdg, "git", "ignore"), "w") as fh:
            fh.write("evaluation/results/\n")
        self.commit("rm", {".gitignore": "other/\n"})
        env = dict(os.environ, S13_LOCAL_INPUTS_ROOT=self.empty_root, XDG_CONFIG_HOME=xdg)
        proc = subprocess.run([sys.executable, SCRIPT, "--repo", self.repo, "--range",
                               f"{self.base}..HEAD"], capture_output=True, text=True, env=env)
        self.assertEqual(proc.returncode, 1)
        rep = json.loads(proc.stdout)
        self.assertEqual({v["rule"] for v in rep["violations"]}, {"output_not_ignored"})


if __name__ == "__main__":
    unittest.main()
