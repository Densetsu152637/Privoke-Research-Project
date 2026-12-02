#!/usr/bin/env python3
"""Stage 13-H commit-hygiene check (S13-G8), driven by the publication policy.

Usage:
    check_s13_commit_hygiene.py --repo <path> --range <a..b | a...b>
        [--local-inputs <dir>...] [--require-local-inputs] [--stage <id>]

The publication policy (evaluation/publication_policy.json, read through publication_policy.py next to this script)
lists the withheld path globs and the file-size limit. A range fails when it adds or changes:

- a file whose path the policy withholds (``withheld_path``), unless a published override clears it;
- a file under a published root (evaluation/results/, models/) that matches no published glob (``unlisted_path``);
- a line naming a user-home path (``user_home_path``; patterns shared with the anonymous exporter in user_paths.py);
- a blob at or above the policy size limit (``file_size``);
- model weights (``weight_file``) or a private key (``key_pattern``);
- text containing an 8-gram of a withheld local source (``withheld_8gram``). Sources are the files under the main
  checkout's evaluation/results that a policy entry marked ``gram_source`` matches: third-party, red-team and
  PII-pending prompt sets. Prompt sets the policy publishes are not sources, so committing them passes.

The results directory is located by s13_paths.main_results_dir() (PRIVOKE_MAIN_CHECKOUT, else the main worktree of
the checkout holding this script, else that checkout); S13_LOCAL_INPUTS_ROOT overrides it, and --local-inputs
replaces the policy sources with every file under the given directories. Both the net two-point diff and every
commit of the range are scanned, so content added and later removed inside the range is still reported. Every
withheld sample path of the policy must be Git-ignored at the range tip (``output_not_ignored``). Standard library
only.

Exit codes: 0 clean, 1 violations, 2 usage or configuration error (including an unknown stage id, an unreadable
changed file, an unexpected exception, or --require-local-inputs with no withheld source file). When both a
violation and an unmet --require-local-inputs occur, 2 wins.
"""
from __future__ import annotations

import argparse
import codecs
import csv
import gzip
import hashlib
import html
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unicodedata
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from publication_policy import (  # noqa: E402
    EMPTY_TREE, UsageError, git, glob_regex, load_policy, oversized, range_commits, split_range,
)
from user_paths import HOME_RE  # noqa: E402

ALLOWLIST_PATH = "evaluation/s13_allowlist.json"
RESULTS_PREFIX = "evaluation/results/"
NGRAM = 8
MIN_WORDLIKE = 7
MIN_DISTINCT = 5
HEXISH_RE = re.compile(r"[0-9a-f]+")
SOURCE_SUFFIXES = (".py", ".rs", ".mjs")
# Binary formats whose raw bytes carry no readable prompt text; the 8-gram rule skips them.
BINARY_SUFFIXES = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".pdf")
WEIGHT_SUFFIXES = (".safetensors", ".onnx", ".bin", ".pt", ".pth")
# gzip is detected by its magic bytes, whatever the suffix; the decompressed text is scanned in full.
GZIP_MAGIC = bytes((0x1F, 0x8B))
KEY_RE = re.compile(r"BEGIN (EC |RSA |OPENSSH |ENCRYPTED |)PRIVATE KEY")
# A 64-hex value assigned to a standalone seed/secret/private word (``seed = <hex>``). Names such as seed_file_sha256,
# seed-3042.sqlite3 or private-v1.yml, and a sha/digest/hash/checksum label in between, mark a content digest instead.
KEY_ASSIGN_RE = re.compile(r"(?<![\w-])(?:seed|secret|private)(?![\w-])(.{0,24}?)(?<![0-9a-fA-F])[0-9a-fA-F]{64}"
                           r"(?![0-9a-fA-F])", re.IGNORECASE)
DIGEST_LABEL_RE = re.compile(r"sha|digest|hash|checksum", re.IGNORECASE)
TOKEN_RE = re.compile(r"[^\W_]+")
ESCAPE_RE = re.compile(r"\\[ntr]")
UNICODE_ESCAPE_RE = re.compile(r"(?:\\u[0-9a-fA-F]{4})+")
HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")

# Pin paths (glob patterns; `*` does not cross `/`) each stage may add or change.
GUIDELINE_PINS = [
    "docs/research/s13a-writer-brief-*.md",
    "docs/research/annotation-guideline-v2-*.md",
]
STAGE_PIN_SCOPES: dict[str, list[str]] = {
    "13a-1": GUIDELINE_PINS,
    "13b-1": ["evaluation/e2e_evasion_transforms.py"],
}
for _stage in (
    "13-H", "13a-0", "13a-3", "13a-5", "13b-2", "13b-3", "13c-1", "13c-2",
    "13d-1", "13d-1a", "13d-1b", "13d-2", "13e", "13f-1", "13f-2", "13-P",
):
    STAGE_PIN_SCOPES.setdefault(_stage, [])


def glob_match(path: str, pattern: str) -> bool:
    rx = "".join("[^/]*" if c == "*" else re.escape(c) for c in pattern)
    return re.fullmatch(rx, path) is not None


# ------------------------------------------------------- decoding, normalising

def is_utf16(raw: bytes) -> bool:
    return raw.startswith(codecs.BOM_UTF16_LE) or raw.startswith(codecs.BOM_UTF16_BE)


def decode_bytes(raw: bytes) -> str:
    """BOM-aware decode; NUL bytes become spaces so they cannot hide text."""
    if is_utf16(raw):
        text = raw.decode("utf-16", errors="replace")
    elif raw.startswith(codecs.BOM_UTF8):
        text = raw.decode("utf-8-sig", errors="replace")
    else:
        text = raw.decode("utf-8", errors="replace")
    return text.replace("\0", " ").lstrip("﻿")


def _unescape_unicode(match: re.Match) -> str:
    try:
        return json.loads('"' + match.group(0) + '"')
    except ValueError:
        return match.group(0)


def normalise(s: str, unescape_unicode: bool = False) -> str:
    if unescape_unicode:
        s = UNICODE_ESCAPE_RE.sub(_unescape_unicode, s)
    s = html.unescape(s)
    s = ESCAPE_RE.sub(" ", s)
    return unicodedata.normalize("NFKC", s).casefold()


def tokens_of(s: str, unescape_unicode: bool = False) -> list[str]:
    return TOKEN_RE.findall(normalise(s, unescape_unicode))


def wordlike(token: str) -> bool:
    """A token with a letter that is not a long hex digest: numbers and hashes alone do not make prose."""
    return any(c.isalpha() for c in token) and not (len(token) >= 16 and HEXISH_RE.fullmatch(token))


def grams_of(tokens: list[str]):
    """8-grams that read as text: at least MIN_WORDLIKE word-like and MIN_DISTINCT distinct tokens, so runs of
    numbers, digests or a repeated token shared by tables and data files are not counted."""
    words = [wordlike(t) for t in tokens]
    for i in range(len(tokens) - NGRAM + 1):
        gram = tuple(tokens[i:i + NGRAM])
        if sum(words[i:i + NGRAM]) >= MIN_WORDLIKE and len(set(gram)) >= MIN_DISTINCT:
            yield i, hash(gram)


# ---------------------------------------------------------- withheld sources

def _strings(node, out: list[str]) -> None:
    if isinstance(node, str):
        out.append(node)
    elif isinstance(node, dict):
        for v in node.values():
            _strings(v, out)
    elif isinstance(node, list):
        for v in node:
            _strings(v, out)


def prompt_strings(path: str) -> list[str]:
    """Texts of one source file: every string value of JSON, every CSV cell, else the whole text."""
    with open(path, "rb") as fh:
        text = decode_bytes(fh.read())
    suffix = os.path.splitext(path)[1].lower()
    out: list[str] = []
    if suffix in (".json", ".jsonl"):
        try:
            _strings(json.loads(text), out)
            return out
        except ValueError:
            pass
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                _strings(json.loads(line), out)
            except ValueError:
                out.append(line)
        return out
    if suffix == ".csv":
        for row in csv.reader(io.StringIO(text)):
            out.extend(row)
        return out
    return [text]


def default_local_root() -> str:
    """evaluation/results of the main checkout, via the one resolver (s13_paths.main_checkout) next to this script."""
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "annotation"))
    try:
        import s13_paths
    finally:
        sys.path.pop(0)
    return str(s13_paths.main_results_dir())


def policy_sources(policy, results_root: str) -> list[str]:
    """Files under ``results_root`` (standing for evaluation/results) that a gram_source policy entry withholds."""
    entries = policy.gram_sources()
    if not entries or not os.path.isdir(results_root):
        return []
    # Prune by the first segment below evaluation/results/ of each source glob.
    tops = []
    for e in entries:
        rest = e["glob"][len(RESULTS_PREFIX):] if e["glob"].startswith(RESULTS_PREFIX) else "**"
        tops.append(None if rest.startswith("**") else glob_regex(rest.split("/", 1)[0]))
    found = []
    for top in sorted(os.listdir(results_root)):
        if all(rx is not None and not rx.fullmatch(top) for rx in tops):
            continue
        start = os.path.join(results_root, top)
        walker = os.walk(start) if os.path.isdir(start) else [(results_root, [], [top])]
        for dirpath, _, filenames in walker:
            for name in filenames:
                full = os.path.join(dirpath, name)
                rel = RESULTS_PREFIX + os.path.relpath(full, results_root).replace(os.sep, "/")
                if policy.is_gram_source(rel):
                    found.append(full)
    return found


def resolve_sources(policy, explicit: list[str] | None) -> list[str]:
    if explicit:
        missing = [d for d in explicit if not os.path.isdir(d)]
        if missing:
            raise UsageError(f"--local-inputs is not a directory: {missing[0]}")
        return sorted(os.path.join(dp, n) for d in explicit for dp, _, ns in os.walk(d) for n in ns)
    root = os.environ.get("S13_LOCAL_INPUTS_ROOT") or default_local_root()
    return policy_sources(policy, root)


def matching_grams(sources: list[str], wanted: set[int]) -> set[int]:
    """The members of ``wanted`` that occur as an 8-gram of any source text (sources are streamed, not stored)."""
    hits: set[int] = set()
    if not wanted:
        return hits
    for path in sources:
        for s in prompt_strings(path):
            hits.update(h for _, h in grams_of(tokens_of(s)) if h in wanted)
    return hits


# ------------------------------------------------------------------- git views

def show(repo: str, rev: str, path: str) -> bytes | None:
    proc = subprocess.run(
        ["git", "-C", repo, "show", f"{rev}:{path}"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    return proc.stdout if proc.returncode == 0 else None


def names(repo: str, old: str, new: str, filt: str) -> list[str]:
    out = git(repo, "diff", "--name-only", "--no-renames", f"--diff-filter={filt}", "-z", old, new)
    return [n.decode("utf-8", errors="replace") for n in out.split(b"\0") if n]


def added_lines_of_diff(repo: str, old: str, new: str, path: str) -> list[list[tuple[int, str]]]:
    """Added (lineno, text) lines of `git diff -U0`, grouped per hunk."""
    out = git(repo, "diff", "-U0", "--text", "--no-textconv", "--no-renames", "--no-color",
              "--no-ext-diff", old, new, "--", f":(literal){path}")
    hunks: list[list[tuple[int, str]]] = []
    cur: list[tuple[int, str]] | None = None
    lineno = 0
    for raw in decode_bytes(out).split("\n"):
        m = HUNK_RE.match(raw)
        if m:
            cur = []
            hunks.append(cur)
            lineno = int(m.group(1))
        elif cur is not None and raw.startswith("+"):
            cur.append((lineno, raw[1:].rstrip("\r")))
            lineno += 1
    return [h for h in hunks if h]


def text_variants(raw: bytes) -> list[str]:
    """Primary decoding first. A file with any NUL byte and no BOM adds UTF-16 LE/BE and NUL-stripped readings."""
    out = [decode_bytes(raw)]
    if raw and not is_utf16(raw) and b"\0" in raw:
        for offset in (0, 1):  # both byte alignments, in case odd-length padding precedes the text
            chunk = raw[offset:len(raw) - ((len(raw) - offset) % 2)]
            out.append(chunk.decode("utf-16-le", errors="replace").replace("\0", " "))
            out.append(chunk.decode("utf-16-be", errors="replace").replace("\0", " "))
        out.append(raw.replace(b"\0", b"").decode("utf-8", errors="replace"))
    return out


def gunzip_blob(raw: bytes) -> bytes | None:
    """The decompressed bytes of a gzip blob, None when ``raw`` is not gzip; raises ValueError when unreadable."""
    if raw[:2] != GZIP_MAGIC:
        return None
    try:
        return gzip.decompress(raw)
    except (OSError, EOFError, zlib.error) as exc:
        raise ValueError(str(exc)) from exc


def added_lines_by_set(old_blob: bytes | None, new_text: str) -> list[list[tuple[int, str]]]:
    """Fallback for NUL-heavy files, whose diff output is not line-readable: lines absent from the old text."""
    old: set[str] = set()
    if old_blob is not None:
        for t in text_variants(old_blob):
            old.update(ln.rstrip("\r") for ln in t.split("\n"))
    group: list[tuple[int, str]] = []
    groups: list[list[tuple[int, str]]] = []
    for no, line in enumerate(new_text.split("\n"), 1):
        line = line.rstrip("\r")
        if line not in old:
            group.append((no, line))
        elif group:
            groups.append(group)
            group = []
    if group:
        groups.append(group)
    return groups


def read_allowlist(repo: str, rev: str) -> tuple[dict[str, str], str | None]:
    blob = show(repo, rev, ALLOWLIST_PATH)
    if blob is None:
        return {}, None
    try:
        data = json.loads(decode_bytes(blob))
        if not isinstance(data, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in data.items()
        ):
            raise ValueError("not a {path: sha256} object")
        return {k.replace("\\", "/"): v.lower() for k, v in data.items()}, None
    except ValueError as exc:
        return {}, str(exc)


def not_ignored_probes(repo: str, tip: str, probes: list[str]) -> list[str]:
    """Probe paths that the .gitignore files of the range tip do not ignore (global excludes are switched off)."""
    listing = git(repo, "ls-tree", "-r", "--name-only", "-z", tip)
    ignores = [p.decode("utf-8", errors="replace") for p in listing.split(b"\0")
               if p and p.split(b"/")[-1] == b".gitignore"]
    with tempfile.TemporaryDirectory(prefix="s13h-ignore-") as tmp:
        subprocess.run(["git", "-C", tmp, "init", "-q"], check=True, stdout=subprocess.DEVNULL)
        os.makedirs(os.path.join(tmp, ".git", "info"), exist_ok=True)
        with open(os.path.join(tmp, ".git", "info", "exclude"), "w") as fh:
            fh.write("")
        for rel in ignores:
            blob = show(repo, tip, rel)
            if blob is None:
                continue
            dest = os.path.join(tmp, *rel.split("/"))
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(dest, "wb") as fh:
                fh.write(blob)
        proc = subprocess.run(["git", "-C", tmp, "-c", "core.excludesFile=", "check-ignore", "--no-index",
                               "--stdin", "-z"], input="\0".join(probes).encode() + b"\0",
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if proc.returncode not in (0, 1):
            raise UsageError(f"git check-ignore failed: {proc.stderr.decode(errors='replace').strip()}")
        ignored = {p.decode("utf-8", errors="replace") for p in proc.stdout.split(b"\0") if p}
        return [p for p in probes if p not in ignored]


# ----------------------------------------------------------------------- rules

class GramScan:
    """The 8-gram rule in two rounds: collect the grams of every scanned line, then report lines whose grams are hits."""

    def __init__(self):
        self.collected: set[int] = set()
        self.hits: set[int] | None = None  # None while collecting

    def lines(self, path: str, lines: list[tuple[int, str]], json_like: bool, violations: list[dict]) -> None:
        toks: list[str] = []
        owner: list[int] = []
        for no, line in lines:
            t = tokens_of(line, json_like)
            toks.extend(t)
            owner.extend([no] * len(t))
        if self.hits is None:
            self.collected.update(h for _, h in grams_of(toks))
            return
        for no in sorted({owner[i] for i, h in grams_of(toks) if h in self.hits}):
            violations.append({"file": path, "rule": "withheld_8gram", "line": no})


def scan_lines(path: str, lines: list[tuple[int, str]], grams: GramScan | None,
               json_like: bool, violations: list[dict]) -> None:
    """Key rules on every line; the 8-gram rule on the joined lines when grams is given."""
    for no, line in lines:
        if KEY_RE.search(line) or any(not DIGEST_LABEL_RE.search(m.group(1)) for m in KEY_ASSIGN_RE.finditer(line)):
            violations.append({"file": path, "rule": "key_pattern", "line": no})
        if HOME_RE.search(line):
            violations.append({"file": path, "rule": "user_home_path", "line": no})
    if grams is not None:
        grams.lines(path, lines, json_like, violations)


def scan_pass(repo: str, old: str, new: str, policy, grams: GramScan, pins_new: dict[str, str],
              pins_extra: dict[str, str], final: bool, violations: list[dict]) -> int:
    """Scan the change old -> new. Returns the number of changed files."""
    changed = names(repo, old, new, "ACMRT")
    added = set(names(repo, old, new, "A"))
    for path in changed:
        norm = path.replace("\\", "/")
        lower = norm.lower()
        if path in added and lower.endswith(WEIGHT_SUFFIXES):
            violations.append({"file": path, "rule": "weight_file", "line": 0})
            continue
        if policy.withheld_entry(norm) is not None:
            violations.append({"file": path, "rule": "withheld_path", "line": 0})
        elif policy.in_published_roots(norm) and not policy.is_published(norm):
            violations.append({"file": path, "rule": "unlisted_path", "line": 0})
        blob = show(repo, new, path)
        if blob is None:
            raise UsageError(f"cannot read changed file {path} at {new}")
        try:
            plain = gunzip_blob(blob)
        except ValueError:
            violations.append({"file": path, "rule": "unreadable_gzip", "line": 0})
            continue
        variants = text_variants(blob if plain is None else plain)

        pinned_ok = False
        digest = hashlib.sha256(blob).hexdigest()
        pin = pins_new.get(norm)
        if pin is not None:
            pinned_ok = digest == pin
            if not pinned_ok and final:
                violations.append({"file": path, "rule": "allowlist_pin", "line": 0})
        if not pinned_ok and pins_extra.get(norm) == digest:
            pinned_ok = True

        json_like = lower.endswith((".json", ".jsonl", ".json.gz", ".jsonl.gz"))
        use_grams = None if (lower.endswith(SOURCE_SUFFIXES + BINARY_SUFFIXES) or pinned_ok) else grams
        if path in added or plain is not None:  # a compressed diff is not line-readable: scan all of it
            for text in variants:
                scan_lines(path, [(i, ln.rstrip("\r")) for i, ln in enumerate(text.split("\n"), 1)],
                           use_grams, json_like, violations)
        elif is_utf16(blob) or len(variants) > 1:
            old_blob = show(repo, old, path)
            for text in variants:
                for hunk in added_lines_by_set(old_blob, text):
                    scan_lines(path, hunk, use_grams, json_like, violations)
        else:
            for hunk in added_lines_of_diff(repo, old, new, path):
                scan_lines(path, hunk, use_grams, json_like, violations)
    return len(changed)


def check(repo: str, rng: str, policy, sources: list[str], stage: str | None) -> dict:
    base, tip = split_range(repo, rng)
    violations: list[dict] = []

    pins_tip, bad = read_allowlist(repo, tip)
    if bad:
        violations.append({"file": ALLOWLIST_PATH, "rule": "allowlist_format", "line": 0})
    pins_base, _ = read_allowlist(repo, base)

    def pin_scope(before: dict[str, str], after: dict[str, str]) -> None:
        if stage is None:
            return
        scope = STAGE_PIN_SCOPES[stage]
        for p in sorted(set(before) | set(after)):
            if after.get(p) != before.get(p) and not any(glob_match(p, pat) for pat in scope):
                violations.append({"file": p, "rule": "pin_scope", "line": 0})

    pin_scope(pins_base, pins_tip)
    commits = range_commits(repo, base, tip)
    for old, c in commits:
        # Pins edited inside the range are checked per commit, but only the base and tip pins are trusted.
        pins_old = read_allowlist(repo, old)[0] if old != EMPTY_TREE else {}
        pin_scope(pins_old, read_allowlist(repo, c)[0])

    grams = GramScan()

    def scan_all() -> int:
        n = scan_pass(repo, base, tip, policy, grams, pins_tip, {}, True, violations)
        # Every commit of the range, so content added and later removed is still seen.
        for old, c in commits:
            scan_pass(repo, old, c, policy, grams, {}, {**pins_base, **pins_tip}, False, violations)
        return n

    files_checked = scan_all()
    grams.hits = matching_grams(sources, grams.collected)
    if grams.hits:
        scan_all()  # second round reports the lines; the other rules repeat and are de-duplicated below

    for v in oversized(repo, base, tip, policy.max_file_bytes):
        violations.append({"file": v["file"], "rule": "file_size", "line": 0})
    for probe in not_ignored_probes(repo, tip, [e["sample"] for e in policy.withheld if e.get("sample")]):
        violations.append({"file": probe, "rule": "output_not_ignored", "line": 0})

    unique = {(v["file"], v["rule"], v["line"]): v for v in violations}
    return {
        "range": rng,
        "stage": stage,
        "files_checked": files_checked,
        "withheld_sources": len(sources),
        "withheld_source_bytes": sum(os.path.getsize(s) for s in sources),
        "violations": [unique[k] for k in sorted(unique)],
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Stage 13-H commit-hygiene check (S13-G8).")
    ap.add_argument("--repo", required=True)
    ap.add_argument("--range", required=True, dest="rng")
    ap.add_argument("--local-inputs", nargs="*", default=None)
    ap.add_argument("--require-local-inputs", action="store_true")
    ap.add_argument("--stage")
    args = ap.parse_args(argv)
    try:
        if args.stage is not None and args.stage not in STAGE_PIN_SCOPES:
            raise UsageError(f"unknown stage id: {args.stage}")
        policy = load_policy()
        sources = resolve_sources(policy, args.local_inputs)
        report = check(args.repo, args.rng, policy, sources, args.stage)
    except UsageError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001 - any failure must be a hard error, never a pass
        print(f"error: unexpected {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2))
    if args.require_local_inputs and not any(os.path.getsize(s) for s in sources):
        print("error: --require-local-inputs set but no non-empty withheld source file found", file=sys.stderr)
        return 2
    return 1 if report["violations"] else 0


if __name__ == "__main__":
    sys.exit(main())
