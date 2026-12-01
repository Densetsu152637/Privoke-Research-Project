#!/usr/bin/env python3
"""The publication policy (evaluation/publication_policy.json) and the file-size gate.

The policy is the one list of what this public repository withholds: path globs, each with a reason category, and
the largest file a commit may add. The .gitignore files implement it (tests/test_publication_policy.py asserts they
agree), and check_s13_commit_hygiene.py enforces it on commit ranges.

Usage:
    publication_policy.py size-gate --repo <path> --range <a..b | a...b>

The size gate reports every blob of at least ``max_file_bytes`` that any commit of the range adds or changes, so a
large file added and removed inside the range still fails. Exit codes: 0 clean, 1 oversized files, 2 usage or git
error. Standard library only.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

POLICY_PATH = Path(__file__).resolve().with_name("publication_policy.json")
CATEGORIES = frozenset({"third_party_text", "red_team", "pii_pending", "weights", "secrets", "model_vocab", "raw_state",
                        "local_paths"})
# Categories whose withheld files hold text that must not reappear in a commit (the hygiene 8-gram rule).
TEXT_CATEGORIES = frozenset({"third_party_text", "red_team", "pii_pending"})
EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"


class UsageError(Exception):
    pass


def glob_regex(glob: str) -> re.Pattern:
    """Compile a policy glob: '**/' spans whole segments, a trailing '/**' everything below, '*' and '?' stay in one segment."""
    out, i = [], 0
    while i < len(glob):
        if glob.startswith("**/", i) and (i == 0 or glob[i - 1] == "/"):
            out.append("(?:[^/]+/)*")
            i += 3
        elif glob.startswith("/**", i) and i + 3 == len(glob):
            out.append("/.+")
            i += 3
        elif glob[i] == "*":
            while i < len(glob) and glob[i] == "*":
                i += 1
            out.append("[^/]*")
        elif glob[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(glob[i]))
            i += 1
    return re.compile("".join(out))


class Policy:
    def __init__(self, data: dict):
        if not isinstance(data, dict) or data.get("version") != 1:
            raise UsageError("publication policy: expected an object with version 1")
        limit = data.get("max_file_bytes")
        if not isinstance(limit, int) or limit <= 0:
            raise UsageError("publication policy: max_file_bytes must be a positive integer")
        if set(data.get("categories", {})) != CATEGORIES:
            raise UsageError(f"publication policy: categories must be exactly {sorted(CATEGORIES)}")
        self.max_file_bytes = limit
        roots = data.get("published_roots")
        if not isinstance(roots, list) or not roots or not all(isinstance(r, str) and r.endswith("/") for r in roots):
            raise UsageError("publication policy: published_roots must be a non-empty list of directory prefixes")
        self.published_roots = list(roots)
        self.gram_exclude = [glob_regex(g) for g in data.get("gram_exclude", [])]
        self.categories = dict(data["categories"])
        self.withheld = [self._entry(e, "withheld") for e in data.get("withheld", [])]
        self.published = [self._entry(e, "published") for e in data.get("published", [])]
        for e in self.published:
            if not set(e.get("overrides", [])) <= CATEGORIES:
                raise UsageError(f"publication policy: published {e['glob']} overrides an unknown category")
        for e in self.withheld:
            if e.get("category") not in CATEGORIES:
                raise UsageError(f"publication policy: withheld {e['glob']} has unknown category {e.get('category')!r}")
            if e.get("gram_source") and e["category"] not in TEXT_CATEGORIES:
                raise UsageError(f"publication policy: gram_source on non-text category for {e['glob']}")

    @staticmethod
    def _entry(e, kind: str) -> dict:
        if not isinstance(e, dict) or not isinstance(e.get("glob"), str) or not e["glob"]:
            raise UsageError(f"publication policy: every {kind} entry needs a glob")
        return {**e, "rx": glob_regex(e["glob"])}

    def overridden(self, path: str) -> set[str]:
        """Withheld categories that a published entry matching ``path`` clears (for example a PII-scanned prompt set)."""
        return {c for e in self.published if e.get("overrides") and e["rx"].fullmatch(path) for c in e["overrides"]}

    def withheld_entry(self, path: str) -> dict | None:
        """The first withheld entry matching ``path`` (a repository-relative path) that no published override clears,
        or None if the path may be published."""
        path = path.replace("\\", "/")
        cleared = self.overridden(path)
        return next((e for e in self.withheld if e["category"] not in cleared and e["rx"].fullmatch(path)), None)

    def gram_sources(self) -> list[dict]:
        return [e for e in self.withheld if e.get("gram_source")]

    def is_gram_source(self, path: str) -> bool:
        """Whether any gram_source entry withholds ``path``. Checked independently of entry order, so an earlier
        raw_state or ledger entry never hides a third-party or red-team text from the 8-gram rule."""
        path = path.replace("\\", "/")
        if any(rx.fullmatch(path) for rx in self.gram_exclude):
            return False
        cleared = self.overridden(path)
        return any(e["category"] not in cleared and e["rx"].fullmatch(path) for e in self.gram_sources())

    def in_published_roots(self, path: str) -> bool:
        return path.replace("\\", "/").startswith(tuple(self.published_roots))

    def is_published(self, path: str) -> bool:
        """Whether ``path`` matches a published glob and no withheld entry applies."""
        path = path.replace("\\", "/")
        return self.withheld_entry(path) is None and any(e["rx"].fullmatch(path) for e in self.published)


def load_policy(path: Path | str = POLICY_PATH) -> Policy:
    try:
        with open(path, encoding="utf-8") as fh:
            return Policy(json.load(fh))
    except (OSError, ValueError) as exc:
        raise UsageError(f"cannot read publication policy {path}: {exc}") from exc


# ------------------------------------------------------------------------------------------------------ git range

def git(repo: str, *args: str) -> bytes:
    proc = subprocess.run(["git", "-C", repo, "-c", "core.quotepath=off", *args],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if proc.returncode != 0:
        raise UsageError(f"git {' '.join(args)} failed: {proc.stderr.decode(errors='replace').strip()}")
    return proc.stdout


def split_range(repo: str, rng: str) -> tuple[str, str]:
    """Return (base, tip). For a...b the base is the merge-base."""
    if "..." in rng:
        a, _, b = rng.partition("...")
        a, b = a or "HEAD", b or "HEAD"
        base = git(repo, "merge-base", a, b).decode().strip()
    elif ".." in rng:
        a, _, b = rng.partition("..")
        base, b = a or "HEAD", b or "HEAD"
    else:
        raise UsageError("--range must look like <a>..<b>")
    return base, b


def range_commits(repo: str, base: str, tip: str) -> list[tuple[str, str]]:
    """(first parent or the empty tree, commit) for every commit of base..tip, oldest first."""
    pairs = []
    for c in git(repo, "rev-list", "--reverse", f"{base}..{tip}").decode().split():
        parent = subprocess.run(["git", "-C", repo, "rev-parse", "--verify", "-q", f"{c}^"],
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        pairs.append((parent.stdout.decode().strip() if parent.returncode == 0 else EMPTY_TREE, c))
    return pairs


def oversized(repo: str, base: str, tip: str, limit: int) -> list[dict]:
    """Blobs of at least ``limit`` bytes added or changed by base..tip or by any commit inside it."""
    blobs: dict[str, tuple[str, str]] = {}
    for old, new in [(base, tip), *range_commits(repo, base, tip)]:
        raw = git(repo, "diff", "--raw", "-z", "--no-abbrev", "--no-renames", "--diff-filter=AMT", old, new)
        fields = raw.split(b"\0")
        for meta, path in zip(fields[0::2], fields[1::2]):
            if not meta.startswith(b":"):
                continue
            sha = meta.split()[3].decode()
            if not sha.strip("0"):  # submodule or unknown object
                continue
            blobs.setdefault(sha, (path.decode("utf-8", errors="replace"), new))
    if not blobs:
        return []
    proc = subprocess.run(["git", "-C", repo, "cat-file", "--batch-check=%(objectname) %(objecttype) %(objectsize)"],
                          input="\n".join(blobs).encode() + b"\n", stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if proc.returncode != 0:
        raise UsageError(f"git cat-file failed: {proc.stderr.decode(errors='replace').strip()}")
    found = []
    for line in proc.stdout.decode().splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[1] == "blob" and int(parts[2]) >= limit:
            path, commit = blobs[parts[0]]
            found.append({"file": path, "rule": "file_size", "bytes": int(parts[2]), "commit": commit})
    return sorted(found, key=lambda v: (v["file"], v["bytes"]))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Publication policy checks.")
    sub = ap.add_subparsers(dest="command", required=True)
    gate = sub.add_parser("size-gate", help="fail on any file at or above the policy size limit")
    gate.add_argument("--repo", required=True)
    gate.add_argument("--range", required=True, dest="rng")
    args = ap.parse_args(argv)
    try:
        policy = load_policy()
        base, tip = split_range(args.repo, args.rng)
        found = oversized(args.repo, base, tip, policy.max_file_bytes)
    except UsageError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps({"range": args.rng, "max_file_bytes": policy.max_file_bytes, "violations": found}, indent=2))
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
