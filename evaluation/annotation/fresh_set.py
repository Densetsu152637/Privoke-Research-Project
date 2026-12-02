#!/usr/bin/env python
"""Freeze the Stage 13a fresh prompt set: normalise, de-duplicate, check contamination, check quotas.

Usage (host Python):
  python fresh_set.py --input <raw file or directory> --dry-run --check-quotas
  python fresh_set.py --input <raw> --out <results/s13a/packet> --source-kind writers [--check-quotas]
  python fresh_set.py --input <raw> --out <...> --source-index results=<index.json> [--source-index LABEL=PATH ...]

Raw input (Git-ignored, delivered by the writers): JSONL or CSV rows with the columns
  text, category (one of the 10 categories or NONE), audience (P0-P4 or PU), sensitive (yes|no)
A directory is read file by file in sorted order (*.jsonl, *.csv). Only whitespace is normalised.

Steps: normalise whitespace; remove exact duplicates; assign opaque ids; remove every prompt that has an exact
match, or an 8-gram Jaccard of at least 0.5, or a containment of at least 0.5 (shared n-grams over the prompt's
own n-grams; a prompt shorter than 8 tokens uses n-grams down to its own length), against the prompt-bearing
files of the contamination sources; remove every prompt that matches a dataset marker. The matching rules and the
scan live in contamination.py.

Sources. The defaults are evaluation/datasets/ of this checkout and evaluation/results/ of the main checkout (the
frozen Stage 3 set, the s13* directories excluded). The main checkout is resolved by s13_paths.main_checkout():
the environment variable PRIVOKE_MAIN_CHECKOUT, else the main worktree of this checkout (git common dir), else
this checkout. The fuzzer outputs are covered only through that results/ tree; pass any other curriculum path
with --source LABEL=PATH, which adds to the defaults (a repeated label replaces its default).
--source-index LABEL=PATH (repeatable) uses a text-free contamination index (built on the machine that holds the
data with build_contamination_index.py) instead of scanning the raw tree for that label; the index must have been
built for the same label and the current rules, and it makes that label's default source unnecessary. A real
freeze fails when a source is missing or holds no scanned file; the message names the missing labels and the three
fixes: set PRIVOKE_MAIN_CHECKOUT, pass --source, or pass --source-index. A dry run reports missing sources. The
manifest's sources_checked lists each source with kind 'scan' or 'index' (an index entry carries the index file's
sha256 and coverage). The brief's quotas are then checked on what remains.

Collaborator without the Git-ignored data: run the default raw scan of the tracked evaluation/results of your
checkout (label results; the published files, so the default missing-source error does not fire) and add the data
owner's withheld-only index, built with build_contamination_index.py --label results_withheld (gzip is read
transparently):
  python fresh_set.py --input <raw> --dry-run --check-quotas --source-index results_withheld=<results_withheld.index.json.gz>
Only an index with the same label as a default source (results, datasets) replaces that source's raw scan; a
withheld-only index must keep its own label, so the scan of the published files still runs next to it. The two
together decide exactly like a raw scan of the data owner's whole tree.

Outputs (never in Git, because they hold text) go under evaluation/results/s13a/ of the main checkout:
  <out>/frozen_set.jsonl   {id, text, category, audience, sensitive, quota_cell}
  <out>/set_manifest.json  no text: {schema, n, sha256_jsonl, source_kind, contamination, quota_counts, ...}
--dry-run reports counts only and writes nothing. --check-quotas exits 1 when the quotas are unmet.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import annotation_schema as schema  # noqa: E402
import contamination  # noqa: E402
import s13_paths  # noqa: E402
import sample_annotation as sampler  # noqa: E402

SCHEMA = "privoke-s13a-set-v1"
REPO_ROOT = s13_paths.REPO_ROOT
SOURCE_KINDS = ["writers", "public_corpus", "agent_generated"]
normalise_text = contamination.normalise_text
tokens = contamination.tokens

# The writer brief's quotas (docs/research/s13a-writer-brief-*.md). 390 = 360 main + 30 pilot items (D3).
QUOTAS = {"min_total": 390, "min_sensitive_share": 0.45, "min_per_category": 20}


def opaque_id(text, salt):
    return "fs-" + hashlib.sha256(f"{salt}|{text}".encode("utf8")).hexdigest()[:12]


def raw_files(path):
    path = Path(path)
    if path.is_dir():
        return sorted(p for p in path.rglob("*") if p.is_file() and p.suffix.lower() in (".jsonl", ".csv"))
    return [path]


def read_raw(path):
    """Return (rows, problems); problems name files and row numbers, never text."""
    rows, problems = [], []
    for file in raw_files(path):
        if file.suffix.lower() == ".csv":
            with file.open(newline="", encoding="utf-8-sig") as handle:
                records = list(csv.DictReader(handle))
        else:
            records = [json.loads(line) for line in file.read_text(encoding="utf8").splitlines() if line.strip()]
        for number, record in enumerate(records, start=1):
            where = f"{file.name}:{number}"
            text = normalise_text(record.get("text", ""))
            category = str(record.get("category", "") or "").strip().upper()
            audience = str(record.get("audience", "") or "").strip().upper()
            sensitive = str(record.get("sensitive", "") or "").strip().lower()
            if not text:
                problems.append(f"{where}: empty text")
            if category != "NONE" and category not in schema.CATEGORIES:
                problems.append(f"{where}: invalid category")
            if audience not in schema.AUDIENCES:
                problems.append(f"{where}: invalid audience")
            if sensitive not in schema.SENSITIVE:
                problems.append(f"{where}: invalid sensitive")
            rows.append({"text": text, "category": category, "audience": audience, "sensitive": sensitive})
    return rows, problems


def deduplicate(rows):
    seen, kept = set(), []
    for row in rows:
        if row["text"] in seen:
            continue
        seen.add(row["text"])
        kept.append(row)
    return kept


def quota_counts(rows):
    n = len(rows)
    sensitive = sum(r["sensitive"] == "yes" for r in rows)
    return {
        "n": n, "sensitive": sensitive, "sensitive_share": (sensitive / n) if n else 0.0,
        "by_category": {c: sum(r["category"] == c for r in rows) for c in schema.CATEGORIES + ["NONE"]},
        "by_audience": {a: sum(r["audience"] == a for r in rows) for a in schema.AUDIENCES},
        "cells": dict(sorted(Counter(r["quota_cell"] for r in rows).items())),
    }


def quota_violations(counts, quotas=QUOTAS):
    problems = []
    if counts["n"] < quotas["min_total"]:
        problems.append(f"total {counts['n']} < {quotas['min_total']}")
    if counts["sensitive_share"] < quotas["min_sensitive_share"]:
        problems.append(f"sensitive share {counts['sensitive_share']:.3f} < {quotas['min_sensitive_share']}")
    for category in schema.CATEGORIES:
        if counts["by_category"][category] < quotas["min_per_category"]:
            problems.append(f"category {category} has {counts['by_category'][category]} < {quotas['min_per_category']}")
    return problems


def default_sources():
    return {"datasets": REPO_ROOT / "evaluation" / "datasets",
            "results": s13_paths.main_results_dir()}


def parse_labelled_paths(specs, option):
    """``LABEL=PATH`` strings -> {label: Path}; a repeated label keeps the last path."""
    parsed = {}
    for spec in specs or []:
        label, _, path = spec.partition("=")
        if not label or not path:
            raise SystemExit(f"{option} expects LABEL=PATH")
        parsed[label] = Path(path)
    return parsed


def resolve_sources(extra, no_defaults=False):
    """The defaults plus every --source LABEL=PATH (a repeated label replaces its default)."""
    if no_defaults and not s13_paths.under_tests():
        raise SystemExit("--no-default-sources is only allowed under tests")
    sources = {} if no_defaults else default_sources()
    sources.update(parse_labelled_paths(extra, "--source"))
    return sources


def resolve_indexes(specs):
    """--source-index LABEL=PATH -> {label: Path}; every index file must exist."""
    indexes = parse_labelled_paths(specs, "--source-index")
    absent = sorted(label for label, path in indexes.items() if not path.is_file())
    if absent:
        raise SystemExit("contamination index file not found for: " + ",".join(absent))
    return indexes


def missing_sources_message(missing):
    return ("contamination sources are missing: " + ",".join(missing) + ". Fix one of: set PRIVOKE_MAIN_CHECKOUT to the "
            "checkout that holds evaluation/results; pass --source LABEL=PATH for a tree you have; pass "
            "--source-index LABEL=PATH for a text-free index built with build_contamination_index.py")


def freeze(args):
    rows, problems = read_raw(args.input)
    if problems:
        raise SystemExit("raw input is invalid (%d problems): %s" % (len(problems), "; ".join(problems[:20])))
    raw_n = len(rows)
    rows = deduplicate(rows)
    for row in rows:
        row["id"] = opaque_id(row["text"], args.id_salt)
        row["quota_cell"] = f"{row['category']}/{row['audience']}/{row['sensitive']}"
    patterns = sampler.marker_patterns(args.marker_pattern)
    marker_ids = {r["id"] for r in rows if any(p.search(r["text"]) for p in patterns)}
    indexes = resolve_indexes(getattr(args, "source_index", None))
    sources = {k: v for k, v in resolve_sources(args.source, getattr(args, "no_default_sources", False)).items()
               if k not in indexes}
    missing = [k for k, v in sources.items() if not Path(v).exists()]
    if missing and not args.dry_run:
        raise SystemExit(missing_sources_message(missing))
    present = {k: v for k, v in sources.items() if k not in missing}
    excluded = {f.resolve() for f in raw_files(args.input)}
    flagged, checked = contamination.contamination_scan(rows, present, excluded, indexes=indexes)
    empty = [c["source"] for c in checked if c["files"] == 0]
    if empty and not args.dry_run:
        raise SystemExit("contamination sources hold no scanned file: " + ",".join(empty))
    removed = {**{i: "marker" for i in marker_ids}, **flagged}
    kept = [r for r in rows if r["id"] not in removed]
    counts = quota_counts(kept)
    violations = quota_violations(counts)
    reasons = Counter(removed.values())
    manifest = {
        "schema": SCHEMA, "n": len(kept), "sha256_jsonl": None, "source_kind": args.source_kind,
        "raw_rows": raw_n, "duplicates_removed": raw_n - len(rows),
        "contamination": {"sources_checked": checked, "sources_missing": missing, "exact": reasons["exact"],
                          "near": reasons["near"], "marker": reasons["marker"], "removed_ids": sorted(removed)},
        "quota_counts": counts, "quotas": QUOTAS, "quota_violations": violations,
    }
    if not args.dry_run:
        if not args.out:
            raise SystemExit("--out is required for a real freeze")
        out = s13_paths.require_under(args.out, s13_paths.results_root(), "--out")
        if args.check_quotas and violations:
            raise SystemExit("quotas unmet; nothing was written: " + "; ".join(violations))
        out.mkdir(parents=True, exist_ok=True)
        frozen = sorted(kept, key=lambda r: r["id"])
        schema.write_jsonl(out / "frozen_set.jsonl", [{k: r[k] for k in ("id", "text", "category", "audience", "sensitive", "quota_cell")} for r in frozen])
        manifest["sha256_jsonl"] = hashlib.sha256((out / "frozen_set.jsonl").read_bytes()).hexdigest()
        (out / "set_manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf8")
    return manifest


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--input", required=True, help="raw prompts: a JSONL/CSV file or a directory of them")
    p.add_argument("--out", help="output directory under the main checkout's evaluation/results/s13a/")
    p.add_argument("--dry-run", action="store_true", help="report counts only; write nothing")
    p.add_argument("--check-quotas", action="store_true", help="exit 1 when the brief's quotas are unmet")
    p.add_argument("--source-kind", choices=SOURCE_KINDS, default="writers")
    p.add_argument("--source", action="append", metavar="LABEL=PATH",
                   help="extra contamination source (repeatable); added to the defaults")
    p.add_argument("--source-index", action="append", metavar="LABEL=PATH",
                   help="text-free contamination index replacing the raw scan of that label (repeatable)")
    p.add_argument("--no-default-sources", action="store_true", help="tests only (refused in a real run)")
    p.add_argument("--marker-pattern", action="append", default=[], metavar="REGEX")
    p.add_argument("--id-salt", default="s13a-fresh-set")
    args = p.parse_args(argv)
    manifest = freeze(args)
    summary = {"n": manifest["n"], "raw_rows": manifest["raw_rows"], "duplicates_removed": manifest["duplicates_removed"],
               "exact": manifest["contamination"]["exact"], "near": manifest["contamination"]["near"],
               "marker": manifest["contamination"]["marker"], "sources_missing": manifest["contamination"]["sources_missing"],
               "quota_counts": {k: v for k, v in manifest["quota_counts"].items() if k != "cells"},
               "quota_violations": manifest["quota_violations"], "quotas_met": not manifest["quota_violations"],
               "dry_run": args.dry_run, "sha256_jsonl": manifest["sha256_jsonl"]}
    print(json.dumps(summary, sort_keys=True))
    if args.check_quotas and manifest["quota_violations"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
