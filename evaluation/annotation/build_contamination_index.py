#!/usr/bin/env python
"""Build a text-free contamination index of one source tree, for fresh_set.py --source-index.

Usage (host Python, on the machine that holds the Git-ignored study data):
  python build_contamination_index.py --label results --source <evaluation/results of the main checkout> \
      --out <Git-ignored path>/results.index.json [--exclude FILE ...] [--max-bytes N]
  # --source defaults to evaluation/results of the main checkout (s13_paths.main_checkout()) for label 'results'
  # and to evaluation/datasets of this checkout for label 'datasets'; any other label needs --source.

The tree is scanned with the same rules as fresh_set.py's raw scan (same file filters, top-level s13* directories
excluded, same size limit; see contamination.py), so that fresh_set.py --source-index LABEL=<out> reaches the same
exact/near decisions as scanning the tree. The index records its size limit (max_bytes); fresh_set.py
refuses an index whose limit differs from its own scan's, so keep --max-bytes at its default. The index holds hashes only (no source text) but is derived from
study data, so --out must be Git-ignored (confirmed with `git check-ignore`); nothing is written otherwise. The
output file itself is never scanned. Share the index with a collaborator, who passes it as
--source-index LABEL=<file>.

This is a separate script, not a fresh_set.py subcommand: building runs once on the data owner's machine and needs
no raw prompt input, while fresh_set.py requires --input and runs wherever the writers' prompts are.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import contamination  # noqa: E402
import fresh_set  # noqa: E402
import s13_paths  # noqa: E402


def default_source(label):
    return fresh_set.default_sources().get(label)


def resolve_source(label, source):
    path = Path(source) if source else default_source(label)
    if path is None:
        raise SystemExit(f"--source is required for label '{label}' (only {', '.join(fresh_set.default_sources())} have defaults)")
    if not path.exists():
        raise SystemExit(f"source {path} does not exist; set PRIVOKE_MAIN_CHECKOUT or pass --source")
    return path


def build(label, source, out, exclude=(), max_bytes=contamination.DEFAULT_MAX_BYTES):
    """Write the index for ``source`` to ``out`` (Git-ignored only); return a summary without text."""
    target = s13_paths.require_git_ignored(out, "--out")
    root = resolve_source(label, source)
    excluded = {Path(f).resolve() for f in exclude} | {target.resolve()}
    index = contamination.build_index(label, root, excluded, max_bytes)
    contamination.write_index(index, target)
    return {"label": label, "out": str(target), "files": index["files"], "texts": index["texts"],
            "skipped_large_files": index["skipped_large_files"], "exact_hashes": len(index["exact"]),
            "text_gram_sets": len(index["text_grams"]), "sha256": contamination.file_sha256(target)}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--label", required=True, help="source label the index will be used for (e.g. results)")
    p.add_argument("--source", help="source tree or file (defaults for labels results and datasets)")
    p.add_argument("--out", required=True, help="index file to write; must be Git-ignored")
    p.add_argument("--exclude", action="append", default=[], metavar="FILE", help="file to leave out of the scan (repeatable)")
    p.add_argument("--max-bytes", type=int, default=contamination.DEFAULT_MAX_BYTES, help="skip files larger than this")
    args = p.parse_args(argv)
    print(json.dumps(build(args.label, args.source, args.out, args.exclude, args.max_bytes), sort_keys=True))


if __name__ == "__main__":
    main()
