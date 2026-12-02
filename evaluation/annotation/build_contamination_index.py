#!/usr/bin/env python
"""Build a text-free contamination index of one source tree, for fresh_set.py --source-index.

Usage (host Python, on the machine that holds the Git-ignored study data):
  python build_contamination_index.py --label results_withheld --source <evaluation/results of the main checkout> \
      --out <Git-ignored path>/results_withheld.index.json.gz [--exclude FILE ...] [--max-bytes N]
  # --source defaults to evaluation/results of the main checkout (s13_paths.main_checkout()) for labels 'results' and
  # 'results_withheld' and to evaluation/datasets of this checkout for label 'datasets'; any other label needs --source.
  # --out ending in .gz is written gzip-compressed; fresh_set.py reads plain and gzip indexes alike.

The tree is scanned with the same rules as the raw scan of fresh_set.py (same file filters, top-level s13* directories
excluded, same size limit; see contamination.py), so that fresh_set.py --source-index LABEL=<out> reaches the same
exact/near decisions as scanning the tree. The index records its size limit (max_bytes); fresh_set.py
refuses an index whose limit differs from its own scan, so keep --max-bytes at its default. The index holds hashes
only (no source text) but is derived from study data, so --out must be Git-ignored (confirmed with
`git check-ignore`); nothing is written otherwise. The output file itself is never scanned. Share the index with a
collaborator, who passes it as --source-index LABEL=<file>.

Withheld-only indexes (the compact hand-off). Much of evaluation/results is published in Git, so a collaborator
already has those files and can raw-scan them. --skip-published (the default for the labels 'results' and
'results_withheld'; --no-skip-published builds the whole tree) leaves out every file that the publication policy
(evaluation/publication_policy.json, via publication_policy.Policy.is_published; --policy selects another file)
publishes, mapping a file to its repository path with the label's prefix (evaluation/results/ or
evaluation/datasets/; --repo-prefix for another label). The index then records coverage mode "withheld_only", the
policy file's sha256 and the prefix, so a consumer can tell that it covers only withheld text. Build it with
--label results_withheld: the collaborator then runs fresh_set.py with its default raw scan of the tracked
evaluation/results of their checkout (label results) plus --source-index results_withheld=<file>; the raw scan
covers the published files and the index the withheld ones, which together equal a raw scan of the whole tree. An
index only replaces a default source of the same label, so a label other than 'results' never silences the raw
scan. Build with --label results --no-skip-published for a self-contained whole-tree index (it replaces the
default scan).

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

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import publication_policy  # noqa: E402

# label -> repository path prefix of the source tree (maps a file to the path the publication policy matches)
LABEL_PREFIXES = {"results": "evaluation/results/", "results_withheld": "evaluation/results/",
                  "datasets": "evaluation/datasets/"}
SKIP_PUBLISHED_LABELS = {"results", "results_withheld"}


def default_source(label):
    sources = fresh_set.default_sources()
    return sources.get(label) or (sources.get("results") if label == "results_withheld" else None)


def resolve_source(label, source):
    path = Path(source) if source else default_source(label)
    if path is None:
        raise SystemExit(f"--source is required for label '{label}' (only {', '.join(fresh_set.default_sources())} "
                         "and results_withheld have defaults)")
    if not path.exists():
        raise SystemExit(f"source {path} does not exist; set PRIVOKE_MAIN_CHECKOUT or pass --source")
    return path


def published_skip(root, prefix, policy):
    """Predicate: the file's repository path (``prefix`` + path under ``root``) is published by ``policy``."""
    root = Path(root).resolve()

    def skip(file):
        return policy.is_published(prefix + Path(file).resolve().relative_to(root).as_posix())

    return skip


def build(label, source, out, exclude=(), max_bytes=contamination.DEFAULT_MAX_BYTES, skip_published=None,
          policy_path=publication_policy.POLICY_PATH, repo_prefix=None):
    """Write the index for ``source`` to ``out`` (Git-ignored only); return a summary without text."""
    target = s13_paths.require_git_ignored(out, "--out")
    root = resolve_source(label, source)
    if skip_published is None:
        skip_published = label in SKIP_PUBLISHED_LABELS
    excluded = {Path(f).resolve() for f in exclude} | {target.resolve()}
    skip, coverage = None, None
    if skip_published:
        prefix = repo_prefix or LABEL_PREFIXES.get(label)
        if not prefix or not Path(root).is_dir():
            raise SystemExit(f"--skip-published needs a source directory and a repository prefix for label '{label}' "
                             "(--repo-prefix)")
        prefix = prefix if prefix.endswith("/") else prefix + "/"
        try:
            policy = publication_policy.load_policy(policy_path)
        except publication_policy.UsageError as exc:
            raise SystemExit(str(exc))
        skip = published_skip(root, prefix, policy)
        coverage = {"mode": contamination.COVERAGE_WITHHELD_ONLY,
                    "policy_sha256": contamination.file_sha256(policy_path), "repo_prefix": prefix}
    index = contamination.build_index(label, root, excluded, max_bytes, skip, coverage)
    contamination.write_index(index, target)
    return {"label": label, "out": str(target), "files": index["files"], "texts": index["texts"],
            "skipped_large_files": index["skipped_large_files"], "skipped_published": index["skipped_published"],
            "coverage": index["coverage"], "exact_hashes": len(contamination.unpack_digests(index["exact"])),
            "text_gram_sets": len(index["text_grams"]), "bytes": target.stat().st_size,
            "sha256": contamination.file_sha256(target)}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--label", required=True, help="source label the index will be used for (e.g. results_withheld)")
    p.add_argument("--source", help="source tree or file (defaults for labels results, results_withheld and datasets)")
    p.add_argument("--out", required=True, help="index file to write (.gz for gzip); must be Git-ignored")
    p.add_argument("--exclude", action="append", default=[], metavar="FILE", help="file to leave out of the scan (repeatable)")
    p.add_argument("--max-bytes", type=int, default=contamination.DEFAULT_MAX_BYTES, help="skip files larger than this")
    p.add_argument("--skip-published", action=argparse.BooleanOptionalAction, default=None,
                   help="leave out files the publication policy publishes (default on for results and results_withheld)")
    p.add_argument("--policy", default=str(publication_policy.POLICY_PATH), help="publication policy file")
    p.add_argument("--repo-prefix", help="repository path of the source root, for labels without a built-in prefix")
    args = p.parse_args(argv)
    print(json.dumps(build(args.label, args.source, args.out, args.exclude, args.max_bytes, args.skip_published,
                           args.policy, args.repo_prefix), sort_keys=True))


if __name__ == "__main__":
    main()
