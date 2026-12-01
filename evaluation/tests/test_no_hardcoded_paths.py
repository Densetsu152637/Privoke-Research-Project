"""Machine-specific absolute paths must not creep back into any Python, shell or text file under evaluation/."""
import os
import re
import unittest
from pathlib import Path

EVALUATION = Path(__file__).resolve().parents[1]

# ---- the guard's single configuration -------------------------------------------------------------------
# A drive letter followed by a slash or a backslash, or a user-home style root. A backslash followed by a lone
# escape letter (n, t, r, ...) is a string escape such as "C:\n", not a path separator.
FORBIDDEN_LITERAL = re.compile(r"(?<![A-Za-z0-9_])[A-Za-z]:(?:/|\\(?![ntrfbav0]\b))|(?<![\w.])/(?:Users|home)/")
# Directories pruned at any depth (virtual environments, caches, dependencies) ...
PRUNED_NAMES = ("__pycache__", "node_modules")
PRUNED_PREFIXES = (".venv",)
# ... and directories pruned only directly under evaluation/ (Git-ignored study data and artifacts).
PRUNED_TOP_LEVEL = ("results", "artifacts")
# Named per-file exemptions, each with its reason (relative to evaluation/, POSIX separators). Keep this short.
EXEMPT = {}
# Scanned file types: code, shell drivers and text files such as requirements lists.
SCANNED_SUFFIXES = (".py", ".sh", ".txt")
# ---------------------------------------------------------------------------------------------------------


def scanned_files():
    found = []
    for current, dirs, files in os.walk(EVALUATION):
        top = Path(current) == EVALUATION
        dirs[:] = sorted(d for d in dirs if d not in PRUNED_NAMES and not d.startswith(PRUNED_PREFIXES)
                         and not (top and d in PRUNED_TOP_LEVEL))
        found += [Path(current) / name for name in sorted(files) if name.endswith(SCANNED_SUFFIXES)]
    return [p for p in found if p.relative_to(EVALUATION).as_posix() not in EXEMPT]


def offending_lines(path):
    text = path.read_text(encoding="utf8", errors="replace")
    return [number for number, line in enumerate(text.splitlines(), start=1) if FORBIDDEN_LITERAL.search(line)]


class NoHardcodedPathTests(unittest.TestCase):
    def test_the_scan_covers_the_known_files(self):
        names = {p.relative_to(EVALUATION).as_posix() for p in scanned_files()}
        self.assertTrue({"annotation/fresh_set.py", "annotation/s13_paths.py", "check_s13_commit_hygiene.py",
                         "e2e_evasion.py", "tests/test_no_hardcoded_paths.py", "v3_run.sh", "w3_run.sh",
                         "requirements-ner-models.txt"} <= names)
        self.assertFalse(any(n.startswith(("results/", ".venv")) for n in names))

    def test_exemptions_name_existing_files_and_a_reason(self):
        for name, reason in EXEMPT.items():
            self.assertTrue((EVALUATION / name).is_file(), name)
            self.assertTrue(reason.strip(), name)

    def test_no_absolute_machine_path_literal(self):
        hits = [f"{p.relative_to(EVALUATION).as_posix()}:{n}" for p in scanned_files() for n in offending_lines(p)]
        self.assertEqual(hits, [], "hard-coded absolute paths; resolve through repo_paths.main_checkout()")

    def test_the_pattern_catches_what_it_should(self):
        # Built from parts so that this file does not match its own pattern.
        for sample in ("D" + ":/x", "c" + ":" + chr(92) + "x", "/" + "Users/x", "/" + "home/x"):
            self.assertTrue(FORBIDDEN_LITERAL.search(sample), sample)
        for sample in ("https://example.org", "docs/research/x", "a/b:c", "see s:t"):
            self.assertFalse(FORBIDDEN_LITERAL.search(sample), sample)


if __name__ == "__main__":
    unittest.main()
