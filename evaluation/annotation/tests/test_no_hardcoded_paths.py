"""Machine-specific absolute paths must not creep back into the annotation tooling or the hygiene checker."""
import re
import unittest
from pathlib import Path

EVALUATION = Path(__file__).resolve().parents[2]
# The scanned set and the pattern live here only. Globs are relative to evaluation/.
SCANNED_GLOBS = ("annotation/**/*.py", "check_s13_commit_hygiene.py")
# A drive letter followed by a slash or backslash, or a user-home style root.
FORBIDDEN_LITERAL = re.compile(r"(?<![A-Za-z0-9_])[A-Za-z]:[\\/]|(?<![\w.])/(?:Users|home)/")


def scanned_files():
    return sorted({path for pattern in SCANNED_GLOBS for path in EVALUATION.glob(pattern)})


class NoHardcodedPathTests(unittest.TestCase):
    def test_the_scan_covers_the_known_files(self):
        names = {p.name for p in scanned_files()}
        self.assertTrue({"fresh_set.py", "s13_paths.py", "score_privoke.py", "check_s13_commit_hygiene.py"} <= names)

    def test_no_absolute_machine_path_literal(self):
        hits = []
        for path in scanned_files():
            for number, line in enumerate(path.read_text(encoding="utf8").splitlines(), start=1):
                if FORBIDDEN_LITERAL.search(line):
                    hits.append(f"{path.relative_to(EVALUATION).as_posix()}:{number}")
        self.assertEqual(hits, [], "hard-coded absolute paths; resolve through s13_paths.main_checkout()")

    def test_the_pattern_catches_what_it_should(self):
        # Built from parts so that this file does not match its own pattern.
        for sample in ("D" + ":/x", "c" + ":" + chr(92) + "x", "/" + "Users/x", "/" + "home/x"):
            self.assertTrue(FORBIDDEN_LITERAL.search(sample), sample)
        for sample in ("https://example.org", "docs/research/x", "a/b:c", "see s:t"):
            self.assertFalse(FORBIDDEN_LITERAL.search(sample), sample)


if __name__ == "__main__":
    unittest.main()
