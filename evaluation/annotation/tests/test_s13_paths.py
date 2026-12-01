"""The main-checkout resolver (s13_paths.main_checkout) and the ignored-path confinement helper."""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import s13_paths  # noqa: E402

GIT_IDENTITY = ["-c", "user.name=Test", "-c", "user.email=test@example.invalid"]


def git(cwd, *args):
    subprocess.run(["git", "-C", str(cwd), *GIT_IDENTITY, *args], check=True, capture_output=True)


class MainCheckoutTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name).resolve()

    def test_the_environment_variable_wins(self):
        self.assertEqual(s13_paths.main_checkout(self.dir, {s13_paths.MAIN_CHECKOUT_ENV: str(self.dir / "elsewhere")}),
                         self.dir / "elsewhere")

    def test_a_relative_environment_value_becomes_absolute(self):
        got = s13_paths.main_checkout(self.dir, {s13_paths.MAIN_CHECKOUT_ENV: "relative-main"})
        self.assertTrue(got.is_absolute())
        self.assertEqual(got, (Path.cwd() / "relative-main").resolve())

    def test_a_linked_worktree_resolves_to_the_main_worktree(self):
        main, linked = self.dir / "main", self.dir / "linked"
        main.mkdir()
        git(main, "init", "-q")
        git(main, "commit", "-q", "--allow-empty", "-m", "init")
        git(main, "worktree", "add", "-q", str(linked), "-b", "other")
        self.assertEqual(s13_paths.main_checkout(linked, {}).resolve(), main)
        self.assertEqual(s13_paths.main_checkout(main, {}).resolve(), main)
        sub = main / "sub"
        sub.mkdir()
        self.assertEqual(s13_paths.main_checkout(sub, {}).resolve(), main)

    def test_without_git_the_repository_root_is_used(self):
        plain = self.dir / "plain"
        plain.mkdir()
        self.assertEqual(s13_paths.main_checkout(plain, {}), plain)

    def test_the_results_dir_follows_the_resolver(self):
        old = os.environ.get(s13_paths.MAIN_CHECKOUT_ENV)
        os.environ[s13_paths.MAIN_CHECKOUT_ENV] = str(self.dir)
        self.addCleanup(lambda: os.environ.pop(s13_paths.MAIN_CHECKOUT_ENV, None) if old is None
                        else os.environ.__setitem__(s13_paths.MAIN_CHECKOUT_ENV, old))
        self.assertEqual(s13_paths.main_results_dir(), self.dir / "evaluation" / "results")
        self.assertEqual(s13_paths.default_results_root(), self.dir / "evaluation" / "results" / "s13a")


class RequireGitIgnoredTests(unittest.TestCase):
    def test_a_path_outside_any_ignored_location_is_refused_unless_testing(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "index.json"
            with self.assertRaises(SystemExit):
                s13_paths.require_git_ignored(target)
            s13_paths.TESTING = True
            self.addCleanup(setattr, s13_paths, "TESTING", False)
            self.assertEqual(s13_paths.require_git_ignored(target), target)


if __name__ == "__main__":
    unittest.main()
