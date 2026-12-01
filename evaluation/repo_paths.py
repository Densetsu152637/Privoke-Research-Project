"""The one resolver for the main checkout (the checkout that holds the Git-ignored study data).

``main_checkout()`` returns, in order: the environment variable PRIVOKE_MAIN_CHECKOUT; else the main worktree of
the checkout holding this file, derived from ``git rev-parse --git-common-dir`` (the parent of the common git
dir), so a linked worktree finds its main checkout; else the repository root of this file. Scripts and tests under
evaluation/ import it (annotation/s13_paths.py re-exports it); none may hard-code a machine path, which
tests/test_no_hardcoded_paths.py enforces over every .py under evaluation/.
"""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

MAIN_CHECKOUT_ENV = "PRIVOKE_MAIN_CHECKOUT"
REPO_ROOT = Path(__file__).resolve().parents[1]
RESULTS_PARTS = ("evaluation", "results")


def _git_main_worktree(start):
    """The main worktree of the repository containing ``start`` (the parent of its common git dir), else None."""
    try:
        run = subprocess.run(["git", "-C", str(start), "rev-parse", "--git-common-dir"], capture_output=True, text=True)
    except OSError:
        return None
    out = run.stdout.strip()
    if run.returncode != 0 or not out:
        return None
    common = Path(out)
    common = (common if common.is_absolute() else Path(start) / common).resolve()
    return common.parent if common.name == ".git" else None


def main_checkout(repo_root=REPO_ROOT, environ=None):
    """The main checkout: PRIVOKE_MAIN_CHECKOUT, else the main worktree of ``repo_root``, else ``repo_root``."""
    override = (os.environ if environ is None else environ).get(MAIN_CHECKOUT_ENV)
    if override:
        return Path(override).resolve()  # a relative value is taken from the current directory, once
    return _git_main_worktree(repo_root) or Path(repo_root)


def main_results_dir():
    """``evaluation/results`` of the main checkout (Git-ignored study data)."""
    return main_checkout().joinpath(*RESULTS_PARTS)
