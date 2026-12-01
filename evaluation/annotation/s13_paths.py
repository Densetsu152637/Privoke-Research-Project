"""Roots for prompt-bearing Stage 13a output, the main-checkout resolver, and the confinement rules.

Main checkout (``main_checkout()``): the one place that locates the checkout holding the Git-ignored study data
(``evaluation/results``, ``models``, the generated client runtime). Order: the environment variable
PRIVOKE_MAIN_CHECKOUT; else the main worktree derived from ``git rev-parse --git-common-dir`` of the checkout
holding this file (so a linked worktree finds its main checkout); else the repository root of this file.
No other module may hard-code a machine path; ``test_no_hardcoded_paths`` enforces that.

Prompt-bearing files may only be written under the Git-ignored ``evaluation/results/s13a`` directory of the main
checkout. The root can be moved with S13A_RESULTS_ROOT (and its ``returned`` directory with S13A_RETURNED_ROOT)
only when ``git check-ignore`` confirms the moved root is ignored, or when a test sets the module attribute
``TESTING`` (there is no environment switch: nothing in a real run's environment can enable it).
"""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

MAIN_CHECKOUT_ENV = "PRIVOKE_MAIN_CHECKOUT"
REPO_ROOT = Path(__file__).resolve().parents[2]
RESULTS_PARTS = ("evaluation", "results")


TESTING = False  # tests patch this attribute; it is deliberately not read from the environment


def under_tests():
    return TESTING


def is_git_ignored(path):
    """True when ``path`` lies in a Git repository and is ignored there."""
    path = Path(path).resolve()
    probe = path
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    top = subprocess.run(["git", "-C", str(probe if probe.is_dir() else probe.parent), "rev-parse", "--show-toplevel"],
                         capture_output=True, text=True)
    if top.returncode != 0:
        return False
    return subprocess.run(["git", "-C", top.stdout.strip(), "check-ignore", "-q", str(path)]).returncode == 0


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
        return Path(override)
    return _git_main_worktree(repo_root) or Path(repo_root)


def main_results_dir():
    """``evaluation/results`` of the main checkout (Git-ignored study data)."""
    return main_checkout().joinpath(*RESULTS_PARTS)


def default_results_root():
    return main_results_dir() / "s13a"


def _root(env_name, default):
    override = os.environ.get(env_name)
    if not override:
        return default()
    if under_tests() or is_git_ignored(override):
        return Path(override)
    raise SystemExit(f"{env_name}={override} is not confirmed ignored by `git check-ignore`; refusing to use it")


def results_root():
    return _root("S13A_RESULTS_ROOT", default_results_root)


def returned_root():
    return _root("S13A_RETURNED_ROOT", lambda: results_root() / "returned")


def require_under(path, root, what="output"):
    """Exit unless ``path`` is the root or lies below it (``root in path.parents``)."""
    root = Path(root).resolve()
    target = Path(path).resolve()
    if root != target and root not in target.parents:
        raise SystemExit(f"{what} {path} holds prompt text and may only be written under {root}")
    return target


def require_git_ignored(path, what="output"):
    """Exit unless ``path`` is confirmed Git-ignored (or a test set TESTING); for files that must never be committed."""
    if not (under_tests() or is_git_ignored(path)):
        raise SystemExit(f"{what} {path} is not confirmed ignored by `git check-ignore`; refusing to write it")
    return Path(path)
