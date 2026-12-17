"""Git base pins and drift detection for overlay workspaces (DESIGN §13, M5.3).

``sb create`` pins ``refs/sb/<name>/base`` in the real repo so the commits an
instance builds on survive an amend/rebase plus ``git gc`` on the host.
Only ``refs/sb/<name>/base`` is ever deleted here; the other ``refs/sb/<name>/*``
refs are fetched user data.

Every git call is a no-shell subprocess with ``-C`` and
``GIT_TERMINAL_PROMPT=0``; a missing git degrades (None / empty / warning),
it never raises.
"""
from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Optional

PIN_PREFIX = "refs/sb/"
GC_CAVEAT = ("do not run git gc/repack/maintenance or switch branches in the real "
             "repo while sandboxes are attached")


class GitPinError(RuntimeError):
    pass


def _git(repo, *args: str, timeout: int = 30) -> Optional[tuple]:
    """``(rc, stdout, stderr)`` or ``None`` when git cannot be run."""
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0")
    try:
        p = subprocess.run(["git", "-C", str(repo), *args], capture_output=True,
                           text=True, timeout=timeout, env=env)
    except (OSError, subprocess.SubprocessError):
        return None
    return p.returncode, p.stdout, p.stderr


def repo_root(workspace) -> Optional[Path]:
    """``workspace`` if it directly contains a ``.git`` *directory*, else None.

    ``.git`` files (worktrees, submodules) are ignored for now."""
    if not workspace:
        return None
    p = Path(workspace)
    g = p / ".git"
    if g.is_dir() and not g.is_symlink():
        return p
    return None


def current_head(repo) -> tuple:
    """``(ref_name | None, commit | None)``.

    ``ref_name`` is e.g. ``refs/heads/main``; None when detached. ``commit`` is
    None on an unborn branch (or when git is unavailable)."""
    ref = None
    r = _git(repo, "symbolic-ref", "-q", "HEAD")
    if r and r[0] == 0 and r[1].strip():
        ref = r[1].strip()
    commit = None
    r = _git(repo, "rev-parse", "--verify", "-q", "HEAD^{commit}")
    if r and r[0] == 0 and r[1].strip():
        commit = r[1].strip()
    return ref, commit


def _pin_ref(name: str) -> str:
    return f"{PIN_PREFIX}{name}/base"


def _check(name: str) -> None:
    from sb import instance as I
    if not I.valid_name(name):
        raise GitPinError(f"invalid instance name {name!r}")


def pin_base(repo, name: str, commit: str) -> None:
    """Create ``refs/sb/<name>/base`` -> ``commit``. Refuses to overwrite."""
    _check(name)
    if not commit:
        raise GitPinError("no commit to pin (unborn branch?)")
    ref = _pin_ref(name)
    r = _git(repo, "rev-parse", "--verify", "-q", ref)
    if r is None:
        raise GitPinError("git not available")
    if r[0] == 0:
        raise GitPinError(f"{ref} already exists ({r[1].strip()[:12]}); refusing to overwrite")
    r = _git(repo, "update-ref", ref, commit)
    if r is None or r[0] != 0:
        raise GitPinError(f"git update-ref {ref} failed: {(r[2] if r else 'git not available').strip()}")


def unpin(repo, name: str) -> bool:
    """Delete only ``refs/sb/<name>/base``. True if it was deleted/absent."""
    _check(name)
    ref = _pin_ref(name)
    r = _git(repo, "rev-parse", "--verify", "-q", ref)
    if r is None:
        raise GitPinError("git not available")
    if r[0] != 0:
        return True  # already absent
    r = _git(repo, "update-ref", "-d", ref)
    if r is None or r[0] != 0:
        raise GitPinError(f"git update-ref -d {ref} failed: {(r[2] if r else '').strip()}")
    return True


def list_pins(repo) -> dict:
    """``{instance_name: commit}`` for every ``refs/sb/*/base``."""
    r = _git(repo, "for-each-ref", "--format=%(refname) %(objectname)", "refs/sb/")
    out: dict = {}
    if not r or r[0] != 0:
        return out
    for line in r[1].splitlines():
        ref, _, oid = line.partition(" ")
        parts = ref.split("/")  # refs sb NAME base
        if len(parts) == 4 and parts[3] == "base" and parts[2]:
            out[parts[2]] = oid
    return out


def pin_exists(repo, name: str) -> bool:
    return name in list_pins(repo)


def _short(ref: Optional[str]) -> str:
    if not ref:
        return "detached HEAD"
    return ref[len("refs/heads/"):] if ref.startswith("refs/heads/") else ref


def drift(recorded_ref: Optional[str], recorded_commit: Optional[str], repo) -> Optional[str]:
    """Human warning if the real repo moved since creation, else None."""
    if not Path(repo).is_dir():
        return f"real repo {repo} no longer exists"
    ref, commit = current_head(repo)
    if commit is None and ref is None:
        return None  # git missing or not a repo: cannot tell
    if ref != recorded_ref:
        return (f"real repo {repo} is now on {_short(ref)} (sandbox was created on "
                f"{_short(recorded_ref)}); the sandbox view may be inconsistent")
    if recorded_commit and commit and commit != recorded_commit:
        return (f"note: HEAD of {_short(ref)} in the real repo moved since the sandbox "
                f"was created ({recorded_commit[:12]} -> {commit[:12]})")
    return None


def sandbox_git_env() -> dict:
    """Env that stops git inside the sandbox from auto-gc'ing through the overlay."""
    return {
        "GIT_CONFIG_COUNT": "3",
        "GIT_CONFIG_KEY_0": "gc.auto", "GIT_CONFIG_VALUE_0": "0",
        "GIT_CONFIG_KEY_1": "maintenance.auto", "GIT_CONFIG_VALUE_1": "false",
        "GIT_CONFIG_KEY_2": "gc.autoDetach", "GIT_CONFIG_VALUE_2": "false",
    }
