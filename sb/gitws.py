"""Git-workspace helpers for overlay mode (DESIGN section 13, M5.1).

Rules: git is only ever run in the REAL repo (never inside an upper dir, whose
config could execute commands).  Anything read from an upper dir is parsed as
untrusted data.
"""
from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Iterable, Optional, Union

GIT_SAFE_ARGS = ["-c", "core.quotepath=off"]
_MAX_LOG_BYTES = 1 << 20


class _Unsupported:
    """Marker: ``.git`` is a file pointing outside the workspace."""

    def __repr__(self) -> str:
        return "UNSUPPORTED_GIT"

    def __bool__(self) -> bool:
        return True


UNSUPPORTED = _Unsupported()
UNSUPPORTED_MSG = ("git workspace unsupported in a sandbox: .git is a file pointing "
                   "outside the workspace (worktree/submodule); git internals are "
                   "never applied")


def find_git_root(workspace) -> Union[Path, _Unsupported, None]:
    """``workspace`` if it has a ``.git`` directory at its root; ``UNSUPPORTED``
    if ``.git`` is a file whose gitdir points outside the workspace; else None."""
    ws = Path(workspace)
    g = ws / ".git"
    try:
        if g.is_symlink():
            return UNSUPPORTED
        if g.is_dir():
            return ws
        if g.is_file():
            return UNSUPPORTED     # gitdir: <path> -- always outside the sandbox view
    except OSError:
        return None
    return None


def is_git_internal(rel_path: str) -> bool:
    """True if any path component is ``.git`` (any depth)."""
    return ".git" in [p for p in rel_path.replace(os.sep, "/").split("/")]


def _git_env() -> dict:
    env = dict(os.environ)
    env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    env["GIT_CONFIG_SYSTEM"] = "/dev/null"
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_TERMINAL_PROMPT"] = "0"
    for k in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR"):
        env.pop(k, None)
    return env


def classify_ignored(real_repo, rel_paths: Iterable[str]) -> set:
    """Subset of ``rel_paths`` that git ignores, via ``git check-ignore`` run in
    the real repo.  Empty set if git is missing / not a repo / error.
    Tracked files are never reported as ignored (no ``--no-index``)."""
    paths = [p for p in rel_paths if p and "\0" not in p]
    if not paths or real_repo is None or real_repo is UNSUPPORTED:
        return set()
    data = b"".join(os.fsencode(p) + b"\0" for p in paths)
    try:
        r = subprocess.run(
            ["git", *GIT_SAFE_ARGS, "-C", os.fspath(real_repo),
             "check-ignore", "-z", "--stdin"],
            input=data, capture_output=True, env=_git_env(), timeout=120)
    except (OSError, subprocess.SubprocessError):
        return set()
    if r.returncode not in (0, 1):
        return set()
    return {os.fsdecode(x) for x in r.stdout.split(b"\0") if x}


def reflog_entries(upper_git_dir) -> int:
    """Number of non-empty lines in the upper ``.git/logs/HEAD`` (capped read)."""
    log = Path(upper_git_dir) / "logs" / "HEAD"
    try:
        if log.is_file() and not log.is_symlink():
            with open(log, "rb") as f:
                data = f.read(_MAX_LOG_BYTES)
            return sum(1 for line in data.split(b"\n") if line.strip())
    except OSError:
        pass
    return 0


def unfetched_summary(upper_git_dir) -> Optional[str]:
    """Short description of git activity recorded in an upper ``.git`` dir, from
    the text file ``logs/HEAD`` only.  Not an exact commit count."""
    g = Path(upper_git_dir)
    n = reflog_entries(g)
    heads = False
    try:
        h = g / "refs" / "heads"
        if h.is_dir() and not h.is_symlink():
            for _r, _d, files in os.walk(h):
                if files:
                    heads = True
                    break
    except OSError:
        pass
    if not n and not heads:
        return None
    parts = []
    if n:
        parts.append(f"{n} new reflog entr{'y' if n == 1 else 'ies'}")
    if heads:
        parts.append("refs/heads/* present in the upper")
    return ", ".join(parts)


def upper_git_dir(upper_dir) -> Optional[Path]:
    g = Path(upper_dir) / ".git"
    return g if g.is_dir() and not g.is_symlink() else None


class Classifier:
    """Per-rule helper: tells whether a Change is a git internal or ignored."""

    def __init__(self, workspace, upper_dir, include_ignored: bool = False):
        self.root = find_git_root(workspace)
        self.workspace = workspace
        self.upper = upper_dir
        self.include_ignored = include_ignored
        self.unsupported = self.root is UNSUPPORTED
        self.active = self.root is not None

    def partition(self, changes):
        """-> (normal, internals, ignored) lists of Change."""
        if not self.active:
            return list(changes), [], []
        internals = [c for c in changes if is_git_internal(c.rel_path)]
        rest = [c for c in changes if not is_git_internal(c.rel_path)]
        ign: set = set()
        if rest and self.root is not UNSUPPORTED:
            names = []
            for c in rest:
                names.append(c.rel_path)
                if c.kind in ("dir-added", "opaque-replaced", "type-changed"):
                    names.append(c.rel_path + "/")
            ign = classify_ignored(self.root, names)
        ignored, normal = [], []
        for c in rest:
            if c.rel_path in ign or (c.rel_path + "/") in ign:
                ignored.append(c)
            else:
                normal.append(c)
        return normal, internals, ignored

    def skip_map(self, changes) -> dict:
        """``{rel_path: reason}`` for changes ``commit`` must not apply."""
        _normal, internals, ignored = self.partition(changes)
        out = {c.rel_path: "git internals" for c in internals}
        if not self.include_ignored:
            out.update({c.rel_path: "git-ignored" for c in ignored})
        # a newly-added directory whose every descendant is skipped is skipped too
        # (avoids leaving empty shells such as `sub/` for `sub/.git/hooks/x`)
        for c in sorted(changes, key=lambda c: -c.rel_path.count("/")):
            if c.kind == "dir-added" and c.rel_path not in out:
                pre = c.rel_path + "/"
                kids = [k for k in changes if k.rel_path.startswith(pre)]
                if kids and all(k.rel_path in out for k in kids):
                    out[c.rel_path] = "git internals"
        return out
