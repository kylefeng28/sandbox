"""Overlay upper-dir handling: walk/diff (M1.3); commit/reset are added later.

Pure functions, independent of instance storage.  Everything here works on a
plain ``upper_dir`` (the overlayfs upper layer) and ``lower_dir`` (the host
directory that was mounted read-only underneath).
"""
from __future__ import annotations

import difflib
import fnmatch
import os
import stat
from dataclasses import dataclass
from typing import Optional

# ---------------------------------------------------------------------------
# Section 1: types
# ---------------------------------------------------------------------------

ADDED = "added"
MODIFIED = "modified"
DELETED = "deleted"
DIR_ADDED = "dir-added"
OPAQUE_REPLACED = "opaque-replaced"
TYPE_CHANGED = "type-changed"

KINDS = (ADDED, MODIFIED, DELETED, DIR_ADDED, OPAQUE_REPLACED, TYPE_CHANGED)


@dataclass(frozen=True)
class Change:
    kind: str
    rel_path: str
    upper_path: str                    # path in the upper dir (exists even for whiteouts)
    lower_path: Optional[str]          # corresponding lower path if one exists, else None
    is_executable: bool = False
    flagged_reason: Optional[str] = None


# ---------------------------------------------------------------------------
# Section 2: persistent-escape flagging (DESIGN section 4)
# ---------------------------------------------------------------------------

_BASENAME_FLAGS = {
    ".envrc": "direnv runs this on cd",
    ".mcp.json": "MCP server config (runs commands)",
    ".bashrc": "shell rc file", ".bash_profile": "shell rc file",
    ".bash_login": "shell rc file", ".zshrc": "shell rc file",
    ".zshenv": "shell rc file", ".zprofile": "shell rc file",
    ".profile": "shell rc file", "config.fish": "shell rc file",
    "Makefile": "build file executed by make", "GNUmakefile": "build file executed by make",
    "package.json": "npm scripts run on install/build",
    "pyproject.toml": "build backend/scripts run on install",
    ".pre-commit-config.yaml": "pre-commit hooks run on commit",
}


def is_flagged(rel_path: str, mode: int = 0) -> Optional[str]:
    """Return a reason string if ``rel_path`` (workspace-relative) is a
    persistent-escape file the host may later execute, else None.

    ``mode`` is an ``st_mode`` (or 0 if unknown); regular files with any
    execute bit are always flagged.
    """
    parts = [p for p in rel_path.replace(os.sep, "/").split("/") if p and p != "."]
    if not parts:
        return None
    name = parts[-1]
    dirs = parts[:-1]
    if ".git" in parts:
        gi = parts.index(".git")
        after = parts[gi + 1:]
        if after and after[0] == "hooks" and len(after) >= 2:
            return "git hook"
        if after == ["config"]:
            return "git config (can set core.fsmonitor/hooksPath etc.)"
    if len(dirs) >= 1 and dirs[-1] == ".vscode" and name in (
            "tasks.json", "settings.json", "launch.json"):
        return "VS Code workspace config"
    if ".claude" in dirs:
        i = dirs.index(".claude")
        after = parts[i + 1:]
        if len(after) == 1 and fnmatch.fnmatch(after[0], "settings*.json"):
            return "Claude Code settings (hooks)"
        if after and after[0] == "commands":
            return "Claude Code custom command"
    if name in _BASENAME_FLAGS:
        return _BASENAME_FLAGS[name]
    if stat.S_ISREG(mode) and mode & 0o111:
        return "executable file"
    return None


# ---------------------------------------------------------------------------
# Section 3: walking an upper dir
# ---------------------------------------------------------------------------

_OPAQUE_XATTRS = ("user.overlay.opaque", "trusted.overlay.opaque")
_REDIRECT_XATTRS = ("user.overlay.redirect", "trusted.overlay.redirect")


def _getxattr(path: str, names) -> Optional[bytes]:
    getx = getattr(os, "getxattr", None)
    if getx is None:
        return None
    for n in names:
        try:
            return getx(path, n, follow_symlinks=False)
        except OSError:
            continue
    return None


def _is_opaque(path: str) -> bool:
    return _getxattr(path, _OPAQUE_XATTRS) == b"y"


def _is_whiteout(st: os.stat_result) -> bool:
    return stat.S_ISCHR(st.st_mode) and st.st_rdev == 0


def _is_internal(name: str) -> bool:
    return name.startswith(".wh..wh.")


def _lstat(path: str) -> Optional[os.stat_result]:
    try:
        return os.lstat(path)
    except OSError:
        return None


def _same_content(a: str, b: str, sa: os.stat_result, sb: os.stat_result) -> bool:
    if stat.S_ISLNK(sa.st_mode):
        return os.readlink(a) == os.readlink(b)
    if not stat.S_ISREG(sa.st_mode):
        return True
    if sa.st_size != sb.st_size:
        return False
    with open(a, "rb") as fa, open(b, "rb") as fb:
        while True:
            x, y = fa.read(1 << 16), fb.read(1 << 16)
            if x != y:
                return False
            if not x:
                return True


def _ftype(m: int) -> int:
    return stat.S_IFMT(m)


def walk_upper(upper_dir: str, lower_dir: str) -> list[Change]:
    """Compare an overlay upper dir against its lower dir.

    Metadata-only copy-ups (identical content and permission bits) are not
    reported.  Entries beneath an opaque directory are all ``added`` (the
    lower contents are hidden); the directory itself is ``opaque-replaced``.
    """
    out: list[Change] = []

    def emit(kind, rel, up, low, st):
        mode = st.st_mode if st is not None else 0
        reg = stat.S_ISREG(mode) and bool(mode & 0o111)
        reason = is_flagged(rel, mode)
        out.append(Change(kind, rel, up, low, reg, reason))

    def lower_for(rel, hidden):
        if hidden:
            return None
        p = os.path.join(lower_dir, rel) if rel else lower_dir
        return p if _lstat(p) is not None else None

    def visit(rel_dir: str, hidden: bool):
        up_dir = os.path.join(upper_dir, rel_dir) if rel_dir else upper_dir
        try:
            names = sorted(os.listdir(up_dir))
        except OSError:
            return
        for name in names:
            if _is_internal(name):
                continue
            rel = os.path.join(rel_dir, name) if rel_dir else name
            up = os.path.join(upper_dir, rel)
            st = _lstat(up)
            if st is None:
                continue
            low = lower_for(rel, hidden)
            lst = _lstat(low) if low else None

            if _is_whiteout(st):
                if low is not None:
                    emit(DELETED, rel, up, low, lst)
                continue  # whiteout over nothing: no-op

            if stat.S_ISDIR(st.st_mode):
                opaque = _is_opaque(up)
                if low is None:
                    emit(DIR_ADDED, rel, up, None, st)
                    visit(rel, True)
                elif not stat.S_ISDIR(lst.st_mode):
                    emit(TYPE_CHANGED, rel, up, low, st)
                    visit(rel, True)
                elif opaque:
                    emit(OPAQUE_REPLACED, rel, up, low, st)
                    visit(rel, True)
                else:
                    visit(rel, hidden)
                continue

            # non-directory
            if low is None:
                emit(ADDED, rel, up, None, st)
            elif _ftype(st.st_mode) != _ftype(lst.st_mode):
                emit(TYPE_CHANGED, rel, up, low, st)
            elif (_same_content(up, low, st, lst)
                  and (st.st_mode & 0o7777) == (lst.st_mode & 0o7777)):
                continue  # metadata-only copy-up
            else:
                emit(MODIFIED, rel, up, low, st)

    visit("", False)
    return out


# ---------------------------------------------------------------------------
# Section 4: formatting diffs
# ---------------------------------------------------------------------------

_MARK = "[FLAGGED]"


def _read_text(path: Optional[str]) -> Optional[list[str]]:
    """Lines of a text file; [] if path is None/missing; None if binary."""
    if path is None:
        return []
    st = _lstat(path)
    if st is None:
        return []
    if stat.S_ISLNK(st.st_mode):
        return ["-> " + os.readlink(path) + "\n"]
    if not stat.S_ISREG(st.st_mode):
        return []
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError:
        return []
    if b"\0" in data:
        return None
    try:
        return data.decode("utf-8").splitlines(keepends=True)
    except UnicodeDecodeError:
        return None


def _size(path: Optional[str]) -> int:
    st = _lstat(path) if path else None
    return st.st_size if st is not None else 0


def _tree_files(path: str) -> list[str]:
    res = []
    for root, _d, files in os.walk(path):
        res += [os.path.join(root, f) for f in files]
    return res


def _label(c: Change) -> str:
    s = f"{c.kind:<15} {c.rel_path}"
    if c.is_executable:
        s += " (executable)"
    if c.flagged_reason:
        s += f"  {_MARK} {c.flagged_reason}"
    return s


def _with_nl(lines: list[str]) -> list[str]:
    return [l if l.endswith("\n") else l + "\n" for l in lines]


def _file_diff(c: Change) -> list[str]:
    if c.kind == DELETED:
        old_p, new_p = c.lower_path, None
    elif c.kind in (DIR_ADDED, OPAQUE_REPLACED):
        return []
    else:
        old_p = c.lower_path if c.kind in (MODIFIED, TYPE_CHANGED) else None
        new_p = c.upper_path
    if (old_p and os.path.isdir(old_p) and not os.path.islink(old_p)) or \
            (new_p and os.path.isdir(new_p) and not os.path.islink(new_p)):
        return []
    old, new = _read_text(old_p), _read_text(new_p)
    if old is None or new is None:
        return [f"Binary files a/{c.rel_path} and b/{c.rel_path} differ\n"]
    a = "/dev/null" if old_p is None else f"a/{c.rel_path}"
    b = "/dev/null" if new_p is None else f"b/{c.rel_path}"
    d = difflib.unified_diff(_with_nl(old), _with_nl(new), a, b)
    return list(d)


def format_diff(changes: list[Change], stat: bool = False) -> str:  # noqa: A002
    """Render ``changes``.  ``stat=True`` gives a one-line-per-change summary
    with +/- line counts (or byte sizes for binary files)."""
    lines: list[str] = []
    for c in changes:
        if stat:
            lines.append(_stat_line(c))
            continue
        lines.append(_label(c) + "\n")
        if c.kind == OPAQUE_REPLACED:
            lines.append("  directory replaced: lower contents hidden\n")
        lines += _file_diff(c)
    if stat and changes:
        lines.append(f"{len(changes)} change(s), "
                     f"{sum(1 for c in changes if c.flagged_reason)} flagged\n")
    return "".join(lines)


def _stat_line(c: Change) -> str:
    suffix = f"  {_MARK} {c.flagged_reason}" if c.flagged_reason else ""
    head = f"{c.kind:<15} {c.rel_path}"
    if c.kind in (DIR_ADDED, OPAQUE_REPLACED):
        return f"{head}/{suffix}\n"
    old_p = c.lower_path if c.kind in (MODIFIED, TYPE_CHANGED, DELETED) else None
    new_p = None if c.kind == DELETED else c.upper_path
    old, new = _read_text(old_p), _read_text(new_p)
    if old is None or new is None:
        return f"{head}  Binary files differ ({_size(old_p)} -> {_size(new_p)} bytes){suffix}\n"
    plus = minus = 0
    for l in difflib.unified_diff(old, new, n=0):
        if l.startswith("+") and not l.startswith("+++"):
            plus += 1
        elif l.startswith("-") and not l.startswith("---"):
            minus += 1
    return f"{head}  +{plus} -{minus}{suffix}\n"


# ---------------------------------------------------------------------------
# Section 5: commit / reset  (added by a later task)
# ---------------------------------------------------------------------------
