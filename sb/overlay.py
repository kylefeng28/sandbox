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


def walk_upper(upper_dir: str, lower_dir: str,
               deleted: Optional[Iterable[str]] = None) -> list[Change]:
    """Compare an overlay upper dir against its lower dir.

    ``deleted`` (optional): lower-relative paths to report as ``deleted``
    without a whiteout node in the upper (used by the macOS clone emulation,
    where whiteouts cannot be created).  Entries missing from the lower are
    ignored.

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
    for rel in sorted(deleted or ()):
        low = os.path.join(lower_dir, rel)
        lst = _lstat(low)
        if lst is not None:
            emit(DELETED, rel, os.path.join(upper_dir, rel), low, lst)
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
import shutil
import tempfile
from typing import Callable, Iterable, Union


@dataclass
class CommitResult:
    applied: list = None            # list[Change] applied to the lower
    conflicts: list = None          # list[tuple[Change, str]] lower changed since launch
    refused_flagged: list = None    # list[Change] flagged, not confirmed
    errors: list = None             # list[tuple[Change, str]]
    dry_run: bool = False
    skipped: list = None            # list[tuple[Change, str]] never applied (git internals/ignored)

    def __post_init__(self):
        for f in ("applied", "conflicts", "refused_flagged", "errors", "skipped"):
            if getattr(self, f) is None:
                setattr(self, f, [])

    @property
    def ok(self) -> bool:
        return not (self.conflicts or self.refused_flagged or self.errors)


def normalize_paths(paths: Optional[Iterable[str]], base_dir: str) -> Optional[list[str]]:
    """Validate user-supplied PATHS and return base-relative paths.

    ``..`` components are rejected; absolute paths must lie inside ``base_dir``.
    ``None``/empty -> None (meaning "everything"); a path of ``.`` also means
    everything.  Raises ValueError on traversal.
    """
    if not paths:
        return None
    out: list[str] = []
    base = os.path.normpath(base_dir)
    for p in paths:
        if ".." in p.replace(os.sep, "/").split("/"):
            raise ValueError(f"path traversal not allowed: {p!r}")
        if os.path.isabs(p):
            n = os.path.normpath(p)
            if n != base and not n.startswith(base.rstrip("/") + "/"):
                raise ValueError(f"path {p!r} is outside {base_dir}")
            rel = os.path.relpath(n, base)
        else:
            rel = os.path.normpath(p)
        if rel == ".":
            return None
        out.append(rel)
    return out


def _selected(rel: str, sel: Optional[list[str]]) -> bool:
    if sel is None:
        return True
    return any(rel == s or rel.startswith(s + "/") for s in sel)


def _chmod_rmtree(path: str) -> None:
    """Remove ``path`` (file, symlink or tree) without following symlinks."""
    st = _lstat(path)
    if st is None:
        return
    if not stat.S_ISDIR(st.st_mode):
        os.unlink(path)
        return
    if not st.st_mode & 0o700 == 0o700:
        os.chmod(path, 0o700)
    for name in os.listdir(path):
        _chmod_rmtree(os.path.join(path, name))
    os.rmdir(path)


def _snapshot_conflict(c: Change, snap: dict, lower_dir: str) -> Optional[str]:
    """Reason string if the lower changed since the launch snapshot."""
    def cur(rel):
        st = _lstat(os.path.join(lower_dir, rel))
        return None if st is None else [st.st_mtime_ns, st.st_size]

    rel = c.rel_path
    if c.kind in (ADDED, DIR_ADDED):
        if _lstat(os.path.join(lower_dir, rel)) is not None and rel not in snap:
            return "created in the lower since launch"
        return None
    if rel not in snap and snap and c.lower_path:
        lst0 = _lstat(c.lower_path)
        if lst0 is not None and not stat.S_ISDIR(lst0.st_mode):
            return "not present at launch but exists in the lower now"
    if rel in snap:
        now = cur(rel)
        if now is None:
            return "removed from the lower since launch"
        was = list(snap[rel])
        lst = _lstat(os.path.join(lower_dir, rel))
        if stat.S_ISDIR(lst.st_mode):
            pass  # directory mtime churns; judge by its contents below
        elif now[0] != was[0] or now[1] != was[1]:
            return "modified in the lower since launch"
    if c.lower_path and os.path.isdir(c.lower_path) and not os.path.islink(c.lower_path):
        prefix = rel + "/"
        for r, was in snap.items():
            if r.startswith(prefix):
                st = _lstat(os.path.join(lower_dir, r))
                if st is None:
                    return f"{r} removed from the lower since launch"
                if not stat.S_ISDIR(st.st_mode) and (
                        st.st_mtime_ns != was[0] or st.st_size != was[1]):
                    return f"{r} modified in the lower since launch"
        if snap:
            for root, _d, files in os.walk(c.lower_path):
                for f in files:
                    r = os.path.relpath(os.path.join(root, f), lower_dir)
                    if r not in snap:
                        return f"{r} created in the lower since launch"
    return None


def _atomic_install(src: str, dst: str, st: os.stat_result) -> None:
    """Install ``src`` (file or symlink in upper) at ``dst`` via temp + replace."""
    d = os.path.dirname(dst)
    os.makedirs(d, exist_ok=True)
    cur = _lstat(dst)
    if cur is not None and stat.S_ISDIR(cur.st_mode):
        _chmod_rmtree(dst)
    if stat.S_ISLNK(st.st_mode):
        tmp = os.path.join(d, f".sb-commit-{os.getpid()}-{os.path.basename(dst)}")
        if _lstat(tmp) is not None:
            os.unlink(tmp)
        os.symlink(os.readlink(src), tmp)
        os.replace(tmp, dst)
        return
    if not stat.S_ISREG(st.st_mode):
        raise OSError(f"unsupported file type for commit: {src}")
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".sb-commit-")
    try:
        with os.fdopen(fd, "wb") as out, open(src, "rb") as inp:
            shutil.copyfileobj(inp, out, 1 << 20)
        os.chmod(tmp, st.st_mode & 0o7777)
        os.utime(tmp, ns=(st.st_atime_ns, st.st_mtime_ns))
        os.replace(tmp, dst)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _apply(c: Change, lower_dir: str) -> None:
    dst = os.path.join(lower_dir, c.rel_path)
    if c.kind == DELETED:
        _chmod_rmtree(dst)
        return
    st = os.lstat(c.upper_path)
    if stat.S_ISDIR(st.st_mode):
        cur = _lstat(dst)
        if c.kind in (OPAQUE_REPLACED, TYPE_CHANGED) and cur is not None:
            _chmod_rmtree(dst)
        elif cur is not None and not stat.S_ISDIR(cur.st_mode):
            _chmod_rmtree(dst)
        os.makedirs(dst, exist_ok=True)
        os.chmod(dst, (st.st_mode & 0o7777) | 0o700)  # keep writable until children land
        return
    _atomic_install(c.upper_path, dst, st)


def commit(upper_dir: str, lower_dir: str, paths: Optional[Iterable[str]] = None, *,
           lower_snapshot: Optional[dict] = None,
           confirm_flagged: Union[Callable[[list], bool], bool, None] = None,
           force: bool = False, dry_run: bool = False,
           deleted: Optional[Iterable[str]] = None,
           skip: Optional[Callable[[list], dict]] = None) -> CommitResult:
    """Apply upper-dir changes to ``lower_dir`` and drop them from the upper.

    ``paths``: lower-relative (or absolute inside ``lower_dir``) selection;
    traversal raises ValueError.  ``lower_snapshot``: ``{rel: [mtime_ns, size]}``
    taken at launch; entries whose lower side changed are reported as conflicts
    and not applied unless ``force``.  Flagged (persistent-escape) changes are
    applied only if ``confirm_flagged`` is True or a callable returning True
    when given the list of flagged changes; otherwise they are refused.
    """
    sel = normalize_paths(paths, lower_dir)
    res = CommitResult(dry_run=dry_run)
    changes = [c for c in walk_upper(upper_dir, lower_dir, deleted)
               if _selected(c.rel_path, sel)]
    if skip is not None:
        smap = skip(changes) or {}
        res.skipped = [(c, smap[c.rel_path]) for c in changes if c.rel_path in smap]
        changes = [c for c in changes if c.rel_path not in smap]

    flagged = [c for c in changes if c.flagged_reason]
    allow_flagged = False
    if flagged:
        if callable(confirm_flagged):
            allow_flagged = bool(confirm_flagged(flagged))
        else:
            allow_flagged = bool(confirm_flagged)

    blocked: list[str] = []          # rel paths not applied (children of them are too)

    def under_blocked(rel):
        return any(rel == b or rel.startswith(b + "/") for b in blocked)

    todo: list[Change] = []
    for c in changes:
        if under_blocked(c.rel_path) and c.kind != DIR_ADDED:
            # a blocked opaque/dir parent: children would land in the old tree
            blocked.append(c.rel_path)
            continue
        if c.flagged_reason and not allow_flagged:
            res.refused_flagged.append(c)
            continue
        if lower_snapshot is not None and not force:
            why = _snapshot_conflict(c, lower_snapshot, lower_dir)
            if why:
                res.conflicts.append((c, why))
                if c.kind in (OPAQUE_REPLACED, TYPE_CHANGED, DIR_ADDED):
                    blocked.append(c.rel_path)
                continue
        todo.append(c)

    if dry_run:
        res.applied = todo
        return res

    done: list[Change] = []
    for c in todo:
        try:
            _apply(c, lower_dir)
            done.append(c)
        except OSError as e:
            res.errors.append((c, str(e)))
            if c.kind in (OPAQUE_REPLACED, TYPE_CHANGED, DIR_ADDED):
                blocked.append(c.rel_path)
    res.applied = done

    # final directory modes (children are in place now)
    for c in sorted((c for c in done if c.kind != DELETED), key=lambda c: -c.rel_path.count("/")):
        ust = _lstat(c.upper_path)
        if ust is not None and stat.S_ISDIR(ust.st_mode):
            try:
                os.chmod(os.path.join(lower_dir, c.rel_path), ust.st_mode & 0o7777)
            except OSError:
                pass

    # remove committed entries from the upper: files first, then dirs deepest first
    real_upper = os.path.realpath(upper_dir)
    dirs = []
    for c in done:
        up = c.upper_path
        parent = os.path.realpath(os.path.dirname(up))
        if parent != real_upper and not parent.startswith(real_upper + "/"):
            continue
        st = _lstat(up)
        if st is None:
            continue
        if stat.S_ISDIR(st.st_mode):
            dirs.append(up)
        else:
            try:
                os.unlink(up)
            except PermissionError:       # read-only parent dir in the upper
                os.chmod(os.path.dirname(up), 0o700)
                os.unlink(up)
    for d in sorted(dirs, key=lambda p: -p.count("/")):
        try:
            os.rmdir(d)          # only succeeds if all its children were committed
        except OSError:
            pass
    return res


def _clear_dir_contents(path: str) -> None:
    for name in os.listdir(path):
        _chmod_rmtree(os.path.join(path, name))


def reset(upper_dir: str, paths: Optional[Iterable[str]] = None, *,
          work_dir: Optional[str] = None) -> int:
    """Discard upper-dir entries (all, or the selected subtrees).

    Never follows symlinks and never removes anything outside ``upper_dir``.
    With no ``paths`` and a ``work_dir``, the overlay workdir contents are
    cleared too (only safe while the overlay is not mounted).  Returns the
    number of top-level entries removed.
    """
    if os.path.islink(upper_dir) or not os.path.isdir(upper_dir):
        raise ValueError(f"upper dir is not a real directory: {upper_dir}")
    real_upper = os.path.realpath(upper_dir)
    if real_upper in ("/", os.path.realpath(os.path.expanduser("~"))):
        raise ValueError(f"refusing to reset {real_upper}")
    sel = normalize_paths(paths, upper_dir)
    n = 0
    if sel is None:
        n = len(os.listdir(upper_dir))
        _clear_dir_contents(upper_dir)
        if work_dir is not None and os.path.isdir(work_dir) and not os.path.islink(work_dir):
            if os.path.realpath(work_dir) != real_upper:
                _clear_dir_contents(work_dir)
        return n
    for rel in sel:
        target = os.path.join(upper_dir, rel)
        parent = os.path.realpath(os.path.dirname(target))
        if parent != real_upper and not parent.startswith(real_upper + "/"):
            raise ValueError(f"path escapes upper dir via symlink: {rel!r}")
        if _lstat(target) is None:
            continue
        _chmod_rmtree(target)
        n += 1
    return n
