"""macOS substitute for overlay rules: APFS ``clonefile`` working copies (M4.3).

macOS has no overlayfs (DESIGN section 2/4).  For each overlay rule the lower
directory is copy-on-write cloned (``cp -c -R -p`` on darwin, which uses
``clonefile(2)``; ``cp -a --reflink=auto`` elsewhere so the logic is testable
on Linux) into ``<instance>/upper/<id>.clone/``.  The sandbox gets that clone
read-write at the rule's path.  A manifest recorded at clone time
(``<id>.clone.manifest.json``: rel -> type, mtime_ns, size, mode, sha256 for
files <= 10MB) lets us detect added / modified / deleted / renamed
(= delete + add) entries by comparing the clone against it.

To reuse ``overlay.walk_upper / format_diff / commit / reset`` unchanged,
:func:`to_upper_view` builds a *synthetic upper dir* (``<id>.view``) holding
only the changed/added entries (hardlinked, copied as fallback).  Deletions
cannot be whiteout char devices (unprivileged macOS can't ``mknod``), so they
are written to a sidecar ``<view>.deleted.json`` and passed to
``overlay.walk_upper/commit`` through their optional ``deleted=`` parameter.

How M4.2's backend selection would use this on darwin (not wired here)::

    if clone.is_supported_overlay_platform():
        co = clone.CloneOverlay(rule.path, inst); co.prepare()
        # srt/sandbox-exec rule: bind/allow-write co.clone_dir at rule.path
        # (the sandboxed process sees the clone instead of the lower)
        # sb diff   -> format_diff(co.changes())
        # sb commit -> co.commit(paths, lower_snapshot=co.lower_snapshot(), ...)
        # sb reset  -> co.reset(paths)
"""
from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Callable, Iterable, Optional, Union

from sb import overlay as O

HASH_LIMIT = 10 * 1024 * 1024


class CloneError(RuntimeError):
    pass


def is_supported_overlay_platform() -> bool:
    """True where clone emulation is the right overlay substitute (darwin)."""
    return sys.platform == "darwin"


def can_clone() -> bool:
    """True where the emulation can run at all (darwin, or Linux for tests)."""
    return sys.platform == "darwin" or sys.platform.startswith("linux")


def copy_argv(src: str, dst: str) -> list[str]:
    """Command copying ``src`` to the not-yet-existing ``dst``, CoW if possible."""
    if sys.platform == "darwin":
        return ["cp", "-c", "-R", "-p", src, dst]
    return ["cp", "-a", "--reflink=auto", src, dst]


def _run(argv: list[str]) -> None:
    r = subprocess.run(argv, capture_output=True, text=True)
    if r.returncode != 0:
        raise CloneError(f"{' '.join(argv)} failed: {r.stderr.strip()}")


# ------------------------------------------------------------------ manifest

def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def _entry(path: str, st: os.stat_result) -> Optional[dict]:
    m = st.st_mode
    if stat.S_ISLNK(m):
        return {"t": "l", "link": os.readlink(path), "mtime_ns": st.st_mtime_ns,
                "size": st.st_size, "mode": stat.S_IMODE(m)}
    if stat.S_ISDIR(m):
        return {"t": "d", "mtime_ns": st.st_mtime_ns, "size": 0, "mode": stat.S_IMODE(m)}
    if stat.S_ISREG(m):
        e = {"t": "f", "mtime_ns": st.st_mtime_ns, "size": st.st_size,
             "mode": stat.S_IMODE(m)}
        if st.st_size <= HASH_LIMIT:
            try:
                e["sha256"] = _sha256(path)
            except OSError:
                pass
        return e
    return None


def build_manifest(root: str, rels: Optional[Iterable[str]] = None) -> dict:
    """Manifest of ``root`` (whole tree, or just the given rel entries)."""
    out: dict = {}
    if rels is not None:
        for rel in rels:
            p = os.path.join(root, rel)
            st = O._lstat(p)
            e = _entry(p, st) if st is not None else None
            if e is not None:
                out[rel] = e
        return out

    def scan(rel_dir: str):
        d = os.path.join(root, rel_dir) if rel_dir else root
        for name in sorted(os.listdir(d)):
            rel = os.path.join(rel_dir, name) if rel_dir else name
            p = os.path.join(root, rel)
            st = O._lstat(p)
            if st is None:
                continue
            e = _entry(p, st)
            if e is None:
                continue
            out[rel] = e
            if e["t"] == "d":
                scan(rel)
    scan("")
    return out


def _modified(e: dict, path: str, st: os.stat_result) -> bool:
    cur = _entry_type(st)
    if cur != e["t"]:
        return True
    if cur == "d":
        return False
    if cur == "l":
        return os.readlink(path) != e["link"]
    if st.st_size != e["size"] or stat.S_IMODE(st.st_mode) != e["mode"]:
        return True
    if "sha256" in e:       # always hash: same size+mtime edits must be caught
        return _sha256(path) != e["sha256"]
    return st.st_mtime_ns != e["mtime_ns"]


def _entry_type(st: os.stat_result) -> str:
    m = st.st_mode
    return "l" if stat.S_ISLNK(m) else "d" if stat.S_ISDIR(m) else "f" if stat.S_ISREG(m) else "o"


def diff_manifest(clone_dir: str, manifest: dict) -> tuple[list[str], set[str]]:
    """Return (changed_rels, deleted_rels) of the clone against ``manifest``.

    ``changed`` = added or modified entries (parents precede children).
    ``deleted`` = manifest entries that vanished, collapsed to the top-most
    ones (children of a deleted/replaced directory are not listed).
    """
    changed: list[str] = []
    seen: set[str] = set()

    def scan(rel_dir: str):
        d = os.path.join(clone_dir, rel_dir) if rel_dir else clone_dir
        try:
            names = sorted(os.listdir(d))
        except OSError:
            return
        for name in names:
            rel = os.path.join(rel_dir, name) if rel_dir else name
            p = os.path.join(clone_dir, rel)
            st = O._lstat(p)
            if st is None or _entry_type(st) == "o":
                continue
            seen.add(rel)
            e = manifest.get(rel)
            if e is None or _modified(e, p, st):
                changed.append(rel)
            if stat.S_ISDIR(st.st_mode):
                scan(rel)
    scan("")

    deleted: set[str] = set()
    for rel in sorted(manifest):
        if rel in seen:
            continue
        parts = rel.split("/")
        skip = False
        for i in range(1, len(parts)):
            anc = "/".join(parts[:i])
            if anc in deleted:
                skip = True
                break
            st = O._lstat(os.path.join(clone_dir, anc))
            if st is not None and not stat.S_ISDIR(st.st_mode):
                skip = True      # ancestor replaced by a non-directory
                break
        if not skip:
            deleted.add(rel)
    return changed, deleted


# ---------------------------------------------------------------- upper view

def _deleted_sidecar(upper_dir: str) -> str:
    return upper_dir.rstrip("/") + ".deleted.json"


def read_deleted(upper_dir: str) -> set[str]:
    try:
        with open(_deleted_sidecar(upper_dir)) as f:
            return set(json.load(f))
    except (OSError, ValueError):
        return set()


def to_upper_view(clone_dir: str, lower_dir: str, snapshot_manifest: dict,
                  upper_dir: Optional[str] = None) -> str:
    """Build a synthetic overlay upper dir from a clone; return its path.

    Changed/added entries are hardlinked (copied if that fails); deletions go
    to the sidecar ``<upper_dir>.deleted.json`` (see :func:`read_deleted`).
    ``upper_dir`` defaults to a fresh temp dir under /var/tmp.  An existing
    ``upper_dir`` is emptied first.  ``lower_dir`` is accepted for symmetry
    and is not read (the manifest is the baseline).
    """
    if upper_dir is None:
        upper_dir = tempfile.mkdtemp(prefix="sb-view-", dir="/var/tmp")
    elif os.path.isdir(upper_dir) and not os.path.islink(upper_dir):
        O._clear_dir_contents(upper_dir)
    else:
        os.makedirs(upper_dir, exist_ok=True)

    changed, deleted = diff_manifest(clone_dir, snapshot_manifest)
    dir_modes: dict[str, int] = {}

    def ensure_dir(rel: str):
        if not rel or rel in dir_modes:
            return
        ensure_dir(os.path.dirname(rel))
        os.makedirs(os.path.join(upper_dir, rel), mode=0o700, exist_ok=True)
        dir_modes[rel] = stat.S_IMODE(os.lstat(os.path.join(clone_dir, rel)).st_mode)

    import shutil
    for rel in changed:
        src = os.path.join(clone_dir, rel)
        dst = os.path.join(upper_dir, rel)
        st = os.lstat(src)
        ensure_dir(os.path.dirname(rel))
        if stat.S_ISDIR(st.st_mode):
            ensure_dir(rel)
        elif stat.S_ISLNK(st.st_mode):
            os.symlink(os.readlink(src), dst)
        else:
            try:
                os.link(src, dst)
            except OSError:
                shutil.copy2(src, dst)
    for rel, mode in sorted(dir_modes.items(), key=lambda kv: -kv[0].count("/")):
        os.chmod(os.path.join(upper_dir, rel), mode)

    with open(_deleted_sidecar(upper_dir), "w") as f:
        json.dump(sorted(deleted), f)
    return upper_dir


# -------------------------------------------------------------- CloneOverlay

class CloneOverlay:
    """Clone-based overlay for one overlay rule of an instance."""

    def __init__(self, rule_path: Optional[str] = None, instance=None):
        self.rule_path = rule_path
        self.instance = instance

    # -- layout
    def _base(self) -> Path:
        up = Path(self.instance.upper_dir(self.rule_path))
        return up.parent / up.name

    @property
    def lower_dir(self) -> str:
        return os.path.realpath(os.path.expanduser(self.rule_path))

    @property
    def clone_dir(self) -> Path:
        b = self._base()
        return b.with_name(b.name + ".clone")

    @property
    def view_dir(self) -> Path:
        b = self._base()
        return b.with_name(b.name + ".view")

    @property
    def manifest_file(self) -> Path:
        b = self._base()
        return b.with_name(b.name + ".clone.manifest.json")

    # -- manifest io
    def manifest(self) -> dict:
        try:
            with open(self.manifest_file) as f:
                return json.load(f)
        except (OSError, ValueError):
            return {}

    def _save_manifest(self, m: dict) -> None:
        fd, tmp = tempfile.mkstemp(dir=str(self.manifest_file.parent), prefix=".manifest-")
        with os.fdopen(fd, "w") as f:
            json.dump(m, f)
        os.replace(tmp, self.manifest_file)

    def lower_snapshot(self) -> dict:
        """``{rel: [mtime_ns, size]}`` in the format ``overlay.commit`` expects."""
        return {r: [e["mtime_ns"], e["size"]] for r, e in self.manifest().items()}

    # -- lifecycle
    def prepare(self, rule_path: Optional[str] = None, instance=None, *,
                fresh: bool = False) -> Path:
        """Clone the lower into ``upper/<id>.clone`` (no-op if already prepared)."""
        if rule_path is not None:
            self.rule_path = rule_path
        if instance is not None:
            self.instance = instance
        clone = self.clone_dir
        if clone.is_dir() and self.manifest_file.exists() and not fresh:
            return clone
        lower = self.lower_dir
        if not os.path.isdir(lower):
            raise CloneError(f"lower dir does not exist: {lower}")
        clone.parent.mkdir(parents=True, exist_ok=True)
        if os.path.lexists(clone):
            O._chmod_rmtree(str(clone))
        _run(copy_argv(lower, str(clone)))
        self._save_manifest(build_manifest(str(clone)))
        return clone

    def _view(self) -> tuple[str, set[str]]:
        v = str(self.view_dir)
        to_upper_view(str(self.clone_dir), self.lower_dir, self.manifest(), v)
        return v, read_deleted(v)

    def changes(self) -> list:
        """``overlay.Change`` list (feed to ``overlay.format_diff``)."""
        v, deleted = self._view()
        return O.walk_upper(v, self.lower_dir, deleted)

    def diff(self, stat_only: bool = False) -> str:
        return O.format_diff(self.changes(), stat=stat_only)

    def commit(self, paths: Optional[Iterable[str]] = None, *,
               lower_snapshot: Optional[dict] = None,
               confirm_flagged: Union[Callable[[list], bool], bool, None] = None,
               force: bool = False, dry_run: bool = False) -> "O.CommitResult":
        """Apply clone changes to the lower via ``overlay.commit``; re-baseline
        the manifest for what was applied."""
        v, deleted = self._view()
        res = O.commit(v, self.lower_dir, paths, lower_snapshot=lower_snapshot,
                       confirm_flagged=confirm_flagged, force=force,
                       dry_run=dry_run, deleted=deleted)
        if not dry_run and res.applied:
            m = self.manifest()
            clone = str(self.clone_dir)
            for c in res.applied:
                rel = c.rel_path
                if c.kind == O.DELETED:
                    drop = [r for r in m if r == rel or r.startswith(rel + "/")]
                elif self._replaced_by_nondir(clone, rel):
                    drop = [r for r in m if r.startswith(rel + "/")]
                else:
                    drop = []
                for r in drop:
                    del m[r]
                if c.kind != O.DELETED:
                    m.update(build_manifest(clone, [rel]))
            self._save_manifest(m)
        return res

    @staticmethod
    def _replaced_by_nondir(clone: str, rel: str) -> bool:
        st = O._lstat(os.path.join(clone, rel))
        return st is not None and not stat.S_ISDIR(st.st_mode)

    def reset(self, paths: Optional[Iterable[str]] = None) -> int:
        """Discard clone edits (all, or selected subtrees) by re-cloning from
        the lower.  Returns the number of changes discarded."""
        clone = str(self.clone_dir)
        sel = O.normalize_paths(paths, clone)
        n = len(self.changes()) if sel is None else sum(
            1 for c in self.changes() if O._selected(c.rel_path, sel))
        if sel is None:
            self.prepare(fresh=True)
            return n
        m = self.manifest()
        for rel in sel:
            target = os.path.join(clone, rel)
            parent = os.path.realpath(os.path.dirname(target))
            real = os.path.realpath(clone)
            if parent != real and not parent.startswith(real + "/"):
                raise ValueError(f"path escapes clone via symlink: {rel!r}")
            O._chmod_rmtree(target)
            for r in [r for r in m if r == rel or r.startswith(rel + "/")]:
                del m[r]
            src = os.path.join(self.lower_dir, rel)
            if O._lstat(src) is not None:
                os.makedirs(os.path.dirname(target), exist_ok=True)
                _run(copy_argv(src, target))
                rels = [rel]
                for root, dirs, files in os.walk(target):
                    rels += [os.path.relpath(os.path.join(root, n), clone)
                             for n in dirs + files]
                m.update(build_manifest(clone, rels))
        self._save_manifest(m)
        return n
