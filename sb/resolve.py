"""Path resolution helpers (pure functions, stdlib only).

Heuristic for ``resolve_path_dir``
----------------------------------
For every entry in a PATH directory that is a symlink, follow the whole chain
(``os.path.realpath``). The real target must be readable inside the sandbox, so
we return a read-only mount for it:

* Default: the directory containing the real target (e.g. ``/opt/foo/bin``).
* If the real target lives under a *known tool layout*, return the enclosing
  install prefix instead, because the binary usually needs sibling libs/data:
    - ``/nix/store/<hash>-<name>``
    - ``<...>/mise/installs/<tool>/<version>``
    - ``<...>/uv/tools/<name>`` and ``<...>/uv/python/<cpython-...>``
    - ``<...>/pipx/venvs/<name>``
    - ``~/.rustup/toolchains/<toolchain>``
    - ``.../Cellar/<formula>/<version>`` (Homebrew)
    - ``<...>/asdf/installs/<tool>/<version>``, ``~/.nvm/versions/node/<v>``
* Breadth cap: mounts that would be ``/`` or a top-level system dir
  (``/``, ``/usr``, ``/bin``...) are never widened; if a target is directly
  inside the PATH dir itself, nothing extra is needed. Results are deduped and
  nested mounts collapsed (a mount covered by another returned mount is dropped).
  At most ``MAX_EXTRA_MOUNTS`` are returned per directory.
* Broken links (dangling or looping) are skipped; use ``report_unresolved``.
"""
from __future__ import annotations

import glob as _glob
import os
from pathlib import Path

MAX_EXTRA_MOUNTS = 64
DEFAULT_MAX_FILES = 5000
_TOO_BROAD = {"/", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/opt",
              "/var", "/home", "/tmp", "/nix", "/nix/store", "/usr/local",
              "/usr/bin", "/usr/lib", "/usr/sbin", "/usr/local/bin"}

# (marker components, number of components to keep after marker)
_LAYOUTS: list[tuple[tuple[str, ...], int]] = [
    (("nix", "store"), 1),
    (("mise", "installs"), 2),
    (("asdf", "installs"), 2),
    (("uv", "tools"), 1),
    (("uv", "python"), 1),
    (("pipx", "venvs"), 1),
    ((".rustup", "toolchains"), 1),
    (("Cellar",), 2),
    ((".nvm", "versions", "node"), 1),
]


def expand_home(path: str, home: str | None = None) -> str:
    """Expand a leading ``~`` / ``~/``; other ``~user`` forms use os.path."""
    if path == "~" or path.startswith("~/"):
        h = home or os.environ.get("HOME") or os.path.expanduser("~")
        return h + path[1:]
    return os.path.expanduser(path)


def path_entries(env_path: str) -> list[str]:
    """Existing directories from a PATH string, deduped, order preserved."""
    out: list[str] = []
    seen: set[str] = set()
    for raw in env_path.split(os.pathsep):
        if not raw:
            continue
        p = expand_home(raw)
        if not os.path.isabs(p) or p in seen:
            continue
        if os.path.isdir(p):
            seen.add(p)
            out.append(p)
    return out


def _prefix_for(real: str) -> str:
    """Return the mount dir for a real target path (see module docstring)."""
    parts = Path(real).parts  # ('/', 'a', 'b')
    for marker, keep in _LAYOUTS:
        n = len(marker)
        for i in range(1, len(parts) - n + 1):
            if parts[i:i + n] == marker:
                end = i + n + keep
                if end <= len(parts) - 1:  # must leave the file itself out
                    return str(Path(*parts[:end]))
    return os.path.dirname(real)


def _walk_links(directory: str):
    try:
        names = sorted(os.listdir(directory))
    except OSError:
        return
    for n in names:
        p = os.path.join(directory, n)
        if os.path.islink(p):
            yield p


def resolve_path_dir(directory: str) -> list[tuple[str, str]]:
    """Extra ``(real_dir, 'ro')`` mounts needed by symlinked executables."""
    directory = os.path.abspath(expand_home(directory))
    real_dir = os.path.realpath(directory)
    cands: list[str] = []
    for link in _walk_links(directory):
        real = os.path.realpath(link)
        if not os.path.exists(real):
            continue  # broken; see report_unresolved
        pref = _prefix_for(real)
        if pref in (directory, real_dir) or pref in _TOO_BROAD:
            # already visible, or too broad to widen; fall back to dirname
            pref = os.path.dirname(real)
            if pref in (directory, real_dir) or pref in _TOO_BROAD:
                continue
        if pref not in cands:
            cands.append(pref)
    if real_dir != directory and real_dir not in cands and real_dir not in _TOO_BROAD:
        cands.insert(0, real_dir)  # PATH dir itself is a symlink
    # collapse nested mounts
    kept = [c for c in cands
            if not any(o != c and (c == o or c.startswith(o.rstrip("/") + "/"))
                       for o in cands)]
    return [(c, "ro") for c in kept[:MAX_EXTRA_MOUNTS]]


def expand_globs(patterns: list[str], base_dirs: list[str],
                 max_files: int = DEFAULT_MAX_FILES) -> list[str]:
    """Expand deny patterns (``**/.env*``, absolute globs, plain paths).

    Relative patterns are matched under each base dir; absolute patterns (after
    ``~`` expansion) are globbed as-is. Missing paths yield nothing. Stops at
    ``max_files`` results. Output is sorted and deduped.
    """
    found: set[str] = set()

    def add(p: str) -> bool:
        found.add(p)
        return len(found) >= max_files

    for pat in patterns:
        pat = expand_home(pat)
        roots = [""] if os.path.isabs(pat) else [b for b in base_dirs if os.path.isdir(b)]
        for base in roots:
            full = pat if not base else os.path.join(base, pat)
            try:
                it = _glob.iglob(full, recursive=True, include_hidden=True)
                for m in it:
                    if os.path.lexists(m) and add(os.path.normpath(m)):
                        return sorted(found)
            except (OSError, ValueError):
                continue
    return sorted(found)


def report_unresolved(dirs: list[str]) -> list[tuple[str, str]]:
    """Broken symlinks in ``dirs`` as ``(link_path, raw_target)`` for doctor."""
    bad: list[tuple[str, str]] = []
    for d in dirs:
        for link in _walk_links(expand_home(d)):
            if not os.path.exists(link):  # follows chain; False if broken/loop
                try:
                    tgt = os.readlink(link)
                except OSError:
                    tgt = "?"
                bad.append((link, tgt))
    return bad
