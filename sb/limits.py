"""Resource limits (M2.3): wrap the final sandbox argv.

``wrap(argv, limits) -> (argv, notes)`` prepends, outermost first::

    systemd-run --user --scope --quiet -p MemoryMax=.. -p TasksMax=..   (preferred)
      or  prlimit --as=.. --nproc=..                                    (weak fallback)
    timeout [--foreground] -k 5 DURATION                                (whole sandbox)

``systemd-run --scope`` runs the command in a transient cgroup scope and execs
it in place, so inherited fds (``pass_fds`` for the seccomp memfd) survive, as
do ``os.execvp`` semantics. ``prlimit`` and ``timeout`` also exec/inherit fds.

Caveats:

* The prlimit fallback is weak: ``RLIMIT_AS`` caps *virtual* address space per
  process (not total RSS, and not shared across children) and ``RLIMIT_NPROC``
  counts processes **per real uid**, i.e. every process you own, not just the
  sandbox, so a low value can break your desktop session and a high one does
  nothing. Prefer cgroups (systemd-run) whenever available.
* ``timeout`` signals its child (bwrap) and, without ``--foreground``, its own
  process group. We use ``--foreground`` when stdin is a TTY so the sandbox
  keeps terminal job control; bwrap's ``--die-with-parent`` / pid namespace then
  tears down the rest. Exit status 124 means the time limit hit.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from typing import Callable, Optional, Sequence

_SIZE_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([kmgt]?)(i?b?)?\s*$", re.I)
_SIZE_MULT = {"": 1, "k": 1024, "m": 1024 ** 2, "g": 1024 ** 3, "t": 1024 ** 4}
_DUR_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([smhd]?)\s*$", re.I)
_DUR_MULT = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}


class LimitsError(ValueError):
    pass


def parse_size(s) -> int:
    """``'4G'`` / ``'512M'`` / ``'100k'`` / ``'1024'`` -> bytes (powers of 1024)."""
    if isinstance(s, int):
        return s
    m = _SIZE_RE.match(str(s))
    if not m:
        raise LimitsError(f"invalid size {s!r} (use e.g. 512M, 4G)")
    return int(float(m.group(1)) * _SIZE_MULT[m.group(2).lower()])


def parse_duration(s) -> int:
    """``'30s'`` / ``'10m'`` / ``'2h'`` / ``'1d'`` / ``'90'`` -> whole seconds."""
    if isinstance(s, (int, float)):
        return int(s)
    m = _DUR_RE.match(str(s))
    if not m:
        raise LimitsError(f"invalid duration {s!r} (use e.g. 30s, 10m, 2h)")
    secs = float(m.group(1)) * _DUR_MULT[m.group(2).lower()]
    if secs <= 0:
        raise LimitsError(f"duration must be positive: {s!r}")
    return max(1, int(secs))


# ---------------------------------------------------------------- probes

_systemd_cache: dict = {}


def systemd_user_works() -> bool:
    """Probe once (cached): can we create a user cgroup scope with MemoryMax?"""
    if "v" not in _systemd_cache:
        ok = False
        if shutil.which("systemd-run"):
            try:
                r = subprocess.run(
                    ["systemd-run", "--user", "--scope", "--quiet",
                     "-p", "MemoryMax=1G", "true"],
                    stdin=subprocess.DEVNULL, capture_output=True, timeout=10)
                ok = r.returncode == 0
            except (OSError, subprocess.SubprocessError):
                ok = False
        _systemd_cache["v"] = ok
    return _systemd_cache["v"]


def _uid_tasks() -> int:
    """Threads currently owned by our uid (RLIMIT_NPROC counts per real uid)."""
    uid, n = os.getuid(), 0
    try:
        for e in os.scandir("/proc"):
            if e.name.isdigit():
                try:
                    if e.stat().st_uid == uid:
                        n += len(os.listdir(f"/proc/{e.name}/task"))
                except OSError:
                    pass
    except OSError:
        pass
    return n


def _which(name: str) -> bool:
    return shutil.which(name) is not None


def wrap(argv: Sequence[str], limits, *,
         systemd_probe: Optional[Callable[[], bool]] = None,
         have: Optional[Callable[[str], bool]] = None,
         tty: Optional[bool] = None,
         uid_tasks: Callable[[], int] = _uid_tasks) -> tuple:
    """Return ``(new_argv, notes)``. ``limits`` is a ``policy.Limits`` (or None).

    Probes are injectable for tests. ``notes`` are human-readable warnings
    (weak fallback used / limit could not be applied); empty when fully applied.
    """
    argv = list(argv)
    notes: list = []
    mem = getattr(limits, "memory", None)
    tasks = getattr(limits, "tasks", None)
    tmo = getattr(limits, "timeout", None)
    if not (mem or tasks or tmo):
        return argv, notes
    systemd_probe = systemd_probe or systemd_user_works
    have = have or _which
    if tty is None:
        try:
            tty = os.isatty(0)
        except OSError:
            tty = False

    inner = argv
    if tmo:
        secs = parse_duration(tmo)
        if have("timeout"):
            pre = ["timeout"] + (["--foreground"] if tty else []) + ["-k", "5", str(secs)]
            inner = pre + inner
        else:
            notes.append(f"limits: timeout={tmo} not applied ('timeout' not found)")

    outer: list = []
    if mem or tasks:
        if systemd_probe():
            outer = ["systemd-run", "--user", "--scope", "--quiet"]
            if mem:
                outer += ["-p", f"MemoryMax={parse_size(mem)}", "-p", "MemorySwapMax=0"]
            if tasks:
                outer += ["-p", f"TasksMax={int(tasks)}"]
        elif have("prlimit"):
            outer = ["prlimit"]
            if mem:
                outer.append(f"--as={parse_size(mem)}")
            if tasks:
                # Per-uid: budget on top of what the uid already runs, else
                # even `timeout` can't fork.
                outer.append(f"--nproc={int(tasks) + uid_tasks()}")
            what = "/".join(x for x, v in (("memory", mem), ("tasks", tasks)) if v)
            notes.append(f"limits: systemd-run --user unavailable; using weak prlimit "
                         f"fallback for {what} (RLIMIT_AS is per-process virtual memory, "
                         f"RLIMIT_NPROC is per-uid)")
        else:
            notes.append("limits: memory/tasks limits NOT applied "
                         "(no usable systemd-run --user or prlimit)")
    return outer + inner, notes


def apply(argv: Sequence[str], limits, **kw) -> list:
    """``wrap`` and print each note to stderr as a one-line warning."""
    new, notes = wrap(argv, limits, **kw)
    for n in notes:
        print(f"sb: warning: {n}", file=sys.stderr)
    return new
