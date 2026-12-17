"""``sb doctor``: environment checks with injectable probes."""
from __future__ import annotations

import os
import platform
import re
import shutil
import subprocess
from dataclasses import dataclass
from typing import Callable, Optional

from sb import resolve

OK, WARN, FAIL = "OK", "WARN", "FAIL"
MIN_BWRAP = (0, 11, 0)
MIN_KERNEL = (5, 11)


def _run(argv: list, timeout: int = 15) -> tuple:
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout + p.stderr)
    except (OSError, subprocess.SubprocessError) as e:
        return 127, str(e)


def _read(path: str) -> Optional[str]:
    try:
        with open(path) as f:
            return f.read().strip()
    except OSError:
        return None


@dataclass
class Probes:
    """Everything doctor touches on the host; override fields in tests."""
    which: Callable[[str], Optional[str]] = shutil.which
    run: Callable[[list], tuple] = _run
    read: Callable[[str], Optional[str]] = _read
    system: Callable[[], str] = platform.system
    release: Callable[[], str] = platform.release
    path: Callable[[], str] = lambda: os.environ.get("PATH", "")
    git_pins: Callable[[], dict] = lambda: _live_git_pins()


def _live_git_pins() -> dict:
    """``{repo: [instance names]}`` for instances with a live base pin."""
    out: dict = {}
    try:
        from sb import gitpin, instance as I
        for inst in I.list_instances():
            try:
                repo = inst.state().get("git_repo")
            except I.InstanceError:
                continue
            if repo and os.path.isdir(repo) and inst.name in gitpin.list_pins(repo):
                out.setdefault(repo, []).append(inst.name)
    except Exception:  # doctor must never crash on this advisory check
        return {}
    return out


@dataclass
class Check:
    name: str
    status: str
    detail: str = ""


def _ver(text: str, n: int = 3) -> Optional[tuple]:
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", text)
    if not m:
        return None
    return tuple(int(x or 0) for x in m.groups())[:n]


def run_checks(pr: Optional[Probes] = None) -> list:
    pr = pr or Probes()
    out: list = []

    def add(n, s, d=""):
        out.append(Check(n, s, d))

    linux = pr.system() == "Linux"

    bwrap = pr.which("bwrap")
    if not bwrap:
        add("bwrap", FAIL if linux else WARN, "not found (install bubblewrap)")
    else:
        rc, txt = pr.run([bwrap, "--version"])
        v = _ver(txt)
        if rc != 0 or v is None:
            add("bwrap", FAIL, f"cannot determine version: {txt.strip()[:80]}")
        elif v < MIN_BWRAP:
            add("bwrap", FAIL, f"{'.'.join(map(str, v))} < 0.11 (overlay flags missing)")
        else:
            add("bwrap", OK, f"{'.'.join(map(str, v))} at {bwrap}")

        rc, txt = pr.run([bwrap, "--ro-bind", "/", "/", "true"])
        if rc == 0:
            add("userns", OK, "unprivileged bwrap works")
        else:
            add("userns", FAIL, f"bwrap probe failed: {txt.strip()[:120]}")

        rc, txt = pr.run([bwrap, "--help"])
        if "--tmp-overlay" in txt and "--overlay-src" in txt:
            rc2, txt2 = pr.run([bwrap, "--ro-bind", "/", "/", "--overlay-src", "/usr",
                                "--tmp-overlay", "/mnt", "true"])
            if rc2 == 0:
                add("overlay", OK, "overlay mounts work")
            else:
                add("overlay", FAIL, f"overlay probe failed: {txt2.strip()[:120]}")
        else:
            add("overlay", FAIL, "bwrap lacks --overlay/--tmp-overlay")

    if linux:
        kv = _ver(pr.release(), 2)
        if kv is None:
            add("kernel", WARN, f"unparseable release {pr.release()!r}")
        elif kv < MIN_KERNEL:
            add("kernel", FAIL, f"{kv[0]}.{kv[1]} < 5.11 (unprivileged overlayfs)")
        else:
            add("kernel", OK, pr.release())

        aa = pr.read("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
        if aa is None:
            add("apparmor-userns", OK, "no restriction sysctl")
        elif aa.strip() == "1":
            add("apparmor-userns", WARN,
                "kernel.apparmor_restrict_unprivileged_userns=1: bwrap needs an AppArmor "
                "profile or the sysctl set to 0")
        else:
            add("apparmor-userns", OK, "restriction off")
    else:
        add("kernel", WARN, f"{pr.system()}: bwrap backend is Linux-only (use seatbelt)")

    if not linux:
        sx = pr.which("sandbox-exec")
        if not sx:
            add("sandbox-exec", FAIL if pr.system() == "Darwin" else WARN,
                "not found (seatbelt backend unavailable)")
        else:
            rc, txt = pr.run([sx, "-p", "(version 1)(allow default)", "/usr/bin/true"])
            add("sandbox-exec", OK if rc == 0 else FAIL,
                f"works at {sx}" if rc == 0 else f"probe failed: {txt.strip()[:120]}")
        # M7.4: where generated seatbelt profiles are saved (for debugging denials)
        from sb.backends.seatbelt import profiles_dir
        pd = profiles_dir()
        n = len(list(pd.glob("*.sb"))) - (1 if (pd / "latest.sb").is_symlink() else 0) if pd.is_dir() else 0
        add("seatbelt-profiles", OK, f"{pd} ({n} saved; latest.sb -> newest)")

    for tool, why in (("srt", "srt backend"), ("strace", "`sb learn`")):
        p = pr.which(tool)
        add(tool, OK if p else WARN, p or f"not found ({why} unavailable)")

    bad = resolve.report_unresolved(resolve.path_entries(pr.path()))
    if bad:
        add("path-symlinks", WARN, f"{len(bad)} unresolved, e.g. {bad[0][0]} -> {bad[0][1]}")
    else:
        add("path-symlinks", OK, "all PATH symlinks resolve")

    pins = pr.git_pins()
    if pins:
        names = "; ".join(f"{r} ({', '.join(sorted(n))})" for r, n in sorted(pins.items()))
        add("git-pins", WARN, f"live base pins: {names}. Do not git gc / switch "
                              "branches while sandboxes are attached")
    return out


def format_table(checks: list) -> str:
    w = max([len(c.name) for c in checks] + [5])
    lines = [f"{'CHECK':<{w}}  {'STATUS':<6}  DETAIL"]
    lines += [f"{c.name:<{w}}  {c.status:<6}  {c.detail}" for c in checks]
    return "\n".join(lines)


def run(args=None, probes: Optional[Probes] = None) -> int:
    checks = run_checks(probes)
    print(format_table(checks))
    return 1 if any(c.status == FAIL for c in checks) else 0
