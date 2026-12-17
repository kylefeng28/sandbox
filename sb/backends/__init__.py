"""Backend selection (DESIGN §2): ``auto`` -> bwrap on Linux, seatbelt on macOS."""
from __future__ import annotations

import platform as _platform
import shutil
import subprocess
from dataclasses import dataclass
from typing import Callable, Optional, Union

from sb.backends.base import Backend, BackendError
from sb.policy import Policy

NAMES = ("auto", "bwrap", "srt", "seatbelt")


def _run(argv: list) -> int:
    try:
        return subprocess.run(argv, capture_output=True, timeout=20).returncode
    except (OSError, subprocess.SubprocessError):
        return 127


@dataclass
class Probes:
    """Host probes; override fields in tests."""
    system: Callable[[], str] = _platform.system
    which: Callable[[str], Optional[str]] = shutil.which
    run: Callable[[list], int] = _run

    def bwrap_works(self) -> bool:
        b = self.which("bwrap")
        return bool(b) and self.run([b, "--ro-bind", "/", "/", "true"]) == 0

    def srt_present(self) -> bool:
        return bool(self.which("srt"))

    def seatbelt_present(self) -> bool:
        return bool(self.which("sandbox-exec"))


def _needs_more_than_srt(policy: Policy) -> list:
    """Messages for policy features only bwrap can honor (overlay, allowlist root...)."""
    from sb.explain import check_backend
    return [i.message for i in check_backend(policy, "srt")
            if i.severity == "error" and i.code in ("overlay", "root", "rlimits")]


def _needs_more_than_seatbelt(policy: Policy) -> list:
    """Messages for policy features seatbelt cannot honor (overlay, remap, limits...)."""
    from sb.explain import check_backend
    return [i.message for i in check_backend(policy, "seatbelt") if i.severity == "error"]


def resolve_name(name: str, policy: Optional[Policy] = None, *,
                 platform: Optional[str] = None, probes: Optional[Probes] = None) -> str:
    """Resolve ``auto`` to ``bwrap`` / ``seatbelt`` / ``srt`` (other names pass through)."""
    if name not in NAMES:
        raise BackendError(f"unknown backend {name!r} (expected one of {', '.join(NAMES)})")
    if name != "auto":
        return name
    pr = probes or Probes()
    system = (platform or pr.system()).lower()
    if system == "darwin":
        if not pr.seatbelt_present():
            raise BackendError("backend 'auto' on macOS needs sandbox-exec "
                               "(/usr/bin/sandbox-exec), which was not found in PATH")
        if policy is not None:
            lacking = _needs_more_than_seatbelt(policy)
            if lacking:
                raise BackendError(
                    "backend 'auto' picked seatbelt (macOS) but the policy needs features "
                    "seatbelt cannot honor:\n  - " + "\n  - ".join(lacking)
                    + "\nuse ro/rw rules mounted at their own paths, or a different template")
        return "seatbelt"
    if system == "linux":
        if pr.bwrap_works():
            return "bwrap"
        if pr.srt_present() and policy is not None and not _needs_more_than_srt(policy):
            return "srt"
        raise BackendError("backend 'auto': bwrap is missing or not working "
                           "(see `sb doctor`)"
                           + ("; srt cannot honor this policy either" if pr.srt_present() else ""))
    raise BackendError(f"backend 'auto': unsupported platform {system!r}")


def get_backend(name_or_policy: Union[str, Policy], *, platform: Optional[str] = None,
                probes: Optional[Probes] = None, **kw) -> Backend:
    """Backend instance for a name, or for ``policy.backend``.

    When given a Policy, ``auto`` is validated against the policy's needs.
    Extra keyword args go to the backend constructor (e.g. ``bwrap_bin``).
    """
    if isinstance(name_or_policy, Policy):
        policy, name = name_or_policy, name_or_policy.backend
    else:
        policy, name = None, name_or_policy
    real = resolve_name(name, policy, platform=platform, probes=probes)
    if real == "bwrap":
        from sb.backends.bwrap import BwrapBackend
        return BwrapBackend(**kw)
    if real == "seatbelt":
        from sb.backends.seatbelt import SeatbeltBackend
        return SeatbeltBackend(**kw)
    from sb.backends.srt import SrtBackend
    return SrtBackend(**kw)


def run_child(argv: list, **popen_kw) -> int:
    """Run ``argv`` to completion (for backends that cannot be ``execvp``'d
    because they need cleanup afterwards). Returns the exit code, or
    ``128+signal`` if the child was killed. SIGINT is left to the child (same
    process group); SIGTERM/SIGHUP are forwarded."""
    import signal
    proc = subprocess.Popen(argv, **popen_kw)
    old: dict = {}

    def fwd(signum, _frame):
        try:
            proc.send_signal(signum)
        except OSError:
            pass

    for s in (signal.SIGTERM, signal.SIGHUP):
        try:
            old[s] = signal.signal(s, fwd)
        except ValueError:  # not in the main thread
            pass
    try:
        while True:
            try:
                rc = proc.wait()
                break
            except KeyboardInterrupt:
                continue
    finally:
        for s, h in old.items():
            signal.signal(s, h)
    return 128 - rc if rc < 0 else rc
