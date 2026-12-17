"""One-shot ``sb run``: load a template, compile it with the chosen backend, exec.

bwrap is ``execvp``'d; srt and seatbelt run as child processes (temp settings/profile
cleaned up after).

Overlay choice: a one-shot run has no instance and nothing to ``diff``/``commit``
afterwards, so persistent directory and file overlays become temporary. No state dir is created, so the process can be ``execvp``'d directly
and keeps the TTY and exit code. Use ``sb create`` + ``sb launch`` to keep and
review overlay changes.
"""
from __future__ import annotations

import dataclasses
import os
import sys
from typing import Mapping, Optional, Sequence

from sb import backends
from sb import limits as L
from sb import policy as P
from sb import ptybridge
from sb import seccomp as S
from sb import templates
from sb.backends.base import BackendError, LaunchContext
from sb.backends.bwrap import BwrapBackend, file_inputs
from sb.backends.seatbelt import SeatbeltBackend
from sb.backends.srt import SrtBackend


def ephemeral_policy(pol: P.Policy, net: Optional[str] = None) -> P.Policy:
    """Copy of ``pol`` with temporary overlays and an optional net override."""
    def conv(r: P.PathRule) -> P.PathRule:
        return dataclasses.replace(r, mode=P.TEMPORARY_MODE[r.mode]) if r.mode in P.TEMPORARY_MODE else r

    return dataclasses.replace(
        pol,
        workspace=conv(pol.workspace) if pol.workspace else None,
        rules=tuple(conv(r) for r in pol.rules),
        net=P.NetPolicy(net) if net else pol.net,
    )


def build_argv(template: str, cmd: Sequence[str], *, workspace: Optional[str] = None,
               net: Optional[str] = None, env: Optional[Mapping[str, str]] = None,
               bwrap_bin: str = "bwrap", seccomp: bool = False,
               limits: bool = False) -> list:
    env = dict(os.environ if env is None else env)
    wsrc = None
    if workspace is not None:
        workspace, wsrc = P.parse_workspace_arg(workspace)   # SRC[:DST]
    pol = templates.load(template, workspace=workspace, workspace_source=wsrc,
                         home=env.get("HOME"))
    pol = ephemeral_policy(pol, net)
    # The fd is inheritable, so it survives the os.execvp in run().
    fd = S.setup(pol)[0] if seccomp else None
    argv = BwrapBackend(bwrap_bin).build_command(pol, list(cmd), env=env,
                                                 instance_dirs=LaunchContext(),
                                                 seccomp_fd=fd)
    return L.apply(argv, pol.limits) if limits else argv  # M2.3 resource limits


def run(args) -> int:
    cmd = list(args.cmd or [])
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        print("sb run: no command given (use: sb run -t TEMPLATE -- cmd ...)", file=sys.stderr)
        return 2
    if not args.template:
        print("sb run: -t/--template is required", file=sys.stderr)
        return 2
    try:
        env = dict(os.environ)
        ws, wsrc = P.parse_workspace_arg(args.workspace) if args.workspace else (None, None)
        pol = ephemeral_policy(templates.load(args.template, workspace=ws, workspace_source=wsrc,
                                              home=env.get("HOME")),
                               getattr(args, "net", None))
        name = backends.resolve_name(getattr(args, "backend", None) or pol.backend, pol)
        if getattr(args, "dry_run", False):
            from sb import preview
            return preview.dry_run(pol, name, cmd)
        if name == "srt":
            return _run_child_backend(SrtBackend(), pol, cmd, env)
        if name == "seatbelt":
            return _run_child_backend(SeatbeltBackend(), pol, cmd, env)
        use_pty = ptybridge.have_tty()  # M1.7: own pty + ctty helper
        if use_pty:
            cmd = ptybridge.wrap_command(cmd, env)
        argv = build_argv(args.template, cmd, workspace=args.workspace,
                          net=getattr(args, "net", None), seccomp=True, limits=True)
    except (P.PolicyError, BackendError, L.LimitsError) as e:
        print(f"sb run: {e}", file=sys.stderr)
        return 2
    sys.stdout.flush()
    sys.stderr.flush()
    try:
        with file_inputs(argv) as fds:
            if use_pty:
                if "--seccomp" in argv:
                    fds += (int(argv[argv.index("--seccomp") + 1]),)
                return ptybridge.run_bridged(argv, pass_fds=fds)
            for fd in fds:
                os.set_inheritable(fd, True)
            os.execvp(argv[0], argv)
    except BackendError as e:
        print(f"sb run: {e}", file=sys.stderr)
        return 2
    except OSError as e:
        print(f"sb run: cannot exec {argv[0]}: {e}", file=sys.stderr)
        return 127


def _run_child_backend(be, pol: P.Policy, cmd: Sequence[str], env: Mapping[str, str]) -> int:
    """srt's settings file / seatbelt's profile + temp dir must be removed
    afterwards, so no execvp here (exit code: 128+N on a signal)."""
    try:
        argv = be.build_command(pol, list(cmd), env=env, instance_dirs=LaunchContext())
        sys.stdout.flush()
        sys.stderr.flush()
        try:
            return backends.run_child(argv)
        except OSError as e:
            print(f"sb run: cannot exec {argv[0]}: {e}", file=sys.stderr)
            return 127
    finally:
        be.cleanup()
