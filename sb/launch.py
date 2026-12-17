"""``sb launch`` / ``sb exec`` on instances (TASKS M1.2).

Flow: load instance -> ``Instance.policy()`` -> create persistent upper/work
dirs for every ``overlay`` rule -> ``BwrapBackend.build_command`` -> run with
``subprocess`` (not ``execvp``: state must be written after the run).

``state.json`` keys written here: ``launch_hash``, ``last_launch``,
``bwrap_version``, ``lower_snapshot``.

Lower-snapshot design (used by M1.4 ``commit`` to detect lower changes)
----------------------------------------------------------------------
``lower_snapshot`` is ``{rule_path: {rel_path: [mtime_ns, size] | None}}``.
For each upper entry (non-directory) the value is the (mtime_ns, size) of its
*lower counterpart* as it was when we first saw that upper entry; ``None``
means the lower had no such file (the entry was added by the sandbox).

It is taken (:func:`snapshot_lower`) both before a run (for entries already
in the upper) and after it (for entries created during the run), and entries
already recorded are **never overwritten**. So the stored value is the lower
state at the time the sandbox first diverged from it, which is the base the
user's changes were made against. At commit time, a lower file whose current
(mtime_ns, size) differs from the recorded one was modified behind the
sandbox's back -> conflict. ``commit``/``reset`` must drop the recorded
entries of what they applied/discarded (``clear_snapshot``).

Caveat: lower files changed *during* a run before the sandbox touched them
are recorded with their post-change stats (same-size-and-mtime edits are not
detectable); acceptable for the conflict heuristic.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from typing import Optional, Sequence

from sb import backends
from sb import instance as I
from sb import policy as P
from sb import limits as L
from sb import ptybridge
from sb import seccomp as S
from sb.backends.base import BackendError, LaunchContext, rule_id
from sb.backends.bwrap import BwrapBackend, file_inputs
from sb.backends.seatbelt import SeatbeltBackend
from sb.backends.srt import SrtBackend


# ------------------------------------------------------------ lower snapshot

def snapshot_lower(lower_dir: str, upper_dir: str) -> dict:
    """``{rel_path: [mtime_ns, size] | None}`` for the lower counterpart of
    every non-directory entry in ``upper_dir`` (``None`` if absent in lower)."""
    out: dict = {}
    upper_dir = str(upper_dir)
    lower_dir = str(lower_dir)
    for dirpath, dirnames, filenames in os.walk(upper_dir):
        rel_dir = os.path.relpath(dirpath, upper_dir)
        rel_dir = "" if rel_dir == "." else rel_dir
        for fn in filenames:
            rel = os.path.join(rel_dir, fn) if rel_dir else fn
            try:
                st = os.lstat(os.path.join(lower_dir, rel))
                out[rel] = [st.st_mtime_ns, st.st_size]
            except OSError:
                out[rel] = None
    return out


def merge_snapshot(old: Optional[dict], new: dict) -> dict:
    """Keep already-recorded entries; add only unseen ones."""
    merged = dict(new)
    merged.update(old or {})
    return merged


def clear_snapshot(inst: I.Instance, rule_path: str, rels=None) -> None:
    """Drop recorded entries for ``rule_path`` (all, or just ``rels``)."""
    st = inst.state()
    snap = st.get("lower_snapshot") or {}
    if rels is None:
        snap.pop(rule_path, None)
    else:
        cur = snap.get(rule_path, {})
        for r in rels:
            cur.pop(r, None)
        snap[rule_path] = cur
    inst.update_state(lower_snapshot=snap)


def _overlay_rules(pol: P.Policy) -> list:
    return [r for r in P.effective_rules(pol) if r.mode in P.TEMPORARY_MODE]


def _update_snapshots(inst: I.Instance, rules) -> None:
    st = inst.state()
    snap = st.get("lower_snapshot") or {}
    for r in rules:
        # lower dir is the HOST source; upper/snapshot keys use the sandbox path
        new = snapshot_lower(os.path.realpath(r.host_path), inst.upper_dir(r.path))
        snap[r.path] = merge_snapshot(snap.get(r.path), new)
    inst.update_state(lower_snapshot=snap)


def bwrap_version(bwrap_bin: str = "bwrap") -> Optional[str]:
    try:
        r = subprocess.run([bwrap_bin, "--version"], capture_output=True,
                           text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    return r.stdout.strip() or None


# ------------------------------------------------------------------- launch

_SRT_CD = 'cd -- "$0" && exec "$@"'


def _set_srt_cwd(argv: list, cmd: Sequence[str], cwd: str) -> None:
    """Make the srt-wrapped command start in ``cwd`` (srt keeps the caller's cwd)."""
    if _SRT_CD in argv:
        argv[argv.index(_SRT_CD) + 1] = cwd
    else:
        at = len(argv) - len(cmd)
        argv[at:at] = ["sh", "-c", _SRT_CD, cwd]


def prepare(inst: I.Instance, cmd: Sequence[str], env=None, bwrap_bin: str = "bwrap",
            seccomp_fd: Optional[int] = None, cwd: Optional[str] = None, backend=None):
    """Create overlay dirs and return ``(argv, policy, overlay_rules)``.

    ``backend`` is a backend instance (default: bwrap). The caller owns it and
    must call ``cleanup()`` when it has one (srt)."""
    env = dict(os.environ if env is None else env)
    pol = inst.policy()
    be = backend or BwrapBackend(bwrap_bin)
    is_bwrap = isinstance(be, BwrapBackend)
    orules = _overlay_rules(pol)
    overlays = {}
    scratch = None
    if is_bwrap:
        for r in orules:
            up, wk = inst.upper_dir(r.path), inst.work_dir(r.path)
            up.mkdir(parents=True, exist_ok=True)
            wk.mkdir(parents=True, exist_ok=True)
            overlays[rule_id(r.path)] = (str(up), str(wk))
        if pol.root == "allowlist":
            inst.home_dir.mkdir(parents=True, exist_ok=True)
            scratch = str(inst.home_dir)
    ctx = LaunchContext(overlays=overlays, scratch_home=scratch)
    if inst.state().get("git_repo"):  # M5.3: no auto-gc through the overlay
        from sb import gitpin
        ctx.env.update(gitpin.sandbox_git_env())
    argv = be.build_command(pol, list(cmd), env=env, instance_dirs=ctx, seccomp_fd=seccomp_fd)
    if cwd:
        if is_bwrap:
            if "--chdir" in argv:
                argv[argv.index("--chdir") + 1] = cwd
        else:
            _set_srt_cwd(argv, cmd, cwd)
    return argv, pol, [r for r in orules if r.mode == "overlay"]


def _wait(proc: subprocess.Popen) -> int:
    while True:
        try:
            return proc.wait()
        except KeyboardInterrupt:
            continue  # the child got SIGINT too (same pgrp); keep waiting


_drift_seen: dict = {}  # instance name -> last warning printed in this process


def _warn_drift(inst: I.Instance) -> None:
    """M5.3: warn on stderr if the real git repo moved; once per distinct text
    per process (so the REPL does not repeat it on every command)."""
    st = inst.state()
    repo = st.get("git_repo")
    if not repo:
        return
    from sb import gitpin
    msg = gitpin.drift(st.get("git_head_ref"), st.get("git_base_commit"), repo)
    if msg and _drift_seen.get(inst.name) != msg:
        _drift_seen[inst.name] = msg
        print(f"sb: warning: {msg}", file=sys.stderr)


def run_instance(name: str, cmd: Sequence[str], env=None, cwd: Optional[str] = None,
                 backend: Optional[str] = None) -> int:
    """Run ``cmd`` in instance ``name``; returns the exit code.

    ``backend`` overrides the policy's ``backend`` field (bwrap|srt|seatbelt|auto)."""
    inst = I.load(name)
    pol0 = inst.policy()
    _warn_drift(inst)
    real = backends.resolve_name(backend or pol0.backend, pol0)
    if real == "srt":
        return _run_instance_child(SrtBackend(), inst, cmd, env, cwd)
    if real == "seatbelt":
        return _run_instance_child(SeatbeltBackend(profile_label=inst.name), inst, cmd, env, cwd)
    sfd, popen_kw = S.setup(pol0)
    use_pty = ptybridge.have_tty()
    if use_pty:  # M1.7: own pty + ctty helper instead of the user's real tty
        cmd = ptybridge.wrap_command(cmd, env)
    try:
        argv, pol, orules = prepare(inst, cmd, env, seccomp_fd=sfd, cwd=cwd)
    except BaseException:
        if sfd is not None:
            os.close(sfd)
        raise
    bin_ = argv[0]
    if shutil.which(bin_) is None:
        raise BackendError(f"{bin_} not found in PATH")
    _update_snapshots(inst, orules)
    inst.update_state(launch_hash=P.policy_hash(pol),
                      last_launch=time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                      bwrap_version=bwrap_version(bin_))
    try:
        argv = L.apply(argv, pol.limits)  # M2.3 resource limits
    except L.LimitsError as e:
        if sfd is not None:
            os.close(sfd)
        raise BackendError(str(e)) from None
    sys.stdout.flush()
    sys.stderr.flush()
    try:
        with file_inputs(argv) as fds:
            if fds:
                popen_kw["pass_fds"] = popen_kw.get("pass_fds", ()) + fds
            if use_pty:
                rc = ptybridge.run_bridged(argv, **popen_kw)
            else:
                proc = subprocess.Popen(argv, **popen_kw)
    except OSError as e:
        raise BackendError(f"cannot run {bin_}: {e}") from None
    finally:
        if sfd is not None:
            os.close(sfd)
    if not use_pty:
        rc = _wait(proc)
    _update_snapshots(inst, orules)
    if rc < 0:
        rc = 128 - rc
    return rc


def _run_instance_child(be, inst: I.Instance, cmd: Sequence[str], env, cwd: Optional[str]) -> int:
    """srt / seatbelt: run as a child so the temp settings/profile can be cleaned up."""
    try:
        argv, pol, _ = prepare(inst, cmd, env, cwd=cwd, backend=be)
        if shutil.which(argv[0]) is None:
            raise BackendError(f"{argv[0]} not found in PATH")
        inst.update_state(launch_hash=P.policy_hash(pol),
                          last_launch=time.strftime("%Y-%m-%dT%H:%M:%S%z"))
        sys.stdout.flush()
        sys.stderr.flush()
        try:
            return backends.run_child(argv)
        except OSError as e:
            raise BackendError(f"cannot run {argv[0]}: {e}") from None
    finally:
        be.cleanup()


def default_shell() -> list:
    sh = os.environ.get("SHELL", "")
    if sh.startswith("/") and os.path.exists(sh):
        return [sh]
    return ["bash"]


def _strip(cmd) -> list:
    cmd = list(cmd or [])
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    return cmd


def _run_cli(verb: str, args, cmd: list) -> int:
    try:
        return run_instance(args.name, cmd, backend=getattr(args, "backend", None))
    except (I.InstanceError, P.PolicyError, BackendError) as e:
        print(f"sb {verb}: {e}", file=sys.stderr)
        return 2


def cmd_launch(args) -> int:
    if args.cmd[:1] == ["--repl"]:  # argparse REMAINDER swallows a trailing flag
        args.repl, args.cmd = True, args.cmd[1:]
    if getattr(args, "repl", False):
        from sb import repl
        return repl.run(args)
    return _run_cli("launch", args, _strip(args.cmd) or default_shell())


def cmd_exec(args) -> int:
    cmd = _strip(args.cmd)
    if not cmd:
        print("sb exec: no command given (use: sb exec NAME -- cmd ...)", file=sys.stderr)
        return 2
    return _run_cli("exec", args, cmd)
