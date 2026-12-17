"""Preview what a policy compiles to (M6.4): ``sb policy --show`` / ``sb run --dry-run``.

Side-effect free: nothing is executed, no upper/work dirs are created, no fds are
opened, and srt's temp settings file / seatbelt's temp profile are read back and removed (M7.4: the seatbelt
profile is built in memory and never written; the notes say where a real run would save it). Values of host
environment variables are never printed (only names); fixed values from
``policy.env.set`` / the launch context are shown.
"""
from __future__ import annotations

import dataclasses
import json
import os
import shlex
import sys
from typing import Mapping, Optional, Sequence

from sb import policy as P
from sb.backends.base import BackendError, LaunchContext, rule_id

HOST_NOTE = ("generated for THIS host: @PATH, symlinks, glob expansion and which paths "
             "exist all depend on it")
HIDDEN = "<value from host, hidden>"

# bwrap flags and the number of arguments they take
_ARITY = {"--ro-bind": 2, "--bind": 2, "--dev-bind": 2, "--ro-bind-try": 2, "--bind-try": 2,
          "--symlink": 2, "--setenv": 2, "--file": 2, "--bind-data": 2, "--chmod": 2, "--overlay": 3,
          "--tmpfs": 1, "--dir": 1, "--proc": 1, "--dev": 1, "--chdir": 1, "--seccomp": 1,
          "--tmp-overlay": 1, "--ro-overlay": 1, "--overlay-src": 1, "--perms": 1,
          "--size": 1, "--remount-ro": 1, "--unsetenv": 1, "--uid": 1, "--gid": 1,
          "--hostname": 1}


@dataclasses.dataclass
class Preview:
    text: str
    notes: list


def _q(s) -> str:
    return shlex.quote(str(s))


def render_bwrap(argv: Sequence[str], fixed: Optional[Mapping[str, str]] = None) -> str:
    """Copy-pasteable multi-line command. ``--setenv`` values are hidden unless the
    name is in ``fixed`` (non-secret values from ``policy.env.set``)."""
    fixed = fixed or {}
    argv = list(argv)
    lines = [_q(argv[0])]
    i = 1
    while i < len(argv):
        a = argv[i]
        if a == "--":
            lines.append("-- " + " ".join(_q(x) for x in argv[i + 1:]))
            break
        n = _ARITY.get(a)
        if n is None:   # unknown flag: take following non-flag args
            j = i + 1
            while j < len(argv) and not argv[j].startswith("--"):
                j += 1
            n = j - i - 1
        args = argv[i + 1:i + 1 + n]
        if a == "--setenv" and len(args) == 2:
            name = args[0]
            val = _q(fixed[name]) if name in fixed else f"'{HIDDEN}'"
            lines.append(f"--setenv {_q(name)} {val}")
        else:
            lines.append(" ".join([a] + [_q(x) for x in args]))
        i += 1 + n
    return " \\\n  ".join(lines)


def render_srt(settings_json: str, argv: Sequence[str],
               fixed: Optional[Mapping[str, str]] = None) -> str:
    """The srt settings JSON (pretty) plus the srt command line."""
    fixed = fixed or {}
    try:
        settings = json.dumps(json.loads(settings_json), indent=2, sort_keys=True)
    except ValueError:
        settings = settings_json.rstrip()
    toks = list(argv)
    shown = [_q(toks[0])]
    k = 1
    while k < len(toks):
        a = toks[k]
        if a == "--settings" and k + 1 < len(toks):
            shown.append("--settings <settings.json>")
            k += 2
        elif a == "env" and toks[k + 1:k + 2] == ["-i"]:
            shown.append("env -i")
            k += 2
            while k < len(toks) and "=" in toks[k] and toks[k].partition("=")[0].isidentifier():
                name, _, val = toks[k].partition("=")
                shown.append(_q(f"{name}={val}") if name in fixed else _q(f"{name}={HIDDEN}"))
                k += 1
        else:
            shown.append(_q(a) if a != "--" else a)
            k += 1
    return f"# settings.json\n{settings}\n\n# command\n" + " \\\n  ".join(shown)


def render_seatbelt(profile: str, argv: Sequence[str],
                    fixed: Optional[Mapping[str, str]] = None) -> str:
    """The SBPL profile plus the sandbox-exec command line (env values hidden
    unless fixed; TMPDIR is shown, it is sb's own private dir)."""
    fixed = fixed or {}
    toks = list(argv)
    shown = []
    k = 0
    while k < len(toks):
        a = toks[k]
        if a == "-f" and k + 1 < len(toks) and toks[k - 1:k] and toks[k - 1].endswith("sandbox-exec"):
            shown.append("-f <profile.sb>")
            k += 2
        elif a == "env" and toks[k + 1:k + 2] == ["-i"]:
            shown.append("env -i")
            k += 2
            while k < len(toks) and "=" in toks[k] and toks[k].partition("=")[0].isidentifier():
                name, _, val = toks[k].partition("=")
                keep = name in fixed or name == "TMPDIR"
                shown.append(_q(f"{name}={val}") if keep else _q(f"{name}={HIDDEN}"))
                k += 1
        else:
            shown.append(_q(a))
            k += 1
    return f"; profile.sb\n{profile.rstrip()}\n\n# command\n" + " \\\n  ".join(shown)


def _fixed_env(policy: P.Policy, ctx: Optional[LaunchContext]) -> dict:
    out = dict(ctx.env) if ctx else {}
    out.update(policy.env.set)
    return out


def placeholder_ctx(policy: P.Policy, root: str = "<instance>") -> LaunchContext:
    """LaunchContext with placeholder upper/work paths (nothing is created)."""
    ov = {}
    for r in P.effective_rules(policy):
        if r.mode in P.TEMPORARY_MODE:
            rid = rule_id(r.path)
            ov[rid] = (f"{root}/upper/{rid}", f"{root}/work/{rid}")
    return LaunchContext(overlays=ov,
                         scratch_home=f"{root}/home" if policy.root == "allowlist" else None)


def instance_ctx(inst) -> LaunchContext:
    """Like launch.prepare's context, but computed from paths only (no mkdir)."""
    pol = inst.policy()
    ov = {}
    for r in P.effective_rules(pol):
        if r.mode in P.TEMPORARY_MODE:
            ov[rule_id(r.path)] = (str(inst.upper_dir(r.path)), str(inst.work_dir(r.path)))
    ctx = LaunchContext(overlays=ov,
                        scratch_home=str(inst.home_dir) if pol.root == "allowlist" else None)
    if inst.state().get("git_repo"):
        from sb import gitpin
        ctx.env.update(gitpin.sandbox_git_env())
    return ctx


def preview_policy(policy: P.Policy, backend, *, ctx: Optional[LaunchContext] = None,
                   cmd: Optional[Sequence[str]] = None, include_runtime_layers: bool = False,
                   env: Optional[Mapping[str, str]] = None) -> Preview:
    """Build the real backend command for ``policy`` and render it.

    ``backend`` is "bwrap"/"srt"/"seatbelt" or a backend object. Raises BackendError when the
    backend cannot honor the policy."""
    from sb import backends, limits as L, seccomp as S
    from sb.backends.bwrap import BwrapBackend
    from sb.backends.seatbelt import SeatbeltBackend
    from sb.backends.srt import SrtBackend
    if isinstance(backend, str):
        backend = {"srt": SrtBackend, "seatbelt": lambda: SeatbeltBackend(create_tmp=False, persist=False)
                   }.get(backend, BwrapBackend)()
    env = dict(os.environ if env is None else env)
    ctx = dataclasses.replace(ctx or placeholder_ctx(policy), preview=True)
    cmd = list(cmd or ["bash"])
    notes = [HOST_NOTE]
    fixed = _fixed_env(policy, ctx)
    if isinstance(backend, SeatbeltBackend):
        backend.persist = False   # previews never write the profile (M7.4)
        try:
            # seatbelt cannot bind a scratch $HOME: drop the placeholder one
            # (and the overlay upper dirs: seatbelt has no overlays).
            argv = backend.build_command(
                policy, cmd, env=env, instance_dirs=LaunchContext(env=dict(ctx.env)))
            profile = backend.last_profile_text   # built in memory: previews write nothing
            saved_as = backend.last_profile_path
        finally:
            backend.cleanup()
        notes.append(f"seatbelt: a real run saves this profile to {saved_as} "
                     "(plus latest.sb; nothing was written by this preview)")
        notes.append("seatbelt: no seccomp filter, no sb limits wrapper; pty helper not applied; "
                     "TMPDIR is a private per-run dir (placeholder shown)")
        return Preview(render_seatbelt(profile, argv, fixed), notes)
    if isinstance(backend, SrtBackend):
        try:
            argv = backend.build_command(policy, cmd, env=env, instance_dirs=ctx)
            path = backend.last_settings_path
            with open(path) as f:
                settings = f.read()
        finally:
            backend.cleanup()
        text = render_srt(settings, argv, fixed)
        notes.append("srt: no seccomp filter, no sb limits wrapper; pty helper not applied")
        return Preview(text, notes)
    fd = 3 if include_runtime_layers and S.enabled() else None   # placeholder, nothing opened
    argv = backend.build_command(policy, cmd, env=env, instance_dirs=ctx, seccomp_fd=fd)
    if include_runtime_layers:
        argv, lnotes = L.wrap(argv, policy.limits)
        notes += lnotes
        notes.append("also applied at run time when stdin/stdout are a TTY: python3 pty "
                     "helper wraps the command (not shown)")
        if fd is None:
            notes.append("seccomp filter is disabled/unsupported on this host")
        else:
            notes.append("--seccomp 3 is a placeholder; the real run passes a filter fd")
    else:
        notes.append("run-time layers omitted: seccomp filter fd, limits wrapper "
                     "(systemd-run/timeout), pty helper (use --show-runtime)")
    return Preview(render_bwrap(argv, fixed), notes)


def _emit(pv: Preview) -> None:
    print(pv.text)
    for n in pv.notes:
        print(f"# note: {n}", file=sys.stderr)


def _fail(e: Exception, policy: Optional[P.Policy], name: str, prog: str) -> int:
    print(f"sb {prog}: {e}", file=sys.stderr)
    if policy is not None:
        from sb.explain import check_backend
        try:
            for i in check_backend(policy, name):
                if i.severity == "error" and i.message not in str(e):
                    print(f"  - {i.message}", file=sys.stderr)
        except Exception:
            pass
    return 2


def show(args) -> int:
    """``sb policy (NAME | -t TEMPLATE) --show {bwrap,srt,seatbelt} [--show-runtime]``."""
    from sb import instance, templates
    try:
        if args.name:
            inst = instance.load(args.name)
            pol = inst.policy()
            ctx = instance_ctx(inst)
        else:
            ws, wsrc = (P.parse_workspace_arg(args.workspace) if args.workspace
                        else (None, None))
            pol = templates.load(args.template, workspace=ws, workspace_source=wsrc,
                                 home=os.environ.get("HOME"))
            ctx = None
    except (instance.InstanceError, P.PolicyError) as e:
        print(f"sb policy: {e}", file=sys.stderr)
        return 2
    try:
        _emit(preview_policy(pol, args.show, ctx=ctx,
                             include_runtime_layers=bool(args.show_runtime)))
    except BackendError as e:
        return _fail(e, pol, args.show, "policy")
    return 0


def dry_run(pol: P.Policy, backend_name: str, cmd: Sequence[str]) -> int:
    """``sb run --dry-run``: ``pol`` is already the ephemeral (tmp-overlay) policy."""
    try:
        _emit(preview_policy(pol, backend_name, cmd=cmd, include_runtime_layers=True))
    except BackendError as e:
        return _fail(e, pol, backend_name, "run")
    return 0
