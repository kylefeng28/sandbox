"""srt backend: Policy IR -> Anthropic sandbox-runtime settings JSON (DESIGN §2).

``srt --settings FILE -- cmd...`` wraps bubblewrap (Linux) / seatbelt (macOS)
with its own filesystem + network proxy policy.  Facts verified against
srt's README / schema (see ``_settings`` for the mapping):

* reads are allowed everywhere by default; ``denyRead`` removes regions and
  ``allowRead`` re-allows paths *inside* a denied region (a deeper ``denyRead``
  still wins over it);
* writes are denied everywhere by default; ``allowWrite`` opens paths and
  ``denyWrite`` always beats ``allowWrite`` (not deepest-wins like sb);
* network is deny-all with an empty ``allowedDomains``; there is **no**
  "allow everything" spelling (``*`` / ``*.com`` are rejected by srt's schema),
  so ``net = "full"`` is refused unless the caller supplies explicit domains
  via ``SrtBackend(net_full_domains=[...])``;
* ``network.deniedDomains`` is a required key (may be empty);
* srt has no environment control (it even injects proxy variables), so the
  command is run as ``env -i K=V... cmd`` inside the sandbox.

Fail closed: anything srt cannot honor raises :class:`BackendError` listing
every offending rule.  Nothing is silently dropped.

Settings-file lifetime: :meth:`SrtBackend.build_command` writes a private
(0600) temp file and returns an argv that references it.  The paths are kept
in ``backend.settings_files`` (and the newest in ``last_settings_path``); the
caller must call :meth:`SrtBackend.cleanup` (or use the backend as a context
manager) once the command has finished.
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
from typing import Mapping, Optional, Sequence

from sb import envscrub, resolve
from sb.backends.base import Backend, BackendError, LaunchContext
from sb.explain import check_backend
from sb.policy import Policy, effective_rules

_GLOB = set("*?[")
_DEFAULT_PATH = "/usr/local/bin:/usr/bin:/bin"


def _is_glob(p: str) -> bool:
    return any(c in p for c in _GLOB)


def _covers(anc: str, p: str) -> bool:
    return anc == "/" or p == anc or p.startswith(anc.rstrip("/") + "/")


def _proper_ancestor(anc: str, p: str) -> bool:
    return anc != p and _covers(anc, p)


def _add(lst: list, v: str) -> None:
    if v not in lst:
        lst.append(v)


class SrtBackend(Backend):
    name = "srt"

    def __init__(self, srt_bin: str = "srt", *, net_full_domains: Optional[Sequence[str]] = None,
                 allow_unenforced_limits: bool = False, warn=None):
        self.srt_bin = srt_bin
        self.net_full_domains = list(net_full_domains) if net_full_domains else None
        self.allow_unenforced_limits = allow_unenforced_limits
        self._warn = warn or (lambda m: print(f"sb: warning: {m}", file=sys.stderr))
        self.settings_files: list = []
        self.last_settings_path: Optional[str] = None

    # ------------------------------------------------------------ lifetime
    def cleanup(self) -> None:
        """Remove every settings file created by :meth:`build_command`."""
        while self.settings_files:
            p = self.settings_files.pop()
            try:
                os.unlink(p)
            except FileNotFoundError:
                pass
        self.last_settings_path = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.cleanup()

    # ------------------------------------------------------------ checks
    def _preflight(self, policy: Policy, ctx: LaunchContext, seccomp_fd) -> None:
        errors: list = []
        for i in check_backend(policy, "srt"):
            if i.code == "net":
                continue  # handled below (an explicit domain list may be supplied)
            if i.code == "rlimits" and self.allow_unenforced_limits:
                self._warn(i.message)
            elif i.severity == "error":
                errors.append(i.message)
            else:
                self._warn(i.message)
        if seccomp_fd is not None:
            errors.append("srt cannot load sb's seccomp filter (seccomp_fd was given)")
        if ctx.scratch_home:
            errors.append("srt cannot bind a scratch $HOME (LaunchContext.scratch_home)")
        if policy.net.mode == "full" and not self.net_full_domains:
            errors.append("srt cannot express unrestricted network (its schema rejects '*'); "
                          "use net = 'none', or construct SrtBackend(net_full_domains=[...])")
        if errors:
            raise BackendError("srt backend cannot honor this policy:\n  - "
                               + "\n  - ".join(errors))

    # ------------------------------------------------------------ mapping
    def _settings(self, policy: Policy, env: Mapping[str, str]) -> dict:
        """Pure IR -> srt settings dict. Raises BackendError for unmappable rules."""
        host_path = env.get("PATH", "")
        remapped = [r for r in ([policy.workspace] if policy.workspace else []) + list(policy.rules)
                    if r.remapped]
        if remapped:   # fail closed: srt allows/denies host paths, it cannot remap
            raise BackendError(
                "srt cannot remap paths (source != sandbox path); use the bwrap backend. "
                "Offending rules: " + ", ".join(f"{r.src} -> {r.path}" for r in remapped))
        concrete: list = []   # (path, mode, is_glob) in effective (shallow->deep) order
        for r in effective_rules(policy):
            if r.path == "@PATH":
                if r.mode != "ro":
                    raise BackendError(f"@PATH can only be 'ro', not {r.mode!r}")
                for d in resolve.path_entries(host_path):
                    concrete.append((d, "ro", False))
            elif r.path.startswith("@"):
                raise BackendError(f"unexpanded token {r.path!r} in policy")
            elif _is_glob(r.path):
                if r.mode != "deny":
                    raise BackendError(f"glob {r.path!r} is only supported for mode 'deny'")
                concrete.append((r.path, "deny", True))
            else:
                concrete.append((r.path, r.mode, False))

        # srt (like bwrap) acts on real paths: also cover the symlink target.
        expanded: list = []
        for p, m, g in concrete:
            expanded.append((p, m, g))
            if not g and os.path.islink(p):
                real = os.path.realpath(p)
                if real != p:
                    expanded.append((real, m, g))

        rw = [p for p, m, g in expanded if m == "rw"]
        deny_read: list = []
        deny_write: list = []
        allow_read: list = []
        allow_write: list = []

        for p, m, g in expanded:
            if m == "deny":
                _add(deny_read, p)
                _add(deny_write, p)
            elif m == "rw":
                _add(allow_write, p)
            elif m == "ro":
                # ro beneath a writable ancestor must stay read-only
                if any(_proper_ancestor(a, p) for a in rw):
                    _add(deny_write, p)

        # allowRead only matters inside a denyRead region (srt reads everything
        # by default); re-allow ro/rw paths nested in one.
        for p, m, g in expanded:
            if m in ("ro", "rw") and any(_proper_ancestor(d, p) for d in deny_read if not _is_glob(d)):
                _add(allow_read, p)

        # srt: denyWrite always beats allowWrite; sb is deepest-wins.
        bad = [p for p in allow_write
               if any(not _is_glob(d) and _proper_ancestor(d, p) for d in deny_write)]
        if bad:
            raise BackendError(
                "srt cannot honor rw rules nested inside a deny/ro-under-rw region "
                "(srt's denyWrite always beats allowWrite): " + ", ".join(bad))

        domains = list(self.net_full_domains or []) if policy.net.mode == "full" else []
        return {
            "network": {"allowedDomains": domains, "deniedDomains": []},
            "filesystem": {"denyRead": deny_read, "allowRead": allow_read,
                           "allowWrite": allow_write, "denyWrite": deny_write},
        }

    def settings_json(self, policy: Policy, env: Mapping[str, str]) -> str:
        """The settings file contents (deterministic, pretty-printed)."""
        return json.dumps(self._settings(policy, env), indent=2, sort_keys=True) + "\n"

    # ------------------------------------------------------------ command
    def build_command(self, policy: Policy, cmd: Sequence[str], *,
                      env: Mapping[str, str],
                      instance_dirs: Optional[LaunchContext] = None,
                      seccomp_fd: Optional[int] = None) -> list:
        ctx = instance_dirs or LaunchContext()
        if not cmd:
            raise BackendError("no command given")
        self._preflight(policy, ctx, seccomp_fd)
        text = self.settings_json(policy, env)   # may raise BackendError

        home = env.get("HOME") or os.path.expanduser("~")
        out_env: dict = envscrub.build_env(env, policy.env.allow, policy.env.allow_secrets)
        out_env.setdefault("PATH", env.get("PATH") if "PATH" in policy.env.allow and env.get("PATH")
                           else _DEFAULT_PATH)
        out_env["HOME"] = home
        out_env.update(ctx.env)
        out_env.update(policy.env.set)

        fd, path = tempfile.mkstemp(prefix="sb-srt-", suffix=".json")
        with os.fdopen(fd, "w") as f:
            f.write(text)
        self.settings_files.append(path)
        self.last_settings_path = path

        ws = policy.workspace.path if policy.workspace else None
        inner: list = ["env", "-i"] + [f"{k}={out_env[k]}" for k in sorted(out_env)]
        if ws and os.path.isdir(ws):
            # srt keeps the caller's cwd; enter the workspace inside the sandbox
            inner += ["sh", "-c", 'cd -- "$0" && exec "$@"', ws]
        inner += list(cmd)
        return [self.srt_bin, "--settings", path, "--"] + inner
