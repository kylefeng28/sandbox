"""Native bubblewrap backend: Policy IR -> ``bwrap`` argv (DESIGN §2, §3, §5).

Mount order: base mounts (root style, /dev, /proc, /tmp, $HOME), then the
path rules sorted shallow -> deep so deeper rules shadow shallower ones.
Needs bwrap >= 0.11 for overlay modes.
"""
from __future__ import annotations

import os
from typing import Mapping, Optional, Sequence

from sb import resolve
from sb.backends.base import Backend, BackendError, LaunchContext, rule_id
from sb.policy import Policy, effective_rules

# System dirs of the allowlist root. Symlinks on the host are recreated as
# symlinks, real dirs are ro-bound.
_SYS_DIRS = ("/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32")
# /etc subset (ro-bind-try: absent on this host is fine).
_ETC = ("ld.so.cache", "ld.so.conf", "ld.so.conf.d", "ssl", "ca-certificates",
        "pki", "passwd", "group", "nsswitch.conf", "localtime", "alternatives",
        "hosts", "os-release", "terminfo")
_NET_ETC = ("resolv.conf",)
_DEFAULT_PATH = "/usr/local/bin:/usr/bin:/bin"
_GLOB = set("*?[")


def _depth(p: str) -> int:
    return len([c for c in p.split("/") if c])


def _covers(anc: str, p: str) -> bool:
    return anc == "/" or p == anc or p.startswith(anc.rstrip("/") + "/")


class BwrapBackend(Backend):
    name = "bwrap"

    def __init__(self, bwrap_bin: str = "bwrap"):
        self.bwrap_bin = bwrap_bin

    # ------------------------------------------------------------------
    def build_command(self, policy: Policy, cmd: Sequence[str], *,
                      env: Mapping[str, str],
                      instance_dirs: Optional[LaunchContext] = None,
                      seccomp_fd: Optional[int] = None) -> list:
        ctx = instance_dirs or LaunchContext()
        if not cmd:
            raise BackendError("no command given")
        home = env.get("HOME") or os.path.expanduser("~")
        a: list = [self.bwrap_bin]

        # namespaces / process hygiene
        a += ["--unshare-all"]
        if policy.net.mode == "full":
            a += ["--share-net"]
        a += ["--unshare-pid", "--die-with-parent", "--new-session"]

        # emitted[path] = (mode, is_empty_tmpfs); used for redundancy checks
        emitted: dict = {}

        # ---- base mounts
        if policy.root == "allowlist":
            for d in _SYS_DIRS:
                if os.path.islink(d):
                    a += ["--symlink", os.readlink(d), d]
                    emitted[d] = ("ro", False)
                elif os.path.isdir(d):
                    a += ["--ro-bind", d, d]
                    emitted[d] = ("ro", False)
            etc = list(_ETC) + (list(_NET_ETC) if policy.net.mode == "full" else [])
            for n in etc:
                a += ["--ro-bind-try", "/etc/" + n, "/etc/" + n]
        else:
            a += ["--ro-bind", "/", "/"]
            emitted["/"] = ("ro", False)
        a += ["--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp"]
        emitted["/tmp"] = ("rw", True)
        if ctx.scratch_home:
            a += ["--bind", ctx.scratch_home, home]
            emitted[home] = ("rw", True)
        elif policy.root == "allowlist":
            a += ["--tmpfs", home]
            emitted[home] = ("rw", True)

        # ---- gather rules
        items, links, origin = self._collect(policy, env, home)

        # ---- path rules, shallow -> deep (symlinked rules already replaced
        # by their real targets)
        for path, mode in items:
            self._emit_rule(a, path, mode, policy, ctx, emitted,
                            rid_path=origin.get(path, path))

        # ---- recreate symlinked rule paths (after all mounts so nothing
        # shadows them). Skipped when an ancestor mount already shows the
        # host link (permissive / rw parents); needed under empty tmpfs.
        for link, real in links:
            anc, info = self._nearest(emitted, link)
            if anc is not None and info and not info[1]:
                continue
            parent = os.path.dirname(link)
            if parent and parent != "/":
                a += ["--dir", parent]
            a += ["--symlink", real, link]

        # ---- environment
        a += ["--clearenv"]
        out_env: dict = {}
        for k in policy.env.allow:
            if k in env:
                out_env[k] = env[k]
        out_env.setdefault("PATH", env.get("PATH") if "PATH" in policy.env.allow and env.get("PATH")
                           else _DEFAULT_PATH)
        out_env["HOME"] = home
        out_env.update(ctx.env)
        out_env.update(policy.env.set)
        for k in sorted(out_env):
            a += ["--setenv", k, out_env[k]]

        if seccomp_fd is not None:
            a += ["--seccomp", str(int(seccomp_fd))]

        ws = policy.workspace.path if policy.workspace else None
        a += ["--chdir", ws if ws and os.path.isdir(ws) else home]
        a += ["--"] + list(cmd)
        return a

    # ------------------------------------------------------------------
    def _collect(self, policy: Policy, env: Mapping[str, str], home: str) -> list:
        """Concrete ``(path, mode)`` list sorted shallow -> deep."""
        rules = effective_rules(policy)
        concrete: dict = {}   # path -> mode
        globs: list = []
        host_path = env.get("PATH", "")
        rank = {"deny": 4, "overlay": 3, "tmp-overlay": 3, "ro": 2, "rw": 1}

        def put(p, m):
            cur = concrete.get(p)
            if cur is None or rank[m] >= rank[cur]:
                concrete[p] = m

        for r in rules:
            if r.path == "@PATH":
                if r.mode != "ro":
                    raise BackendError(f"@PATH can only be 'ro', not {r.mode!r}")
                for d in resolve.path_entries(host_path):
                    put(d, "ro")
            elif r.path.startswith("@"):
                raise BackendError(f"unexpanded token {r.path!r} in policy")
            elif any(c in r.path for c in _GLOB):
                if r.mode != "deny":
                    raise BackendError(f"glob {r.path!r} is only supported for mode 'deny'")
                globs.append(r.path)
            else:
                put(r.path, r.mode)

        # symlinked executables in PATH dirs need their real targets (ro)
        path_dirs = set(resolve.path_entries(host_path))
        for p, m in list(concrete.items()):
            if m == "ro" and p in path_dirs:
                for real, _ in resolve.resolve_path_dir(p):
                    concrete.setdefault(real, "ro")

        if globs:
            bases = [p for p, m in concrete.items()
                     if m in ("rw", "overlay", "tmp-overlay") and os.path.isdir(p)]
            if policy.workspace and policy.workspace.path not in bases:
                bases.append(policy.workspace.path)
            for g in resolve.expand_globs(globs, bases):
                put(g, "deny")

        # A rule path that is itself a symlink cannot be a mount destination
        # ("Can't mount on symlink destination"). Mount its real target at the
        # real path instead and recreate the link inside the sandbox.
        # realpath handles chains and relative link targets.
        final: dict = {}
        links: list = []
        origin: dict = {}   # real path -> original rule path (overlay ids)

        def put2(p, m):
            cur = final.get(p)
            if cur is None or rank[m] >= rank[cur]:
                final[p] = m

        for p, m in concrete.items():
            if os.path.islink(p):
                real = os.path.realpath(p)
                put2(real, m)
                origin.setdefault(real, p)
                if m != "deny" and real != p and os.path.lexists(real):
                    links.append((p, real))
            else:
                put2(p, m)
        links.sort(key=lambda lr: (_depth(lr[0]), lr[0]))
        return sorted(final.items(), key=lambda kv: (_depth(kv[0]), kv[0])), links, origin

    # ------------------------------------------------------------------
    @staticmethod
    def _nearest(emitted: dict, path: str):
        best = None
        for anc in emitted:
            if _covers(anc, path) and (best is None or _depth(anc) >= _depth(best)):
                best = anc
        return (best, emitted[best]) if best is not None else (None, None)

    def _emit_rule(self, a: list, path: str, mode: str, policy: Policy,
                   ctx: LaunchContext, emitted: dict, rid_path: str = "") -> None:
        if not os.path.lexists(path):
            if mode != "deny" and policy.workspace and path == policy.workspace.path:
                raise BackendError(f"workspace {path} does not exist")
            return  # skip silently; never create mounts for absent paths
        real = os.path.realpath(path)
        anc, info = self._nearest(emitted, path)

        if mode == "deny":
            # nothing to hide if the parent is an empty tmpfs / not mounted
            if anc is None or (info and info[1]):
                return
            for dest in dict.fromkeys((path, real)):
                if os.path.isdir(real):
                    a += ["--tmpfs", dest]
                    emitted[dest] = ("deny", True)
                else:
                    a += ["--ro-bind", "/dev/null", dest]
            return

        if mode == "ro":
            ranc, rinfo = self._nearest(emitted, real)
            if info and info[0] == "ro" and not info[1] and \
                    rinfo and rinfo[0] == "ro" and not rinfo[1]:
                return  # already visible read-only through an ancestor mount
            a += ["--ro-bind", real, path]
            emitted[path] = ("ro", False)
        elif mode == "rw":
            a += ["--bind", real, path]
            emitted[path] = ("rw", False)
        elif mode in ("overlay", "tmp-overlay"):
            if not os.path.isdir(real):
                raise BackendError(f"{mode} needs a directory: {path}")
            a += ["--overlay-src", real]
            if mode == "overlay":
                rid = rule_id(rid_path or path)
                dirs = ctx.overlays.get(rid)
                if not dirs:
                    raise BackendError(
                        f"overlay rule {path} (id {rid!r}) has no upper/work dirs; "
                        "pass LaunchContext.overlays or use tmp-overlay")
                upper, work = dirs
                a += ["--overlay", upper, work, path]
            else:
                a += ["--tmp-overlay", path]
            emitted[path] = (mode, False)
