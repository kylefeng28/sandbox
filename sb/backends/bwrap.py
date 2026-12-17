"""Native bubblewrap backend: Policy IR -> ``bwrap`` argv (DESIGN §2, §3, §5).

Mount order: base mounts (root style, /dev, /proc, /tmp, $HOME), then the
path rules sorted shallow -> deep so deeper rules shadow shallower ones.
Needs bwrap >= 0.11 for overlay modes.
"""
from __future__ import annotations

from contextlib import ExitStack, contextmanager
import os
import shutil
import stat
import tempfile
from typing import Mapping, Optional, Sequence

from sb import envscrub, resolve
from sb.backends.base import Backend, BackendError, LaunchContext, rule_id
from sb.policy import MODE_RANK, OVERLAY_MODES, Policy, effective_rules, host_path_of, project_host_path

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


class _FileInput(str):
    """A deferred input, distinguishable from arbitrary user command arguments."""


@contextmanager
def file_inputs(argv):
    """Open inputs only at launch, keeping previews and argv building side-effect free."""
    with ExitStack() as stack:
        fds = []
        for i, arg in enumerate(argv):
            if isinstance(arg, _FileInput):
                try:
                    src = stack.enter_context(open(arg, "rb"))
                except OSError as exc:
                    raise BackendError(f"cannot read file overlay {arg}: {exc}") from exc
                fds.append(src.fileno())
                argv[i] = str(src.fileno())
        yield tuple(fds)


def _seed_file(source, root, relative, work):
    """Publish a complete private copy once, even if the guest later deletes it."""
    marker = os.path.join(work, "seeded")
    if os.path.exists(marker):
        return
    # The guest controls scratch-home contents. Never follow its symlinks or
    # truncate an existing inode (which might even be a host hard link).
    flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY
    parts = relative.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise BackendError(f"unsafe overlay destination: {relative}")
    parent = os.open(root, flags)
    try:
        for part in parts[:-1]:
            try:
                os.mkdir(part, 0o700, dir_fd=parent)
            except FileExistsError:
                pass
            child = os.open(part, flags, dir_fd=parent)
            os.close(parent)
            parent = child
        with tempfile.NamedTemporaryFile(dir=work) as tmp, open(source, "rb") as src:
            shutil.copyfileobj(src, tmp)
            tmp.flush()
            os.fchmod(tmp.fileno(), 0o600 | (os.fstat(src.fileno()).st_mode & 0o100))
            try:
                os.link(tmp.name, parts[-1], dst_dir_fd=parent)
            except FileExistsError:
                if not stat.S_ISREG(os.stat(parts[-1], dir_fd=parent,
                                            follow_symlinks=False).st_mode):
                    raise BackendError(f"unsafe existing overlay destination: {relative}")
        with open(marker, "a"):
            pass
    finally:
        os.close(parent)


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
        for path, mode, src in items:
            self._emit_rule(a, path, mode, policy, ctx, emitted,
                            rid_path=origin.get(path, path), src=src, home=home)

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
        out_env: dict = envscrub.build_env(
            env, policy.env.allow, policy.env.allow_secrets)
        out_env.setdefault("PATH", env.get("PATH") if "PATH" in policy.env.allow and env.get("PATH")
                           else _DEFAULT_PATH)
        out_env["HOME"] = home
        out_env.update(ctx.env)
        out_env.update(policy.env.set)
        for k in sorted(out_env):
            a += ["--setenv", k, out_env[k]]

        if seccomp_fd is not None:
            a += ["--seccomp", str(int(seccomp_fd))]

        # chdir uses the SANDBOX path; existence is checked on the host source
        ws = policy.workspace.path if policy.workspace else None
        ws_host = policy.workspace.host_path if policy.workspace else None
        a += ["--chdir", ws if ws and os.path.isdir(ws_host) else home]
        a += ["--"] + list(cmd)
        return a

    # ------------------------------------------------------------------
    def _collect(self, policy: Policy, env: Mapping[str, str], home: str) -> list:
        """Concrete ``(path, mode, src)`` list sorted shallow -> deep.

        ``path`` is the SANDBOX destination; ``src`` the host path backing it
        when that differs (bind remap; for a projected deny, the host path that
        was denied), else ``None``."""
        rules = effective_rules(policy)
        concrete: dict = {}   # path -> (mode, src)
        globs: list = []
        host_path = env.get("PATH", "")

        def put(p, m, s=None):
            cur = concrete.get(p)
            if cur is None or MODE_RANK[m] >= MODE_RANK[cur[0]]:
                concrete[p] = (m, s)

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
            elif r.mode == "deny":
                # a projected deny sits at a sandbox path whose backing host
                # path differs; existence/type are checked on the host path
                hp = host_path_of(policy, r.path)
                put(r.path, "deny", hp[0] if hp and hp[0] != r.path else None)
            else:
                put(r.path, r.mode, r.src if r.remapped else None)

        # symlinked executables in PATH dirs need their real targets (ro)
        path_dirs = set(resolve.path_entries(host_path))
        for p, (m, s) in list(concrete.items()):
            if m == "ro" and s is None and p in path_dirs:
                for real, _ in resolve.resolve_path_dir(p):
                    concrete.setdefault(real, ("ro", None))

        if globs:
            # globs are expanded against HOST directories (the sources) and
            # every match is masked at each sandbox location exposing it
            bases = []
            for p, (m, s) in concrete.items():
                if (m in ("rw", *OVERLAY_MODES) or (m == "ro" and s)) \
                        and m != "deny" and os.path.isdir(s or p) and (s or p) not in bases:
                    bases.append(s or p)
            if policy.workspace and policy.workspace.host_path not in bases:
                bases.append(policy.workspace.host_path)
            for g in resolve.expand_globs(globs, bases):
                put(g, "deny")
                for sp, _m in project_host_path(policy, g):
                    if sp != g:
                        put(sp, "deny", g)

        # A rule path that is itself a symlink cannot be a mount destination
        # ("Can't mount on symlink destination"). Mount its real target at the
        # real path instead and recreate the link inside the sandbox.
        # realpath handles chains and relative link targets.
        final: dict = {}
        links: list = []
        origin: dict = {}   # real path -> original rule path (overlay ids)

        def put2(p, m, s):
            cur = final.get(p)
            if cur is None or MODE_RANK[m] >= MODE_RANK[cur[0]]:
                final[p] = (m, s)

        for p, (m, s) in concrete.items():
            if s is None and os.path.islink(p):
                real = os.path.realpath(p)
                put2(real, m, None)
                origin.setdefault(real, p)
                if m != "deny" and real != p and os.path.lexists(real):
                    links.append((p, real))
            elif s is not None and m != "deny" and os.path.islink(p):
                # remapped mount whose DESTINATION is a host symlink: mount at
                # its real location (the source's own symlink is resolved in
                # _emit_rule)
                real = os.path.realpath(p)
                put2(real, m, s)
                origin.setdefault(real, p)
            else:
                put2(p, m, s)
        links.sort(key=lambda lr: (_depth(lr[0]), lr[0]))
        # Symlinks are recreated after mounts. Apply child masks at the
        # mounted target so they sort after it, even for a deeper target.
        for path, (mode, source) in list(final.items()):
            if mode != "deny":
                continue
            for link, target in reversed(links):
                if path != link and _covers(link, path):
                    del final[path]
                    put2(os.path.join(target, os.path.relpath(path, link)), mode, source)
                    break
        return ([(p, m, s) for p, (m, s) in
                 sorted(final.items(), key=lambda kv: (_depth(kv[0]), kv[0]))], links, origin)

    # ------------------------------------------------------------------
    @staticmethod
    def _nearest(emitted: dict, path: str):
        best = None
        for anc in emitted:
            if _covers(anc, path) and (best is None or _depth(anc) >= _depth(best)):
                best = anc
        return (best, emitted[best]) if best is not None else (None, None)

    def _ensure_dest(self, a: list, path: str, remap_src: str, emitted: dict) -> None:
        """Make the destination of a remapped mount creatable: parent dirs on
        an empty tmpfs / the bwrap root via ``--dir``; under a read-only mount
        nothing can be created, so the destination must already exist."""
        parent = os.path.dirname(path)
        anc, info = self._nearest(emitted, parent if parent else "/")
        if anc is None or (info and info[1]):
            if parent and parent != "/":
                a += ["--dir", parent]
        elif info and info[0] == "ro" and not os.path.lexists(path):
            raise BackendError(
                f"cannot mount {remap_src} at {path}: the destination does not exist and "
                f"{anc} is mounted read-only (pick an existing path, or a destination "
                "under /tmp or $HOME)")

    def _emit_rule(self, a: list, path: str, mode: str, policy: Policy,
                   ctx: LaunchContext, emitted: dict, rid_path: str = "",
                   src: Optional[str] = None, home: str = "") -> None:
        # ``path`` is the sandbox destination; ``host`` the host path backing
        # it (the bind source, or for a projected deny the denied host path).
        host = src or path
        remap = src is not None
        if not os.path.lexists(host):
            if mode != "deny" and policy.workspace and path == policy.workspace.path:
                raise BackendError(f"workspace {host} does not exist")
            return  # skip silently; never create mounts for absent paths
        real = os.path.realpath(host)
        anc, info = self._nearest(emitted, path)

        if mode == "deny":
            # nothing to hide if the parent is an empty tmpfs / not mounted
            if anc is None or (info and info[1]):
                return
            for dest in dict.fromkeys((path,) if remap else (path, real)):
                if os.path.isdir(real):
                    a += ["--tmpfs", dest]
                    emitted[dest] = ("deny", True)
                else:
                    a += ["--ro-bind", "/dev/null", dest]
            return

        if remap:
            self._ensure_dest(a, path, host, emitted)

        if mode == "ro":
            ranc, rinfo = self._nearest(emitted, real)
            if not remap and info and info[0] == "ro" and not info[1] and \
                    rinfo and rinfo[0] == "ro" and not rinfo[1]:
                return  # already visible read-only through an ancestor mount
            a += ["--ro-bind", real, path]
            emitted[path] = ("ro", False)
        elif mode == "rw":
            a += ["--bind", real, path]
            emitted[path] = ("rw", False)
        elif mode in OVERLAY_MODES:
            if mode in ("file-overlay", "tmp-file-overlay"):
                if not os.path.isfile(real):
                    raise BackendError(f"{mode} needs a regular file: {path}")
                parent_mode = "overlay" if mode == "file-overlay" else "tmp-overlay"
                # A matching directory overlay already provides copy-on-write.
                if not remap and info and info[0] == parent_mode and info[2] == anc:
                    return
                try:
                    self._file_overlay(a, path, real, mode, ctx, anc, info, rid_path, home)
                except OSError as exc:
                    raise BackendError(f"cannot overlay {path}: {exc}") from exc
                return
            if not os.path.isdir(real):
                raise BackendError(f"{mode} needs a directory: {path} (use {mode.replace('overlay', 'file-overlay')} for files)")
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
            emitted[path] = (mode, False, real)

    @staticmethod
    def _file_overlay(a, path, real, mode, ctx, anc, info, rid_path, home):
        scratch = ctx.scratch_home and info and info[1] and anc == home
        if mode == "tmp-file-overlay":
            # --file permits atomic replacement on a fresh tmpfs. Else use a
            # private mount so writes never reach a persistent or host parent.
            flag = "--file" if not scratch and (not info or info[1]) else "--bind-data"
            perms = "0700" if os.stat(real).st_mode & 0o100 else "0600"
            a += ["--perms", perms, flag, _FileInput(real), path]
            return

        dirs = ctx.overlays.get(rule_id(rid_path or path))
        if not dirs:
            raise BackendError(f"missing instance storage for file overlay: {path}")
        _, work = dirs
        if scratch:
            if not ctx.preview:
                _seed_file(real, ctx.scratch_home, os.path.relpath(path, anc), work)
        else:
            # No private writable parent. Keep the copy outside directory
            # uppers so directory diff/commit never treats a file as a tree.
            if not ctx.preview:
                _seed_file(real, work, "data", work)
            a += ["--bind", os.path.join(work, "data"), path]
