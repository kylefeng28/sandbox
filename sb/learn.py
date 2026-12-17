"""``sb learn``: trace a command with strace inside a permissive sandbox and
propose a minimal template (DESIGN §10).

Pipeline: :func:`parse_trace` (strace text -> :class:`Trace`) ->
:func:`synthesize` (Trace + base rules -> :class:`Proposal`) ->
:func:`render` (Proposal -> template TOML with a commented summary).
Only the last step (:func:`cmd_learn`) touches the host.
"""
from __future__ import annotations

import ipaddress
import os
import posixpath
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from typing import Iterable, Optional

from sb import policy as P
from sb import resolve
from sb import seccomp as S
from sb import templates, tomlw

STRACE_HINT = ("install it, e.g. `apt install strace`, `dnf install strace` "
               "or `pacman -S strace`")

# Provided by the sandbox itself; never worth a rule.
IGNORE_PREFIXES = ("/proc", "/dev", "/sys", "/tmp")
# Never emitted, and never the target of a collapse (they would expose far too much).
BROAD = frozenset({
    "/", "/home", "/usr", "/etc", "/var", "/opt", "/mnt", "/media", "/root", "/lib",
    "/lib64", "/bin", "/sbin", "/run", "/srv", "/tmp", "/Users", "/Library",
    "/usr/local", "/usr/share", "/usr/lib", "/var/lib", "/var/log", "/var/cache",
    "/run/user",
})
MIN_GROUP = 3  # this many siblings collapse into their parent directory


# ------------------------------------------------------------------ parsing
@dataclass(frozen=True)
class Access:
    path: str
    kind: str          # "open" | "stat" | "exec" | "write" | "create" | "sock"
    ok: bool = True
    errno: str = ""    # "" on success


@dataclass
class Trace:
    accesses: list = field(default_factory=list)
    net_remote: set = field(default_factory=set)   # non-loopback "addr" strings
    net_local: set = field(default_factory=set)    # loopback "addr" strings


_ESCAPES = {"n": 10, "t": 9, "r": 13, "a": 7, "b": 8, "f": 12, "v": 11,
            "\\": 92, '"': 34, "'": 39}


def unquote(tok: str) -> Optional[str]:
    """Decode a strace string literal; ``None`` if it is not one or was truncated."""
    tok = tok.strip()
    if len(tok) < 2 or tok[0] != '"' or not tok.endswith('"') or tok.endswith('"...'):
        return None
    s = tok[1:-1]
    out = bytearray()
    i = 0
    while i < len(s):
        c = s[i]
        if c != "\\" or i + 1 >= len(s):
            out += c.encode("utf-8", "surrogateescape")
            i += 1
            continue
        n = s[i + 1]
        if n in _ESCAPES:
            out.append(_ESCAPES[n])
            i += 2
        elif n == "x" and re.match(r"[0-9a-fA-F]{1,2}", s[i + 2:i + 4]):
            h = re.match(r"[0-9a-fA-F]{1,2}", s[i + 2:i + 4]).group(0)
            out.append(int(h, 16))
            i += 2 + len(h)
        elif n in "01234567":
            o = re.match(r"[0-7]{1,3}", s[i + 1:i + 4]).group(0)
            out.append(int(o, 8) & 0xFF)
            i += 1 + len(o)
        else:
            out += n.encode("utf-8", "surrogateescape")
            i += 2
    return out.decode("utf-8", "surrogateescape")


def split_args(s: str) -> list:
    """Split a strace argument list on top-level commas (quotes/brackets aware)."""
    out, cur, depth, i, n = [], [], 0, 0, len(s)
    while i < n:
        c = s[i]
        if c == '"':
            j = i + 1
            while j < n and s[j] != '"':
                j += 2 if s[j] == "\\" else 1
            cur.append(s[i:j + 1])
            i = j + 1
            continue
        if c in "([{<":
            depth += 1
        elif c in ")]}>":
            depth -= 1
        if c == "," and depth <= 0:
            out.append("".join(cur).strip())
            cur = []
        else:
            cur.append(c)
        i += 1
    if cur or out:
        out.append("".join(cur).strip())
    return out


# name -> (path arg indexes, dirfd arg index or None, flags arg index or None, kind)
_SYSCALLS: dict = {}


def _reg(names: str, paths, dirfd, flags, kind):
    for n in names.split():
        _SYSCALLS[n] = (tuple(paths), dirfd, flags, kind)


_reg("open", [0], None, 1, "open")
_reg("openat", [1], 0, 2, "open")
_reg("openat2", [1], 0, 2, "open")
_reg("creat", [0], None, None, "create")
_reg("stat lstat access readlink statfs getxattr lgetxattr listxattr llistxattr "
     "statfs64 stat64 lstat64 chroot", [0], None, None, "stat")
_reg("newfstatat statx faccessat faccessat2 readlinkat fstatat64", [1], 0, None, "stat")
_reg("execve", [0], None, None, "exec")
_reg("execveat", [1], 0, None, "exec")
_reg("chdir", [0], None, None, "chdir")
_reg("mkdir mknod symlink", [0], None, None, "create")        # symlink fixed below
_reg("mkdirat mknodat", [1], 0, None, "create")
_reg("rmdir unlink truncate chmod chown lchown utime utimes setxattr lsetxattr "
     "removexattr lremovexattr truncate64", [0], None, None, "write")
_reg("unlinkat fchmodat fchownat utimensat futimesat fchmodat2", [1], 0, None, "write")
_reg("rename link", [0, 1], None, None, "create")
_reg("renameat renameat2 linkat", [1, 3], 0, None, "create")
_SYSCALLS["symlink"] = ((1,), None, None, "create")
_SYSCALLS["symlinkat"] = ((2,), 1, None, "create")
_SYSCALLS["renameat"] = ((1, 3), 0, None, "create")  # second dirfd ignored (rare)

_FORKS = {"clone", "clone3", "fork", "vfork"}
_WRITE_FLAGS = re.compile(r"\bO_(WRONLY|RDWR|CREAT|TRUNC|APPEND)\b")
_LINE = re.compile(r"^(?:(\d+)\s+)?(.*)$", re.S)
_RESUMED = re.compile(r"^<\.\.\. (\w+) resumed>(.*)$", re.S)
_CALL = re.compile(r"^(\w+)\((.*)\)\s+=\s+(-?\d+|\?|0x[0-9a-fA-F]+)(?:<(.*?)>)?(?=\s|$)(.*)$", re.S)
_ERRNO = re.compile(r"^\s*(E[A-Z0-9]+)\b")
_FDPATH = re.compile(r"^-?\d+<(.*)>$")
_PSEUDO = re.compile(r"^(?:pipe|socket|anon_inode|UNIX|TCP|UDP|TCPv6|UDPv6|NETLINK|"
                     r"UNIXv6|/memfd)\b|^\[|:\[")
_UNSET = object()


def _clean_fdpath(p: Optional[str]) -> Optional[str]:
    if not p:
        return None
    if p.endswith(" (deleted)"):
        p = p[:-len(" (deleted)")]
    if not p.startswith("/") or _PSEUDO.search(p):
        return None
    return p


def _sockaddr(arg: str):
    """-> ("unix", path_or_None) | ("inet", addr) | None"""
    if "AF_UNIX" in arg or "AF_LOCAL" in arg:
        m = re.search(r'sun_path=("(?:[^"\\]|\\.)*")', arg)  # abstract is @"..." -> no match
        return ("unix", unquote(m.group(1)) if m else None)
    m = re.search(r'inet_addr\("([^"]+)"\)', arg) or re.search(r'inet_pton\(AF_INET6, "([^"]+)"', arg)
    if m and ("AF_INET" in arg):
        return ("inet", m.group(1))
    return None


def _is_local(addr: str) -> bool:
    try:
        ip = ipaddress.ip_address(addr.split("%")[0])
    except ValueError:
        return False
    if getattr(ip, "ipv4_mapped", None):
        ip = ip.ipv4_mapped
    return ip.is_loopback


def parse_trace(text: str, initial_cwd: str = "/") -> Trace:
    """Parse ``strace -f -qq -yy`` output (pid-prefixed or not)."""
    tr = Trace()
    cwds: dict = {}
    pending: dict = {}   # (pid, syscall) -> text before "<unfinished ...>"

    def cwd_of(pid):
        return cwds.setdefault(pid, initial_cwd)

    def resolve_path(pid, raw: str, dirfd: Optional[str]) -> Optional[str]:
        if raw.startswith("/"):
            return posixpath.normpath(raw) if raw != "/" else "/"
        base = None
        if dirfd is not None and dirfd.strip() != "AT_FDCWD":
            m = _FDPATH.match(dirfd.strip())
            base = _clean_fdpath(m.group(1)) if m else None
            if base is None:
                return None
        if base is None:
            base = cwd_of(pid)
        return posixpath.normpath(posixpath.join(base, raw)) if raw else None

    for line in text.splitlines():
        line = line.rstrip("\n")
        if not line:
            continue
        m = _LINE.match(line)
        pid, body = m.group(1), m.group(2)
        pid = int(pid) if pid else 0
        if body.startswith(("---", "+++")):
            continue
        r = _RESUMED.match(body)
        if r:
            head = pending.pop((pid, r.group(1)), None)
            if head is None:
                continue
            body = head + r.group(2)
        elif body.endswith("<unfinished ...>"):
            nm = re.match(r"(\w+)\(", body)
            if nm:
                head = body[:-len("<unfinished ...>")].rstrip()
                # glue: args continue directly after the prefix
                pending[(pid, nm.group(1))] = head if not head.endswith(",") else head + " "
            continue
        c = _CALL.match(body)
        if not c:
            continue
        name, argstr, ret, retpath, rest = c.groups()
        em = _ERRNO.match(rest)
        errno = em.group(1) if em else ""
        failed = bool(errno) or ret.startswith("-")
        args = split_args(argstr)

        if name in _FORKS:
            if not failed and ret.isdigit() and int(ret) > 0:
                cwds[int(ret)] = cwd_of(pid)
            continue

        if name in ("connect", "bind") and len(args) >= 2:
            sa = _sockaddr(args[1])
            if sa is None:
                continue
            if sa[0] == "inet":
                (tr.net_local if _is_local(sa[1]) else tr.net_remote).add(sa[1])
            elif sa[1] and name == "connect" and (not failed or errno == "EINPROGRESS"):
                p = resolve_path(pid, sa[1], None)
                if p:
                    tr.accesses.append(Access(p, "sock"))
            continue

        spec = _SYSCALLS.get(name)
        if spec is None:
            continue
        pidx, dfd, fidx, kind = spec
        dirfd = args[dfd] if dfd is not None and dfd < len(args) else None
        flags = ""
        if fidx is not None and fidx < len(args):
            flags = args[fidx] if name != "openat2" else " ".join(args[fidx:])
        if name == "open" or name.startswith("openat"):
            kind = "write" if _WRITE_FLAGS.search(flags) else "open"
            if "O_CREAT" in flags:
                kind = "create"
        if failed and errno == "EEXIST" and kind == "create":
            kind = "stat"
        for i in pidx:
            if i >= len(args):
                continue
            raw = unquote(args[i])
            if raw is None:
                continue
            p = resolve_path(pid, raw, dirfd if i == pidx[0] or name != "linkat" else None)
            if p is None:
                continue
            if kind == "chdir":
                if not failed:
                    cwds[pid] = p
                continue
            tr.accesses.append(Access(p, kind, not failed, errno if failed else ""))
            # the resolved target (symlinks) must also be reachable
            if not failed and retpath and name.startswith("open"):
                rp = _clean_fdpath(retpath)
                if rp and rp != p:
                    tr.accesses.append(Access(rp, kind))
    return tr


# ---------------------------------------------------------------- synthesis
@dataclass
class Proposal:
    ro: list = field(default_factory=list)
    rw: list = field(default_factory=list)
    net: str = "none"
    missing: list = field(default_factory=list)
    denied: list = field(default_factory=list)
    notes: list = field(default_factory=list)
    net_remote: list = field(default_factory=list)
    net_local: list = field(default_factory=list)


def _under(p: str, root: str) -> bool:
    return p == root or p.startswith(root.rstrip("/") + "/")


def _covered(p: str, roots: Iterable[str]) -> bool:
    return any(_under(p, r) for r in roots)


def _ignored(p: str) -> bool:
    return any(_under(p, i) for i in IGNORE_PREFIXES)


def _printable(p: str) -> bool:
    try:
        p.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return not any(ord(c) < 0x20 for c in p)


def collapse(paths: Iterable[str], home: str = "", min_group: int = MIN_GROUP) -> list:
    """Merge groups of >= ``min_group`` siblings into their parent directory.

    Never collapses into :data:`BROAD`, ``home`` itself or another user's home.
    """
    cur = set(paths)

    def forbidden(d: str) -> bool:
        return (d in BROAD or d == home or posixpath.dirname(d) in ("/home", "/Users")
                or d.count("/") < 2)

    changed = True
    while changed:
        changed = False
        groups: dict = {}
        for p in cur:
            groups.setdefault(posixpath.dirname(p), set()).add(p)
        for d, members in sorted(groups.items()):
            if len(members) >= min_group and not forbidden(d):
                cur -= members
                cur.add(d)
                changed = True
        # drop entries nested under another entry
        cur = {p for p in cur if not any(q != p and _under(p, q) for q in cur)}
    return sorted(cur)


def base_covered_paths(home: str, workspace: str, env_path: Optional[str] = None) -> list:
    """Paths the ``base`` template already grants (``@PATH`` expanded)."""
    pol = templates.load("base", home=home, workspace=workspace)
    out = []
    for r in pol.rules:
        if r.mode == "deny":
            continue
        if r.path.startswith("@PATH"):
            out += resolve.path_entries(os.environ.get("PATH", "") if env_path is None else env_path)
        else:
            out.append(r.path)
    return out


def synthesize(trace: Trace, *, workspace: str, home: str, base_paths: Iterable[str],
               min_group: int = MIN_GROUP) -> Proposal:
    prop = Proposal()
    base = list(base_paths)
    workspace = workspace.rstrip("/") or "/"
    prop.net = "full" if trace.net_remote else "none"
    prop.net_remote = sorted(trace.net_remote)
    prop.net_local = sorted(trace.net_local)

    ok = [a for a in trace.accesses if a.ok and _printable(a.path)]
    bad = [a for a in trace.accesses if not a.ok and _printable(a.path)]

    # ---- writes
    skipped_broad: set = set()
    writes: set = set()
    for a in ok:
        if a.kind not in ("write", "create", "sock") or _ignored(a.path) or _under(a.path, workspace):
            continue
        target = a.path
        if a.kind == "create":
            target = posixpath.dirname(a.path) or "/"
            if target in BROAD or target == home or posixpath.dirname(target) in ("/home", "/Users"):
                skipped_broad.add(target)
                target = a.path   # best effort: exact path (may not exist yet)
        if target in BROAD:
            skipped_broad.add(target)
            continue
        writes.add(target)
    rw = collapse(writes, home, min_group)

    # ---- reads
    opened = {a.path for a in ok if a.kind in ("open", "exec", "write", "create", "sock")}
    everything = {a.path for a in ok}
    reads: set = set()
    for a in ok:
        if a.kind not in ("open", "exec", "stat") or _ignored(a.path):
            continue
        p = a.path
        if a.kind == "stat" and p not in opened and any(q != p and _under(q, p) for q in everything):
            continue   # stat of an ancestor on the way to something else
        if _under(p, workspace) or _covered(p, base) or _covered(p, rw):
            continue
        if p in BROAD:
            skipped_broad.add(p)
            continue
        reads.add(p)
    ro = [p for p in collapse(reads, home, min_group) if not _covered(p, rw) and not _covered(p, base)]

    prop.ro, prop.rw = ro, rw
    prop.missing = sorted({a.path for a in bad if a.errno == "ENOENT" and not _ignored(a.path)})
    prop.denied = sorted({a.path for a in bad if a.errno in ("EACCES", "EPERM", "EROFS")
                          and not _ignored(a.path)})
    if skipped_broad:
        prop.notes.append("skipped overly broad paths (grant manually if really needed): "
                          + ", ".join(sorted(skipped_broad)))
    return prop


# ----------------------------------------------------------------- render
def _tilde(p: str, home: str) -> str:
    if home and (p == home or p.startswith(home.rstrip("/") + "/")):
        return "~" + p[len(home.rstrip("/")):]
    return p


def to_template(prop: Proposal, *, home: str, name: str = "learned",
                cmd: Optional[list] = None) -> dict:
    desc = "Generated by `sb learn`" + (f" from: {' '.join(cmd)}" if cmd else "")
    paths = [{"path": _tilde(p, home), "mode": "ro"} for p in prop.ro]
    paths += [{"path": _tilde(p, home), "mode": "rw"} for p in prop.rw]
    return {
        "name": name,
        "description": desc,
        "extends": ["base"],
        "root": "allowlist",
        "workspace": {"path": "$CWD", "mode": "rw"},
        "net": {"mode": prop.net},
        "path": paths,
    }


def render(prop: Proposal, *, home: str, name: str = "learned",
           cmd: Optional[list] = None, max_listed: int = 40) -> str:
    head = ["# Generated by `sb learn`. Review before use: it only reflects what this one run did.",
            f"# net: {prop.net}"
            + (f" (remote peers seen: {', '.join(prop.net_remote[:10])})" if prop.net_remote else
               (" (only loopback traffic seen)" if prop.net_local else " (no network use seen)")),
            "# base rules (system dirs, PATH, workspace) are inherited and not repeated."]
    for n in prop.notes:
        head.append(f"# NOTE: {n}")
    body = tomlw.dumps(to_template(prop, home=home, name=name, cmd=cmd))
    tail = []
    for title, items in (("Lookups that failed with ENOENT (probably optional)", prop.missing),
                         ("Accesses denied (EACCES/EPERM/EROFS)", prop.denied)):
        if not items:
            continue
        tail += ["", f"# {title}:"]
        tail += [f"#   {_tilde(p, home)}" for p in items[:max_listed] if _printable(p)]
        if len(items) > max_listed:
            tail.append(f"#   ... and {len(items) - max_listed} more")
    return "\n".join(head) + "\n\n" + body + ("\n".join(tail) + "\n" if tail else "")


# --------------------------------------------------------------------- run
def cmd_learn(args) -> int:
    from sb.backends.base import BackendError, LaunchContext
    from sb.backends.bwrap import BwrapBackend

    cmd = list(args.cmd or [])
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        print("sb learn: no command given (use: sb learn [-o OUT.toml] -- cmd ...)", file=sys.stderr)
        return 2
    wsarg = getattr(args, "workspace", None)
    if wsarg:
        # learn traces HOST paths into a workspace; a remapped workspace would
        # make the recorded paths meaningless, so refuse it clearly.
        try:
            _s, _d = P.parse_bind(wsarg, allow_relative_src=True)
        except P.PolicyError:
            _d = None
        if _d is not None and os.path.abspath(os.path.expanduser(_s)) != os.path.abspath(os.path.expanduser(_d)):
            print("sb learn: --workspace SRC:DST (bind mount) is not supported; "
                  "learn traces host paths, pass a plain directory", file=sys.stderr)
            return 2
        if _d is not None:
            wsarg = _s
    workspace = os.path.abspath(os.path.expanduser(wsarg or os.getcwd()))
    strace = shutil.which("strace")
    if not strace:
        print(f"sb learn: strace not found; {STRACE_HINT}", file=sys.stderr)
        return 2
    env = dict(os.environ)
    home = env.get("HOME") or os.path.expanduser("~")

    with tempfile.TemporaryDirectory(prefix="sb-learn-") as tmp:
        trace_file = os.path.join(tmp, "trace.txt")
        pol = templates.load({
            "name": "learn-permissive", "extends": ["base"], "root": "permissive",
            "nested": True,
            "workspace": {"path": workspace, "mode": "rw"},
            "net": {"mode": "full"},
            "path": [{"path": tmp, "mode": "rw"}],
        }, workspace=workspace, home=home)
        fd, kw = S.setup(pol, allow_ptrace=True)
        inner = [strace, "-f", "-qq", "-yy", "-s", "1024", "-o", trace_file,
                 "-e", "trace=%file,%network,%process", "--", *cmd]
        try:
            argv = BwrapBackend().build_command(pol, inner, env=env,
                                                instance_dirs=LaunchContext(), seccomp_fd=fd)
        except (P.PolicyError, BackendError) as e:
            print(f"sb learn: {e}", file=sys.stderr)
            return 2
        print(f"sb learn: tracing {' '.join(cmd)} (permissive sandbox, workspace {workspace})",
              file=sys.stderr)
        try:
            rc = subprocess.run(argv, cwd=workspace, env=env, **kw).returncode
        except OSError as e:
            print(f"sb learn: cannot run sandbox: {e}", file=sys.stderr)
            return 127
        finally:
            if fd is not None:
                os.close(fd)
        try:
            with open(trace_file, errors="surrogateescape") as f:
                text = f.read()
        except OSError:
            text = ""
    if not text.strip():
        print("sb learn: empty trace (strace failed? ptrace may be blocked by the host, "
              "see /proc/sys/kernel/yama/ptrace_scope)", file=sys.stderr)
        return 1
    trace = parse_trace(text, workspace)
    prop = synthesize(trace, workspace=workspace, home=home,
                      base_paths=base_covered_paths(home, workspace))
    out = render(prop, home=home, cmd=cmd)
    if rc != 0:
        out = f"# WARNING: traced command exited with status {rc}; the trace may be incomplete.\n" + out
        print(f"sb learn: warning: command exited with status {rc}", file=sys.stderr)
    if getattr(args, "output", None):
        with open(args.output, "w") as f:
            f.write(out)
        print(f"sb learn: wrote {args.output} (try: sb run -t {args.output} -- {' '.join(cmd)})",
              file=sys.stderr)
    else:
        sys.stdout.write(out)
    return 0
