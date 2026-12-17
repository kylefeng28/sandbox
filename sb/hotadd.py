"""Experimental: hot-add a bind mount into a *running* bwrap sandbox.

Best effort, NOT wired into the CLI.  See docs/HOTADD.md for findings.

Working recipe (Linux >= 5.2 for the new mount API), found by experiment:

  A. helper A: ``unshare(CLONE_NEWUSER|CLONE_NEWNS)`` (throwaway namespaces
     it fully owns), ``open_tree(host_path, OPEN_TREE_CLONE|AT_RECURSIVE)``,
     optionally ``mount_setattr(RDONLY)``, then pass the detached-mount fd
     over a unix socket (SCM_RIGHTS).
  B. helper B: ``setns`` into the sandbox's *user* ns, then its *mount* ns,
     receive the fd, ``move_mount(fd, "", AT_FDCWD, sandbox_path,
     MOVE_MOUNT_F_EMPTY_PATH)``.

Two obvious simpler variants fail (see docs/HOTADD.md): open_tree from the
plain host process (EPERM) and open_tree after setns into the sandbox
(EINVAL, the source mount belongs to a foreign mount namespace).
"""
from __future__ import annotations

import ctypes
import errno
import os
import pickle
import platform
import select
import socket

__all__ = ["HotAddError", "hot_add", "find_sandbox_pid", "parse_children",
           "syscall_numbers", "supported_arch"]

OPEN_TREE_CLONE = 1
OPEN_TREE_CLOEXEC = os.O_CLOEXEC  # 0o2000000
AT_RECURSIVE = 0x8000
AT_EMPTY_PATH = 0x1000
MOVE_MOUNT_F_EMPTY_PATH = 0x4
MOUNT_ATTR_RDONLY = 0x1
AT_FDCWD = -100
NS_GET_USERNS = 0xb701  # _IO(0xb7, 1)
CLONE_NEWNS = 0x00020000
CLONE_NEWUSER = 0x10000000

# (open_tree, move_mount, mount_setattr)
_SYSCALLS = {
    "x86_64": (428, 429, 442),
    "aarch64": (428, 429, 442),
    "arm64": (428, 429, 442),
}


class HotAddError(RuntimeError):
    """Hot-add failed. ``errno`` / ``stage`` say where and why."""

    def __init__(self, msg: str, stage: str = "", err: int = 0):
        super().__init__(msg)
        self.stage = stage
        self.errno = err


def supported_arch() -> bool:
    return platform.machine() in _SYSCALLS


def syscall_numbers() -> tuple[int, int, int]:
    m = platform.machine()
    if m not in _SYSCALLS:
        raise HotAddError(f"unsupported architecture {m}", "arch")
    return _SYSCALLS[m]


def parse_children(text: str) -> list[int]:
    """Parse the contents of /proc/<pid>/task/<tid>/children."""
    return [int(x) for x in text.split() if x.isdigit()]


def _children(pid: int) -> list[int]:
    out: list[int] = []
    try:
        for tid in os.listdir(f"/proc/{pid}/task"):
            try:
                with open(f"/proc/{pid}/task/{tid}/children") as f:
                    out += parse_children(f.read())
            except OSError:
                pass
    except OSError:
        pass
    return out


def _ns(pid: int) -> tuple[str, str] | None:
    try:
        return (os.readlink(f"/proc/{pid}/ns/mnt"), os.readlink(f"/proc/{pid}/ns/user"))
    except OSError:
        return None


def find_sandbox_pid(bwrap_pid: int) -> int:
    """Return a pid living inside the sandbox's user+mount namespaces.

    bwrap unshares user/mnt itself, then forks the payload (pid 1 of the
    sandbox when --unshare-pid).  Breadth-first walk of descendants; the
    first one in foreign (different from ours) user and mount namespaces wins.
    Raises HotAddError if none is found.
    """
    mine = _ns(os.getpid())
    seen: set[int] = set()
    todo = [bwrap_pid]
    while todo:
        p = todo.pop(0)
        if p in seen:
            continue
        seen.add(p)
        ns = _ns(p)
        if ns is None:
            continue
        # Skip bwrap's own setup process if it has a child (the payload).
        kids = _children(p)
        if mine and ns[0] != mine[0] and ns[1] != mine[1] and (not kids or p != bwrap_pid):
            return p
        todo += kids
    raise HotAddError(f"no sandboxed process found under pid {bwrap_pid}", "find")


def _libc():
    return ctypes.CDLL(None, use_errno=True)


def _sys(libc, num: int, *args) -> int:
    libc.syscall.restype = ctypes.c_long
    r = libc.syscall(ctypes.c_long(num), *args)
    if r < 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e))
    return r


class _Attr(ctypes.Structure):
    _fields_ = [("attr_set", ctypes.c_uint64), ("attr_clr", ctypes.c_uint64),
                ("propagation", ctypes.c_uint64), ("userns_fd", ctypes.c_uint64)]


def _report(wfd: int, res: tuple) -> None:
    try:
        os.write(wfd, pickle.dumps(res))
    finally:
        os._exit(0)


def _helper_source(host_path: str, mode: str, sock: socket.socket, wfd: int) -> None:
    """Helper A: private user+mount ns, open_tree the host dir, pass the fd.

    A plain unprivileged host process can't ``open_tree(OPEN_TREE_CLONE)``
    (EPERM: needs CAP_SYS_ADMIN over its mount ns), and a process that has
    setns'd into the sandbox can't clone host mounts (EINVAL: foreign ns).
    """
    stage = "start"
    try:
        libc = _libc()
        nr_open_tree, _nr_mm, nr_setattr = syscall_numbers()
        uid, gid = os.getuid(), os.getgid()
        stage = "unshare"
        os.unshare(CLONE_NEWUSER | CLONE_NEWNS)
        stage = "idmap"
        with open("/proc/self/setgroups", "w") as f:
            f.write("deny")
        with open("/proc/self/uid_map", "w") as f:
            f.write(f"{uid} {uid} 1")
        with open("/proc/self/gid_map", "w") as f:
            f.write(f"{gid} {gid} 1")
        stage = "open_tree"
        fd = _sys(libc, nr_open_tree, ctypes.c_int(AT_FDCWD),
                  ctypes.c_char_p(os.fsencode(host_path)),
                  ctypes.c_uint(OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC | AT_RECURSIVE))
        if mode == "ro":
            attr = _Attr(MOUNT_ATTR_RDONLY, 0, 0, 0)
            stage = "mount_setattr"
            _sys(libc, nr_setattr, ctypes.c_int(fd), ctypes.c_char_p(b""),
                 ctypes.c_uint(AT_EMPTY_PATH | AT_RECURSIVE), ctypes.byref(attr),
                 ctypes.c_size_t(ctypes.sizeof(attr)))
        stage = "send_fd"
        socket.send_fds(sock, [b"x"], [fd])
        # keep the detached mount alive until B has attached it
        sock.settimeout(10)
        try:
            sock.recv(1)
        except OSError:
            pass
        _report(wfd, ("ok", stage, 0, ""))
    except OSError as e:
        _report(wfd, ("err", stage, e.errno or 0, str(e)))
    except Exception as e:  # noqa: BLE001
        _report(wfd, ("err", stage, 0, repr(e)))


def _helper_dest(pid: int, sandbox_path: str, sock: socket.socket, wfd: int) -> None:
    """Helper B: enter the sandbox's userns then mntns, move_mount the fd."""
    stage = "start"
    try:
        libc = _libc()
        _o, nr_move_mount, _s = syscall_numbers()
        stage = "open_ns"
        ufd = os.open(f"/proc/{pid}/ns/user", os.O_RDONLY | os.O_CLOEXEC)
        mfd = os.open(f"/proc/{pid}/ns/mnt", os.O_RDONLY | os.O_CLOEXEC)
        stage = "recv_fd"
        sock.settimeout(10)
        _msg, fds, _f, _a = socket.recv_fds(sock, 1, 1)
        if not fds:
            raise OSError(errno.EPIPE, "source helper sent no fd")
        # The mount ns may be owned by a *parent* of the userns the payload
        # lives in (bwrap re-unshares a userns to drop caps), so enter the
        # mntns's owning userns, not necessarily the payload's.
        stage = "ns_get_userns"
        import fcntl
        try:
            ufd = fcntl.ioctl(mfd, NS_GET_USERNS, 0)
        except OSError:
            pass  # fall back to the payload's own userns
        stage = "setns_user"
        os.setns(ufd, CLONE_NEWUSER)
        stage = "setns_mnt"
        os.setns(mfd, CLONE_NEWNS)
        stage = "move_mount"
        _sys(libc, nr_move_mount, ctypes.c_int(fds[0]), ctypes.c_char_p(b""),
             ctypes.c_int(AT_FDCWD), ctypes.c_char_p(os.fsencode(sandbox_path)),
             ctypes.c_uint(MOVE_MOUNT_F_EMPTY_PATH))
        try:
            sock.send(b"k")
        except OSError:
            pass
        _report(wfd, ("ok", stage, 0, ""))
    except OSError as e:
        _report(wfd, ("err", stage, e.errno or 0, str(e)))
    except Exception as e:  # noqa: BLE001
        _report(wfd, ("err", stage, 0, repr(e)))


def _spawn(fn, *args, close=()) -> tuple[int, int]:
    r, w = os.pipe()
    child = os.fork()
    if child == 0:
        os.close(r)
        for s in close:  # drop the peer's socket end so EOF is observable
            s.close()
        fn(*args, w)
        os._exit(1)  # unreachable
    os.close(w)
    return child, r


def _collect(child: int, r: int, timeout: float) -> tuple:
    try:
        ready, _, _ = select.select([r], [], [], timeout)
        if not ready:
            return ("err", "timeout", errno.ETIMEDOUT, "helper timed out")
        data = b""
        while True:
            chunk = os.read(r, 65536)
            if not chunk:
                break
            data += chunk
        if not data:
            return ("err", "helper", 0, "helper died without reporting")
        return pickle.loads(data)
    finally:
        os.close(r)
        try:
            os.kill(child, 9)  # only our own helper
        except OSError:
            pass
        try:
            os.waitpid(child, 0)
        except OSError:
            pass


def hot_add(pid: int, host_path: str, sandbox_path: str, mode: str = "ro",
            timeout: float = 10.0) -> None:
    """Bind ``host_path`` onto ``sandbox_path`` inside the sandbox owning ``pid``.

    ``pid`` must be a process inside the sandbox (see :func:`find_sandbox_pid`).
    ``sandbox_path`` must already exist (dir for dir, file for file) inside
    the sandbox.  Raises :class:`HotAddError` on failure.
    """
    if mode not in ("ro", "rw"):
        raise ValueError("mode must be 'ro' or 'rw'")
    if not sandbox_path.startswith("/"):
        raise ValueError("sandbox_path must be absolute")
    host_path = os.path.realpath(host_path)
    if not os.path.exists(host_path):
        raise HotAddError(f"host path does not exist: {host_path}", "precheck", errno.ENOENT)
    sa, sb_ = socket.socketpair()
    ca, ra = _spawn(_helper_source, host_path, mode, sa, close=(sb_,))
    cb, rb = _spawn(_helper_dest, pid, sandbox_path, sb_, close=(sa,))
    sa.close()
    sb_.close()
    res_b = _collect(cb, rb, timeout)
    res_a = _collect(ca, ra, 2.0 if res_b[0] == "ok" else 0.2)
    # report the source-side failure first: it is the root cause when both fail
    for res in (res_a, res_b):
        if res[0] != "ok":
            _, stage, err, msg = res
            raise HotAddError(f"{stage}: {msg}", stage, err)
