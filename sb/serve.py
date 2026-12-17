"""``sb serve``: a unix-socket exec endpoint for one sandbox instance.

Protocol: newline-delimited JSON. One request line per connection::

    {"cmd": ["ls", "-l"], "cwd": "/optional", "timeout": 30, "stdin": "text"}

One reply line::

    {"exit": 0, "stdout": "...", "stderr": "...", "truncated": false, "timed_out": false}

Every request runs ``python3 -m sb exec NAME -- CMD...`` as a fresh subprocess
(no shell), so policy and dynamic overrides are re-read each time.  Peers with a
different uid are rejected (SO_PEERCRED).
"""
from __future__ import annotations

import json
import os
import signal
import socket
import socketserver
import stat
import struct
import subprocess
import sys
import threading
from pathlib import Path
from typing import Optional

MAX_OUTPUT = 1 << 20          # per stream
MAX_REQUEST = 4 << 20         # request line
DEFAULT_TIMEOUT = 300.0
MAX_TIMEOUT = 3600.0
MAX_WORKERS = 8


class ServeError(RuntimeError):
    pass


# ------------------------------------------------------------------ paths

def default_socket_path(name: str) -> Path:
    from sb import instance
    inst = instance.load(name)            # validates the name
    rt = os.environ.get("XDG_RUNTIME_DIR")
    if rt and os.path.isdir(rt):
        return Path(rt) / "sb" / f"{name}.sock"
    return inst.path / "serve.sock"


def _prepare_dir(d: Path) -> None:
    """Create ``d`` mode 0700; refuse a directory we do not own."""
    if not d.exists():
        d.mkdir(mode=0o700, parents=True)
    st = os.lstat(d)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
        raise ServeError(f"{d} is not a directory owned by you")
    if stat.S_IMODE(st.st_mode) & 0o077:
        os.chmod(d, 0o700)


def _claim_socket(path: Path) -> None:
    """Refuse if a live server owns ``path``; unlink it only if verifiably stale."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if not stat.S_ISSOCK(st.st_mode) or st.st_uid != os.getuid():
        raise ServeError(f"{path} exists and is not a socket of yours; not touching it")
    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    probe.settimeout(2)
    try:
        probe.connect(str(path))
    except (ConnectionRefusedError, FileNotFoundError):
        os.unlink(path)                   # stale: nobody is listening
        return
    except OSError as e:
        raise ServeError(f"cannot verify {path} is stale: {e}") from None
    finally:
        probe.close()
    raise ServeError(f"a server is already listening on {path}")


# ------------------------------------------------------------------ peer check

def peer_allowed(creds: bytes, my_uid: Optional[int] = None) -> bool:
    """``creds`` is the raw SO_PEERCRED value (struct ucred: pid, uid, gid)."""
    if len(creds) < struct.calcsize("3i"):
        return False
    _pid, uid, _gid = struct.unpack("3i", creds[:struct.calcsize("3i")])
    return uid == (os.getuid() if my_uid is None else my_uid)


def _peer_ok(conn: socket.socket) -> bool:
    if not hasattr(socket, "SO_PEERCRED"):
        # macOS: no SO_PEERCRED in Python; rely on the 0700 dir + 0600 socket.
        return True
    creds = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    return peer_allowed(creds)


# ------------------------------------------------------------------ execution

def _reader(stream, cap: int, out: list, flag: list) -> None:
    buf = bytearray()
    while True:
        chunk = stream.read1(65536) if hasattr(stream, "read1") else stream.read(65536)
        if not chunk:
            break
        room = cap - len(buf)
        if room > 0:
            buf += chunk[:room]
        if len(chunk) > room:
            flag[0] = True                # keep draining so the child never blocks
    out.append(bytes(buf))


def _descendants(root: int) -> list:
    """Pids of all descendants of ``root`` (children may sit in other process
    groups/sessions: ``timeout`` and ``bwrap --new-session`` do that)."""
    kids: dict = {}
    try:
        if os.path.isdir("/proc/self"):
            for ent in os.listdir("/proc"):
                if not ent.isdigit():
                    continue
                try:
                    with open(f"/proc/{ent}/stat") as f:
                        data = f.read()
                    ppid = int(data[data.rindex(")") + 2:].split()[1])
                except (OSError, ValueError):
                    continue
                kids.setdefault(ppid, []).append(int(ent))
        else:                              # macOS
            out = subprocess.run(["ps", "-A", "-o", "pid=,ppid="], capture_output=True,
                                 text=True, timeout=5).stdout
            for ln in out.splitlines():
                a = ln.split()
                if len(a) == 2:
                    kids.setdefault(int(a[1]), []).append(int(a[0]))
    except (OSError, ValueError, subprocess.SubprocessError):
        return []
    found, todo = [], [root]
    while todo:
        for c in kids.get(todo.pop(), []):
            found.append(c)
            todo.append(c)
    return found


def _kill_group(p: subprocess.Popen) -> None:
    for pid in _descendants(p.pid):
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
    try:
        os.killpg(p.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        try:
            p.kill()
        except OSError:
            pass


def run_request(name: str, req: dict, *, env: Optional[dict] = None,
                max_output: int = MAX_OUTPUT) -> dict:
    cmd = req.get("cmd")
    if (not isinstance(cmd, list) or not cmd
            or not all(isinstance(a, str) for a in cmd)):
        return _err("cmd must be a non-empty list of strings")
    cwd = req.get("cwd")
    if cwd is not None and (not isinstance(cwd, str) or not os.path.isdir(cwd)):
        return _err("cwd must be an existing directory")
    stdin = req.get("stdin")
    if stdin is not None and not isinstance(stdin, str):
        return _err("stdin must be a string")
    t = req.get("timeout", DEFAULT_TIMEOUT)
    if isinstance(t, bool) or not isinstance(t, (int, float)) or t <= 0:
        return _err("timeout must be a positive number")
    t = min(float(t), MAX_TIMEOUT)

    argv = [sys.executable, "-m", "sb", "exec", name, "--"] + cmd
    try:
        p = subprocess.Popen(argv, cwd=cwd, env=env, shell=False,
                             stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             start_new_session=True)
    except OSError as e:
        return _err(f"cannot start sb exec: {e}")
    outs: list = []
    errs: list = []
    flag = [False]
    ths = [threading.Thread(target=_reader, args=(p.stdout, max_output, outs, flag), daemon=True),
           threading.Thread(target=_reader, args=(p.stderr, max_output, errs, flag), daemon=True)]
    for th in ths:
        th.start()
    if stdin is not None:
        def feed():
            try:
                p.stdin.write(stdin.encode())
                p.stdin.close()
            except OSError:
                pass
        threading.Thread(target=feed, daemon=True).start()
    timed_out = False
    try:
        rc = p.wait(timeout=t)
    except subprocess.TimeoutExpired:
        timed_out = True
        _kill_group(p)
        rc = p.wait()
    else:
        _kill_group(p)                    # reap stragglers holding the pipes open
    for th in ths:
        th.join(5)
    for f in (p.stdout, p.stderr):
        try:
            f.close()
        except OSError:
            pass
    return {"exit": 124 if timed_out else rc,
            "stdout": (outs[0] if outs else b"").decode("utf-8", "replace"),
            "stderr": (errs[0] if errs else b"").decode("utf-8", "replace"),
            "truncated": flag[0], "timed_out": timed_out}


def _err(msg: str) -> dict:
    return {"exit": 125, "stdout": "", "stderr": f"sb serve: {msg}\n",
            "truncated": False, "timed_out": False}


# ------------------------------------------------------------------ server

class _Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True

    def __init__(self, path, handler, name, env, max_output, workers):
        self.sb_name = name
        self.sb_env = env
        self.max_output = max_output
        self._slots = threading.BoundedSemaphore(workers)
        super().__init__(path, handler)

    def process_request(self, request, client_address):
        self._slots.acquire()             # bound concurrency; accept blocks when full
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


class _Handler(socketserver.StreamRequestHandler):
    def handle(self):
        srv = self.server
        if not _peer_ok(self.request):
            self._reply(_err("permission denied (uid mismatch)"))
            return
        line = self.rfile.readline(MAX_REQUEST + 1)
        if not line:
            return
        if len(line) > MAX_REQUEST:
            self._reply(_err("request too large"))
            return
        try:
            req = json.loads(line)
            if not isinstance(req, dict):
                raise ValueError("request must be an object")
        except ValueError as e:
            self._reply(_err(f"bad request: {e}"))
            return
        self._reply(run_request(srv.sb_name, req, env=srv.sb_env, max_output=srv.max_output))

    def _reply(self, obj: dict) -> None:
        try:
            self.wfile.write(json.dumps(obj).encode() + b"\n")
            self.wfile.flush()
        except OSError:
            pass


def make_server(name: str, socket_path: Optional[str] = None, *, env: Optional[dict] = None,
                max_output: int = MAX_OUTPUT, workers: int = MAX_WORKERS):
    """Bind and return a server (not yet serving). Caller must ``cleanup`` it."""
    path = Path(socket_path) if socket_path else default_socket_path(name)
    path = Path(os.path.abspath(path))
    if len(str(path)) > 100:
        raise ServeError(f"socket path too long for AF_UNIX: {path}")
    _prepare_dir(path.parent)
    _claim_socket(path)
    old = os.umask(0o177)                 # socket is created 0600
    try:
        srv = _Server(str(path), _Handler, name, env, max_output, workers)
    finally:
        os.umask(old)
    os.chmod(path, 0o600)
    srv.sb_path = path
    return srv


def cleanup(srv) -> None:
    srv.server_close()
    try:
        st = os.lstat(srv.sb_path)
        if stat.S_ISSOCK(st.st_mode) and st.st_uid == os.getuid():
            os.unlink(srv.sb_path)
    except FileNotFoundError:
        pass


def cmd_serve(args) -> int:
    from sb import instance
    try:
        srv = make_server(args.name, getattr(args, "socket", None))
    except (ServeError, instance.InstanceError, OSError) as e:
        print(f"sb serve: {e}", file=sys.stderr)
        return 1

    def stop(_sig, _frm):
        threading.Thread(target=srv.shutdown, daemon=True).start()
    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    print(f"sb serve: {args.name} listening on {srv.sb_path}", file=sys.stderr)
    try:
        srv.serve_forever(poll_interval=0.2)
    finally:
        cleanup(srv)
    return 0


# ------------------------------------------------------------------ client

def request(socket_path: str, cmd: list, cwd: Optional[str] = None,
            timeout: Optional[float] = None, stdin: Optional[str] = None,
            client_timeout: Optional[float] = None) -> dict:
    """Send one exec request; return the reply dict."""
    req: dict = {"cmd": list(cmd)}
    if cwd is not None:
        req["cwd"] = cwd
    if timeout is not None:
        req["timeout"] = timeout
    if stdin is not None:
        req["stdin"] = stdin
    if client_timeout is None:
        client_timeout = (timeout if timeout is not None else DEFAULT_TIMEOUT) + 30
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(client_timeout)
    try:
        s.connect(str(socket_path))
        s.sendall(json.dumps(req).encode() + b"\n")
        buf = bytearray()
        while not buf.endswith(b"\n"):
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
    finally:
        s.close()
    if not buf:
        raise ServeError("server closed the connection without a reply")
    return json.loads(buf)
