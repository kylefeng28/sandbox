"""Tests for ``sb serve`` (integration skipped without bwrap)."""
import os
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from sb import serve  # noqa: E402


def _bwrap_ok() -> bool:
    b = shutil.which("bwrap")
    if not b:
        return False
    try:
        return subprocess.run([b, "--ro-bind", "/", "/", "true"],
                              capture_output=True, timeout=15).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


class PeerCheck(unittest.TestCase):
    def test_same_uid_allowed(self):
        c = struct.pack("3i", 123, 1000, 1000)
        self.assertTrue(serve.peer_allowed(c, my_uid=1000))

    def test_other_uid_rejected(self):
        c = struct.pack("3i", 123, 0, 0)
        self.assertFalse(serve.peer_allowed(c, my_uid=1000))

    def test_short_creds_rejected(self):
        self.assertFalse(serve.peer_allowed(b"\0\0", my_uid=1000))


class SocketClaim(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(dir="/var/tmp", prefix="sbserve-")
        self.addCleanup(shutil.rmtree, self.d, True)

    def test_stale_socket_removed(self):
        p = os.path.join(self.d, "s.sock")
        s = socket.socket(socket.AF_UNIX)
        s.bind(p)
        s.close()                         # file remains, nobody listening
        serve._claim_socket(serve.Path(p))
        self.assertFalse(os.path.exists(p))

    def test_live_socket_refused(self):
        p = os.path.join(self.d, "s.sock")
        s = socket.socket(socket.AF_UNIX)
        s.bind(p)
        s.listen(1)
        self.addCleanup(s.close)
        with self.assertRaises(serve.ServeError):
            serve._claim_socket(serve.Path(p))
        self.assertTrue(os.path.exists(p))

    def test_regular_file_not_touched(self):
        p = os.path.join(self.d, "f")
        open(p, "w").close()
        with self.assertRaises(serve.ServeError):
            serve._claim_socket(serve.Path(p))
        self.assertTrue(os.path.exists(p))

    def test_bad_request_shapes(self):
        for req in ({}, {"cmd": []}, {"cmd": "ls"}, {"cmd": ["ls"], "timeout": -1},
                    {"cmd": ["ls"], "cwd": "/nonexistent-dir"}):
            self.assertEqual(serve.run_request("x", req)["exit"], 125)


TEMPLATE_NOTE = "uses the built-in untrusted template"


@unittest.skipUnless(_bwrap_ok(), "bwrap unavailable")
class ServeIntegration(unittest.TestCase):
    def setUp(self):
        self.base = tempfile.mkdtemp(dir="/var/tmp", prefix="sbtest-")
        self.addCleanup(shutil.rmtree, self.base, True)
        self.home = os.path.join(self.base, "home")
        self.ws = os.path.join(self.home, "proj")
        os.makedirs(self.ws)
        self.env = {"HOME": self.home, "PATH": os.environ["PATH"], "TERM": "dumb",
                    "PYTHONPATH": ROOT,
                    "XDG_DATA_HOME": os.path.join(self.base, "data"),
                    "XDG_CONFIG_HOME": os.path.join(self.base, "config"),
                    "XDG_RUNTIME_DIR": os.path.join(self.base, "run")}
        os.makedirs(self.env["XDG_RUNTIME_DIR"], mode=0o700)
        r = subprocess.run([sys.executable, "-m", "sb", "create", "i1", "-t", "untrusted",
                            "--workspace", self.ws], env=self.env, cwd=self.ws,
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.sock = os.path.join(self.env["XDG_RUNTIME_DIR"], "sb", "i1.sock")
        old = {k: os.environ.get(k) for k in self.env}
        os.environ.update(self.env)       # default_socket_path reads the environment

        def restore():
            for k, v in old.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
        self.addCleanup(restore)

    def start(self, **kw):
        srv = serve.make_server("i1", env=self.env, **kw)
        th = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05},
                              daemon=True)
        th.start()

        def stop():
            srv.shutdown()
            th.join(5)
            serve.cleanup(srv)
        self.addCleanup(stop)
        return srv

    def test_default_path_and_perms(self):
        srv = self.start()
        self.assertEqual(str(srv.sb_path), self.sock)
        self.assertEqual(stat.S_IMODE(os.stat(self.sock).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.dirname(self.sock)).st_mode), 0o700)

    def test_exec_stdout_and_exit(self):
        self.start()
        r = serve.request(self.sock, ["sh", "-c", "echo hi; echo err >&2; exit 3"], timeout=60)
        self.assertEqual(r["exit"], 3, r)
        self.assertEqual(r["stdout"], "hi\n")
        self.assertIn("err", r["stderr"])
        self.assertFalse(r["truncated"])

    def test_stdin(self):
        self.start()
        r = serve.request(self.sock, ["cat"], stdin="abc", timeout=60)
        self.assertEqual(r["stdout"], "abc", r)

    def test_timeout_kills(self):
        self.start()
        r = serve.request(self.sock, ["sleep", "60"], timeout=3)
        self.assertTrue(r["timed_out"], r)
        self.assertEqual(r["exit"], 124)

    def test_output_truncated(self):
        self.start(max_output=1000)
        r = serve.request(self.sock, ["sh", "-c", "head -c 5000 /dev/zero | tr '\\0' x"],
                          timeout=60)
        self.assertTrue(r["truncated"], r)
        self.assertEqual(len(r["stdout"]), 1000)

    def test_bad_json_line(self):
        self.start()
        s = socket.socket(socket.AF_UNIX)
        s.connect(self.sock)
        s.sendall(b"not json\n")
        data = s.makefile().readline()
        s.close()
        self.assertIn("bad request", data)

    def test_refuses_second_server_and_cleans_up(self):
        srv = self.start()
        with self.assertRaises(serve.ServeError):
            serve.make_server("i1", env=self.env)
        srv.shutdown()
        serve.cleanup(srv)
        self.assertFalse(os.path.exists(self.sock))
        srv2 = serve.make_server("i1", env=self.env)   # stale-free restart works
        serve.cleanup(srv2)

    def test_stale_socket_replaced(self):
        os.makedirs(os.path.dirname(self.sock), mode=0o700)
        s = socket.socket(socket.AF_UNIX)
        s.bind(self.sock)
        s.close()
        self.start()
        r = serve.request(self.sock, ["true"], timeout=60)
        self.assertEqual(r["exit"], 0, r)


if __name__ == "__main__":
    unittest.main()
