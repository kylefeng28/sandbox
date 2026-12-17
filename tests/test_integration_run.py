"""End-to-end tests through the real ``sb run`` entrypoint (skipped without bwrap)."""
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _bwrap_ok() -> bool:
    b = shutil.which("bwrap")
    if not b:
        return False
    try:
        return subprocess.run([b, "--ro-bind", "/", "/", "true"],
                              capture_output=True, timeout=15).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


TEMPLATE = """
name = "itest"
extends = ["base"]
root = "permissive"

[workspace]
path = "$CWD"
mode = "{ws_mode}"

[[path]]
path = "~/.ssh"
mode = "deny"

[env]
allow = ["PATH", "HOME", "TERM"]
"""


@unittest.skipUnless(_bwrap_ok(), "bwrap unavailable")
class RunIntegration(unittest.TestCase):
    def setUp(self):
        # /var/tmp: the sandbox replaces /tmp with a tmpfs.
        self.base = tempfile.mkdtemp(dir="/var/tmp", prefix="sbtest-")
        self.addCleanup(shutil.rmtree, self.base, True)
        self.home = os.path.join(self.base, "home")
        self.ws = os.path.join(self.home, "proj")
        os.makedirs(os.path.join(self.home, ".ssh"))
        os.makedirs(self.ws)
        with open(os.path.join(self.home, ".ssh", "id_rsa"), "w") as f:
            f.write("SECRET")
        self.outside = os.path.join(self.home, "outside.txt")

    def sb(self, cmd, ws_mode="rw", net=None):
        tpl = os.path.join(self.base, "t.toml")
        with open(tpl, "w") as f:
            f.write(TEMPLATE.format(ws_mode=ws_mode))
        env = {"HOME": self.home, "PATH": os.environ["PATH"], "TERM": "dumb",
               "PYTHONPATH": ROOT}
        argv = [sys.executable, "-m", "sb", "run", "-t", tpl, "--workspace", self.ws]
        if net:
            argv += ["--net", net]
        return subprocess.run(argv + ["--"] + cmd, env=env, cwd=self.ws,
                              capture_output=True, text=True, timeout=60)

    def test_exit_code_propagates(self):
        self.assertEqual(self.sb(["sh", "-c", "exit 7"]).returncode, 7)

    def test_workspace_writable_in_rw_mode(self):
        r = self.sb(["sh", "-c", "echo hi > f.txt"])
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(os.path.join(self.ws, "f.txt")) as f:
            self.assertEqual(f.read().strip(), "hi")

    def test_write_outside_workspace_blocked(self):
        r = self.sb(["sh", "-c", f"echo x > {self.outside}"])
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(os.path.exists(self.outside))

    def test_ssh_hidden(self):
        r = self.sb(["sh", "-c", f"cat {self.home}/.ssh/id_rsa"])
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("SECRET", r.stdout)

    def test_net_none_blocks(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        self.addCleanup(srv.close)
        port = srv.getsockname()[1]
        code = ("import socket,sys\n"
                "s=socket.socket()\n"
                "try:\n s.settimeout(3); s.connect(('127.0.0.1',%d)); sys.exit(0)\n"
                "except OSError: sys.exit(3)\n" % port)
        self.assertEqual(self.sb([sys.executable, "-c", code], net="none").returncode, 3)

    def test_tmp_overlay_workspace_discards_writes(self):
        r = self.sb(["sh", "-c", "echo hi > f.txt && cat f.txt"], ws_mode="overlay")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.ws, "f.txt")))


if __name__ == "__main__":
    unittest.main()
