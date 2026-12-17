"""pty bridge for interactive runs (TASKS M1.7). Skipped without bwrap."""
import fcntl
import os
import pty
import re
import select
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import time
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
name = "ptest"
extends = ["base"]
root = "permissive"

[workspace]
path = "$CWD"
mode = "rw"

[env]
allow = ["PATH", "HOME", "TERM"]
"""


@unittest.skipUnless(_bwrap_ok() and shutil.which("python3"), "bwrap/python3 unavailable")
class PtyBridge(unittest.TestCase):
    def setUp(self):
        self.base = tempfile.mkdtemp(dir="/var/tmp", prefix="sbtest-")
        self.addCleanup(shutil.rmtree, self.base, True)
        self.home = os.path.join(self.base, "home")
        self.ws = os.path.join(self.home, "proj")
        os.makedirs(self.ws)
        self.tpl = os.path.join(self.base, "t.toml")
        with open(self.tpl, "w") as f:
            f.write(TEMPLATE)
        self.env = {"HOME": self.home, "PATH": os.environ["PATH"], "TERM": "dumb",
                    "PYTHONPATH": ROOT,
                    "XDG_DATA_HOME": os.path.join(self.base, "data"),
                    "XDG_CONFIG_HOME": os.path.join(self.base, "config")}

    def start(self, cmd, size=(24, 80)):
        """Start ``sb run`` with a real pty as its stdio; return (proc, master)."""
        master, slave = pty.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", size[0], size[1], 0, 0))
        argv = [sys.executable, "-m", "sb", "run", "-t", self.tpl,
                "--workspace", self.ws, "--"] + cmd
        proc = subprocess.Popen(argv, env=self.env, cwd=self.ws,
                                stdin=slave, stdout=slave, stderr=slave)
        os.close(slave)
        self.addCleanup(os.close, master)
        self.addCleanup(lambda: proc.poll() is None and proc.kill())
        return proc, master

    def finish(self, proc, master, timeout=60):
        out = b""
        end = time.time() + timeout
        while time.time() < end:
            r, _, _ = select.select([master], [], [], 0.2)
            if r:
                try:
                    d = os.read(master, 65536)
                except OSError:
                    d = b""
                if not d:
                    break
                out += d
            elif proc.poll() is not None:
                break
        rc = proc.wait(timeout=15)
        return rc, out.decode(errors="replace").replace("\r\n", "\n")

    def test_has_controlling_tty(self):
        proc, m = self.start(["sh", "-c",
                              "tty; test -t 0 && echo ISATTY; "
                              "awk '{print \"TTYNR=\" $7}' /proc/self/stat"])
        rc, out = self.finish(proc, m)
        self.assertEqual(rc, 0, out)
        # `tty` may print a wrong name (e.g. /dev/console): the sandbox's /dev/pts
        # is a different devpts instance than the host slave's. Cosmetic.
        self.assertRegex(out, r"/dev/\S+")
        self.assertIn("ISATTY", out)
        nr = re.search(r"TTYNR=(\d+)", out)
        self.assertTrue(nr and int(nr.group(1)) != 0, out)

    def test_dev_tty_openable_and_own_session(self):
        # /dev/tty only works with a controlling terminal.
        proc, m = self.start(["sh", "-c", "echo hi > /dev/tty && echo OK"])
        rc, out = self.finish(proc, m)
        self.assertEqual(rc, 0, out)
        self.assertIn("OK", out)

    def test_exit_code_propagates(self):
        proc, m = self.start(["sh", "-c", "exit 7"])
        rc, _ = self.finish(proc, m)
        self.assertEqual(rc, 7)

    def test_initial_window_size(self):
        proc, m = self.start(["sh", "-c", "stty size"], size=(31, 97))
        rc, out = self.finish(proc, m)
        self.assertEqual(rc, 0, out)
        self.assertIn("31 97", out)

    def test_sigwinch_propagates(self):
        proc, m = self.start(["sh", "-c", "echo READY; sleep 2; stty size"], size=(24, 80))
        got = b""
        end = time.time() + 30
        while b"READY" not in got and time.time() < end:
            r, _, _ = select.select([m], [], [], 0.2)
            if r:
                got += os.read(m, 4096)
        self.assertIn(b"READY", got)
        # Resize the terminal the bridge's stdio is attached to, then signal it.
        fcntl.ioctl(m, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 120, 0, 0))
        proc.send_signal(signal.SIGWINCH)
        rc, out = self.finish(proc, m)
        self.assertEqual(rc, 0, out)
        self.assertIn("40 120", out)

    def test_input_is_forwarded(self):
        proc, m = self.start(["sh", "-c", "read x; echo got:$x"])
        time.sleep(1.5)
        os.write(m, b"hello\n")
        rc, out = self.finish(proc, m)
        self.assertEqual(rc, 0, out)
        self.assertIn("got:hello", out)

    def test_non_tty_keeps_old_behavior(self):
        argv = [sys.executable, "-m", "sb", "run", "-t", self.tpl, "--workspace", self.ws,
                "--", "sh", "-c", "test -t 0 || echo NOTTY"]
        r = subprocess.run(argv, env=self.env, cwd=self.ws, capture_output=True,
                           text=True, timeout=60, stdin=subprocess.DEVNULL)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("NOTTY", r.stdout)


if __name__ == "__main__":
    unittest.main()
