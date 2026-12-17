"""Tests for the experimental hot-add (see docs/HOTADD.md)."""
import os
import shutil
import subprocess
import tempfile
import time
import unittest

from sb import hotadd


def _bwrap_ok() -> bool:
    b = shutil.which("bwrap")
    if not b:
        return False
    try:
        return subprocess.run([b, "--ro-bind", "/", "/", "true"],
                              capture_output=True, timeout=15).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


class PureHelpers(unittest.TestCase):
    def test_parse_children(self):
        self.assertEqual(hotadd.parse_children("12 34 \n"), [12, 34])
        self.assertEqual(hotadd.parse_children(""), [])
        self.assertEqual(hotadd.parse_children("x 5"), [5])

    def test_syscall_numbers(self):
        if not hotadd.supported_arch():
            self.skipTest("unsupported arch")
        self.assertEqual(hotadd.syscall_numbers()[:2], (428, 429))

    def test_bad_args(self):
        with self.assertRaises(ValueError):
            hotadd.hot_add(1, "/", "/x", "bogus")
        with self.assertRaises(ValueError):
            hotadd.hot_add(1, "/", "rel", "ro")
        with self.assertRaises(hotadd.HotAddError) as cm:
            hotadd.hot_add(1, "/nonexistent-hotadd-path", "/x", "ro")
        self.assertEqual(cm.exception.stage, "precheck")

    def test_find_pid_no_sandbox(self):
        # our own pid is in our own namespaces: not a sandbox
        with self.assertRaises(hotadd.HotAddError):
            hotadd.find_sandbox_pid(os.getpid())


@unittest.skipUnless(_bwrap_ok() and hotadd.supported_arch(), "needs working bwrap")
class Integration(unittest.TestCase):
    """Documented finding: works on Linux 6.12 / bwrap 0.12 / unprivileged
    userns.  If the kernel lacks it the failure must be a clean HotAddError."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(dir="/var/tmp", prefix="sb-hotadd-")
        self.src = os.path.join(self.tmp, "src")
        self.out = os.path.join(self.tmp, "out")
        os.mkdir(self.src)
        os.mkdir(self.out)
        with open(os.path.join(self.src, "f.txt"), "w") as f:
            f.write("hello\n")
        script = ('while [ ! -e /mnt/hot/f.txt ]; do sleep 0.1; done;'
                  ' cat /mnt/hot/f.txt > /out/seen;'
                  ' (echo x > /mnt/hot/w) 2> /out/werr && echo rw > /out/w;'
                  ' sleep 0.3')
        self.proc = subprocess.Popen(
            ["bwrap", "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin",
             "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
             "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/mnt", "--dir", "/mnt/hot",
             "--bind", self.out, "/out", "--unshare-user", "--unshare-pid",
             "--die-with-parent", "sh", "-c", script])
        time.sleep(0.8)

    def tearDown(self):
        self.proc.kill()
        self.proc.wait()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _add(self, mode):
        pid = hotadd.find_sandbox_pid(self.proc.pid)
        try:
            hotadd.hot_add(pid, self.src, "/mnt/hot", mode)
        except hotadd.HotAddError as e:
            self.skipTest(f"hot-add unsupported here: {e}")
        self.proc.wait(timeout=10)

    def test_ro(self):
        self._add("ro")
        with open(os.path.join(self.out, "seen")) as f:
            self.assertEqual(f.read(), "hello\n")
        self.assertFalse(os.path.exists(os.path.join(self.out, "w")))
        self.assertFalse(os.path.exists(os.path.join(self.src, "w")))

    def test_rw(self):
        self._add("rw")
        with open(os.path.join(self.src, "w")) as f:
            self.assertEqual(f.read(), "x\n")

    def test_missing_target_is_enoent(self):
        pid = hotadd.find_sandbox_pid(self.proc.pid)
        with self.assertRaises(hotadd.HotAddError) as cm:
            hotadd.hot_add(pid, self.src, "/mnt/nope", "ro")
        if cm.exception.stage == "move_mount":
            import errno
            self.assertEqual(cm.exception.errno, errno.ENOENT)


if __name__ == "__main__":
    unittest.main()
