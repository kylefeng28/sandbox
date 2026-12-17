"""Resource limits (M2.3): parsing, argv wrapping (injected probes), integration."""
import os
import shutil
import subprocess
import sys
import time
import unittest

from sb import limits as L
from sb.policy import Limits


class Parse(unittest.TestCase):
    def test_size(self):
        self.assertEqual(L.parse_size("1024"), 1024)
        self.assertEqual(L.parse_size("100k"), 100 * 1024)
        self.assertEqual(L.parse_size("512M"), 512 * 1024 ** 2)
        self.assertEqual(L.parse_size("4G"), 4 * 1024 ** 3)
        self.assertEqual(L.parse_size("4GiB"), 4 * 1024 ** 3)
        self.assertEqual(L.parse_size("1.5g"), int(1.5 * 1024 ** 3))
        self.assertEqual(L.parse_size(7), 7)

    def test_size_bad(self):
        for s in ("", "abc", "-1G", "4X"):
            with self.assertRaises(L.LimitsError):
                L.parse_size(s)

    def test_duration(self):
        self.assertEqual(L.parse_duration("30s"), 30)
        self.assertEqual(L.parse_duration("10m"), 600)
        self.assertEqual(L.parse_duration("2h"), 7200)
        self.assertEqual(L.parse_duration("1d"), 86400)
        self.assertEqual(L.parse_duration("45"), 45)

    def test_duration_bad(self):
        for s in ("", "soon", "0s", "-5m", "10x"):
            with self.assertRaises(L.LimitsError):
                L.parse_duration(s)


def W(limits, *, systemd=True, have=("timeout", "prlimit", "systemd-run"), tty=False):
    return L.wrap(["bwrap", "--x", "cmd"], limits, systemd_probe=lambda: systemd,
                  have=lambda n: n in have, tty=tty, uid_tasks=lambda: 1000)


class Wrap(unittest.TestCase):
    def test_no_limits_identity(self):
        self.assertEqual(W(Limits()), (["bwrap", "--x", "cmd"], []))
        self.assertEqual(L.wrap(["a"], None), (["a"], []))

    def test_systemd(self):
        argv, notes = W(Limits(memory="4G", tasks=100, timeout="10m"))
        self.assertEqual(argv[:4], ["systemd-run", "--user", "--scope", "--quiet"])
        self.assertIn(f"MemoryMax={4 * 1024 ** 3}", argv)
        self.assertIn("TasksMax=100", argv)
        i = argv.index("timeout")
        self.assertEqual(argv[i:i + 4], ["timeout", "-k", "5", "600"])
        self.assertEqual(argv[-3:], ["bwrap", "--x", "cmd"])
        self.assertEqual(notes, [])

    def test_timeout_only_and_tty(self):
        argv, notes = W(Limits(timeout="30s"))
        self.assertEqual(argv, ["timeout", "-k", "5", "30", "bwrap", "--x", "cmd"])
        argv, _ = W(Limits(timeout="30s"), tty=True)
        self.assertEqual(argv[:2], ["timeout", "--foreground"])

    def test_prlimit_fallback_warns(self):
        argv, notes = W(Limits(memory="1G", tasks=50), systemd=False)
        self.assertEqual(argv[0], "prlimit")
        self.assertIn(f"--as={1024 ** 3}", argv)
        self.assertIn("--nproc=1050", argv)  # 50 + 1000 already running as this uid
        self.assertEqual(len(notes), 1)
        self.assertIn("weak", notes[0])

    def test_nothing_available(self):
        argv, notes = W(Limits(memory="1G", timeout="5s"), systemd=False, have=())
        self.assertEqual(argv, ["bwrap", "--x", "cmd"])
        self.assertEqual(len(notes), 2)
        self.assertTrue(all("NOT applied" in n or "not applied" in n for n in notes))

    def test_bad_value_raises(self):
        with self.assertRaises(L.LimitsError):
            W(Limits(memory="lots"))
        with self.assertRaises(L.LimitsError):
            W(Limits(timeout="never"))


def _bwrap_ok() -> bool:
    b = shutil.which("bwrap")
    if not b:
        return False
    try:
        return subprocess.run([b, "--ro-bind", "/", "/", "true"],
                              capture_output=True, timeout=15).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


BW = ["bwrap", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc",
      "--unshare-pid", "--die-with-parent"]


@unittest.skipUnless(_bwrap_ok(), "bwrap unavailable")
class Integration(unittest.TestCase):
    def test_timeout_kills_sleep(self):
        argv = L.apply(BW + ["sleep", "30"], Limits(timeout="1s"))
        t = time.time()
        r = subprocess.run(argv, stdin=subprocess.DEVNULL, timeout=20)
        self.assertLess(time.time() - t, 15)
        self.assertEqual(r.returncode, 124)

    def test_fds_survive_wrapping(self):
        r_, w_ = os.pipe()
        os.write(w_, b"x")
        os.close(w_)
        os.set_inheritable(r_, True)
        argv = L.apply(BW + ["sh", "-c", f"cat <&{r_}"], Limits(timeout="20s"))
        r = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True,
                           pass_fds=(r_,), timeout=20)
        os.close(r_)
        self.assertEqual(r.stdout, b"x")

    def test_memory_limit_kills(self):
        if not (L.systemd_user_works() or shutil.which("prlimit")):
            self.skipTest("no memory limiter available")
        code = "b = bytearray(500*1024*1024); b[::4096] = b'x' * len(b[::4096]); print('ALLOC_OK')"
        argv = L.apply(BW + [sys.executable, "-c", code], Limits(memory="100M"))
        r = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn(b"ALLOC_OK", r.stdout)

    def test_memory_limit_allows_small(self):
        if not (L.systemd_user_works() or shutil.which("prlimit")):
            self.skipTest("no memory limiter available")
        argv = L.apply(BW + ["true"], Limits(memory="2G"))
        r = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)


if __name__ == "__main__":
    unittest.main()
