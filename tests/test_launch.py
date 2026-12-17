"""Integration tests for ``sb launch`` / ``sb exec`` (skipped without bwrap)."""
import json
import os
import shutil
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
name = "ltest"
extends = ["base"]
root = "permissive"

[workspace]
path = "$CWD"
mode = "overlay"

[env]
allow = ["PATH", "HOME", "TERM"]
"""


@unittest.skipUnless(_bwrap_ok(), "bwrap unavailable")
class LaunchIntegration(unittest.TestCase):
    def setUp(self):
        self.base = tempfile.mkdtemp(dir="/var/tmp", prefix="sbtest-")
        self.addCleanup(shutil.rmtree, self.base, True)
        self.home = os.path.join(self.base, "home")
        self.ws = os.path.join(self.home, "proj")
        os.makedirs(self.ws)
        with open(os.path.join(self.ws, "a.txt"), "w") as f:
            f.write("orig\n")
        self.tpl = os.path.join(self.base, "t.toml")
        with open(self.tpl, "w") as f:
            f.write(TEMPLATE)
        self.env = {"HOME": self.home, "PATH": os.environ["PATH"], "TERM": "dumb",
                    "PYTHONPATH": ROOT,
                    "XDG_DATA_HOME": os.path.join(self.base, "data"),
                    "XDG_CONFIG_HOME": os.path.join(self.base, "config")}
        r = self.sb("create", "i1", "-t", self.tpl, "--workspace", self.ws)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.inst = os.path.join(self.env["XDG_DATA_HOME"], "sb", "instances", "i1")

    def sb(self, *args):
        return subprocess.run([sys.executable, "-m", "sb", *args], env=self.env,
                              cwd=self.ws, capture_output=True, text=True, timeout=60)

    def exec(self, *cmd):
        return self.sb("exec", "i1", "--", *cmd)

    def state(self):
        with open(os.path.join(self.inst, "state.json")) as f:
            return json.load(f)

    def test_write_lands_in_upper_lower_untouched(self):
        r = self.exec("sh", "-c", "echo new > b.txt; echo changed > a.txt; cat a.txt")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "changed")
        with open(os.path.join(self.ws, "a.txt")) as f:
            self.assertEqual(f.read(), "orig\n")
        self.assertFalse(os.path.exists(os.path.join(self.ws, "b.txt")))
        uppers = os.listdir(os.path.join(self.inst, "upper"))
        self.assertEqual(len(uppers), 1)
        up = os.path.join(self.inst, "upper", uppers[0])
        self.assertTrue(os.path.isfile(os.path.join(up, "b.txt")))
        with open(os.path.join(up, "a.txt")) as f:
            self.assertEqual(f.read(), "changed\n")

    def test_exit_code_propagates(self):
        self.assertEqual(self.exec("sh", "-c", "exit 7").returncode, 7)

    def test_launch_with_command(self):
        r = self.sb("launch", "i1", "--", "sh", "-c", "echo hi; exit 3")
        self.assertEqual(r.returncode, 3, r.stderr)
        self.assertEqual(r.stdout.strip(), "hi")

    def test_exec_without_command_errors(self):
        self.assertEqual(self.sb("exec", "i1").returncode, 2)

    def test_state_updated(self):
        self.assertIsNone(self.state()["launch_hash"])
        self.assertEqual(self.exec("sh", "-c", "echo x > a.txt").returncode, 0)
        st = self.state()
        self.assertTrue(st["launch_hash"])
        self.assertTrue(st["last_launch"])
        self.assertIn("bubblewrap", st["bwrap_version"].lower())
        snap = st["lower_snapshot"][self.ws]
        self.assertEqual(snap["a.txt"][1], len("orig\n"))
        # not stale right after launching
        self.assertNotIn("yes", self.sb("status", "i1").stdout.split("stale:")[1].split("\n")[0])

    def test_snapshot_not_overwritten(self):
        self.exec("sh", "-c", "echo x > a.txt; echo y > new.txt")
        first = self.state()["lower_snapshot"][self.ws]
        self.assertIsNone(first["new.txt"])
        # lower changes behind our back; recorded entry must stay
        with open(os.path.join(self.ws, "a.txt"), "w") as f:
            f.write("different and longer\n")
        self.exec("true")
        self.assertEqual(self.state()["lower_snapshot"][self.ws]["a.txt"], first["a.txt"])

    def test_persistence_between_execs(self):
        self.assertEqual(self.exec("sh", "-c", "echo one > p.txt").returncode, 0)
        r = self.exec("cat", "p.txt")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "one")

    def test_stale_after_override_change(self):
        self.exec("true")
        self.assertNotIn("yes", self.sb("ps").stdout.splitlines()[1].split()[-1])
        with open(os.path.join(self.inst, "overrides.toml"), "w") as f:
            f.write('[net]\nmode = "full"\n')
        self.assertEqual(self.sb("ps").stdout.splitlines()[1].split()[-1], "yes")
        self.exec("true")
        self.assertEqual(self.sb("ps").stdout.splitlines()[1].split()[-1], "no")


class SnapshotUnit(unittest.TestCase):
    def test_snapshot_lower(self):
        from sb import launch
        with tempfile.TemporaryDirectory(dir="/var/tmp") as d:
            lo, up = os.path.join(d, "lo"), os.path.join(d, "up")
            os.makedirs(os.path.join(lo, "s"))
            os.makedirs(os.path.join(up, "s"))
            with open(os.path.join(lo, "s", "f"), "w") as f:
                f.write("abc")
            for p in ("s/f", "s/g"):
                open(os.path.join(up, p), "w").close()
            snap = launch.snapshot_lower(lo, up)
            self.assertEqual(snap["s/f"][1], 3)
            self.assertIsNone(snap["s/g"])
            merged = launch.merge_snapshot({"s/f": [1, 1]}, snap)
            self.assertEqual(merged["s/f"], [1, 1])


if __name__ == "__main__":
    unittest.main()
