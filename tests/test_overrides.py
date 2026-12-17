import contextlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from sb import cli, instance, overrides


def _bwrap_ok() -> bool:
    b = shutil.which("bwrap")
    if not b:
        return False
    try:
        return subprocess.run([b, "--ro-bind", "/", "/", "true"],
                              capture_output=True, timeout=15).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


class OverridesTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir="/var/tmp")
        self.addCleanup(self.tmp.cleanup)
        t = Path(self.tmp.name)
        self.ws = t / "ws"
        self.ws.mkdir()
        self.saved = {k: os.environ.get(k) for k in ("XDG_DATA_HOME", "XDG_CONFIG_HOME")}
        os.environ["XDG_DATA_HOME"] = str(t / "data")
        os.environ["XDG_CONFIG_HOME"] = str(t / "config")
        self.addCleanup(self._restore)
        self.inst = instance.create("e1", "my-sandbox", str(self.ws))

    def _restore(self):
        for k, v in self.saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def sb(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main(list(argv))
        return rc, out.getvalue(), err.getvalue()

    def test_hash_changes_and_revoke_restores(self):
        h0 = self.inst.policy_hash()
        rc, out, _ = self.sb("allow", "e1", "/var/tmp/xx", "--rw")
        self.assertEqual(rc, 0)
        self.assertIn("policy hash:", out)
        h1 = self.inst.policy_hash()
        self.assertNotEqual(h0, h1)
        # dedupe by path: re-allow with other mode keeps one entry
        self.sb("allow", "e1", "/var/tmp/xx", "--ro")
        self.assertEqual(len(self.inst.overrides()["path"]), 1)
        self.sb("deny", "e1", "/var/tmp/xx")
        self.assertEqual(self.inst.overrides()["path"][0]["mode"], "deny")
        rc, _, _ = self.sb("revoke", "e1", "/var/tmp/xx")
        self.assertEqual(rc, 0)
        self.assertEqual(self.inst.policy_hash(), h0)

    def test_net(self):
        h0 = self.inst.policy_hash()
        self.assertEqual(self.sb("net", "e1", "full")[0], 0)
        self.assertEqual(self.inst.policy().net.mode, "full")
        self.sb("net", "e1", "none")
        self.assertEqual(self.inst.policy().net.mode, "none")
        self.assertEqual(self.inst.policy_hash(), h0)

    def test_stale_after_launch_then_allow(self):
        self.inst.update_state(launch_hash=self.inst.policy_hash())
        self.assertFalse(self.inst.stale)
        rc, out, _ = self.sb("allow", "e1", "/var/tmp/yy")
        self.assertEqual(rc, 0)
        self.assertIn("STALE", out)
        self.assertTrue(self.inst.stale)
        rc, out, _ = self.sb("status", "e1")
        self.assertIn("/var/tmp/yy", out)
        self.assertIn("yes", out)
        self.sb("revoke", "e1", "/var/tmp/yy")
        self.assertFalse(self.inst.stale)

    def test_invalid_input(self):
        h0 = self.inst.policy_hash()
        rc, _, err = self.sb("allow", "e1", "relative/dir")
        self.assertEqual(rc, 2)
        self.assertIn("absolute", err)
        self.assertEqual(self.sb("allow", "nope", "/var/tmp/x")[0], 2)
        with self.assertRaises(instance.InstanceError):
            overrides.set_path(self.inst, "/var/tmp/x", "bogus")
        with self.assertRaises(instance.InstanceError):
            overrides.set_net(self.inst, "some")
        self.assertEqual(self.inst.policy_hash(), h0)
        self.assertEqual(self.inst.overrides(), {})

    def test_tilde_expanded(self):
        self.sb("allow", "e1", "~/somedir", "--ro")
        p = self.inst.overrides()["path"][0]["path"]
        self.assertEqual(p, os.path.expanduser("~/somedir"))

    def test_revoke_missing(self):
        rc, out, _ = self.sb("revoke", "e1", "/var/tmp/none")
        self.assertEqual(rc, 0)
        self.assertIn("no override", out)

    @unittest.skipUnless(_bwrap_ok(), "bwrap unavailable")
    def test_allow_then_exec_reads(self):
        # allowlist root: ungranted paths are invisible, so the read must
        # fail before `sb allow` (my-sandbox has a permissive root)
        instance.create("e2", "untrusted", str(self.ws))
        d = Path(self.tmp.name) / "secretdata"
        d.mkdir()
        (d / "f.txt").write_text("hello-override")
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        r0 = subprocess.run([sys.executable, "-m", "sb", "exec", "e2", "--",
                             "cat", str(d / "f.txt")],
                            cwd=root, capture_output=True, text=True, timeout=60)
        self.assertNotEqual(r0.returncode, 0, "read must fail before `sb allow`")
        self.assertNotIn("hello-override", r0.stdout)
        rc, _, _ = self.sb("allow", "e2", str(d), "--ro")
        self.assertEqual(rc, 0)
        r = subprocess.run([sys.executable, "-m", "sb", "exec", "e2", "--",
                            "cat", str(d / "f.txt")],
                           cwd=root, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("hello-override", r.stdout)


if __name__ == "__main__":
    unittest.main()
