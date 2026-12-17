import contextlib
import io
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from sb import cli, forkrebase, instance
from tests.test_integration_run import _bwrap_ok

TPL = """
name = "ftest"
extends = ["base"]
root = "permissive"

[workspace]
path = "$CWD"
mode = "overlay"
{extra}
[env]
allow = ["PATH", "HOME", "TERM"]
"""


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(dir="/var/tmp", prefix="sbfork-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        t = Path(self.tmp)
        self.ws = t / "ws"
        self.ws.mkdir()
        (self.ws / "orig.txt").write_text("orig")
        (t / "config" / "sb" / "templates").mkdir(parents=True)
        self.tpl = t / "config" / "sb" / "templates" / "ftest.toml"
        self.tpl.write_text(TPL.format(extra=""))
        saved = {k: os.environ.get(k) for k in ("XDG_DATA_HOME", "XDG_CONFIG_HOME")}
        os.environ["XDG_DATA_HOME"] = str(t / "data")
        os.environ["XDG_CONFIG_HOME"] = str(t / "config")

        def restore():
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
        self.addCleanup(restore)

    def make(self, name="a"):
        return instance.create(name, "ftest", str(self.ws))

    def upper(self, inst):
        d = inst.upper_dir(str(self.ws))
        d.mkdir(parents=True, exist_ok=True)
        return d


class ForkTest(Base):
    def test_fork_copies_and_diverges(self):
        a = self.make()
        up = self.upper(a)
        (up / "new.txt").write_text("parent")
        (a.home_dir / "rc").write_text("x")
        a.update_state(lower_snapshot={"x": {}}, launch_hash="abc")
        (a.path / "overrides.toml").write_text('[[path]]\npath = "/opt/x"\nmode = "ro"\n')
        (a.work_dir(str(self.ws))).mkdir(parents=True)
        (a.work_dir(str(self.ws)) / "junk").write_text("j")

        b = forkrebase.fork("a", "b")
        st = b.state()
        self.assertEqual(st["forked_from"], "a")
        self.assertEqual(st["name"], "b")
        self.assertIsNone(st["launch_hash"])
        self.assertEqual(st["lower_snapshot"], {"x": {}})
        self.assertEqual(b.overrides_file.read_text(), a.overrides_file.read_text())
        self.assertEqual((b.upper_dir(str(self.ws)) / "new.txt").read_text(), "parent")
        self.assertEqual((b.home_dir / "rc").read_text(), "x")
        self.assertFalse(any(b.path.joinpath("work").iterdir()))
        # diverge
        (b.upper_dir(str(self.ws)) / "new.txt").write_text("child")
        (up / "only-a").write_text("1")
        self.assertEqual((up / "new.txt").read_text(), "parent")
        self.assertFalse((b.upper_dir(str(self.ws)) / "only-a").exists())
        self.assertEqual(a.state()["launch_hash"], "abc")

    def test_fork_preserves_xattr_and_whiteout(self):
        a = self.make()
        up = self.upper(a)
        f = up / "f"
        f.write_text("x")
        try:
            os.setxattr(f, "user.overlay.test", b"1")
            has_x = True
        except OSError:
            has_x = False
        b = forkrebase.fork("a", "b")
        if has_x:
            self.assertEqual(os.getxattr(b.upper_dir(str(self.ws)) / "f", "user.overlay.test"), b"1")

    def test_fork_errors_and_rollback(self):
        self.make()
        self.make("c")
        with self.assertRaises(instance.InstanceError):
            forkrebase.fork("a", "c")
        with self.assertRaises(instance.InstanceError):
            forkrebase.fork("a", "../x")
        with self.assertRaises(instance.InstanceError):
            forkrebase.fork("nope", "z")
        # failure mid-copy rolls back the new dir only
        orig = forkrebase._cp_tree

        def boom(*a):
            raise instance.InstanceError("boom")
        forkrebase._cp_tree = boom
        self.addCleanup(setattr, forkrebase, "_cp_tree", orig)
        self.upper(instance.load("a"))
        with self.assertRaises(instance.InstanceError):
            forkrebase.fork("a", "d")
        self.assertFalse((instance.instances_root() / "d").exists())
        self.assertTrue((instance.instances_root() / "a").exists())

    def test_cli(self):
        self.make()
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(cli.main(["fork", "a", "b"]), 0)
        self.assertIn("forked a -> b", buf.getvalue())
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["fork", "a", "b"]), 2)


class RebaseTest(Base):
    def test_rebase_picks_up_template_and_keeps_overrides(self):
        a = self.make()
        up = self.upper(a)
        (up / "keep").write_text("k")
        (a.path / "overrides.toml").write_text('[[path]]\npath = "/opt/x"\nmode = "ro"\n')
        self.tpl.write_text(TPL.format(extra='\n[[path]]\npath = "/opt/newrule"\nmode = "ro"\n'))
        changes = forkrebase.rebase("a")
        self.assertIn("+ /opt/newrule ro", changes)
        paths = {r.path for r in a.policy().rules}
        self.assertIn("/opt/newrule", paths)
        self.assertIn("/opt/x", paths)
        self.assertTrue((up / "keep").exists())
        self.assertIn("/opt/x", a.overrides_file.read_text())
        self.assertEqual(forkrebase.rebase("a"), [])

    def test_rebase_missing_template(self):
        a = self.make()
        self.tpl.unlink()
        before = a.snapshot_file.read_text()
        with self.assertRaises(instance.InstanceError):
            forkrebase.rebase("a")
        self.assertEqual(a.snapshot_file.read_text(), before)
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["rebase", "a"]), 2)

    def test_cli_summary(self):
        self.make()
        self.tpl.write_text(TPL.format(extra='\n[[path]]\npath = "/opt/n"\nmode = "rw"\n'))
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(cli.main(["rebase", "a"]), 0)
        self.assertIn("+ /opt/n rw", buf.getvalue())


@unittest.skipUnless(_bwrap_ok(), "bwrap unavailable")
class ForkIntegration(Base):
    def run_in(self, name, script):
        env = dict(os.environ)
        r = subprocess.run(["python3", "-m", "sb", "exec", name, "--", "sh", "-c", script],
                           capture_output=True, text=True, env=env, timeout=60,
                           cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        return r

    def test_fork_sees_parent_overlay_changes(self):
        self.make()
        r = self.run_in("a", f"echo hi > {self.ws}/made.txt")
        if r.returncode != 0:
            self.skipTest(f"overlay launch unavailable: {r.stderr[-200:]}")
        self.assertFalse((self.ws / "made.txt").exists())
        forkrebase.fork("a", "b")
        r = self.run_in("b", f"cat {self.ws}/made.txt; echo b > {self.ws}/bonly.txt")
        self.assertEqual(r.stdout.strip(), "hi", r.stderr)
        r = self.run_in("a", f"test ! -e {self.ws}/bonly.txt && echo ok")
        self.assertEqual(r.stdout.strip(), "ok", r.stderr)


if __name__ == "__main__":
    unittest.main()
