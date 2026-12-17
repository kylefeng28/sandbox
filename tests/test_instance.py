import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path

from sb import cli, instance, policy, templates


class InstanceTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir="/var/tmp")
        self.addCleanup(self.tmp.cleanup)
        t = Path(self.tmp.name)
        self.ws = t / "ws"
        self.ws.mkdir()
        self._saved = {k: os.environ.get(k) for k in ("XDG_DATA_HOME", "XDG_CONFIG_HOME")}
        os.environ["XDG_DATA_HOME"] = str(t / "data")
        os.environ["XDG_CONFIG_HOME"] = str(t / "config")
        self.addCleanup(self._restore)

    def _restore(self):
        for k, v in self._saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def make(self, name="sb1", template="my-sandbox", **kw):
        return instance.create(name, template, str(self.ws), **kw)

    def test_layout_and_xdg(self):
        i = self.make()
        root = Path(self.tmp.name) / "data" / "sb" / "instances"
        self.assertEqual(i.path, root / "sb1")
        for f in ("instance.toml", "overrides.toml", "state.json"):
            self.assertTrue((i.path / f).is_file(), f)
        for d in ("upper", "work", "home", "logs"):
            self.assertTrue((i.path / d).is_dir(), d)
        self.assertEqual((i.path / "overrides.toml").read_text(), "")

    def test_snapshot_roundtrip(self):
        i = self.make()
        expected = templates.load("my-sandbox", workspace=str(self.ws))
        got = i.base_policy()
        self.assertEqual(policy.policy_hash(got), policy.policy_hash(expected))
        self.assertEqual(got.workspace.path, str(self.ws))
        self.assertEqual(got.workspace.mode, "overlay")
        self.assertEqual(got.limits, expected.limits)
        self.assertEqual(dict(got.env.set), dict(expected.env.set))
        # also loadable directly as a template file
        again = policy.load_policy(i.snapshot_file, lambda n: (_ for _ in ()).throw(KeyError(n)))
        self.assertEqual(policy.policy_hash(again), policy.policy_hash(expected))

    def test_every_builtin_snapshots(self):
        for n, _ in templates.list_templates():
            i = instance.create("t-" + n, n, str(self.ws))
            self.assertEqual(i.policy_hash(),
                             policy.policy_hash(templates.load(n, workspace=str(self.ws))), n)

    def test_snapshot_independent_of_later_template_edits(self):
        tdir = templates.user_dir()
        tdir.mkdir(parents=True)
        (tdir / "mine.toml").write_text('extends=["base"]\n[net]\nmode="none"\n')
        i = self.make(template="mine")
        h = i.policy_hash()
        (tdir / "mine.toml").write_text('extends=["base"]\n[net]\nmode="full"\n')
        self.assertEqual(instance.load("sb1").policy_hash(), h)

    def test_backend_override_and_state(self):
        i = self.make(backend="srt")
        self.assertEqual(i.base_policy().backend, "srt")
        st = i.state()
        self.assertEqual((st["name"], st["template"], st["backend"]), ("sb1", "my-sandbox", "srt"))
        self.assertEqual(st["workspace"], str(self.ws))
        self.assertIsNone(st["launch_hash"])

    def test_names(self):
        for bad in ("", "A", "-x", ".x", "a/b", "..", "a" * 65, "x y", "é"):
            with self.assertRaises(instance.InstanceError, msg=bad):
                self.make(bad)
        self.make("a" * 64)
        self.make("a.b_c-1")

    def test_duplicate_and_bad_template(self):
        self.make()
        with self.assertRaises(instance.InstanceError):
            self.make()
        with self.assertRaises(instance.InstanceError):
            self.make("other", template="nope-nope")
        self.assertFalse((instance.instances_root() / "other").exists())

    def test_load_missing(self):
        with self.assertRaises(instance.InstanceError):
            instance.load("ghost")

    def test_list_and_remove(self):
        self.assertEqual(instance.list_instances(), [])
        self.make("b")
        self.make("a")
        self.assertEqual([i.name for i in instance.list_instances()], ["a", "b"])
        # content in upper (with an unwritable dir) is removed too
        up = instance.load("a").upper_dir(str(self.ws))
        (up / "d").mkdir(parents=True)
        (up / "d" / "f").write_text("x")
        os.chmod(up / "d", 0o500)
        instance.remove("a")
        self.assertEqual([i.name for i in instance.list_instances()], ["b"])
        with self.assertRaises(instance.InstanceError):
            instance.remove("a")
        self.assertTrue(self.ws.is_dir())

    def test_remove_refuses_symlink_and_outside(self):
        outside = Path(self.tmp.name) / "victim"
        outside.mkdir()
        (outside / "keep").write_text("1")
        root = instance.instances_root()
        root.mkdir(parents=True)
        (root / "evil").symlink_to(outside)
        with self.assertRaises(instance.InstanceError):
            instance.remove("evil")
        self.assertTrue((outside / "keep").exists())
        with self.assertRaises(instance.InstanceError):
            instance._remove_verified(outside)
        with self.assertRaises(instance.InstanceError):
            instance.remove("../victim")

    def test_upper_work_helpers(self):
        i = self.make()
        from sb.backends.base import rule_id
        self.assertEqual(i.upper_dir("/home/u/proj"), i.path / "upper" / rule_id("/home/u/proj"))
        self.assertEqual(i.work_dir("/home/u/proj").parent, i.path / "work")

    def test_overrides_and_stale(self):
        i = self.make()
        h0 = i.policy_hash()
        self.assertFalse(i.stale)  # never launched
        i.update_state(launch_hash=h0, custom="kept")
        self.assertFalse(i.stale)
        # loosen/replace a rule + add one + net full
        base_rules = {r.path: r.mode for r in i.base_policy().rules}
        self.assertEqual(base_rules.get(os.path.expanduser("~/.aws")), "deny")
        i.overrides_file.write_text(
            '[[path]]\npath = "~/.aws"\nmode = "ro"\n\n[[path]]\npath = "/opt/x"\nmode = "rw"\n\n'
            '[net]\nmode = "full"\n')
        pol = i.policy()
        modes = {r.path: r.mode for r in pol.rules}
        self.assertEqual(modes[os.path.expanduser("~/.aws")], "ro")
        self.assertEqual(modes["/opt/x"], "rw")
        self.assertEqual(pol.net.mode, "full")
        self.assertNotEqual(i.policy_hash(), h0)
        self.assertTrue(i.stale)
        self.assertEqual(i.state()["custom"], "kept")
        self.assertEqual(json.loads(i.state_file.read_text())["launch_hash"], h0)
        # reverting clears stale
        i.overrides_file.write_text("")
        self.assertFalse(i.stale)

    def test_bad_overrides(self):
        i = self.make()
        i.overrides_file.write_text('[[path]]\npath = "rel"\nmode = "ro"\n')
        with self.assertRaises(instance.InstanceError):
            i.policy()
        i.overrides_file.write_text('[[path]]\npath = "/x"\nmode = "bogus"\n')
        with self.assertRaises(instance.InstanceError):
            i.policy()
        i.overrides_file.write_text('[net]\nmode = "proxy"\n')
        with self.assertRaises(instance.InstanceError):
            i.policy()

    def test_cli_roundtrip(self):
        def run(*argv):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = cli.main(list(argv))
            return rc, out.getvalue(), err.getvalue()

        rc, out, _ = run("ps")
        self.assertEqual((rc, out.strip()), (0, "no instances"))
        rc, out, err = run("create", "c1", "-t", "my-sandbox", "--workspace", str(self.ws))
        self.assertEqual(rc, 0, err)
        rc, out, _ = run("ps")
        self.assertIn("c1", out)
        self.assertIn("my-sandbox", out)
        self.assertIn(str(self.ws), out)
        rc, out, _ = run("status", "c1")
        self.assertEqual(rc, 0)
        self.assertIn("stale:       no", out)
        self.assertEqual(run("status", "zzz")[0], 2)
        self.assertEqual(run("create", "c1", "-t", "my-sandbox")[0], 2)
        self.assertEqual(run("create", "c2")[0], 2)
        self.assertEqual(run("rm", "c1")[0], 0)
        self.assertEqual(run("rm", "c1")[0], 2)
        self.assertEqual(run("ps")[1].strip(), "no instances")


if __name__ == "__main__":
    unittest.main()
