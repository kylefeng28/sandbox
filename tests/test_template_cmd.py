import contextlib
import io
import os
import stat
import tempfile
import tomllib
import unittest
from pathlib import Path

from sb import cli, policy, templates


class TemplateCmdTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(dir="/var/tmp")
        self.saved = {k: os.environ.get(k) for k in ("XDG_CONFIG_HOME", "EDITOR", "VISUAL")}
        os.environ["XDG_CONFIG_HOME"] = self.tmp
        os.environ.pop("VISUAL", None)
        self.ed = Path(self.tmp) / "ed.sh"
        self.ed.write_text('#!/bin/sh\necho "$APPEND" >> "$1"\n')
        self.ed.chmod(self.ed.stat().st_mode | stat.S_IXUSR)
        os.environ["EDITOR"] = str(self.ed)
        os.environ["APPEND"] = "# edited"

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)
        for k, v in self.saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def sb(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main(["template", *argv])
        return rc, out.getvalue(), err.getvalue()

    def test_ls(self):
        (templates.user_dir()).mkdir(parents=True)
        (templates.user_dir() / "mine.toml").write_text('# my thing\nextends = ["base"]\n')
        rc, out, _ = self.sb("ls")
        self.assertEqual(rc, 0)
        self.assertRegex(out, r"mine\s+user\s+my thing")
        self.assertRegex(out, r"base\s+builtin\s+Read-only")

    def test_show_and_resolved(self):
        rc, out, _ = self.sb("show", "base")
        self.assertEqual(rc, 0)
        self.assertIn('name = "base"', out)
        rc, out, _ = self.sb("show", "my-sandbox", "--resolved")
        self.assertEqual(rc, 0)
        self.assertIn("[[path]]", out)
        self.assertNotIn("extends", out)
        self.assertEqual(self.sb("show", "nope")[0], 2)

    def test_new_and_refuse_overwrite(self):
        rc, out, _ = self.sb("new", "foo", "--extends", "base,git")
        self.assertEqual(rc, 0)
        f = templates.user_dir() / "foo.toml"
        self.assertEqual(tomllib.loads(f.read_text())["extends"], ["base", "git"])
        templates.load("foo")
        rc, _, err = self.sb("new", "foo")
        self.assertEqual(rc, 2)
        self.assertIn("overwrite", err)
        self.assertEqual(self.sb("new", "bar", "--extends", "missing")[0], 2)

    def test_new_from(self):
        self.assertEqual(self.sb("new", "cp", "--from", "untrusted")[0], 0)
        self.assertEqual(tomllib.loads((templates.user_dir() / "cp.toml").read_text())["name"], "cp")

    def test_edit_builtin_copies_and_validates(self):
        rc, _, _ = self.sb("edit", "git")
        self.assertEqual(rc, 0)
        f = templates.user_dir() / "git.toml"
        self.assertTrue(f.read_text().rstrip().endswith("# edited"))
        os.environ["APPEND"] = "bogus_key = 1"
        rc, _, err = self.sb("edit", "git")
        self.assertEqual(rc, 2)
        self.assertIn("invalid", err)

    def test_description_ignored_in_hash(self):
        a = policy.load_policy({"description": "x"}, templates.lookup)
        b = policy.load_policy({}, templates.lookup)
        self.assertEqual(policy.policy_hash(a), policy.policy_hash(b))


if __name__ == "__main__":
    unittest.main()
