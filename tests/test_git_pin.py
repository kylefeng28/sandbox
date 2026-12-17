"""M5.3: base pin, drift warning, gc env (real temp git repos in /var/tmp)."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from sb import gitpin
from sb.doctor import Probes, run_checks

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HAVE_GIT = shutil.which("git") is not None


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
name = "gtest"
extends = ["base"]
root = "permissive"

[workspace]
path = "$CWD"
mode = "overlay"

[env]
allow = ["PATH", "HOME", "TERM"]
"""


@unittest.skipUnless(HAVE_GIT, "git unavailable")
class GitPinTest(unittest.TestCase):
    def setUp(self):
        self.base = tempfile.mkdtemp(dir="/var/tmp", prefix="sbgit-")
        self.addCleanup(shutil.rmtree, self.base, True)
        self.home = os.path.join(self.base, "home")
        self.repo = os.path.join(self.home, "proj")
        os.makedirs(self.repo)
        self.env = {"HOME": self.home, "PATH": os.environ["PATH"], "TERM": "dumb",
                    "PYTHONPATH": ROOT,
                    "XDG_DATA_HOME": os.path.join(self.base, "data"),
                    "XDG_CONFIG_HOME": os.path.join(self.base, "config"),
                    "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null",
                    "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com",
                    "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com"}
        self.tpl = os.path.join(self.base, "t.toml")
        with open(self.tpl, "w") as f:
            f.write(TEMPLATE)
        self.git("init", "-q", "-b", "main")
        self.write("a.txt", "one\n")
        self.git("add", ".")
        self.git("commit", "-q", "-m", "one")

    def git(self, *args, cwd=None):
        r = subprocess.run(["git", "-C", cwd or self.repo, *args], env=self.env,
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout.strip()

    def write(self, name, text):
        with open(os.path.join(self.repo, name), "w") as f:
            f.write(text)

    def sb(self, *args, cwd=None):
        return subprocess.run([sys.executable, "-m", "sb", *args], env=self.env,
                              cwd=cwd or self.repo, capture_output=True, text=True,
                              timeout=60)

    def create(self, name="i1", ws=None):
        r = self.sb("create", name, "-t", self.tpl, "--workspace", ws or self.repo)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r

    def head(self):
        return self.git("rev-parse", "HEAD")

    def refs(self):
        return self.git("for-each-ref", "--format=%(refname)", "refs/sb/").split()

    def state(self, name="i1"):
        import json
        p = os.path.join(self.env["XDG_DATA_HOME"], "sb", "instances", name, "state.json")
        with open(p) as f:
            return json.load(f)

    # ---- unit-level helpers
    def test_repo_root_and_head(self):
        self.assertEqual(gitpin.repo_root(self.repo), gitpin.Path(self.repo))
        self.assertIsNone(gitpin.repo_root(self.base))
        ref, commit = gitpin.current_head(self.repo)
        self.assertEqual((ref, commit), ("refs/heads/main", self.head()))
        self.git("checkout", "-q", "--detach")
        self.assertEqual(gitpin.current_head(self.repo)[0], None)

    def test_unborn_branch(self):
        empty = os.path.join(self.base, "empty")
        os.makedirs(empty)
        self.git("init", "-q", "-b", "main", cwd=empty)
        self.assertEqual(gitpin.current_head(empty), ("refs/heads/main", None))

    def test_pin_refuses_overwrite_and_unpin_only_base(self):
        c = self.head()
        gitpin.pin_base(self.repo, "x", c)
        with self.assertRaises(gitpin.GitPinError):
            gitpin.pin_base(self.repo, "x", c)
        self.git("update-ref", "refs/sb/x/heads/main", c)
        self.assertEqual(gitpin.list_pins(self.repo), {"x": c})
        gitpin.unpin(self.repo, "x")
        self.assertEqual(self.refs(), ["refs/sb/x/heads/main"])
        gitpin.unpin(self.repo, "x")  # absent: fine
        with self.assertRaises(gitpin.GitPinError):
            gitpin.pin_base(self.repo, "Bad Name", c)

    def test_sandbox_git_env(self):
        e = gitpin.sandbox_git_env()
        self.assertEqual(e["GIT_CONFIG_COUNT"], "3")
        self.assertEqual((e["GIT_CONFIG_KEY_0"], e["GIT_CONFIG_VALUE_0"]), ("gc.auto", "0"))
        self.assertEqual((e["GIT_CONFIG_KEY_1"], e["GIT_CONFIG_VALUE_1"]),
                         ("maintenance.auto", "false"))
        self.assertEqual((e["GIT_CONFIG_KEY_2"], e["GIT_CONFIG_VALUE_2"]),
                         ("gc.autoDetach", "false"))

    def test_drift_messages(self):
        ref, c = gitpin.current_head(self.repo)
        self.assertIsNone(gitpin.drift(ref, c, self.repo))
        self.write("b.txt", "b\n")
        self.git("add", ".")
        self.git("commit", "-q", "-m", "two")
        soft = gitpin.drift(ref, c, self.repo)
        self.assertTrue(soft.startswith("note:"), soft)
        self.git("checkout", "-q", "-b", "other")
        hard = gitpin.drift(ref, c, self.repo)
        self.assertIn("other", hard)
        self.assertIn("main", hard)
        self.assertIn("no longer exists", gitpin.drift(ref, c, "/nonexistent-sb-repo"))

    # ---- through the CLI
    def test_pin_created_survives_amend_and_gc_then_rm_unpins(self):
        c0 = self.head()
        self.create()
        st = self.state()
        self.assertEqual((st["git_repo"], st["git_head_ref"], st["git_base_commit"]),
                         (self.repo, "refs/heads/main", c0))
        self.assertEqual(self.refs(), ["refs/sb/i1/base"])
        self.git("commit", "-q", "--amend", "-m", "amended")
        self.git("reflog", "expire", "--expire=now", "--all")
        self.git("gc", "-q", "--prune=now")
        self.assertEqual(self.git("cat-file", "-t", c0), "commit")
        r = self.sb("rm", "i1")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.refs(), [])

    def test_rm_keeps_fetched_refs(self):
        self.create()
        self.git("update-ref", "refs/sb/i1/heads/main", self.head())
        self.sb("rm", "i1")
        self.assertEqual(self.refs(), ["refs/sb/i1/heads/main"])

    def test_create_failure_rolls_back_pin(self):
        r = self.sb("create", "i1", "-t", "no-such-template", "--workspace", self.repo)
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.refs(), [])
        # existing pin is refused, not overwritten, and not removed by rollback
        self.git("update-ref", "refs/sb/i2/base", self.head())
        r = self.sb("create", "i2", "-t", self.tpl, "--workspace", self.repo)
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.refs(), ["refs/sb/i2/base"])

    def test_non_git_workspace_unaffected(self):
        plain = os.path.join(self.home, "plain")
        os.makedirs(plain)
        self.create("p1", ws=plain)
        self.assertNotIn("git_repo", self.state("p1"))
        r = self.sb("status", "p1")
        self.assertNotIn("git ", r.stdout)
        self.assertEqual(self.sb("rm", "p1").returncode, 0)

    def test_status_and_drift(self):
        self.create()
        r = self.sb("status", "i1")
        self.assertIn("refs/sb/i1/base present", r.stdout)
        self.assertIn("git branch:  refs/heads/main", r.stdout)
        self.assertIn("do not run git gc", r.stdout)
        self.assertNotIn("git drift", r.stdout)
        self.git("checkout", "-q", "-b", "other")
        r = self.sb("status", "i1")
        self.assertIn("git drift:", r.stdout)
        self.assertIn("other", r.stdout)

    def test_doctor_probe(self):
        pr = Probes(which=lambda n: None, run=lambda a: (1, ""), read=lambda p: None,
                    system=lambda: "Linux", release=lambda: "6.8.0", path=lambda: "",
                    git_pins=lambda: {"/r": ["a", "b"]})
        c = [x for x in run_checks(pr) if x.name == "git-pins"]
        self.assertEqual(len(c), 1)
        self.assertEqual(c[0].status, "WARN")
        self.assertIn("/r (a, b)", c[0].detail)
        pr.git_pins = lambda: {}
        self.assertFalse([x for x in run_checks(pr) if x.name == "git-pins"])

    @unittest.skipUnless(_bwrap_ok(), "bwrap unavailable")
    def test_sandbox_gc_auto_and_drift_warning(self):
        self.create()
        r = self.sb("exec", "i1", "--", "git", "config", "--get", "gc.auto")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "0")
        self.assertNotIn("warning", r.stderr)
        r = self.sb("exec", "i1", "--", "git", "config", "--get", "maintenance.auto")
        self.assertEqual(r.stdout.strip(), "false")
        self.git("checkout", "-q", "-b", "other")
        r = self.sb("exec", "i1", "--", "true")
        self.assertIn("warning", r.stderr)
        self.assertIn("other", r.stderr)


if __name__ == "__main__":
    unittest.main()
