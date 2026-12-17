"""M5.1: git-aware diff/commit/reset (synthetic upper dirs, real temp git repos)."""
import contextlib
import io
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from sb import cli, gitws, instance

GENV = {"GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null",
        "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@x", "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@x"}


def git(repo, *a):
    env = dict(os.environ, **GENV)
    subprocess.run(["git", "-C", str(repo), *a], check=True, capture_output=True, env=env)


def make_repo(path: Path):
    path.mkdir(parents=True, exist_ok=True)
    git(path, "init", "-q", "-b", "main")
    (path / ".gitignore").write_text("node_modules/\n*.log\n")
    (path / "a.txt").write_text("orig\n")
    git(path, "add", "-A")
    git(path, "commit", "-q", "-m", "init")


class ClassifyIgnored(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir="/var/tmp")
        self.repo = Path(self.tmp.name) / "r"
        make_repo(self.repo)

    def tearDown(self):
        self.tmp.cleanup()

    def test_basic(self):
        got = gitws.classify_ignored(self.repo, ["a.txt", "x.log", "node_modules/y", "src/z.py"])
        self.assertEqual(got, {"x.log", "node_modules/y"})

    def test_none_ignored(self):
        self.assertEqual(gitws.classify_ignored(self.repo, ["a.txt"]), set())

    def test_weird_names(self):
        names = ["with space.log", "-dash.log", "new\nline.log", "-notignored", "sp ace.txt",
                 "uni\u00e9.log"]
        got = gitws.classify_ignored(self.repo, names)
        self.assertEqual(got, {"with space.log", "-dash.log", "new\nline.log", "uni\u00e9.log"})

    def test_not_a_repo_or_empty(self):
        d = Path(self.tmp.name) / "plain"
        d.mkdir()
        self.assertEqual(gitws.classify_ignored(d, ["x.log"]), set())
        self.assertEqual(gitws.classify_ignored(self.repo, []), set())

    def test_is_git_internal(self):
        for p in (".git", ".git/hooks/x", "sub/.git/config", "a/b/.git/HEAD"):
            self.assertTrue(gitws.is_git_internal(p), p)
        for p in ("a.txt", ".gitignore", "x.git/y", "gitx/.github/z"):
            self.assertFalse(gitws.is_git_internal(p), p)

    def test_find_git_root(self):
        self.assertEqual(gitws.find_git_root(self.repo), self.repo)
        plain = Path(self.tmp.name) / "plain"
        plain.mkdir()
        self.assertIsNone(gitws.find_git_root(plain))
        (plain / ".git").write_text("gitdir: /elsewhere/.git/worktrees/x\n")
        self.assertIs(gitws.find_git_root(plain), gitws.UNSUPPORTED)

    def test_unfetched_summary_tolerates_garbage(self):
        g = Path(self.tmp.name) / "ug"
        (g / "logs").mkdir(parents=True)
        (g / "logs" / "HEAD").write_bytes(b"\xff\xfe garbage\n\x00\nline2\n")
        self.assertIn("3 new reflog entries", gitws.unfetched_summary(g))
        (g / "refs" / "heads").mkdir(parents=True)
        (g / "refs" / "heads" / "main").write_text("abc\n")
        self.assertIn("refs/heads", gitws.unfetched_summary(g))
        self.assertIsNone(gitws.unfetched_summary(Path(self.tmp.name) / "none"))


class GitOverlayBase(unittest.TestCase):
    git_repo = True

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir="/var/tmp")
        root = Path(self.tmp.name)
        self.ws = root / "ws"
        if self.git_repo:
            make_repo(self.ws)
        else:
            self.ws.mkdir()
            (self.ws / "a.txt").write_text("orig\n")
        self._env = {k: os.environ.get(k) for k in ("XDG_DATA_HOME", "XDG_CONFIG_HOME")}
        os.environ["XDG_DATA_HOME"] = str(root / "data")
        os.environ["XDG_CONFIG_HOME"] = str(root / "cfg")
        inst = instance.create("g1", "untrusted", workspace=str(self.ws))
        self.upper = Path(inst.upper_dir(str(self.ws)))
        self.upper.mkdir(parents=True, exist_ok=True)

    def tearDown(self):
        for k, v in self._env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self.tmp.cleanup()

    def put(self, rel, text="x\n"):
        p = self.upper / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)

    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main(list(args))
        return rc, out.getvalue(), err.getvalue()


class GitCommit(GitOverlayBase):
    def test_internals_never_applied(self):
        self.put("a.txt", "changed\n")
        self.put(".git/hooks/post-commit", "#!/bin/sh\necho pwned\n")
        self.put(".git/config", "[core]\n\tfsmonitor = evil\n")
        self.put(".git/logs/HEAD", "x\n")
        self.put("sub/.git/hooks/x", "#!/bin/sh\n")
        rc, out, err = self.run_cli("commit", "g1", "--allow-flagged")
        self.assertEqual(rc, 0, err)
        self.assertEqual((self.ws / "a.txt").read_text(), "changed\n")
        self.assertFalse((self.ws / ".git/hooks/post-commit").exists())
        self.assertNotIn("evil", (self.ws / ".git/config").read_text())
        self.assertFalse((self.ws / "sub").exists())
        self.assertIn("skipped (git internals)", out)
        self.assertIn(".git/hooks/post-commit", out)
        self.assertIn("unfetched git changes", err)
        self.assertIn("sb git-fetch", err)

    def test_ignored_not_applied_by_default(self):
        self.put("node_modules/x", "m\n")
        self.put("debug.log", "l\n")
        self.put("new.txt", "n\n")
        rc, out, err = self.run_cli("commit", "g1")
        self.assertEqual(rc, 0, err)
        self.assertFalse((self.ws / "node_modules").exists())
        self.assertFalse((self.ws / "debug.log").exists())
        self.assertEqual((self.ws / "new.txt").read_text(), "n\n")
        self.assertIn("git-ignored", out)
        self.assertTrue((self.upper / "node_modules/x").exists())

    def test_include_ignored(self):
        self.put("node_modules/x", "m\n")
        rc, out, err = self.run_cli("commit", "g1", "--include-ignored")
        self.assertEqual(rc, 0, err)
        self.assertEqual((self.ws / "node_modules/x").read_text(), "m\n")

    def test_diff_summary(self):
        self.put("a.txt", "changed\n")
        self.put("node_modules/x", "m\n")
        self.put(".git/hooks/post-commit", "#!/bin/sh\n")
        self.put(".git/logs/HEAD", "x\n")
        rc, out, _ = self.run_cli("diff", "g1")
        self.assertEqual(rc, 0)
        self.assertIn("+changed", out)
        self.assertNotIn("+m", out)
        self.assertIn("ignored: ", out)
        self.assertIn("git internals: ", out)
        self.assertIn("never applied: .git/hooks/post-commit", out)
        self.assertIn("1 new reflog entry", out)
        rc, out, _ = self.run_cli("diff", "g1", "--stat")
        self.assertIn("a.txt", out)
        self.assertIn("ignored: ", out)

    def test_reset_discards_everything(self):
        self.put("a.txt", "changed\n")
        self.put(".git/logs/HEAD", "x\n")
        self.put("node_modules/x")
        rc, out, _ = self.run_cli("reset", "g1")
        self.assertEqual(rc, 0)
        self.assertEqual(os.listdir(self.upper), [])


class GitFilePointingOutside(GitOverlayBase):
    git_repo = False

    def setUp(self):
        super().setUp()

    def test_unsupported_reported(self):
        (self.ws / ".git").write_text("gitdir: /elsewhere/.git/worktrees/w\n")
        self.put("new.txt", "n\n")
        self.put(".git", "gitdir: /evil\n")
        rc, out, err = self.run_cli("commit", "g1")
        self.assertIn("unsupported", err)
        self.assertEqual((self.ws / ".git").read_text(), "gitdir: /elsewhere/.git/worktrees/w\n")
        self.assertTrue((self.ws / "new.txt").exists())


class NonGit(GitOverlayBase):
    git_repo = False

    def test_unchanged_behavior(self):
        self.put("a.txt", "changed\n")
        self.put("debug.log", "l\n")
        self.put("sub/new.txt", "n\n")
        rc, out, err = self.run_cli("diff", "g1")
        self.assertNotIn("git", out)
        rc, out, err = self.run_cli("commit", "g1")
        self.assertEqual(rc, 0, err)
        self.assertNotIn("skipped", out)
        self.assertNotIn("unfetched", err)
        self.assertEqual((self.ws / "debug.log").read_text(), "l\n")
        self.assertEqual((self.ws / "sub/new.txt").read_text(), "n\n")


if __name__ == "__main__":
    unittest.main()
