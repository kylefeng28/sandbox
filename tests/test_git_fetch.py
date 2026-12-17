"""Tests for ``sb git-fetch`` (integration skipped without bwrap/git)."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from sb import gitfetch as G  # noqa: E402
from sb import instance as I  # noqa: E402

GITENV = {"GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null",
          "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@x", "GIT_COMMITTER_NAME": "t",
          "GIT_COMMITTER_EMAIL": "t@x"}


def _bwrap_ok() -> bool:
    b = shutil.which("bwrap")
    if not b or not shutil.which("git"):
        return False
    try:
        return subprocess.run([b, "--ro-bind", "/", "/", "true"],
                              capture_output=True, timeout=15).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def git(repo, *a, check=True):
    env = dict(os.environ, **GITENV)
    r = subprocess.run(["git", "-C", repo, *a], env=env, capture_output=True, text=True)
    if check and r.returncode:
        raise AssertionError(f"git {a}: {r.stderr}")
    return r.stdout.strip()


class Guards(unittest.TestCase):
    def test_dest_must_be_namespaced(self):
        G.assert_dest("a", "refs/sb/a/heads/main")
        for bad in ("refs/heads/main", "refs/sb/b/heads/x", "refs/sb/a/../b/x",
                    "refs/sb/a/heads/x y", "HEAD", "refs/sb/a/heads/x.lock"):
            with self.assertRaises(G.GitFetchError):
                G.assert_dest("a", bad)

    def test_invalid_instance_name(self):
        for bad in ("../x", "A", "", "a/b", "-x"):
            with self.assertRaises(G.GitFetchError):
                G.dest_prefix(bad)

    def test_map_ref(self):
        self.assertEqual(G.map_ref("a", "refs/heads/main"), "refs/sb/a/heads/main")
        self.assertEqual(G.map_ref("a", "refs/tags/v1"), "refs/sb/a/tags/v1")
        self.assertIsNone(G.map_ref("a", "refs/heads/sb-wip"))
        self.assertEqual(G.map_ref("a", "refs/heads/sb-wip", wip=True), "refs/sb/a/wip")
        self.assertIsNone(G.map_ref("a", "refs/remotes/o/x"))
        self.assertIsNone(G.map_ref("a", "HEAD"))
        self.assertIsNone(G.map_ref("a", "refs/heads/"))

    def test_bundle_name(self):
        G.check_bundle_name("sb-export-0123456789abcdef.bundle")
        for bad in ("../sb-export-0123456789abcdef.bundle", "x.bundle", "sb-export-xyz.bundle"):
            with self.assertRaises(G.GitFetchError):
                G.check_bundle_name(bad)

    def test_bundle_symlink_and_escape_refused(self):
        d = tempfile.mkdtemp(dir="/var/tmp", prefix="sbgf-")
        self.addCleanup(shutil.rmtree, d, True)
        up = os.path.join(d, "upper")
        os.makedirs(os.path.join(up, ".git"))
        name = "sb-export-0123456789abcdef.bundle"
        secret = os.path.join(d, "secret")
        open(secret, "w").write("x")
        os.symlink(secret, os.path.join(up, ".git", name))
        with self.assertRaises(G.GitFetchError):
            G.bundle_path_in_upper(up, name)
        # .git itself a symlink
        up2 = os.path.join(d, "upper2")
        os.makedirs(up2)
        os.symlink(d, os.path.join(up2, ".git"))
        with self.assertRaises(G.GitFetchError):
            G.bundle_path_in_upper(up2, name)

    def test_read_bundle_size_cap_and_nofollow(self):
        d = tempfile.mkdtemp(dir="/var/tmp", prefix="sbgf-")
        self.addCleanup(shutil.rmtree, d, True)
        f = os.path.join(d, "f")
        open(f, "wb").write(b"abc")
        out = os.path.join(d, "out")
        os.mkdir(out)
        self.assertEqual(open(G.read_bundle(f, out), "rb").read(), b"abc")
        link = os.path.join(d, "l")
        os.symlink(f, link)
        with self.assertRaises(G.GitFetchError):
            G.read_bundle(link, out)
        old = G.MAX_BUNDLE
        G.MAX_BUNDLE = 2
        try:
            out2 = os.path.join(d, "out2")
            os.mkdir(out2)
            with self.assertRaises(G.GitFetchError):
                G.read_bundle(f, out2)
        finally:
            G.MAX_BUNDLE = old


class HostImport(unittest.TestCase):
    """import_bundle against real repos, no sandbox needed."""

    def setUp(self):
        self.d = tempfile.mkdtemp(dir="/var/tmp", prefix="sbgf-")
        self.addCleanup(shutil.rmtree, self.d, True)
        old = {k: os.environ.get(k) for k in GITENV}
        os.environ.update(GITENV)
        self.addCleanup(lambda: [os.environ.pop(k, None) if v is None else os.environ.__setitem__(k, v)
                                 for k, v in old.items()])
        self.real = os.path.join(self.d, "real")
        os.mkdir(self.real)
        git(self.real, "init", "-q", "-b", "main")
        open(os.path.join(self.real, "a"), "w").write("1")
        git(self.real, "add", "a")
        git(self.real, "commit", "-qm", "base")
        self.other = os.path.join(self.d, "other")
        subprocess.run(["git", "clone", "-q", self.real, self.other], check=True,
                       env=dict(os.environ))
        open(os.path.join(self.other, "b"), "w").write("2")
        git(self.other, "add", "b")
        git(self.other, "commit", "-qm", "work")
        git(self.other, "tag", "v1")
        self.bundle = os.path.join(self.d, "x.bundle")
        git(self.other, "bundle", "create", self.bundle, "--branches", "--tags")

    def test_import_namespaced(self):
        head = git(self.real, "rev-parse", "HEAD")
        ch = G.import_bundle(self.real, "n1", self.bundle, False, False)
        refs = {r for r, _, _ in ch}
        self.assertEqual(refs, {"refs/sb/n1/heads/main", "refs/sb/n1/tags/v1"})
        self.assertEqual(git(self.real, "rev-parse", "refs/sb/n1/heads/main"),
                         git(self.other, "rev-parse", "main"))
        self.assertEqual(git(self.real, "rev-parse", "refs/heads/main"), head)
        self.assertEqual(git(self.real, "tag", "-l"), "")

    def test_dry_run_writes_nothing(self):
        ch = G.import_bundle(self.real, "n1", self.bundle, False, True)
        self.assertEqual(len(ch), 2)
        self.assertEqual(git(self.real, "for-each-ref", "refs/sb/"), "")

    def test_corrupt_bundle_rejected(self):
        bad = os.path.join(self.d, "bad.bundle")
        data = open(self.bundle, "rb").read()
        open(bad, "wb").write(data[:len(data) // 2])
        with self.assertRaises(G.GitFetchError):
            G.import_bundle(self.real, "n1", bad, False, False)
        garbage = os.path.join(self.d, "g.bundle")
        open(garbage, "wb").write(b"# v2 git bundle\nnot really\n")
        with self.assertRaises(G.GitFetchError):
            G.import_bundle(self.real, "n1", garbage, False, False)
        self.assertEqual(git(self.real, "for-each-ref", "refs/sb/"), "")

    def test_malformed_object_rejected_by_fsck(self):
        # commit whose tree id is missing from the pack -> fsck/connectivity must fail
        bad_repo = os.path.join(self.d, "badrepo")
        subprocess.run(["git", "init", "-q", "-b", "main", bad_repo], check=True,
                       env=dict(os.environ))
        env = dict(os.environ)
        empty = subprocess.run(["git", "-C", bad_repo, "hash-object", "-w", "-t", "tree",
                                "--stdin"], input="", capture_output=True, text=True,
                               env=env).stdout.strip()
        # commit with no author/committer lines: fsck reports missingAuthor (an error)
        c = subprocess.run(["git", "-C", bad_repo, "hash-object", "-w", "-t", "commit",
                            "--literally", "--stdin"], input=f"tree {empty}\n\nmsg\n",
                           capture_output=True, text=True, env=env).stdout.strip()
        self.assertTrue(c)
        git(bad_repo, "update-ref", "refs/heads/main", c)
        b = os.path.join(self.d, "mal.bundle")
        git(bad_repo, "-c", "transfer.fsckObjects=false", "bundle", "create", b, "--branches")
        before = git(self.real, "for-each-ref")
        with self.assertRaises(G.GitFetchError):
            G.import_bundle(self.real, "n1", b, False, False)
        self.assertEqual(git(self.real, "for-each-ref"), before)

    def test_hostile_ref_names_skipped_or_rejected(self):
        self.assertIsNone(G.map_ref("n1", "refs/notes/x"))


@unittest.skipUnless(_bwrap_ok(), "bwrap/git unavailable")
class SandboxIntegration(unittest.TestCase):
    def setUp(self):
        self.base = tempfile.mkdtemp(dir="/var/tmp", prefix="sbgf-")
        self.addCleanup(shutil.rmtree, self.base, True)
        self.home = os.path.join(self.base, "home")
        self.ws = os.path.join(self.home, "proj")
        os.makedirs(self.ws)
        env = {"HOME": self.home, "XDG_DATA_HOME": os.path.join(self.base, "data"),
               "XDG_CONFIG_HOME": os.path.join(self.base, "config"),
               "XDG_RUNTIME_DIR": os.path.join(self.base, "run"), "PYTHONPATH": ROOT,
               "TERM": "dumb"}
        env.update(GITENV)
        os.makedirs(env["XDG_RUNTIME_DIR"], mode=0o700)
        old = {k: os.environ.get(k) for k in env}
        os.environ.update(env)
        self.addCleanup(lambda: [os.environ.pop(k, None) if v is None else os.environ.__setitem__(k, v)
                                 for k, v in old.items()])
        git(self.ws, "init", "-q", "-b", "main")
        open(os.path.join(self.ws, "a.txt"), "w").write("base\n")
        git(self.ws, "add", "a.txt")
        git(self.ws, "commit", "-qm", "base")

    def fetched_refs(self):
        """refs/sb/* written by git-fetch (ignores the M5.3 base pins)."""
        out = git(self.ws, "for-each-ref", "--format=%(refname)", "refs/sb/")
        return "\n".join(r for r in out.splitlines() if not r.endswith("/base"))

    def create(self, name):
        r = subprocess.run([sys.executable, "-m", "sb", "create", name, "-t", "untrusted",
                            "--workspace", self.ws], cwd=self.ws, capture_output=True,
                           text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)

    def sbx(self, name, script):
        r = subprocess.run([sys.executable, "-m", "sb", "exec", name, "--", "sh", "-c", script],
                           cwd=self.ws, capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)

    def commit_in(self, name, fname):
        self.sbx(name, "export GIT_CONFIG_GLOBAL=/dev/null GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@x "
                       "GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@x; "
                       f"cd {self.ws} && echo {name} > {fname} && git add {fname} "
                       f"&& git commit -qm {name}")

    def test_two_instances_separate_refs(self):
        self.create("a")
        self.create("b")
        self.commit_in("a", "fa")
        self.commit_in("b", "fb")
        head = git(self.ws, "rev-parse", "HEAD")
        status = git(self.ws, "status", "--porcelain")
        cfg = open(os.path.join(self.ws, ".git", "config")).read()
        for n in ("a", "b"):
            self.assertEqual(G.git_fetch(n), [(f"refs/sb/{n}/heads/main", None,
                             git(self.ws, "rev-parse", f"refs/sb/{n}/heads/main"))])
        ra = git(self.ws, "rev-parse", "refs/sb/a/heads/main")
        rb = git(self.ws, "rev-parse", "refs/sb/b/heads/main")
        self.assertNotEqual(ra, rb)
        self.assertEqual(git(self.ws, "rev-parse", "refs/heads/main"), head)
        self.assertEqual(git(self.ws, "rev-parse", "HEAD"), head)
        self.assertEqual(git(self.ws, "status", "--porcelain"), status)
        self.assertEqual(open(os.path.join(self.ws, ".git", "config")).read(), cfg)
        self.assertFalse(os.path.exists(os.path.join(self.ws, "fa")))
        inst = I.load("a")
        up = inst.upper_dir(self.ws)
        self.assertEqual([f for f in os.listdir(up / ".git") if f.endswith(".bundle")], [])

    def test_hostile_upper_never_runs(self):
        self.create("h")
        inst = I.load("h")
        up = inst.upper_dir(self.ws)
        marker = os.path.join(self.base, "PWNED")
        os.makedirs(up / ".git" / "hooks")
        hook = up / ".git" / "hooks" / "pre-commit"
        hook.write_text(f"#!/bin/sh\ntouch {marker}\n")
        hook.chmod(0o755)
        (up / ".git" / "config").write_text(
            f"[core]\n\tfsmonitor = touch {marker}; true\n\tsshCommand = touch {marker}\n"
            f"\thooksPath = {up}/.git/hooks\n")
        cfg = open(os.path.join(self.ws, ".git", "config")).read()
        # nothing committed in the sandbox; the bundle step still has to cope with the config
        try:
            G.git_fetch("h")
        except G.GitFetchError:
            pass
        self.assertFalse(os.path.exists(marker))
        self.assertEqual(open(os.path.join(self.ws, ".git", "config")).read(), cfg)
        self.assertEqual(git(self.ws, "config", "--get", "core.fsmonitor", check=False), "")

    def test_wip_carries_untracked(self):
        self.create("w")
        self.sbx("w", f"cd {self.ws} && echo new > untracked.txt && echo mod >> a.txt && "
                      "echo junk > ignored.log && echo '*.log' > .gitignore")
        head = git(self.ws, "rev-parse", "HEAD")
        ch = G.git_fetch("w", wip=True)
        self.assertIn("refs/sb/w/wip", {r for r, _, _ in ch})
        self.assertEqual(git(self.ws, "rev-parse", "HEAD"), head)
        self.assertEqual(git(self.ws, "show", "refs/sb/w/wip:untracked.txt"), "new")
        self.assertIn("mod", git(self.ws, "show", "refs/sb/w/wip:a.txt"))
        self.assertNotEqual(git(self.ws, "ls-tree", "refs/sb/w/wip", "ignored.log"),
                            "ignored.log")
        self.assertEqual(git(self.ws, "ls-tree", "refs/sb/w/wip", "ignored.log"), "")
        self.assertEqual(git(self.ws, "rev-parse", "refs/sb/w/wip^"), head)
        self.assertEqual(git(self.ws, "for-each-ref", "refs/sb/w/heads/sb-wip"), "")
        self.assertFalse(os.path.exists(os.path.join(self.ws, "untracked.txt")))

    def test_dry_run_writes_no_refs(self):
        self.create("d")
        self.commit_in("d", "fd")
        ch = G.git_fetch("d", dry_run=True)
        self.assertTrue(ch)
        self.assertEqual(self.fetched_refs(), "")
        up = I.load("d").upper_dir(self.ws)
        self.assertEqual([f for f in os.listdir(up / ".git") if f.endswith(".bundle")], [])

    def test_non_git_workspace_error(self):
        plain = os.path.join(self.base, "home", "plain")
        os.makedirs(plain)
        r = subprocess.run([sys.executable, "-m", "sb", "create", "p", "-t", "untrusted",
                            "--workspace", plain], cwd=plain, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        with self.assertRaises(G.GitFetchError):
            G.git_fetch("p")


if __name__ == "__main__":
    unittest.main()
