"""M6.3: bind mounts (SRC:DST) end to end through the real CLI + real bwrap.

XDG dirs live under /var/tmp (the sandbox puts a tmpfs on /tmp). Skipped when
bwrap, git or user namespaces are unavailable. Template: ``untrusted``
(allowlist root, so ``/workspace`` can be mounted).
"""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

GITENV = {"GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null",
          "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@x",
          "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@x"}


def _bwrap_ok() -> bool:
    b = shutil.which("bwrap")
    if not b or not shutil.which("git"):
        return False
    try:
        return subprocess.run([b, "--ro-bind", "/", "/", "true"],
                              capture_output=True, timeout=15).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


class Base(unittest.TestCase):
    def setUp(self):
        self.base = tempfile.mkdtemp(dir="/var/tmp", prefix="sbbind-")
        self.addCleanup(shutil.rmtree, self.base, True)
        self.home = os.path.join(self.base, "home")
        self.src = os.path.join(self.base, "src")
        os.makedirs(self.home)
        os.makedirs(self.src)
        self.env = dict(os.environ)
        self.env.update(GITENV)
        self.env.update({"HOME": self.home, "PYTHONPATH": ROOT, "TERM": "dumb",
                         "XDG_DATA_HOME": os.path.join(self.base, "data"),
                         "XDG_CONFIG_HOME": os.path.join(self.base, "config"),
                         "XDG_RUNTIME_DIR": os.path.join(self.base, "run"),
                         "GIT_TERMINAL_PROMPT": "0"})
        os.makedirs(self.env["XDG_RUNTIME_DIR"], mode=0o700)

    def sb(self, *args, ok=True, stdin=None):
        r = subprocess.run([sys.executable, "-m", "sb", *args], cwd=self.base, env=self.env,
                           capture_output=True, text=True, timeout=180, input=stdin or "")
        if ok:
            self.assertEqual(r.returncode, 0, f"sb {args}\n{r.stderr}\n{r.stdout}")
        return r

    def write(self, path, text):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)

    def tree(self, root):
        out = []
        for d, ds, fs in os.walk(root):
            ds[:] = [x for x in ds if x != ".git"]
            out += [os.path.relpath(os.path.join(d, f), root) for f in fs]
        return sorted(out)

    def inst(self, name):
        from sb import instance as I
        old = dict(os.environ)
        os.environ.update(self.env)
        try:
            return I.load(name)
        finally:
            os.environ.clear()
            os.environ.update(old)


@unittest.skipUnless(_bwrap_ok(), "bwrap/git/userns unavailable")
class BindE2E(Base):
    def test_a_overlay_diff_commit_reset(self):
        self.write(os.path.join(self.src, "keep.txt"), "keep\n")
        self.sb("create", "e", "-t", "untrusted", "--workspace", f"{self.src}:/workspace")
        r = self.sb("exec", "e", "--", "sh", "-c", "pwd; echo x > a.txt; cat keep.txt")
        self.assertEqual(r.stdout.split(), ["/workspace", "keep"])
        self.assertFalse(os.path.exists("/workspace/a.txt"))   # never on the host path
        self.assertFalse(os.path.exists(os.path.join(self.src, "a.txt")))
        self.assertIn("a.txt", self.sb("diff", "e").stdout)
        st = self.sb("status", "e").stdout
        self.assertIn(self.src, st)
        self.assertIn("/workspace", st)
        # PATHS are sandbox-relative / sandbox-absolute; traversal is refused
        self.assertEqual(self.sb("commit", "e", "../x", ok=False).returncode, 2)
        self.assertEqual(self.sb("commit", "e", "/etc/passwd", ok=False).returncode, 2)
        self.sb("commit", "e", "/workspace/a.txt", "--yes")
        self.assertEqual(self.tree(self.src), ["a.txt", "keep.txt"])
        self.assertEqual(open(os.path.join(self.src, "a.txt")).read(), "x\n")
        self.sb("exec", "e", "--", "sh", "-c", "echo y > b.txt")
        self.assertIn("b.txt", self.sb("diff", "e").stdout)
        self.sb("reset", "e")
        self.assertIn("no changes", self.sb("diff", "e").stdout)
        self.assertEqual(self.tree(self.src), ["a.txt", "keep.txt"])
        ps = self.sb("ps").stdout
        self.assertIn(f"{self.src} -> /workspace", ps)

    def test_b_absolute_path_artifact_at_original_path(self):
        orig = os.path.join(self.base, "orig")
        copy = os.path.join(self.base, "copy")
        os.makedirs(orig)
        tool = os.path.join(orig, "tool.sh")
        self.write(tool, f'#!/bin/sh\necho "$0"\ncat {orig}/data.txt\n')
        self.write(os.path.join(orig, "data.txt"), "payload\n")
        os.chmod(tool, 0o755)
        shutil.copytree(orig, copy)
        self.sb("create", "b", "-t", "untrusted", "--workspace", f"{copy}:{orig}")
        r = self.sb("exec", "b", "--", f"{orig}/tool.sh")
        self.assertEqual(r.stdout.split(), [f"{orig}/tool.sh", "payload"])
        self.sb("exec", "b", "--", "sh", "-c", "echo more >> data.txt")
        self.sb("commit", "b", "--yes")
        self.assertEqual(open(os.path.join(copy, "data.txt")).read(), "payload\nmore\n")
        self.assertEqual(open(os.path.join(orig, "data.txt")).read(), "payload\n")

    def test_d_deny_secrets_under_mounted_parent(self):
        # the real $HOME (deny-secrets denies ~/.ssh, ~/.aws, ...) mounted elsewhere
        self.write(os.path.join(self.home, ".ssh", "id"), "SECRET\n")
        self.write(os.path.join(self.home, ".env"), "SECRET\n")
        self.write(os.path.join(self.home, "ok.txt"), "ok\n")
        self.sb("create", "d", "-t", "untrusted", "--workspace", self.src)
        self.sb("allow", "d", f"{self.home}:/mnt/h", "--ro")
        r = self.sb("exec", "d", "--", "sh", "-c",
                    "cat /mnt/h/ok.txt; cat /mnt/h/.ssh/id /mnt/h/.env 2>&1; true")
        self.assertIn("ok", r.stdout)
        self.assertNotIn("SECRET", r.stdout + r.stderr)

    def test_e_allow_and_revoke(self):
        data = os.path.join(self.base, "data")
        self.write(os.path.join(data, "f.txt"), "F\n")
        self.sb("create", "e", "-t", "untrusted", "--workspace", self.src)
        self.sb("allow", "e", f"{data}:/data", "--ro")
        r = self.sb("exec", "e", "--", "cat", "/data/f.txt")
        self.assertEqual(r.stdout.strip(), "F")
        self.sb("revoke", "e", "/data")
        r = self.sb("exec", "e", "--", "cat", "/data/f.txt", ok=False)
        self.assertNotEqual(r.returncode, 0)

    def test_f_srt_refuses_remapped(self):
        self.sb("create", "s", "-t", "untrusted", "--workspace", f"{self.src}:/workspace",
                "--backend", "srt")
        r = self.sb("exec", "s", "--", "true", ok=False)
        self.assertNotEqual(r.returncode, 0)
        self.assertRegex(r.stderr.lower(), r"remap|bind|cannot")

    def test_learn_refuses_remapped(self):
        r = self.sb("learn", "--workspace", f"{self.src}:/workspace", "--", "true", ok=False)
        self.assertEqual(r.returncode, 2)
        self.assertIn("not supported", r.stderr)


@unittest.skipUnless(_bwrap_ok(), "bwrap/git/userns unavailable")
class BindGitE2E(Base):
    def git(self, *a, cwd=None):
        r = subprocess.run(["git", "-C", cwd or self.src, *a], env=self.env,
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout.strip()

    def setUp(self):
        super().setUp()
        self.git("init", "-q", "-b", "main")
        self.write(os.path.join(self.src, "tracked.txt"), "base\n")
        self.git("add", ".")
        self.git("commit", "-qm", "base")

    def test_c_git_workflow(self):
        self.sb("create", "g", "-t", "untrusted", "--workspace", f"{self.src}:/workspace")
        base = self.git("rev-parse", "HEAD")
        self.assertEqual(self.git("rev-parse", "refs/sb/g/base"), base)   # pinned in the SOURCE
        self.assertEqual(self.inst("g").state()["git_repo"], self.src)
        self.assertEqual(self.inst("g").state()["workspace_source"], self.src)
        self.sb("exec", "g", "--", "sh", "-c",
                "export GIT_CONFIG_GLOBAL=/dev/null GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@x "
                "GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@x; echo more >> tracked.txt && echo n > new.txt && git add -A && "
                "git commit -qm sbwork && echo loose > loose.txt")
        # git-fetch imports into the source repo
        r = self.sb("git-fetch", "g")
        self.assertIn("refs/sb/g/heads/main", r.stdout)
        self.assertNotEqual(self.git("rev-parse", "refs/sb/g/heads/main"), base)
        self.assertEqual(self.git("log", "-1", "--format=%s", "refs/sb/g/heads/main"), "sbwork")
        self.assertEqual(self.git("rev-parse", "HEAD"), base)             # real HEAD untouched
        # diff shows the git summary; commit skips .git internals and never writes
        # into the sandbox path on the host
        d = self.sb("diff", "g").stdout
        self.assertIn("git internals", d)
        c = self.sb("commit", "g", "--yes")
        self.assertIn("skipped (git internals)", c.stdout)
        self.assertEqual(open(os.path.join(self.src, "loose.txt")).read(), "loose\n")
        self.assertFalse(os.path.exists("/workspace"))
        self.assertEqual(self.git("rev-parse", "HEAD"), base)
        # fork + rebase keep the remap
        self.sb("fork", "g", "g2")
        self.assertEqual(self.inst("g2").state()["workspace_source"], self.src)
        self.assertEqual(self.git("rev-parse", "refs/sb/g2/base"), base)
        self.sb("rebase", "g")
        st = self.sb("status", "g").stdout
        self.assertIn(self.src, st)
        self.assertIn("/workspace", st)
        self.assertEqual(self.sb("exec", "g", "--", "pwd").stdout.strip(), "/workspace")
        # rm unpins the right repo
        self.sb("rm", "g2")
        self.sb("rm", "g")
        refs = self.git("for-each-ref", "--format=%(refname)", "refs/sb/")
        self.assertNotIn("/base", refs)

    def test_hook_removed_with_last_instance(self):
        self.sb("create", "h", "-t", "untrusted", "--workspace", f"{self.src}:/workspace")
        self.sb("git-hook", "install", "--repo", self.src)
        hook = os.path.join(self.src, ".git", "hooks", "post-checkout")
        self.assertTrue(os.path.exists(hook))
        self.sb("rm", "h")
        self.assertFalse(os.path.exists(hook))


if __name__ == "__main__":
    unittest.main()
