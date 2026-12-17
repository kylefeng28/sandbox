"""M5.5: managed post-checkout hook (real temp git repos in /var/tmp)."""
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from sb import githook

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HAVE_GIT = shutil.which("git") is not None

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
WARN = "you switched branches while sandboxes are attached"


@unittest.skipUnless(HAVE_GIT, "git unavailable")
class GitHookTest(unittest.TestCase):
    def setUp(self):
        self.base = tempfile.mkdtemp(dir="/var/tmp", prefix="sbhook-")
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
        p = mock.patch.dict(os.environ, self.env, clear=False)
        p.start()
        self.addCleanup(p.stop)
        self.tpl = os.path.join(self.base, "t.toml")
        with open(self.tpl, "w") as f:
            f.write(TEMPLATE)
        self.git("init", "-q", "-b", "main")
        with open(os.path.join(self.repo, "a.txt"), "w") as f:
            f.write("one\n")
        self.git("add", ".")
        self.git("commit", "-q", "-m", "one")
        self.hook = os.path.join(self.repo, ".git", "hooks", "post-checkout")
        # `other` differs from main: `git checkout -b` at the same commit has
        # $1 == $2 (nothing changes in the tree), so the hook stays quiet there.
        self.git("checkout", "-q", "-b", "other")
        self.git("commit", "-q", "--allow-empty", "-m", "two")
        self.git("checkout", "-q", "main")

    def git(self, *args, check=True):
        r = subprocess.run(["git", "-C", self.repo, *args], env=self.env,
                           capture_output=True, text=True)
        if check:
            self.assertEqual(r.returncode, 0, r.stderr)
        return r

    def sb(self, *args):
        return subprocess.run([sys.executable, "-m", "sb", *args], env=self.env,
                              cwd=self.repo, capture_output=True, text=True, timeout=60)

    def create(self, name="i1"):
        r = self.sb("create", name, "-t", self.tpl, "--workspace", self.repo)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r

    def pin(self, name="i1"):
        self.git("update-ref", f"refs/sb/{name}/base", "HEAD")

    def read(self, path=None):
        with open(path or self.hook) as f:
            return f.read()

    # ---- create ----
    def test_noninteractive_create_warns_and_hints(self):
        r = self.create()
        self.assertIn("do not switch branches", r.stderr)
        self.assertIn(f"sb git-hook install --repo {self.repo}", r.stderr)
        self.assertFalse(os.path.exists(self.hook))

    def test_interactive_yes_installs(self):
        githook.warn_and_offer(self.repo, "i1", True, prompt=lambda q: "y")
        self.assertIn(githook.BEGIN, self.read())
        self.assertTrue(os.access(self.hook, os.X_OK))

    def test_interactive_no_and_eof(self):
        githook.warn_and_offer(self.repo, "i1", True, prompt=lambda q: "n")
        githook.warn_and_offer(self.repo, "i1", True, prompt=lambda q: "")

        def eof(q):
            raise EOFError
        githook.warn_and_offer(self.repo, "i1", True, prompt=eof)
        self.assertFalse(os.path.exists(self.hook))

    def test_prompt_text(self):
        seen = []
        githook.warn_and_offer(self.repo, "i1", True, prompt=lambda q: seen.append(q) or "n")
        self.assertIn(f"Install a post-checkout hook in {self.repo} that warns if you "
                      "switch branches while sandboxes are attached? [y/N]", seen[0])

    # ---- behaviour of the hook ----
    def test_hook_warns_on_branch_switch(self):
        githook.install(self.repo)
        self.pin()
        r = self.git("checkout", "other")
        self.assertIn(WARN, r.stderr)
        self.assertIn(": i1.", r.stderr)
        r = self.git("switch", "main")
        self.assertIn(WARN, r.stderr)

    def test_file_checkout_and_no_pins_silent(self):
        githook.install(self.repo)
        self.pin()
        r = self.git("checkout", "--", "a.txt")
        self.assertNotIn(WARN, r.stderr)
        self.git("update-ref", "-d", "refs/sb/i1/base")
        r = self.git("checkout", "other")
        self.assertNotIn("sb:", r.stderr)

    def test_odd_names_not_echoed(self):
        githook.install(self.repo)
        self.pin()
        self.git("update-ref", "refs/sb/$(touch pwn)/base", "HEAD", check=False)
        self.git("update-ref", "refs/sb/Bad;x/base", "HEAD", check=False)
        self.git("update-ref", "refs/sb/-dash/base", "HEAD", check=False)
        r = self.git("checkout", "other")
        self.assertIn(": i1.", r.stderr)
        for bad in ("pwn", "Bad", "dash"):
            self.assertNotIn(bad, r.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.repo, "pwn")))

    # ---- install safety ----
    def test_existing_hook_preserved(self):
        os.makedirs(os.path.dirname(self.hook), exist_ok=True)
        with open(self.hook, "w") as f:
            f.write("#!/bin/sh\necho user-hook-ran >&2\n")
        os.chmod(self.hook, 0o750)
        githook.install(self.repo)
        text = self.read()
        self.assertTrue(text.startswith("#!/bin/sh\necho user-hook-ran"))
        self.assertEqual(stat.S_IMODE(os.stat(self.hook).st_mode), 0o750)
        self.pin()
        r = self.git("checkout", "other")
        self.assertIn("user-hook-ran", r.stderr)
        self.assertIn(WARN, r.stderr)

    def test_unsafe_existing_hooks_refused(self):
        os.makedirs(os.path.dirname(self.hook), exist_ok=True)
        for content in ("#!/usr/bin/python3\nprint(1)\n",
                        "echo no shebang\n",
                        "#!/bin/sh\necho hi\nexec other-tool \"$@\"\n"):
            with open(self.hook, "w") as f:
                f.write(content)
            with self.assertRaises(githook.GitHookError) as cm:
                githook.install(self.repo)
            self.assertIn(githook.BEGIN, str(cm.exception))  # manual instructions
            self.assertEqual(self.read(), content)

    def test_symlinked_hook_refused(self):
        os.makedirs(os.path.dirname(self.hook), exist_ok=True)
        target = os.path.join(self.base, "target")
        with open(target, "w") as f:
            f.write("#!/bin/sh\n")
        os.symlink(target, self.hook)
        with self.assertRaises(githook.GitHookError):
            githook.install(self.repo)
        self.assertEqual(self.read(target), "#!/bin/sh\n")

    def test_hookspath_honored(self):
        hp = os.path.join(self.base, "shared-hooks")
        self.git("config", "core.hooksPath", hp)
        githook.install(self.repo)
        self.assertIn(githook.BEGIN, self.read(os.path.join(hp, "post-checkout")))
        self.assertFalse(os.path.exists(self.hook))
        self.assertIn("core.hooksPath", githook.status(self.repo)["note"])

    def test_idempotent(self):
        githook.install(self.repo)
        first = self.read()
        githook.install(self.repo)
        self.assertEqual(self.read(), first)
        self.assertEqual(first.count(githook.BEGIN), 1)

    # ---- uninstall / rm ----
    def test_uninstall_removes_only_our_block(self):
        os.makedirs(os.path.dirname(self.hook), exist_ok=True)
        orig = "#!/bin/bash\necho mine\n"
        with open(self.hook, "w") as f:
            f.write(orig)
        githook.install(self.repo)
        self.assertTrue(githook.uninstall(self.repo))
        self.assertEqual(self.read(), orig)
        self.assertFalse(githook.uninstall(self.repo))

    def test_uninstall_deletes_file_we_created(self):
        githook.install(self.repo)
        githook.uninstall(self.repo)
        self.assertFalse(os.path.exists(self.hook))

    def test_rm_removes_block_after_last_pin(self):
        self.create("i1")
        self.create("i2")
        githook.install(self.repo)
        self.assertEqual(self.sb("rm", "i1").returncode, 0)
        self.assertTrue(os.path.exists(self.hook))
        self.assertEqual(self.sb("rm", "i2").returncode, 0)
        self.assertFalse(os.path.exists(self.hook))

    def test_rm_never_touches_foreign_hook(self):
        os.makedirs(os.path.dirname(self.hook), exist_ok=True)
        content = "#!/bin/sh\necho mine\n"
        with open(self.hook, "w") as f:
            f.write(content)
        self.create("i1")
        self.assertEqual(self.sb("rm", "i1").returncode, 0)
        self.assertEqual(self.read(), content)

    # ---- CLI ----
    def test_cli_install_status_uninstall(self):
        r = self.sb("git-hook", "status", "--repo", self.repo)
        self.assertIn("installed: no", r.stdout)
        self.assertEqual(self.sb("git-hook", "install", "--repo", self.repo).returncode, 0)
        self.pin()
        r = self.sb("git-hook", "status", "--repo", self.repo)
        self.assertIn("installed: yes", r.stdout)
        self.assertIn(self.hook, r.stdout)
        self.assertIn("i1", r.stdout)
        r = self.sb("git-hook", "uninstall", "--repo", self.repo)
        self.assertEqual(r.returncode, 0)
        self.assertFalse(os.path.exists(self.hook))


if __name__ == "__main__":
    unittest.main()
