"""M5.4: end-to-end git workflow tests (DESIGN §13 table, one test per row, plus scenarios).

Drives the real CLI (``python3 -m sb``) against real temp git repos and real bwrap
sandboxes with the ``untrusted`` template. Skipped when bwrap, git or user namespaces
are unavailable.
"""
import os
import shutil
import stat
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


@unittest.skipUnless(_bwrap_ok(), "bwrap/git/userns unavailable")
class E2E(unittest.TestCase):
    def setUp(self):
        self.base = tempfile.mkdtemp(dir="/var/tmp", prefix="sbe2e-")
        self.addCleanup(shutil.rmtree, self.base, True)
        self.home = os.path.join(self.base, "home")
        self.ws = os.path.join(self.home, "proj")
        os.makedirs(self.ws)
        self.env = dict(os.environ)
        self.env.update(GITENV)
        self.env.update({"HOME": self.home, "PYTHONPATH": ROOT, "TERM": "dumb",
                         "XDG_DATA_HOME": os.path.join(self.base, "data"),
                         "XDG_CONFIG_HOME": os.path.join(self.base, "config"),
                         "XDG_RUNTIME_DIR": os.path.join(self.base, "run"),
                         "GIT_TERMINAL_PROMPT": "0"})
        os.makedirs(self.env["XDG_RUNTIME_DIR"], mode=0o700)
        self.git("init", "-q", "-b", "main")
        self.write("tracked.txt", "base\n")
        self.write("other.txt", "other\n")
        self.git("add", ".")
        self.git("commit", "-qm", "base")

    # ---- helpers -------------------------------------------------------
    def git(self, *a, check=True, cwd=None):
        r = subprocess.run(["git", "-C", cwd or self.ws, *a], env=self.env,
                           capture_output=True, text=True, timeout=60)
        if check and r.returncode:
            raise AssertionError(f"git {a}: {r.stderr}")
        return r.stdout.strip()

    def write(self, rel, text, mode=None):
        p = os.path.join(self.ws, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(text)
        if mode:
            os.chmod(p, mode)

    def read(self, rel):
        with open(os.path.join(self.ws, rel)) as f:
            return f.read()

    def sb(self, *args, ok=True, stdin=None):
        r = subprocess.run([sys.executable, "-m", "sb", *args], cwd=self.ws, env=self.env,
                           capture_output=True, text=True, timeout=180, input=stdin or "")
        if ok:
            self.assertEqual(r.returncode, 0, f"sb {args}\n{r.stderr}\n{r.stdout}")
        return r

    def create(self, name):
        self.sb("create", name, "-t", "untrusted", "--workspace", self.ws)

    def sh(self, name, script, ok=True):
        """Run a shell snippet in the sandbox (cwd = workspace)."""
        pre = ("export GIT_CONFIG_GLOBAL=/dev/null GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@x "
               "GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@x; ")
        return self.sb("exec", name, "--", "sh", "-c", f"{pre}cd {self.ws} && {script}", ok=ok)

    def upper(self, name):
        from sb import instance as I
        old = dict(os.environ)
        os.environ.update(self.env)
        try:
            return I.load(name).upper_dir(self.ws)
        finally:
            os.environ.clear()
            os.environ.update(old)

    def sb_refs(self):
        out = self.git("for-each-ref", "--format=%(refname)", "refs/sb/")
        return [r for r in out.splitlines() if not r.endswith("/base")]

    # ---- one test per DESIGN §13 table row ------------------------------
    def test_row_tracked_unchanged_applied_as_uncommitted(self):
        self.create("t1")
        self.sh("t1", "echo edited >> tracked.txt")
        self.assertEqual(self.read("tracked.txt"), "base\n")   # real dir untouched
        self.sb("commit", "t1", "--yes")
        self.assertEqual(self.read("tracked.txt"), "base\nedited\n")
        self.assertIn("M tracked.txt", self.git("status", "--porcelain"))  # uncommitted

    def test_row_tracked_modified_in_real_dir_visible(self):
        self.write("tracked.txt", "dirty on host\n")           # uncommitted host edit
        self.create("t2")
        self.sh("t2", "grep -q 'dirty on host' tracked.txt")
        # live, not a snapshot: a later host edit shows through until copied up
        self.write("other.txt", "changed later\n")
        self.sh("t2", "grep -q 'changed later' other.txt")

    def test_row_untracked_not_ignored_visible_and_applied(self):
        self.write("new_host.txt", "hostnew\n")
        self.create("t3")
        self.sh("t3", "grep -q hostnew new_host.txt && echo made > made.txt")
        r = self.sb("commit", "t3", "--yes")
        self.assertIn("made.txt", r.stdout)
        self.assertEqual(self.read("made.txt"), "made\n")
        self.assertIn("?? made.txt", self.git("status", "--porcelain"))

    def test_row_ignored_visible_cow_not_applied_unless_opted_in(self):
        self.write(".gitignore", "build/\n*.log\n")
        self.git("add", ".gitignore")
        self.git("commit", "-qm", "ignore")
        self.write("build/out.bin", "hostbuild\n")
        self.write("x.log", "hostlog\n")
        self.create("t4")
        self.sh("t4", "grep -q hostbuild build/out.bin && echo more >> build/out.bin && "
                      "echo n > build/new.o && echo more >> x.log && echo real > real.txt")
        up = self.upper("t4")
        self.assertTrue((up / "build" / "out.bin").exists())    # writes stay in upper
        self.assertEqual(self.read("build/out.bin"), "hostbuild\n")
        d = self.sb("diff", "t4", "--stat").stdout
        self.assertIn("ignored", d)
        r = self.sb("commit", "t4", "--yes")
        self.assertIn("git-ignored", r.stdout)
        self.assertEqual(self.read("build/out.bin"), "hostbuild\n")
        self.assertFalse(os.path.exists(os.path.join(self.ws, "build", "new.o")))
        self.assertEqual(self.read("x.log"), "hostlog\n")
        self.assertEqual(self.read("real.txt"), "real\n")        # non-ignored is applied
        self.sb("commit", "t4", "--yes", "--include-ignored")
        self.assertEqual(self.read("build/out.bin"), "hostbuild\nmore\n")
        self.assertTrue(os.path.exists(os.path.join(self.ws, "build", "new.o")))
        self.assertEqual(self.read("x.log"), "hostlog\nmore\n")

    def test_row_git_internals_never_applied_and_reset_discards(self):
        self.create("t5")
        hook_cfg = ("mkdir -p .git/hooks && printf '#!/bin/sh\\ntrue\\n' > .git/hooks/pre-commit "
                    "&& chmod +x .git/hooks/pre-commit && printf '[alias]\\n\\tx = status\\n' "
                    ">> .git/config && echo f > f.txt && git add f.txt && git commit -qm c")
        self.sh("t5", hook_cfg)
        cfg = self.read(".git/config")
        head = self.git("rev-parse", "HEAD")
        idx = self.git("status", "--porcelain")
        r = self.sb("commit", "t5", "--yes", "--allow-flagged")  # even when flagged is allowed
        self.assertIn("git internals", r.stdout)
        self.assertFalse(os.path.exists(os.path.join(self.ws, ".git", "hooks", "pre-commit")))
        self.assertEqual(self.read(".git/config"), cfg)
        self.assertEqual(self.git("rev-parse", "HEAD"), head)
        self.assertNotIn("alias", self.read(".git/config"))
        self.assertEqual(self.git("status", "--porcelain").replace("?? f.txt", "").strip(),
                         idx.strip())
        up = self.upper("t5")
        self.assertTrue((up / ".git").exists())
        self.sb("reset", "t5")
        self.assertFalse((up / ".git" / "hooks").exists())
        self.assertFalse((up / ".git" / "config").exists())

    def test_row_sandbox_commits_only_via_git_fetch(self):
        self.create("t6")
        self.sh("t6", "echo c > c.txt && git add c.txt && git commit -qm sbcommit "
                      "&& git tag sbtag")
        head = self.git("rev-parse", "HEAD")
        d = self.sb("diff", "t6").stdout
        self.assertIn("git", d)
        self.assertEqual(self.sb_refs(), [])
        self.assertEqual(self.git("rev-parse", "HEAD"), head)
        r = self.sb("git-fetch", "t6")
        self.assertIn("refs/sb/t6/heads/main", r.stdout)
        self.assertEqual(self.sb_refs(), ["refs/sb/t6/heads/main", "refs/sb/t6/tags/sbtag"])
        self.assertEqual(self.git("show", "refs/sb/t6/heads/main:c.txt"), "c")
        self.assertEqual(self.git("rev-parse", "refs/heads/main"), head)
        self.assertEqual(self.git("tag", "-l"), "")

    def test_row_wip_carries_uncommitted_and_untracked(self):
        self.write(".gitignore", "*.log\n")
        self.git("add", ".gitignore")
        self.git("commit", "-qm", "ign")
        self.create("t7")
        self.sh("t7", "echo mod >> tracked.txt && echo un > untracked.txt && echo l > a.log")
        head = self.git("rev-parse", "HEAD")
        self.sb("git-fetch", "t7", "--wip")
        self.assertIn("refs/sb/t7/wip", self.sb_refs())
        self.assertIn("mod", self.git("show", "refs/sb/t7/wip:tracked.txt"))
        self.assertEqual(self.git("show", "refs/sb/t7/wip:untracked.txt"), "un")
        self.assertEqual(self.git("ls-tree", "refs/sb/t7/wip", "a.log"), "")
        self.assertEqual(self.git("rev-parse", "HEAD"), head)
        self.assertFalse(os.path.exists(os.path.join(self.ws, "untracked.txt")))

    # ---- scenarios -------------------------------------------------------
    def test_a_two_instances_merge(self):
        self.create("a")
        self.create("b")
        self.sh("a", "echo A > fa.txt && git add fa.txt && git commit -qm A")
        self.sh("b", "echo B > fb.txt && git add fb.txt && git commit -qm B")
        head = self.git("rev-parse", "HEAD")
        self.sb("git-fetch", "a")
        self.sb("git-fetch", "b")
        self.assertEqual(self.git("rev-parse", "main"), head)   # real main untouched
        self.git("merge", "-q", "--no-edit", "refs/sb/a/heads/main", "refs/sb/b/heads/main")
        self.assertEqual(self.read("fa.txt"), "A\n")
        self.assertEqual(self.read("fb.txt"), "B\n")

    def test_a_same_file_conflict_is_a_normal_git_conflict(self):
        self.create("a")
        self.create("b")
        self.sh("a", "echo A > same.txt && git add same.txt && git commit -qm A")
        self.sh("b", "echo B > same.txt && git add same.txt && git commit -qm B")
        r1 = self.sb("git-fetch", "a")
        r2 = self.sb("git-fetch", "b")           # no sb error for the conflicting pair
        self.assertEqual((r1.returncode, r2.returncode), (0, 0))
        self.git("merge", "-q", "--no-edit", "refs/sb/a/heads/main")
        m = subprocess.run(["git", "-C", self.ws, "merge", "--no-edit", "refs/sb/b/heads/main"],
                           env=self.env, capture_output=True, text=True)
        self.assertNotEqual(m.returncode, 0)
        self.assertIn("CONFLICT", m.stdout + m.stderr)
        self.assertIn("<<<<<<<", self.read("same.txt"))

    def test_b_hostile_git_internals_never_execute(self):
        self.create("h")
        up = self.upper("h")
        marker = os.path.join(self.base, "PWNED")
        os.makedirs(up / ".git" / "hooks", exist_ok=True)
        for hook in ("pre-commit", "post-checkout", "post-commit", "reference-transaction",
                     "fsmonitor-watchman", "pre-push", "post-merge"):
            p = up / ".git" / "hooks" / hook
            p.write_text(f"#!/bin/sh\ntouch {marker}\n")
            p.chmod(0o755)
        (up / ".git" / "config").write_text(
            f"[core]\n\tfsmonitor = touch {marker}; true\n\tsshCommand = touch {marker}\n"
            f"\thooksPath = {up}/.git/hooks\n\teditor = touch {marker}\n"
            f"[alias]\n\tstatus = !touch {marker}\n\tlog = !touch {marker}\n"
            f"[diff]\n\texternal = touch {marker}\n[filter \"x\"]\n\tclean = touch {marker}\n")
        cfg = self.read(".git/config")
        for args in (("diff", "h"), ("diff", "h", "--stat"), ("commit", "h", "--yes"),
                     ("commit", "h", "--yes", "--allow-flagged"), ("git-fetch", "h"),
                     ("git-fetch", "h", "--wip"), ("reset", "h")):
            self.sb(*args, ok=False)
            self.assertFalse(os.path.exists(marker), f"marker created by sb {args}")
        self.assertEqual(self.read(".git/config"), cfg)
        self.assertFalse(os.path.exists(os.path.join(self.ws, ".git", "hooks", "pre-commit")))

    def test_b_hostile_commit_tree_not_executed(self):
        """Sandbox builds a commit with hook-like / .gitmodules paths; fetch must not run anything."""
        self.create("hc")
        marker = os.path.join(self.base, "PWNED2")
        self.sh("hc",
                f"mkdir -p .githooks sub && printf '#!/bin/sh\\ntouch {marker}\\n' > .githooks/pre-commit "
                f"&& chmod +x .githooks/pre-commit && "
                f"printf '[submodule \"x\"]\\n\\tpath = sub\\n\\turl = ext::sh -c touch {marker}\\n' "
                f"> .gitmodules && git add -f .githooks .gitmodules && git commit -qm hostile")
        r = self.sb("git-fetch", "hc", ok=False)
        self.assertFalse(os.path.exists(marker))
        for hook in ("pre-commit", "post-checkout", "post-merge"):
            self.assertFalse(os.path.exists(os.path.join(self.ws, ".git", "hooks", hook)))
        if r.returncode == 0:   # imported objects only: still nothing checked out or run
            self.assertFalse(os.path.exists(os.path.join(self.ws, ".gitmodules")))
            self.assertFalse(os.path.exists(os.path.join(self.ws, ".githooks")))
        self.assertFalse(os.path.exists(os.path.join(self.ws, ".git", "modules")))

    def test_c_base_pin_survives_amend_and_gc(self):
        self.create("p")
        self.sh("p", "echo c > c.txt && git add c.txt && git commit -qm sbwork")
        old_base = self.git("rev-parse", "HEAD")
        self.assertEqual(self.git("rev-parse", "refs/sb/p/base"), old_base)
        # host rewrites the base and destroys every other reference to it
        self.write("tracked.txt", "amended\n")
        self.git("commit", "-qa", "--amend", "-m", "amended base")
        self.git("reflog", "expire", "--expire=now", "--all")
        self.git("gc", "-q", "--prune=now")
        self.assertEqual(self.git("cat-file", "-t", old_base), "commit")   # pin kept it
        self.sb("git-fetch", "p")
        self.assertEqual(self.git("show", "refs/sb/p/heads/main:c.txt"), "c")
        self.assertEqual(self.git("rev-parse", "refs/sb/p/heads/main~1"), old_base)
        self.git("fsck", "--no-dangling")

    def test_d_branch_switch_drift_warning(self):
        self.create("d")
        r = self.sb("exec", "d", "--", "true")
        self.assertNotIn("is now on", r.stderr)
        self.git("checkout", "-q", "-b", "other")
        r = self.sb("exec", "d", "--", "true")
        self.assertIn("is now on", r.stderr)
        self.assertIn("other", r.stderr)

    def test_e_gitignore_negation(self):
        """`build/*` ignored but `!build/keep.txt` re-included: keep.txt is NOT ignored.

        (With `build/` itself ignored git can never re-include children; that is git's
        own rule and `git check-ignore` classification follows it, so we use `build/*`.)
        """
        self.write(".gitignore", "build/*\n!build/keep.txt\n")
        self.write("build/keep.txt", "keep\n")
        self.git("add", ".gitignore")
        self.git("add", "-f", "build/keep.txt")
        self.git("commit", "-qm", "neg")
        self.create("e")
        self.sh("e", "echo k2 >> build/keep.txt && echo o > build/obj.o && "
                     "mkdir -p build/sub && echo x > build/sub/y")
        self.sb("commit", "e", "--yes")
        self.assertEqual(self.read("build/keep.txt"), "keep\nk2\n")   # negated -> applied
        self.assertFalse(os.path.exists(os.path.join(self.ws, "build", "obj.o")))
        self.assertFalse(os.path.exists(os.path.join(self.ws, "build", "sub", "y")))

    def test_f_deletion_via_whiteout(self):
        """Synthetic whiteout (char dev 0/0) in the upper dir: commit deletes the real file."""
        self.create("w")
        up = self.upper("w")
        os.makedirs(up, exist_ok=True)
        try:
            os.mknod(str(up / "other.txt"), 0o600 | stat.S_IFCHR, os.makedev(0, 0))
        except PermissionError:
            self.skipTest("cannot create whiteout device node")
        self.sb("commit", "w", "--yes")
        self.assertFalse(os.path.exists(os.path.join(self.ws, "other.txt")))
        self.assertIn("D other.txt", self.git("status", "--porcelain"))

    def test_g_double_application_warning(self):
        self.create("g")
        self.sh("g", "echo edit >> tracked.txt && git commit -qam sbedit")
        r = self.sb("commit", "g", "--yes")
        self.assertIn("tracked.txt", r.stdout)
        self.assertIn("unfetched git changes", r.stderr)
        self.assertIn("do not also sb commit", r.stderr)
        self.assertIn("sb git-fetch", r.stderr)
        # the diff summary carries the same pointer, and git-fetch still works afterwards
        self.assertIn("sb git-fetch", self.sb("diff", "g").stdout)
        self.sb("git-fetch", "g")
        self.assertIn("refs/sb/g/heads/main", self.sb_refs())


if __name__ == "__main__":
    unittest.main()
