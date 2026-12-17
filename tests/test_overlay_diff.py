import os
import shutil
import stat
import subprocess
import tempfile
import unittest

from sb.backends.base import LaunchContext, rule_id
from sb.backends.bwrap import BwrapBackend
from sb.overlay import (ADDED, DELETED, DIR_ADDED, MODIFIED, OPAQUE_REPLACED,
                        TYPE_CHANGED, format_diff, is_flagged, walk_upper)
from sb.policy import EnvPolicy, NetPolicy, PathRule, Policy


def write(path, data, mode=None):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb" if isinstance(data, bytes) else "w") as f:
        f.write(data)
    if mode is not None:
        os.chmod(path, mode)


class Base(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory(dir="/var/tmp" if os.path.isdir("/var/tmp") else None)
        self.addCleanup(t.cleanup)
        self.r = os.path.realpath(t.name)
        self.lower = os.path.join(self.r, "lower")
        self.upper = os.path.join(self.r, "upper")
        os.makedirs(self.lower)
        os.makedirs(self.upper)

    def by_path(self, changes):
        return {c.rel_path: c for c in changes}


class Flagging(unittest.TestCase):
    def test_flagged(self):
        for p in [".git/hooks/pre-commit", "sub/.git/hooks/x", ".git/config", ".envrc",
                  ".vscode/tasks.json", ".vscode/settings.json", ".vscode/launch.json",
                  ".claude/settings.json", ".claude/settings.local.json",
                  ".claude/commands/foo.md", ".mcp.json", ".bashrc", ".zshrc", ".profile",
                  ".config/fish/config.fish", "Makefile", "a/package.json", "pyproject.toml",
                  ".pre-commit-config.yaml"]:
            self.assertIsNotNone(is_flagged(p, stat.S_IFREG | 0o644), p)

    def test_not_flagged(self):
        for p in ["src/main.py", "README.md", ".git/HEAD", ".git/objects/ab/cd",
                  ".vscode/extensions.json", ".claude/notes.md", "settings.json"]:
            self.assertIsNone(is_flagged(p, stat.S_IFREG | 0o644), p)

    def test_executable(self):
        self.assertEqual(is_flagged("run.sh", stat.S_IFREG | 0o755), "executable file")
        self.assertIsNone(is_flagged("dir", stat.S_IFDIR | 0o755))
        self.assertIsNone(is_flagged("run.sh", 0o644))


class Synthetic(Base):
    def test_add_modify_unchanged(self):
        write(f"{self.lower}/same", "x\n")
        write(f"{self.lower}/mod", "old\n")
        write(f"{self.upper}/same", "x\n")          # metadata-only copy-up
        write(f"{self.upper}/mod", "new\n")
        write(f"{self.upper}/new/f.txt", "hi\n")
        write(f"{self.upper}/tool", "#!/bin/sh\n", 0o755)
        ch = self.by_path(walk_upper(self.upper, self.lower))
        self.assertNotIn("same", ch)
        self.assertEqual(ch["mod"].kind, MODIFIED)
        self.assertEqual(ch["new"].kind, DIR_ADDED)
        self.assertEqual(ch["new/f.txt"].kind, ADDED)
        self.assertIsNone(ch["new/f.txt"].lower_path)
        self.assertTrue(ch["tool"].is_executable)
        self.assertEqual(ch["tool"].flagged_reason, "executable file")

    def test_type_changed(self):
        write(f"{self.lower}/x", "a")
        os.symlink("target", f"{self.upper}/x")
        ch = self.by_path(walk_upper(self.upper, self.lower))
        self.assertEqual(ch["x"].kind, TYPE_CHANGED)

    def test_whiteout(self):
        write(f"{self.lower}/gone", "a")
        try:
            os.mknod(f"{self.upper}/gone", stat.S_IFCHR | 0o000, os.makedev(0, 0))
        except PermissionError:
            self.skipTest("cannot mknod")
        write(f"{self.upper}/.git/hooks/x", "")  # irrelevant noise
        ch = self.by_path(walk_upper(self.upper, self.lower))
        self.assertEqual(ch["gone"].kind, DELETED)
        self.assertEqual(ch["gone"].lower_path, f"{self.lower}/gone")

    def test_opaque_xattr(self):
        write(f"{self.lower}/d/old", "a")
        os.makedirs(f"{self.upper}/d")
        write(f"{self.upper}/d/fresh", "b")
        try:
            os.setxattr(f"{self.upper}/d", "user.overlay.opaque", b"y")
        except OSError:
            self.skipTest("xattrs unsupported")
        ch = self.by_path(walk_upper(self.upper, self.lower))
        self.assertEqual(ch["d"].kind, OPAQUE_REPLACED)
        self.assertEqual(ch["d/fresh"].kind, ADDED)

    def test_internal_ignored(self):
        write(f"{self.upper}/.wh..wh.orph/x", "")
        self.assertEqual(walk_upper(self.upper, self.lower), [])


class Format(Base):
    def test_text_diff_and_flag(self):
        write(f"{self.lower}/Makefile", "a\nb\n")
        write(f"{self.upper}/Makefile", "a\nc\n")
        write(f"{self.upper}/n.txt", "one\n")
        out = format_diff(walk_upper(self.upper, self.lower))
        self.assertIn("--- a/Makefile", out)
        self.assertIn("-b\n", out)
        self.assertIn("+c\n", out)
        self.assertIn("--- /dev/null", out)
        self.assertIn("[FLAGGED]", out)
        self.assertEqual(sum("[FLAGGED]" in l for l in out.splitlines()), 1)

    def test_binary(self):
        write(f"{self.lower}/b.bin", b"\0\1\2")
        write(f"{self.upper}/b.bin", b"\0\1\2\3")
        ch = walk_upper(self.upper, self.lower)
        self.assertIn("Binary files", format_diff(ch))
        s = format_diff(ch, stat=True)
        self.assertIn("Binary files differ (3 -> 4 bytes)", s)

    def test_stat(self):
        write(f"{self.lower}/f", "a\nb\n")
        write(f"{self.upper}/f", "a\nc\nd\n")
        s = format_diff(walk_upper(self.upper, self.lower), stat=True)
        self.assertIn("+2 -1", s)
        self.assertIn("1 change(s)", s)


def _bwrap_ok():
    if not shutil.which("bwrap"):
        return False
    try:
        return subprocess.run(["bwrap", "--ro-bind", "/", "/", "true"],
                              capture_output=True, timeout=20).returncode == 0
    except Exception:
        return False


@unittest.skipUnless(_bwrap_ok(), "bwrap / user namespaces unavailable")
class RealOverlay(Base):
    def run_overlay(self, script):
        ws = self.lower
        up, wk = os.path.join(self.r, "up"), os.path.join(self.r, "wk")
        os.makedirs(up)
        os.makedirs(wk)
        env = {"HOME": self.r, "PATH": "/usr/bin:/bin", "LANG": "C"}
        p = Policy(name="t", root="permissive", workspace=PathRule(ws, "overlay"), rules=(),
                   net=NetPolicy("none"), env=EnvPolicy(("PATH", "LANG"), {}))
        ctx = LaunchContext(overlays={rule_id(ws): (up, wk)})
        a = BwrapBackend().build_command(p, ["sh", "-c", script], env=env, instance_dirs=ctx)
        r = subprocess.run(a, capture_output=True, text=True, timeout=60)
        if r.returncode != 0 and "overlay" in r.stderr.lower():
            self.skipTest("overlayfs unsupported here: " + r.stderr.strip())
        self.assertEqual(r.returncode, 0, r.stderr)
        return up

    def test_add_modify_delete_opaque(self):
        write(f"{self.lower}/keep", "k\n")
        write(f"{self.lower}/mod", "old\n")
        write(f"{self.lower}/del", "d\n")
        write(f"{self.lower}/dir/a", "a\n")
        write(f"{self.lower}/dir/b", "b\n")
        up = self.run_overlay(
            "cd %s && echo new > added && echo changed > mod && rm del"
            " && rm -r dir && mkdir dir && echo z > dir/z && printf '#!/bin/sh\\n' > run.sh"
            " && chmod +x run.sh && mkdir -p .git/hooks && echo h > .git/hooks/pre-commit"
            % self.lower)
        ch = self.by_path(walk_upper(up, self.lower))
        self.assertNotIn("keep", ch)
        self.assertEqual(ch["added"].kind, ADDED)
        self.assertEqual(ch["mod"].kind, MODIFIED)
        self.assertEqual(ch["del"].kind, DELETED)
        self.assertEqual(ch["dir"].kind, OPAQUE_REPLACED)
        self.assertEqual(ch["dir/z"].kind, ADDED)
        self.assertTrue(ch["run.sh"].is_executable)
        self.assertEqual(ch[".git/hooks/pre-commit"].flagged_reason, "git hook")
        out = format_diff(list(ch.values()))
        self.assertIn("+changed", out)
        self.assertIn("-old", out)
        self.assertIn("-d\n", out)
        # nothing was written to the lower
        self.assertFalse(os.path.exists(f"{self.lower}/added"))


if __name__ == "__main__":
    unittest.main()
