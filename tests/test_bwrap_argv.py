from pathlib import Path
import os
import shutil
import subprocess
import tempfile
import unittest

from sb.backends.base import BackendError, LaunchContext, rule_id
from sb.backends.bwrap import BwrapBackend, file_inputs
from sb.policy import EnvPolicy, NetPolicy, PathRule, Policy


def pol(root="allowlist", ws=None, rules=(), net="none", env=None, **kw):
    return Policy(name="t", root=root, workspace=ws, rules=tuple(rules),
                  net=NetPolicy(net), env=env or EnvPolicy(("PATH", "LANG"), {"SB_ACTIVE": "1"}), **kw)


def pairs(argv, flag, n):
    """All argument tuples following ``flag``."""
    return [tuple(argv[i + 1:i + 1 + n]) for i, x in enumerate(argv) if x == flag]


class ArgvBase(unittest.TestCase):
    def setUp(self):
        # not under /tmp: the sandbox puts a tmpfs on /tmp, hiding such paths
        t = tempfile.TemporaryDirectory(dir="/var/tmp" if os.path.isdir("/var/tmp") else None)
        self.addCleanup(t.cleanup)
        self.r = os.path.realpath(t.name)
        self.home = os.path.join(self.r, "home")
        self.ws = os.path.join(self.r, "ws")
        os.makedirs(self.home)
        os.makedirs(self.ws)
        self.env = {"HOME": self.home, "PATH": "/usr/bin:/bin", "LANG": "C", "SECRET": "x"}
        self.be = BwrapBackend()

    def build(self, p, cmd=("true",), **kw):
        return self.be.build_command(p, list(cmd), env=self.env, **kw)


class FileOverlayTests(ArgvBase):
    def setUp(self):
        super().setUp()
        self.source = Path(self.home, ".config", "app.json")
        self.source.parent.mkdir()
        self.source.write_text("host")
        self.scratch = Path(self.r, "scratch")
        self.work = Path(self.r, "work")
        self.scratch.mkdir()
        self.work.mkdir()
        self.dest = self.scratch / ".config/app.json"
        self.path = str(self.source)
        self.ctx = LaunchContext(overlays={rule_id(self.path): (self.ws, str(self.work))},
                                 scratch_home=str(self.scratch))

    def overlay(self, mode="file-overlay", **kw):
        return self.build(pol(rules=[PathRule(self.path, mode)], **kw),
                          instance_dirs=self.ctx)

    def test_atomic_replace_and_delete_persist(self):
        self.assertNotIn(self.path, self.overlay())
        self.assertEqual(self.dest.read_text(), "host")
        replacement = self.dest.with_suffix(".tmp")
        replacement.write_text("guest")
        replacement.replace(self.dest)
        self.overlay()
        self.assertEqual(self.dest.read_text(), "guest")
        self.dest.unlink()
        self.overlay()
        self.assertFalse(self.dest.exists())
        self.assertEqual(self.source.read_text(), "host")

    def test_guest_symlink_is_not_followed(self):
        self.dest.parent.symlink_to(self.ws)
        with self.assertRaises(BackendError):
            self.overlay()
        self.assertFalse(Path(self.ws, self.source.name).exists())

    def test_overlay_type_mismatch(self):
        for mode in ("overlay", "tmp-overlay"):
            with self.assertRaisesRegex(BackendError, "needs a directory"):
                self.overlay(mode)
        for mode in ("file-overlay", "tmp-file-overlay"):
            with self.assertRaisesRegex(BackendError, "needs a regular file"):
                self.build(pol(rules=[PathRule(self.ws, mode)]))

    def test_preview_does_not_seed(self):
        self.ctx.preview = True
        self.overlay()
        self.overlay("tmp-file-overlay")
        self.assertFalse(self.dest.exists())
        self.assertFalse(list(self.work.iterdir()))

    def test_permissive_copy(self):
        self.ctx.scratch_home = None
        argv = self.overlay(root="permissive")
        private = self.work / "data"
        self.assertIn((str(private), self.path), pairs(argv, "--bind", 2))
        private.write_text("guest")
        self.overlay(root="permissive")
        self.assertEqual(private.read_text(), "guest")
        self.assertEqual(self.source.read_text(), "host")

    def test_tmp_file_inputs(self):
        for flag in ("--bind-data", "--file"):
            argv = self.overlay("tmp-file-overlay")
            with file_inputs(argv) as (fd,):
                self.assertIn((str(fd), self.path), pairs(argv, flag, 2))
                self.assertEqual(os.read(fd, 10), b"host")
            with self.assertRaises(OSError):
                os.fstat(fd)
            self.ctx.scratch_home = None

    def test_parent_overlay_handles_child(self):
        parent = str(self.source.parent)
        self.ctx.overlays[rule_id(parent)] = (self.ws, str(self.work))
        argv = self.build(pol(rules=[PathRule(parent, "overlay"), PathRule(self.path, "file-overlay")]),
                          instance_dirs=self.ctx)
        self.assertNotIn(self.path, argv)
        self.assertFalse(self.dest.exists())


class GoldenArgv(ArgvBase):
    def test_flags_and_env(self):
        a = self.build(pol(ws=PathRule(self.ws, "rw")), ("echo", "hi"))
        self.assertEqual(a[0], "bwrap")
        for f in ("--unshare-all", "--unshare-pid", "--die-with-parent", "--new-session", "--clearenv"):
            self.assertIn(f, a)
        self.assertNotIn("--share-net", a)
        self.assertEqual(a[-3:], ["--", "echo", "hi"])
        self.assertEqual(pairs(a, "--chdir", 1), [(self.ws,)])
        sets = dict(pairs(a, "--setenv", 2))
        self.assertEqual(sets["LANG"], "C")
        self.assertEqual(sets["SB_ACTIVE"], "1")
        self.assertEqual(sets["HOME"], self.home)
        self.assertNotIn("SECRET", sets)
        self.assertLess(a.index("--clearenv"), a.index("--setenv"))

    def test_net_full(self):
        a = self.build(pol(net="full"))
        self.assertIn("--share-net", a)
        self.assertIn(("/etc/resolv.conf", "/etc/resolv.conf"), pairs(a, "--ro-bind-try", 2))
        b = self.build(pol(net="none"))
        self.assertNotIn(("/etc/resolv.conf", "/etc/resolv.conf"), pairs(b, "--ro-bind-try", 2))

    def test_allowlist_base(self):
        a = self.build(pol())
        self.assertIn(("/dev",), pairs(a, "--dev", 1))
        self.assertIn(("/proc",), pairs(a, "--proc", 1))
        self.assertIn(("/tmp",), pairs(a, "--tmpfs", 1))
        self.assertIn((self.home,), pairs(a, "--tmpfs", 1))
        self.assertNotIn(("/", "/"), pairs(a, "--ro-bind", 2))
        self.assertIn(("/usr", "/usr"), pairs(a, "--ro-bind", 2))
        if os.path.islink("/bin"):
            self.assertIn((os.readlink("/bin"), "/bin"), pairs(a, "--symlink", 2))

    def test_permissive_base(self):
        a = self.build(pol(root="permissive"))
        self.assertEqual(pairs(a, "--ro-bind", 2)[0], ("/", "/"))
        self.assertNotIn((self.home,), pairs(a, "--tmpfs", 1))

    def test_scratch_home(self):
        sh = os.path.join(self.r, "scratch")
        a = self.build(pol(), instance_dirs=LaunchContext(scratch_home=sh))
        self.assertIn((sh, self.home), pairs(a, "--bind", 2))
        self.assertNotIn((self.home,), pairs(a, "--tmpfs", 1))

    def test_modes(self):
        ro = os.path.join(self.home, "ro"); rw = os.path.join(self.home, "rw")
        ov = self.ws; to = os.path.join(self.home, "to")
        for d in (ro, rw, to):
            os.makedirs(d)
        up, wk = os.path.join(self.r, "up"), os.path.join(self.r, "wk")
        ctx = LaunchContext(overlays={rule_id(ov): (up, wk)})
        p = pol(ws=PathRule(ov, "overlay"), rules=[PathRule(ro, "ro"), PathRule(rw, "rw"),
                                                    PathRule(to, "tmp-overlay")])
        a = self.build(p, instance_dirs=ctx)
        self.assertIn((ro, ro), pairs(a, "--ro-bind", 2))
        self.assertIn((rw, rw), pairs(a, "--bind", 2))
        self.assertIn((up, wk, ov), pairs(a, "--overlay", 3))
        self.assertIn((ov,), pairs(a, "--overlay-src", 1))
        self.assertIn((to,), pairs(a, "--tmp-overlay", 1))
        # --overlay-src immediately precedes its overlay
        i = a.index("--overlay")
        self.assertEqual(a[i - 2], "--overlay-src")

    def test_overlay_without_dirs_fails_closed(self):
        with self.assertRaises(BackendError):
            self.build(pol(ws=PathRule(self.ws, "overlay")))

    def test_deny_dir_and_file_and_missing(self):
        d = os.path.join(self.ws, "secretdir"); os.makedirs(d)
        f = os.path.join(self.ws, "secret.txt"); open(f, "w").close()
        miss = os.path.join(self.ws, "nope")
        p = pol(ws=PathRule(self.ws, "rw"),
                rules=[PathRule(d, "deny"), PathRule(f, "deny"), PathRule(miss, "deny")])
        a = self.build(p)
        self.assertIn((d,), pairs(a, "--tmpfs", 1))
        self.assertIn(("/dev/null", f), pairs(a, "--ro-bind", 2))
        self.assertFalse(any(miss in x for x in a))

    def test_deny_in_empty_home_is_noop(self):
        d = os.path.join(self.home, ".ssh"); os.makedirs(d)
        a = self.build(pol(rules=[PathRule(d, "deny")]))
        self.assertNotIn((d,), pairs(a, "--tmpfs", 1))

    def test_deny_permissive_masks_home(self):
        d = os.path.join(self.home, ".ssh"); os.makedirs(d)
        a = self.build(pol(root="permissive", rules=[PathRule(d, "deny")]))
        self.assertIn((d,), pairs(a, "--tmpfs", 1))

    def test_deny_glob(self):
        env = os.path.join(self.ws, "sub", ".env.local")
        os.makedirs(os.path.dirname(env)); open(env, "w").close()
        p = pol(ws=PathRule(self.ws, "rw"), rules=[PathRule("**/.env*", "deny")])
        a = self.build(p)
        self.assertIn(("/dev/null", env), pairs(a, "--ro-bind", 2))

    def test_depth_ordering(self):
        deep = os.path.join(self.ws, "a", "b"); os.makedirs(deep)
        p = pol(ws=PathRule(self.ws, "rw"),
                rules=[PathRule(deep, "ro"), PathRule(os.path.join(self.ws, "a"), "rw")])
        a = self.build(p)
        # mount destinations in argv order: shallow -> deep
        dests = [a[i + 2] for i, x in enumerate(a)
                 if x in ("--bind", "--ro-bind") and a[i + 2].startswith(self.ws)]
        self.assertEqual(dests, [self.ws, os.path.join(self.ws, "a"), deep])

    def test_ro_under_rw_kept_but_ro_under_ro_dropped_in_permissive(self):
        sub = os.path.join(self.ws, "sub"); os.makedirs(sub)
        a = self.build(pol(root="permissive", ws=PathRule(self.ws, "rw"), rules=[PathRule(sub, "ro")]))
        self.assertIn((sub, sub), pairs(a, "--ro-bind", 2))
        other = os.path.join(self.r, "other"); os.makedirs(other)
        b = self.build(pol(root="permissive", rules=[PathRule(other, "ro")]))
        self.assertNotIn((other, other), pairs(b, "--ro-bind", 2))

    def test_path_symlink_resolved(self):
        real = os.path.join(self.r, "opt", "tool", "bin"); os.makedirs(real)
        open(os.path.join(real, "t"), "w").close()
        pd = os.path.join(self.home, ".local", "bin"); os.makedirs(pd)
        os.symlink(os.path.join(real, "t"), os.path.join(pd, "t"))
        self.env["PATH"] = pd
        a = self.build(pol(rules=[PathRule("@PATH", "ro")]))
        self.assertIn((pd, pd), pairs(a, "--ro-bind", 2))
        self.assertIn((real, real), pairs(a, "--ro-bind", 2))

    def _linked(self):
        """~/.claude -> ../dot/llm/claude (relative, via a chain)."""
        real = os.path.join(self.home, "dot", "llm", "claude"); os.makedirs(real)
        mid = os.path.join(self.home, "dot", "mid")
        os.symlink(real, mid)
        link = os.path.join(self.home, ".claude")
        os.symlink(os.path.join("dot", "mid"), link)
        return link, real

    def test_mask_below_symlinked_overlay(self):
        link, real = self._linked()
        sessions = os.path.join(real, "sessions")
        os.mkdir(sessions)
        a = self.build(pol(rules=[PathRule(link, "tmp-overlay"),
                                  PathRule(os.path.join(link, "sessions"), "deny")]))
        self.assertIn((sessions,), pairs(a, "--tmpfs", 1))
        self.assertLess(a.index("--tmp-overlay"), a.index(sessions))

    def test_symlink_rule_allowlist(self):
        link, real = self._linked()
        a = self.build(pol(rules=[PathRule(link, "rw")]))
        self.assertIn((real, real), pairs(a, "--bind", 2))
        self.assertNotIn((real, link), pairs(a, "--bind", 2))
        self.assertIn((real, link), pairs(a, "--symlink", 2))
        # ancestor of the target is not exposed
        self.assertNotIn((os.path.join(self.home, "dot"),) * 2, pairs(a, "--bind", 2))
        self.assertLess(a.index(real), a.index("--symlink", a.index(real)))

    def test_symlink_rule_permissive_no_symlink_emitted(self):
        link, real = self._linked()
        a = self.build(pol(root="permissive", rules=[PathRule(link, "rw")]))
        self.assertIn((real, real), pairs(a, "--bind", 2))
        self.assertEqual([p for p in pairs(a, "--symlink", 2) if p[1] == link], [])

    def test_symlink_rule_under_mounted_tree(self):
        link, real = self._linked()
        a = self.build(pol(root="permissive", rules=[PathRule(self.home, "rw"), PathRule(link, "ro")]))
        self.assertNotIn(link, [x for p in pairs(a, "--ro-bind", 2) for x in p])

    def test_symlink_deny(self):
        link, real = self._linked()
        a = self.build(pol(root="permissive", rules=[PathRule(link, "deny")]))
        self.assertIn((real,), pairs(a, "--tmpfs", 1))
        self.assertNotIn((link,), pairs(a, "--tmpfs", 1))

    def test_symlink_overlay_uses_link_rule_id(self):
        link, real = self._linked()
        ctx = LaunchContext(overlays={rule_id(link): ("/u", "/w")})
        a = self.build(pol(root="permissive", rules=[PathRule(link, "overlay")]), instance_dirs=ctx)
        self.assertIn(("/u", "/w", real), pairs(a, "--overlay", 3))

    def test_seccomp_and_no_command(self):
        a = self.build(pol(), seccomp_fd=7)
        self.assertEqual(pairs(a, "--seccomp", 1), [("7",)])
        self.assertNotIn("--seccomp", self.build(pol()))
        with self.assertRaises(BackendError):
            self.build(pol(), cmd=())

    def test_missing_workspace_errors(self):
        with self.assertRaises(BackendError):
            self.build(pol(ws=PathRule(os.path.join(self.r, "gone"), "rw")))


def _bwrap_ok():
    if not shutil.which("bwrap"):
        return False
    try:
        return subprocess.run(["bwrap", "--ro-bind", "/", "/", "true"],
                              capture_output=True, timeout=20).returncode == 0
    except Exception:
        return False


@unittest.skipUnless(_bwrap_ok(), "bwrap / user namespaces unavailable")
class Integration(ArgvBase):
    def run_sb(self, p, script, **kw):
        a = self.build(p, ("sh", "-c", script), **kw)
        return subprocess.run(a, capture_output=True, text=True, timeout=60)

    def policy(self, root, **kw):
        rules = list(kw.pop("rules", [])) + [PathRule("/usr", "ro")]
        return pol(root=root, ws=PathRule(self.ws, "rw"), rules=rules, **kw)

    def test_workspace_writable_outside_not(self):
        outside = os.path.join(self.r, "outside"); os.makedirs(outside)
        for root in ("allowlist", "permissive"):
            with self.subTest(root=root):
                p = pol(root=root, ws=PathRule(self.ws, "rw"), rules=[PathRule(outside, "ro")])
                r = self.run_sb(p, f"echo hi > {self.ws}/f && ! (echo x > {outside}/f) 2>/dev/null")
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertTrue(os.path.exists(os.path.join(self.ws, "f")))
                self.assertFalse(os.path.exists(os.path.join(outside, "f")))

    def test_symlinked_rule_path(self):
        real = os.path.join(self.r, "dot", "claude"); os.makedirs(real)
        open(os.path.join(real, "cfg"), "w").write("c")
        open(os.path.join(self.r, "dot", "other"), "w").write("o")
        link = os.path.join(self.home, ".claude")
        os.symlink(os.path.join("..", "dot", "claude"), link)
        for root in ("allowlist", "permissive"):
            with self.subTest(root=root):
                p = self.policy(root, rules=[PathRule(link, "rw")])
                r = self.run_sb(p, f"cat {link}/cfg && echo n > {link}/new")
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertTrue(os.path.exists(os.path.join(real, "new")))
                os.unlink(os.path.join(real, "new"))
        p = self.policy("allowlist", rules=[PathRule(link, "rw")])
        r = self.run_sb(p, f"! test -e {self.r}/dot/other")
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_deny_hides_file(self):
        f = os.path.join(self.ws, "secret"); open(f, "w").write("s3cret")
        p = pol(root="permissive", ws=PathRule(self.ws, "rw"), rules=[PathRule(f, "deny")])
        r = self.run_sb(p, f"[ \"$(cat {f})\" = '' ]")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(open(f).read(), "s3cret")

    def test_net_none_blocks(self):
        r = self.run_sb(pol(root="permissive", ws=PathRule(self.ws, "rw")),
                        "tail -n +3 /proc/net/dev | grep -v '^ *lo:' | grep -q . && exit 1 || exit 0")
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_overlay_captures_writes(self):
        open(os.path.join(self.ws, "a"), "w").write("lower")
        up, wk = os.path.join(self.r, "up"), os.path.join(self.r, "wk")
        os.makedirs(up); os.makedirs(wk)
        ctx = LaunchContext(overlays={rule_id(self.ws): (up, wk)})
        p = pol(root="permissive", ws=PathRule(self.ws, "overlay"))
        r = self.run_sb(p, "echo new > a", instance_dirs=ctx)
        if r.returncode != 0 and "overlay" in r.stderr.lower():
            self.skipTest("overlayfs unsupported here: " + r.stderr.strip())
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(open(os.path.join(self.ws, "a")).read(), "lower")
        self.assertEqual(open(os.path.join(up, "a")).read(), "new\n")


if __name__ == "__main__":
    unittest.main()
