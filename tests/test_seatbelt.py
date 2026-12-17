"""Seatbelt backend: golden SBPL tests (any platform) + real sandbox-exec tests (darwin)."""
import contextlib
import glob
import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from sb import cli
from sb.backends.base import BackendError, LaunchContext
from sb.backends.seatbelt import SeatbeltBackend, glob_to_regex
from sb.policy import EnvPolicy, Limits, NetPolicy, PathRule, Policy

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TMP = "/opt/sbtest-tmp"   # fake per-run temp dir for golden profiles
ENV = {"PATH": "/opt/sbtest-bin", "HOME": "/opt/sbtest-home"}


def rule(path, mode, **kw):
    return PathRule(path=path, mode=mode, source="t", **kw)


def pol(*rules, root="allowlist", net="none", workspace=None, **kw):
    return Policy(name="t", root=root, rules=tuple(rules), net=NetPolicy(net),
                  workspace=workspace, **kw)


def profile(p, **kw):
    return SeatbeltBackend(create_tmp=False).profile(p, ENV, TMP, **kw)


class GoldenProfile(unittest.TestCase):
    def test_header_and_default_deny(self):
        s = profile(pol())
        self.assertTrue(s.startswith("(version 1)\n(deny default)\n"))
        for needle in ('(subpath "/usr/lib")', '(subpath "/System/Library")', '(subpath "/bin")',
                       '(literal "/dev/null")', "(allow file-read-metadata)",
                       f'(subpath "{TMP}")'):
            self.assertIn(needle, s)
        self.assertNotIn("(allow network*)", s)

    def test_allowlist_vs_permissive_root(self):
        self.assertNotIn("(allow file-read*)\n", profile(pol(root="allowlist")))
        self.assertIn("\n(allow file-read*)\n", profile(pol(root="permissive")))

    def test_net_modes(self):
        self.assertNotIn("network*", profile(pol(net="none")))
        self.assertIn("(allow network*)", profile(pol(net="full")))

    def test_ro_rw_deny_rules_and_order(self):
        s = profile(pol(rule("/opt/sbtest/a", "rw"), rule("/opt/sbtest/a/ro", "ro"),
                        rule("/opt/sbtest/a/ro/x", "rw"), rule("/opt/sbtest/a/deny", "deny")))
        self.assertIn('; rw /opt/sbtest/a\n(allow file-read* file-write*\n    (subpath "/opt/sbtest/a"))', s)
        self.assertIn('(allow file-read*\n    (subpath "/opt/sbtest/a/ro"))\n'
                      '(deny file-write*\n    (subpath "/opt/sbtest/a/ro"))', s)
        self.assertIn('(deny file-read* file-write*\n    (subpath "/opt/sbtest/a/deny"))', s)
        # last match wins in SBPL: shallow -> deep emission means deepest rule wins
        order = [s.index(f"; {m} /opt/sbtest/a{x}") for m, x in
                 (("rw", ""), ("ro", "/ro"), ("deny", "/deny"), ("rw", "/ro/x"))]
        self.assertEqual(order[0], min(order))
        self.assertLess(s.index("; ro /opt/sbtest/a/ro"), s.index("; rw /opt/sbtest/a/ro/x"))

    def test_glob_deny_is_regex_and_last(self):
        s = profile(pol(rule("/opt/sbtest/w/**/.env*", "deny"), rule("/opt/sbtest/w", "rw")))
        self.assertIn("(regex #", s)
        self.assertGreater(s.index("glob denies always win"), s.index("; rw /opt/sbtest/w"))
        self.assertEqual(glob_to_regex("/a/*.pem"), r"^/a/[^/]*\.pem(/.*)?$")
        self.assertEqual(glob_to_regex("/a/**/x"), r"^/a/.*/x(/.*)?$")

    def test_glob_non_deny_rejected(self):
        with self.assertRaises(BackendError):
            profile(pol(rule("/opt/sbtest/*.txt", "rw")))

    def test_remapped_rule_fails_closed(self):
        with self.assertRaisesRegex(BackendError, "cannot remap"):
            profile(pol(rule("/opt/sbtest/dst", "rw", src="/opt/sbtest/src")))


    def test_limits_and_seccomp_rejected(self):
        be = SeatbeltBackend(create_tmp=False)
        with self.assertRaises(BackendError):
            be.build_command(pol(limits=Limits(memory="1G")), ["true"], env=ENV)
        with self.assertRaises(BackendError):
            be.build_command(pol(), ["true"], env=ENV, seccomp_fd=3)

    def test_scrubbed_env_and_argv(self):
        env = dict(ENV, AWS_SECRET_ACCESS_KEY="s3cr3t", LANG="C", FOO="bar")
        p = pol(env=EnvPolicy(allow=("PATH", "LANG", "AWS_SECRET_ACCESS_KEY"),
                              set={"SB_X": "1"}))
        pdir = tempfile.mkdtemp(prefix="sbprof-")
        self.addCleanup(shutil.rmtree, pdir, True)
        with SeatbeltBackend(create_tmp=False, profile_dir=pdir) as be:
            argv = be.build_command(p, ["echo", "hi"], env=env)
            self.assertTrue(os.path.exists(be.last_profile_path))
            self.assertEqual(argv[4:8], ["/usr/bin/sandbox-exec", "-f", be.last_profile_path, "env"])
            self.assertIn("-i", argv)
            joined = " ".join(argv)
            self.assertIn("LANG=C", joined)
            self.assertIn("SB_X=1", joined)
            self.assertIn("TMPDIR=", joined)
            self.assertNotIn("s3cr3t", joined)   # secret-looking name not allowed through
            self.assertNotIn("FOO=bar", joined)
            self.assertEqual(argv[-2:], ["echo", "hi"])
            path = be.last_profile_path
        # M7.4: the profile is kept after cleanup on purpose (debugging)
        self.assertTrue(os.path.exists(path))

    def test_symlinked_rule_path_adds_real_path(self):
        with tempfile.TemporaryDirectory() as d:
            real = os.path.join(os.path.realpath(d), "real")
            os.mkdir(real)
            link = os.path.join(d, "link")
            os.symlink(real, link)
            s = profile(pol(rule(link, "rw")))
            self.assertIn(f'(subpath "{real}")', s)

    def test_existing_file_uses_literal(self):
        with tempfile.NamedTemporaryFile() as f:
            s = profile(pol(rule(f.name, "ro")))
            self.assertIn(f'(literal "{os.path.realpath(f.name)}")', s)

    def test_check_backend_capabilities(self):
        from sb import explain
        codes = lambda p: {i.code for i in explain.check_backend(p, "seatbelt") if i.severity == "error"}
        self.assertEqual(codes(pol(root="allowlist", net="full")), set())
        self.assertEqual(codes(pol(rule("/a", "overlay"), rule("/b", "tmp-overlay"))), {"overlay"})
        self.assertIn("path_remap", codes(pol(rule("/a", "rw", src="/b"))))
        self.assertIn("rlimits", codes(pol(limits=Limits(memory="1G"))))


# ---------------------------------------------------------------- real sandbox-exec
def _sandbox_ok() -> bool:
    if sys.platform != "darwin" or not os.path.exists("/usr/bin/sandbox-exec"):
        return False
    try:
        r = subprocess.run(["/usr/bin/sandbox-exec", "-p", "(version 1)(allow default)",
                            "/usr/bin/true"], capture_output=True, timeout=30)
        return r.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


TEMPLATE = """
name = "sbk-itest"
backend = "seatbelt"
root = "{root}"

[workspace]
path = "{ws}"
mode = "rw"

[net]
mode = "{net}"

[[path]]
path = "/usr"
mode = "ro"
[[path]]
path = "/bin"
mode = "ro"
[[path]]
path = "/sbin"
mode = "ro"
[[path]]
path = "{ro}"
mode = "ro"
[[path]]
path = "{secret}"
mode = "deny"

[env]
allow = ["PATH", "HOME", "TERM"]
"""


@unittest.skipUnless(_sandbox_ok(), "needs macOS sandbox-exec")
class SeatbeltReal(unittest.TestCase):
    def setUp(self):
        self.base = os.path.realpath(tempfile.mkdtemp(dir="/var/tmp", prefix="sbsbk-"))
        self.addCleanup(shutil.rmtree, self.base, True)
        self.ws = os.path.join(self.base, "ws")
        self.ro = os.path.join(self.base, "ro")
        self.outside = os.path.join(self.base, "outside")
        for d in (self.ws, self.ro, self.outside):
            os.makedirs(d)
        self.secret = os.path.join(self.ws, "secret")
        os.makedirs(self.secret)
        with open(os.path.join(self.secret, "key"), "w") as f:
            f.write("TOPSECRET")
        with open(os.path.join(self.ro, "f"), "w") as f:
            f.write("readable")
        with open(os.path.join(self.outside, "o"), "w") as f:
            f.write("outside-data")
        self.pat = os.path.join(tempfile.gettempdir(), "sb-seatbelt-*")
        self.before = set(glob.glob(self.pat))

    def tpl(self, root="allowlist", net="none"):
        path = os.path.join(self.base, f"t-{root}-{net}.toml")
        with open(path, "w") as f:
            f.write(TEMPLATE.format(root=root, net=net, ws=self.ws, ro=self.ro, secret=self.secret))
        return path

    def sb(self, cmd, *, root="allowlist", net="none", extra=()):
        env = {"HOME": self.base, "PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "TERM": "dumb",
               "PYTHONPATH": ROOT}
        return subprocess.run([sys.executable, "-m", "sb", "run", "--backend", "seatbelt",
                               "-t", self.tpl(root, net), *extra, "--"] + cmd,
                              env=env, cwd=self.base, capture_output=True, text=True, timeout=120)

    def test_ls_works_under_base_template(self):
        env = {"HOME": self.base, "PATH": "/usr/bin:/bin", "TERM": "dumb", "PYTHONPATH": ROOT}
        r = subprocess.run([sys.executable, "-m", "sb", "run", "-t", "base", "--", "ls", "/"],
                           env=env, cwd=self.base, capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("usr", r.stdout)

    def test_cwd_is_workspace_and_exit_code(self):
        r = self.sb(["pwd"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(os.path.realpath(r.stdout.strip()), self.ws)
        self.assertEqual(self.sb(["sh", "-c", "exit 7"]).returncode, 7)

    def test_signal_exit_code(self):
        self.assertEqual(self.sb(["sh", "-c", "kill -TERM $$"]).returncode, 128 + 15)

    def test_write_workspace_ok_outside_fails(self):
        r = self.sb(["sh", "-c", "echo hi > w.txt && cat w.txt"])
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "hi"), r.stderr)
        r = self.sb(["sh", "-c", f"echo x > {self.outside}/new"])
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(os.path.exists(os.path.join(self.outside, "new")))
        r = self.sb(["sh", "-c", "echo x > /tmp/sb-seatbelt-should-not-exist"])
        self.assertNotEqual(r.returncode, 0)

    def test_ro_rule_readable_not_writable(self):
        r = self.sb(["cat", os.path.join(self.ro, "f")])
        self.assertEqual((r.returncode, r.stdout), (0, "readable"), r.stderr)
        self.assertNotEqual(self.sb(["sh", "-c", f"echo x > {self.ro}/f"]).returncode, 0)

    def test_unlisted_path_unreadable_in_allowlist_root(self):
        r = self.sb(["cat", os.path.join(self.outside, "o")])
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("outside-data", r.stdout)

    def test_permissive_root_reads_everywhere_but_not_writes(self):
        r = self.sb(["cat", os.path.join(self.outside, "o")], root="permissive")
        self.assertEqual((r.returncode, r.stdout), (0, "outside-data"), r.stderr)
        self.assertNotEqual(self.sb(["sh", "-c", f"echo x > {self.outside}/n"],
                                    root="permissive").returncode, 0)

    def test_deny_rule_blocks_read_and_write_inside_rw_workspace(self):
        r = self.sb(["cat", os.path.join(self.secret, "key")])
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("TOPSECRET", r.stdout)
        r = self.sb(["cat", os.path.join(self.secret, "key")], root="permissive")
        self.assertNotEqual(r.returncode, 0)
        self.assertNotEqual(self.sb(["sh", "-c", f"echo x > {self.secret}/n"]).returncode, 0)

    def test_net_none_blocks_network(self):
        # loopback listener on the host; the sandbox must not reach it
        import socket
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        self.addCleanup(srv.close)
        port = srv.getsockname()[1]
        cmd = ["/usr/bin/nc", "-z", "-w", "2", "127.0.0.1", str(port)]
        self.assertNotEqual(self.sb(cmd, net="none").returncode, 0)
        self.assertEqual(self.sb(cmd, net="full").returncode, 0)

    def test_env_scrubbed_and_tmpdir_private(self):
        env = {"HOME": self.base, "PATH": "/usr/bin:/bin", "TERM": "dumb", "PYTHONPATH": ROOT,
               "AWS_SECRET_ACCESS_KEY": "s3cr3t", "SB_NOT_ALLOWED": "x"}
        r = subprocess.run([sys.executable, "-m", "sb", "run", "--backend", "seatbelt", "-t",
                            self.tpl(), "--", "sh", "-c", "env; touch $TMPDIR/t && echo tmp-ok"],
                           env=env, cwd=self.base, capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("tmp-ok", r.stdout)
        self.assertNotIn("s3cr3t", r.stdout)
        self.assertNotIn("SB_NOT_ALLOWED", r.stdout)

    def test_temp_files_cleaned_up(self):
        self.assertEqual(self.sb(["true"]).returncode, 0)
        self.assertEqual(self.sb(["sh", "-c", "exit 3"]).returncode, 3)
        self.assertEqual(set(glob.glob(self.pat)) - self.before, set())

    def test_unsupported_policy_is_clear_error(self):
        r = self.sb(["true"], extra=["--workspace", f"{self.ws}:/elsewhere"])
        self.assertEqual(r.returncode, 2)
        self.assertIn("cannot remap", r.stderr)


class PreviewSeatbelt(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.r = os.path.realpath(t.name)
        self.ws = os.path.join(self.r, "ws")
        os.makedirs(self.ws)
        cfg = os.path.join(self.r, "cfg", "sb", "templates")
        os.makedirs(cfg)
        with open(os.path.join(cfg, "sbk.toml"), "w") as f:
            f.write('name = "sbk"\nroot = "allowlist"\nnet = { mode = "none" }\n'
                    '[[path]]\npath = "/usr"\nmode = "ro"\n'
                    '[workspace]\nmode = "rw"\n[env]\nallow = ["PATH", "GITHUB_TOKEN"]\n'
                    'allow_secrets = ["GITHUB_TOKEN"]\n')
        p = mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": os.path.join(self.r, "cfg"),
                                         "XDG_DATA_HOME": os.path.join(self.r, "data"),
                                         "XDG_STATE_HOME": os.path.join(self.r, "state"),
                                         "GITHUB_TOKEN": "ghp_SEKRET"})
        p.start()
        self.addCleanup(p.stop)
        self.pat = os.path.join(tempfile.gettempdir(), "sb-seatbelt-*")

    def sb(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main(list(argv))
        return rc, out.getvalue(), err.getvalue()

    def test_show_prints_profile_and_argv_without_side_effects(self):
        before = set(glob.glob(self.pat))
        rc, out, err = self.sb("policy", "-t", "sbk", "--show", "seatbelt", "--workspace", self.ws)
        self.assertEqual(rc, 0, err)
        self.assertIn("(deny default)", out)
        self.assertIn(f'(subpath "{self.ws}")', out)
        self.assertIn("/usr/bin/sandbox-exec", out)
        self.assertIn("-f <profile.sb>", out)
        self.assertIn("<value from host, hidden>", out)
        self.assertNotIn("ghp_SEKRET", out + err)
        self.assertIn("THIS host", err)
        self.assertEqual(set(glob.glob(self.pat)) - before, set())

    def test_dry_run_does_not_execute(self):
        marker = os.path.join(self.r, "marker")
        rc, out, err = self.sb("run", "-t", "sbk", "--workspace", self.ws, "--dry-run",
                               "--backend", "seatbelt", "--", "touch", marker)
        self.assertEqual(rc, 0, err)
        self.assertFalse(os.path.exists(marker))
        self.assertIn("touch \\\n  " + marker, out)

    def test_show_remapped_policy_fails_clearly(self):
        rc, out, err = self.sb("policy", "-t", "sbk", "--show", "seatbelt",
                               "--workspace", f"{self.ws}:{self.r}/elsewhere")
        self.assertEqual(rc, 2)
        self.assertIn("cannot remap", err)


if __name__ == "__main__":
    unittest.main()
