import json
import os
import shutil
import subprocess
import tempfile
import unittest

from sb.backends.base import BackendError, LaunchContext
from sb.backends.srt import SrtBackend
from sb.policy import EnvPolicy, Limits, NetPolicy, PathRule, Policy


def pol(root="permissive", ws=None, rules=(), net="none", env=None, **kw):
    return Policy(name="t", root=root, workspace=ws, rules=tuple(rules),
                  net=NetPolicy(net), env=env or EnvPolicy(("PATH", "LANG"), {"SB_ACTIVE": "1"}), **kw)


class Base(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.r = os.path.realpath(t.name)
        self.ws = os.path.join(self.r, "ws")
        os.makedirs(self.ws)
        self.env = {"HOME": self.r, "PATH": "/usr/bin:/bin", "LANG": "C", "SECRET": "x"}
        self.be = SrtBackend()
        self.be._warn = lambda m: None
        self.addCleanup(self.be.cleanup)

    def settings(self, p):
        return json.loads(self.be.settings_json(p, self.env))

    def build(self, p, cmd=("true",), **kw):
        return self.be.build_command(p, list(cmd), env=self.env, **kw)


class Golden(Base):
    def test_basic_mapping(self):
        secret = os.path.join(self.r, ".ssh")
        s = self.settings(pol(ws=PathRule(self.ws, "rw"),
                              rules=[PathRule("/usr", "ro"), PathRule(secret, "deny")]))
        self.assertEqual(s, {
            "network": {"allowedDomains": [], "deniedDomains": []},
            "filesystem": {"denyRead": [secret], "allowRead": [],
                           "allowWrite": [self.ws], "denyWrite": [secret]},
        })

    def test_ro_under_deny_gets_allow_read(self):
        home = os.path.join(self.r, "h")
        sub = os.path.join(home, "bin")
        s = self.settings(pol(rules=[PathRule(home, "deny"), PathRule(sub, "ro")]))
        self.assertEqual(s["filesystem"]["denyRead"], [home])
        self.assertEqual(s["filesystem"]["allowRead"], [sub])
        self.assertEqual(s["filesystem"]["allowWrite"], [])

    def test_ro_under_rw_denies_write(self):
        g = os.path.join(self.ws, ".git")
        s = self.settings(pol(ws=PathRule(self.ws, "rw"), rules=[PathRule(g, "ro")]))
        self.assertEqual(s["filesystem"]["allowWrite"], [self.ws])
        self.assertEqual(s["filesystem"]["denyWrite"], [g])
        self.assertEqual(s["filesystem"]["denyRead"], [])

    def test_deny_glob_passthrough(self):
        s = self.settings(pol(rules=[PathRule("**/.env", "deny")]))
        self.assertEqual(s["filesystem"]["denyRead"], ["**/.env"])
        self.assertEqual(s["filesystem"]["denyWrite"], ["**/.env"])

    def test_symlink_rule_adds_real_path(self):
        real = os.path.join(self.r, "real")
        os.makedirs(real)
        link = os.path.join(self.r, "link")
        os.symlink(real, link)
        s = self.settings(pol(rules=[PathRule(link, "rw")]))
        self.assertEqual(s["filesystem"]["allowWrite"], [link, real])

    def test_net_none_empty(self):
        self.assertEqual(self.settings(pol())["network"]["allowedDomains"], [])

    def test_net_full_with_explicit_domains(self):
        be = SrtBackend(net_full_domains=["example.com"])
        s = json.loads(be.settings_json(pol(net="full"), self.env))
        self.assertEqual(s["network"]["allowedDomains"], ["example.com"])

    def test_json_is_deterministic(self):
        p = pol(ws=PathRule(self.ws, "rw"))
        self.assertEqual(self.be.settings_json(p, self.env), self.be.settings_json(p, self.env))


class Argv(Base):
    def test_argv_and_env(self):
        a = self.build(pol(ws=PathRule(self.ws, "rw")), ("echo", "hi there"))
        self.assertEqual(a[:2], ["srt", "--settings"])
        self.assertEqual(a[3], "--")
        self.assertEqual(a[2], self.be.last_settings_path)
        self.assertTrue(os.path.exists(a[2]))
        self.assertEqual(oct(os.stat(a[2]).st_mode & 0o777), "0o600")
        self.assertEqual(a[4:6], ["env", "-i"])
        envs = {x.split("=", 1)[0]: x.split("=", 1)[1] for x in a[6:] if "=" in x.split(" ")[0] and x.split("=")[0].isupper()}
        self.assertEqual(envs["LANG"], "C")
        self.assertEqual(envs["SB_ACTIVE"], "1")
        self.assertEqual(envs["HOME"], self.r)
        self.assertNotIn("SECRET", envs)
        self.assertEqual(a[-2:], ["echo", "hi there"])
        self.assertIn(self.ws, a)   # cd into workspace

    def test_cleanup_removes_file(self):
        a = self.build(pol())
        self.be.cleanup()
        self.assertFalse(os.path.exists(a[2]))
        self.assertEqual(self.be.settings_files, [])

    def test_context_manager(self):
        with SrtBackend() as be:
            be._warn = lambda m: None
            a = be.build_command(pol(), ["true"], env=self.env)
            self.assertTrue(os.path.exists(a[2]))
        self.assertFalse(os.path.exists(a[2]))

    def test_no_command(self):
        with self.assertRaises(BackendError):
            self.build(pol(), ())


class FailClosed(Base):
    def err(self, p, **kw):
        with self.assertRaises(BackendError) as cm:
            self.build(p, **kw)
        self.assertEqual(self.be.settings_files, [], "no settings file may leak on error")
        return str(cm.exception)

    def test_overlay_and_tmp_overlay_listed(self):
        m = self.err(pol(rules=[PathRule("/a", "overlay"), PathRule("/b", "tmp-overlay")]))
        self.assertIn("/a", m)
        self.assertIn("/b", m)

    def test_allowlist_root(self):
        self.assertIn("allowlist", self.err(pol(root="allowlist")))

    def test_seccomp_fd(self):
        self.assertIn("seccomp", self.err(pol(), seccomp_fd=5))

    def test_limits(self):
        self.assertIn("limits", self.err(pol(limits=Limits(memory="1G"))))
        be = SrtBackend(allow_unenforced_limits=True, warn=lambda m: None)
        be.build_command(pol(limits=Limits(memory="1G")), ["true"], env=self.env)
        be.cleanup()

    def test_net_full_without_domains(self):
        self.assertIn("unrestricted network", self.err(pol(net="full")))

    def test_scratch_home(self):
        self.assertIn("scratch", self.err(pol(), instance_dirs=LaunchContext(scratch_home="/x")))

    def test_rw_inside_deny(self):
        d = os.path.join(self.r, "d")
        m = self.err(pol(rules=[PathRule(d, "deny"), PathRule(d + "/x", "rw")]))
        self.assertIn(d + "/x", m)

    def test_rw_inside_ro_under_rw(self):
        g = os.path.join(self.ws, ".git")
        m = self.err(pol(ws=PathRule(self.ws, "rw"),
                         rules=[PathRule(g, "ro"), PathRule(g + "/x", "rw")]))
        self.assertIn(".git/x", m)

    def test_all_errors_reported_together(self):
        m = self.err(pol(root="allowlist", rules=[PathRule("/a", "overlay")]), seccomp_fd=3)
        for needle in ("/a", "allowlist", "seccomp"):
            self.assertIn(needle, m)

    def test_warnings_go_to_warn_callback(self):
        got: list = []
        be = SrtBackend(warn=got.append)
        be.build_command(pol(), ["true"], env=self.env)
        be.cleanup()
        self.assertTrue(any("seccomp" in g for g in got))


def _srt_usable():
    """(ok, reason): srt exists and can run a trivial command here."""
    if not shutil.which("srt"):
        return False, "srt not found on PATH"
    for dep in ("bwrap", "socat", "rg"):
        if not shutil.which(dep):
            return False, f"srt dependency {dep!r} missing"
    d = tempfile.mkdtemp()
    try:
        cfg = os.path.join(d, "s.json")
        with open(cfg, "w") as f:
            json.dump({"network": {"allowedDomains": [], "deniedDomains": []},
                       "filesystem": {"denyRead": [], "allowRead": [], "allowWrite": [d],
                                      "denyWrite": []}}, f)
        r = subprocess.run(["srt", "--settings", cfg, "--", "true"],
                           capture_output=True, text=True, timeout=60)
        if r.returncode != 0:
            return False, f"srt cannot run a trivial command here: {r.stderr.strip()[:200]}"
    except (OSError, subprocess.SubprocessError) as e:
        return False, f"srt probe failed: {e}"
    finally:
        shutil.rmtree(d, ignore_errors=True)
    return True, ""


_OK, _WHY = _srt_usable()


@unittest.skipUnless(_OK, _WHY)
class Integration(unittest.TestCase):
    def test_write_outside_allow_is_blocked(self):
        with tempfile.TemporaryDirectory() as t, tempfile.TemporaryDirectory(dir=os.path.expanduser("~")) as out:
            ws = os.path.join(t, "ws")
            os.makedirs(ws)
            env = {"HOME": t, "PATH": os.environ.get("PATH", "/usr/bin:/bin")}
            p = pol(ws=PathRule(ws, "rw"))
            with SrtBackend() as be:
                be._warn = lambda m: None
                inside = os.path.join(ws, "ok.txt")
                outside = os.path.join(out, "bad.txt")
                argv = be.build_command(
                    p, ["sh", "-c", f"echo a > {inside}; echo b > {outside}; echo $SB_ACTIVE"], env=env)
                r = subprocess.run(argv, capture_output=True, text=True, timeout=120)
            self.assertTrue(os.path.exists(inside), r.stderr)
            self.assertFalse(os.path.exists(outside), "write outside allowWrite escaped srt")
            self.assertIn("1", r.stdout)

    def test_env_is_scrubbed(self):
        with tempfile.TemporaryDirectory() as t:
            env = {"HOME": t, "PATH": os.environ.get("PATH", "/usr/bin:/bin"), "SECRET": "x"}
            with SrtBackend() as be:
                be._warn = lambda m: None
                argv = be.build_command(pol(), ["sh", "-c", 'echo "[$SECRET][$LANG]"'],
                                        env={**env, "LANG": "C"})
                r = subprocess.run(argv, capture_output=True, text=True, timeout=120)
            self.assertIn("[][C]", r.stdout, r.stderr)


if __name__ == "__main__":
    unittest.main()
