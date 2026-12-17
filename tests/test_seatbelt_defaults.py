"""M7.4: seatbelt base profile (directory-listing literals), darwin-conditional
template rules, persisted profiles.  Golden tests run anywhere; the real
sandbox-exec tests only on macOS."""
import contextlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from sb import cli, explain, instance, policy as P, templates
from sb.backends import seatbelt as SB
from sb.backends.base import LaunchContext
from sb.backends.seatbelt import SeatbeltBackend
from sb.policy import NetPolicy, PathRule, Policy

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TMP = "/opt/sbtest-tmp"
HOME = "/opt/sbtest-home/u"
ENV = {"PATH": "/opt/sbtest-bin", "HOME": HOME}


def pol(*rules, workspace=None, **kw):
    return Policy(name="t", rules=tuple(PathRule(p, m, "t") for p, m in rules),
                  workspace=workspace, **kw)


def profile(p, **kw):
    return SeatbeltBackend(create_tmp=False, persist=False).profile(p, ENV, TMP, **kw)


def listing(text: str) -> str:
    """The directory-listing block of a profile."""
    i = text.index("; directory listings")
    return text[i:text.index("\n)\n", i)]


class ListingLiterals(unittest.TestCase):
    def test_directory_entries_are_literal_never_subpath(self):
        blk = listing(profile(pol()))
        for d in ("/", "/private", "/private/var", "/private/etc", "/etc", "/var", "/dev",
                  "/opt", "/opt/sbtest-home", HOME, HOME + "/.config", HOME + "/.cache"):
            self.assertIn(f'(literal "{d}")', blk, d)
        self.assertNotIn("(subpath", blk)
        self.assertNotIn("(regex", blk)

    def test_every_listing_has_a_reason(self):
        for line in listing(profile(pol())).splitlines():
            if line.strip().startswith("(literal"):
                self.assertIn(" ; ", line)

    def test_no_recursive_home_grant_and_no_walk_or_hiding(self):
        s = profile(pol())
        self.assertNotIn(f'(subpath "{HOME}")', s)
        self.assertNotIn(f'(subpath "{HOME}/.config")', s)
        self.assertNotIn("ro-hidden", s)
        # ~/.local and ~/.local/share need only stat, which is global
        self.assertNotIn(f'(literal "{HOME}/.local")', s)

    def test_workspace_ancestors_are_listable(self):
        ws = PathRule("/opt/sbtest-ws/a/b/proj", "rw", "t")
        blk = listing(profile(pol(workspace=ws), ))
        for d in ("/opt/sbtest-ws", "/opt/sbtest-ws/a", "/opt/sbtest-ws/a/b"):
            self.assertIn(f'(literal "{d}")', blk)
        self.assertNotIn('(literal "/opt/sbtest-ws/a/b/proj")', blk)

    def test_listing_precedes_path_rules_so_a_deny_wins(self):
        s = profile(pol((HOME + "/.config", "deny")))
        self.assertLess(s.index("; directory listings"), s.index("; deny " + HOME + "/.config"))

    def test_system_paths_are_commented_and_narrowed(self):
        s = profile(pol())
        self.assertIn('(subpath "/System/Library")   ; ', s)
        self.assertNotIn('(subpath "/System")', s)
        self.assertNotIn('(subpath "/Library")', s)
        self.assertIn('(deny default)', s)

    def test_keychain_grants_only_when_a_rule_opens_the_keychain(self):
        self.assertNotIn("com.apple.securityd.xpc", profile(pol()))
        s = profile(pol((HOME + "/Library/Keychains", "rw")))
        self.assertIn("com.apple.securityd.xpc", s)
        self.assertIn("com.apple.AppleDatabaseChanged", s)
        s = profile(pol((HOME + "/Library/Keychains", "deny")))
        self.assertNotIn("com.apple.securityd.xpc", s)


class SavedProfiles(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="sbprof-")
        self.addCleanup(shutil.rmtree, self.d, True)

    def test_xdg_data_home_is_honored(self):
        with mock.patch.dict(os.environ, {"XDG_DATA_HOME": "/x/data"}):
            self.assertEqual(str(SB.profiles_dir()), "/x/data/sb/profiles")

    def test_name_is_readable_stable_and_latest_symlinks(self):
        a = SB.save_profile("my/tpl x", "(version 1)\n", self.d)
        self.assertRegex(a.name, r"^my-tpl-x-\d{8}-\d{6}-[0-9a-f]{8}\.sb$")
        self.assertEqual(oct(a.stat().st_mode & 0o777), "0o600")
        self.assertEqual(a.read_text(), "(version 1)\n")
        latest = os.path.join(self.d, "latest.sb")
        self.assertTrue(os.path.islink(latest))
        self.assertEqual(os.path.realpath(latest), os.path.realpath(a))
        b = SB.save_profile("my/tpl x", "(version 1)\n", self.d)   # same second, same text
        self.assertNotEqual(a, b)
        self.assertEqual(os.path.realpath(latest), os.path.realpath(b))

    def test_prune_keeps_newest(self):
        paths = []
        for i in range(8):
            p = SB.save_profile("p", f"(version 1) ; {i}\n", self.d, keep=100)
            os.utime(p, (1000 + i, 1000 + i))
            paths.append(p)
        gone = SB.prune_profiles(self.d, keep=3)
        left = sorted(p.name for p in os.scandir(self.d) if p.name != "latest.sb")
        self.assertEqual(len(gone), 5)
        self.assertEqual(left, sorted(p.name for p in paths[-3:]))
        self.assertEqual(SB.KEEP_PROFILES, 20)

    def test_build_command_persists_and_cleanup_keeps_it(self):
        with SeatbeltBackend(create_tmp=False, profile_dir=self.d) as be:
            argv = be.build_command(pol(), ["true"], env=ENV)
            path = be.last_profile_path
            self.assertIn(path, argv)
            self.assertEqual(os.path.dirname(path), self.d)
            self.assertTrue(be.last_profile_saved)
        self.assertEqual(open(path).read(), be.last_profile_text)

    def test_preview_backend_writes_nothing(self):
        d = os.path.join(self.d, "never")
        be = SeatbeltBackend(create_tmp=False, persist=False, profile_dir=d)
        be.build_command(pol(), ["true"], env=ENV)
        self.assertFalse(os.path.exists(d))
        self.assertTrue(be.last_profile_path.startswith(d + os.sep))
        self.assertFalse(be.last_profile_saved)

    def test_label_defaults_to_policy_name_and_can_be_overridden(self):
        be = SeatbeltBackend(create_tmp=False, persist=False, profile_dir=self.d, profile_label="inst1")
        be.build_command(pol(), ["true"], env=ENV)
        self.assertTrue(os.path.basename(be.last_profile_path).startswith("inst1-"))
        be = SeatbeltBackend(create_tmp=False, persist=False, profile_dir=self.d)
        be.build_command(pol(), ["true"], env=ENV)
        self.assertTrue(os.path.basename(be.last_profile_path).startswith("t-"))


class Cli(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.r = os.path.realpath(t.name)
        p = mock.patch.dict(os.environ, {"XDG_DATA_HOME": os.path.join(self.r, "data"),
                                         "XDG_CONFIG_HOME": os.path.join(self.r, "cfg")})
        p.start()
        self.addCleanup(p.stop)

    def sb(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main(list(argv))
        return rc, out.getvalue(), err.getvalue()

    def test_dry_run_and_show_write_nothing_but_name_the_path(self):
        rc, out, err = self.sb("run", "-t", "base", "--dry-run", "--backend", "seatbelt", "--", "true")
        self.assertEqual(rc, 0, err)
        pdir = os.path.join(self.r, "data", "sb", "profiles")
        self.assertFalse(os.path.exists(pdir))
        self.assertIn(pdir + os.sep + "base-", err)
        self.assertIn("nothing was written", err)
        self.assertIn('(literal "/")', out)
        rc, out, err = self.sb("policy", "-t", "base", "--show", "seatbelt")
        self.assertEqual(rc, 0, err)
        self.assertFalse(os.path.exists(pdir))
        self.assertIn(pdir, err)


# ------------------------------------------------------------------ platform
TPL = {
    "base": {"path": [{"path": "/opt/sbt/everywhere", "mode": "ro"},
                      {"path": "/opt/sbt/mac", "mode": "ro", "platform": "darwin"},
                      {"path": "/opt/sbt/lin", "mode": "rw", "platform": ["linux"]}]},
    "child": {"extends": ["base"],
              "path": [{"path": "/opt/sbt/mac", "mode": "unset", "platform": "darwin"},
                       {"path": "/opt/sbt/both", "mode": "ro", "platform": ["linux", "darwin"]}]},
}


def load(name, platform):
    return P.load_policy(name, TPL.__getitem__, platform=platform, home="/h", cwd="/w")


class PlatformConditional(unittest.TestCase):
    def paths(self, p):
        return {r.path: r.mode for r in p.rules}

    def test_entries_apply_only_on_their_platform(self):
        self.assertEqual(self.paths(load("base", "darwin")),
                         {"/opt/sbt/everywhere": "ro", "/opt/sbt/mac": "ro"})
        self.assertEqual(self.paths(load("base", "linux")),
                         {"/opt/sbt/everywhere": "ro", "/opt/sbt/lin": "rw"})

    def test_inactive_entries_are_recorded_for_provenance(self):
        p = load("base", "linux")
        self.assertEqual([(i.path, i.platforms) for i in p.inactive],
                         [("/opt/sbt/mac", ("darwin",))])
        self.assertEqual(p.platform, "linux")

    def test_platform_is_not_part_of_the_hash(self):
        a = load("base", "darwin")
        b = P.load_policy({"path": [{"path": "/opt/sbt/everywhere", "mode": "ro"},
                                    {"path": "/opt/sbt/mac", "mode": "ro"}]},
                          TPL.__getitem__, platform="linux", home="/h", cwd="/w")
        self.assertEqual(P.policy_hash(a), P.policy_hash(b))

    def test_unset_can_be_conditional_and_merges_through_extends(self):
        d = load("child", "darwin")
        self.assertEqual(self.paths(d), {"/opt/sbt/everywhere": "ro", "/opt/sbt/both": "ro"})
        self.assertEqual([u.path for u in d.unsets], ["/opt/sbt/mac"])
        lin = load("child", "linux")   # the unset is for darwin only: nothing unset on linux
        self.assertEqual(lin.unsets, ())
        self.assertEqual(self.paths(lin), {"/opt/sbt/everywhere": "ro", "/opt/sbt/lin": "rw",
                                           "/opt/sbt/both": "ro"})

    def test_current_platform_is_the_default(self):
        with mock.patch.object(P.sys, "platform", "darwin"):
            self.assertEqual(P.load_policy("base", TPL.__getitem__, home="/h", cwd="/w").platform, "darwin")
        with mock.patch.object(P.sys, "platform", "linux"):
            self.assertEqual(P.load_policy("base", TPL.__getitem__, home="/h", cwd="/w").platform, "linux")

    def test_bad_platform_is_an_error_with_a_hint(self):
        for bad, msg in (("darwn", "did you mean 'darwin'"), (["linux", 3], "platform"), ([], "platform")):
            with self.assertRaisesRegex(P.PolicyError, msg):
                P.load_policy({"path": [{"path": "/a", "mode": "ro", "platform": bad}]},
                              TPL.__getitem__, home="/h", cwd="/w")

    def test_validated_even_when_inactive(self):
        with self.assertRaises(P.PolicyError):
            P.load_policy({"path": [{"path": "/a", "mode": "bogus", "platform": "darwin"}]},
                          TPL.__getitem__, platform="linux", home="/h", cwd="/w")

    def test_snapshot_round_trip_keeps_only_active_rules(self):
        p = load("base", "darwin")
        d = instance.policy_to_dict(p)
        self.assertNotIn("platform", str(d))
        q = P.load_policy(d, TPL.__getitem__, platform="linux", home="/h", cwd="/w")
        self.assertEqual(self.paths(q), self.paths(p))   # frozen: the snapshot is host independent

    def test_explain_names_rules_skipped_on_this_platform(self):
        ex = explain.explain(load("base", "linux"), "/opt/sbt/mac/x")
        self.assertTrue(any("darwin" in n and "/opt/sbt/mac" in n for n in ex.inactive_notes))
        self.assertIn("inactive", ex.format())
        self.assertEqual(explain.explain(load("base", "darwin"), "/opt/sbt/mac/x").inactive_notes, [])


class BuiltinTemplates(unittest.TestCase):
    NEW = ("base-macos", "ssh", "keychain", "claude-macos", "codex-macos")

    def test_linux_resolution_of_existing_templates_has_no_darwin_rules(self):
        for name in ("git", "lang-python", "lang-node", "lang-rust", "base"):
            lin = templates.load(name, platform="linux", home="/h", cwd="/w")
            mac = templates.load(name, platform="darwin", home="/h", cwd="/w")
            self.assertFalse([r for r in lin.rules if "/Library" in r.path], name)
            self.assertTrue(set(r.path for r in lin.rules) <= set(r.path for r in mac.rules), name)

    def test_darwin_adds_library_locations(self):
        py = templates.load("lang-python", platform="darwin", home="/h", cwd="/w")
        self.assertEqual(P.decide(py, "/h/Library/Caches/pip").rule.mode, "rw")
        git = templates.load("git", platform="darwin", home="/h", cwd="/w")
        self.assertEqual(P.decide(git, "/Library/Developer/CommandLineTools/usr/bin/git").rule.mode, "ro")
        self.assertIsNone(P.decide(templates.load("git", platform="linux", home="/h", cwd="/w"),
                                   "/Library/Developer/CommandLineTools/usr/bin/git"))

    def test_macos_templates_load_on_both_platforms_and_fit_seatbelt(self):
        for plat in ("darwin", "linux"):
            for name in self.NEW + ("git", "lang-python", "lang-node", "lang-rust"):
                p = templates.load(name, platform=plat, home="/h", cwd="/w")
                if plat == "darwin":
                    errs = [i for i in explain.check_backend(p, "seatbelt") if i.severity == "error"]
                    self.assertEqual(errs, [], (name, errs))

    def test_ssh_never_exposes_private_keys(self):
        p = templates.load("claude-macos", platform="darwin", home="/h", cwd="/w")
        self.assertEqual(P.decide(p, "/h/.ssh/config").rule.mode, "ro")
        self.assertEqual(P.decide(p, "/h/.ssh/id_ed25519").rule.mode, "deny")

    def test_claude_macos_overrides_the_bwrap_backend_and_keeps_net(self):
        p = templates.load("claude-macos", platform="darwin", home="/h", cwd="/w")
        self.assertEqual((p.backend, p.net.mode), ("auto", "full"))
        self.assertEqual(P.decide(p, "/h/Library/Keychains/login.keychain-db").rule.mode, "rw")

    def test_codex_macos_has_no_remap_or_file_overlay(self):
        p = templates.load("codex-macos", platform="darwin", home="/h", cwd="/w")
        self.assertFalse([r for r in p.rules if r.remapped])
        self.assertFalse([r for r in p.rules if "file-overlay" in r.mode])
        self.assertEqual(P.decide(p, "/h/.codex/auth.json").rule.mode, "rw")


# ---------------------------------------------------------- real sandbox-exec
def _sandbox_ok() -> bool:
    if sys.platform != "darwin" or not os.path.exists("/usr/bin/sandbox-exec"):
        return False
    try:
        return subprocess.run(["/usr/bin/sandbox-exec", "-p", "(version 1)(allow default)",
                               "/usr/bin/true"], capture_output=True, timeout=30).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


@unittest.skipUnless(_sandbox_ok(), "needs macOS sandbox-exec")
class RealDefaults(unittest.TestCase):
    def setUp(self):
        self.base = os.path.realpath(tempfile.mkdtemp(dir="/var/tmp", prefix="sbdef-"))
        self.addCleanup(shutil.rmtree, self.base, True)
        self.home = os.path.join(self.base, "home")
        self.ws = os.path.join(self.base, "deep", "er", "ws")
        for d in (self.home + "/.config/tool", self.home + "/.cache", self.home + "/.ssh",
                  self.home + "/.config/git", self.home + "/.codex", self.ws):
            os.makedirs(d)

        def put(rel, text):
            with open(os.path.join(self.home, rel), "w") as f:
                f.write(text)
        put("note.txt", "unlisted-secret")
        put(".config/secret", "xdg-secret")
        put(".config/tool/conf", "tool-conf")
        put(".cache/c", "cache-data")
        put(".gitconfig", "[user]\n\tname = T\n")
        put(".config/git/ignore", "x\n")
        put(".ssh/config", "Host h\n")
        put(".ssh/known_hosts", "h key\n")
        put(".ssh/id_ed25519", "PRIVATEKEY")
        self.tpl = os.path.join(self.base, "t.toml")
        with open(self.tpl, "w") as f:
            f.write(f'extends = ["base-macos", "git", "ssh", "deny-secrets"]\n'
                    f'[workspace]\npath = "{self.ws}"\nmode = "rw"\n[[path]]\n'
                    f'path = "{self.home}/.config/tool"\nmode = "ro"\n')
        self.data = os.path.join(self.base, "data")

    def sb(self, cmd, *, tpl=None, extra=(), env_extra=None):
        env = {"HOME": self.home, "PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "TERM": "dumb",
               "PYTHONPATH": ROOT, "XDG_DATA_HOME": self.data}
        env.update(env_extra or {})
        return subprocess.run([sys.executable, "-m", "sb", "run", "-t", tpl or self.tpl, *extra,
                               "--"] + cmd, env=env, cwd=self.base, capture_output=True, text=True,
                              timeout=120)

    def test_root_and_home_are_listable(self):
        r = self.sb(["ls", "/"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("usr", r.stdout)
        r = self.sb(["ls", self.home])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("note.txt", r.stdout)   # names only ...
        r = self.sb(["cat", os.path.join(self.home, "note.txt")])   # ... not contents
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("unlisted-secret", r.stdout)

    def test_xdg_roots_listable_but_not_readable(self):
        r = self.sb(["ls", self.home + "/.config"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("secret", r.stdout)
        self.assertIn("tool", r.stdout)
        r = self.sb(["cat", self.home + "/.config/secret"])
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("xdg-secret", r.stdout)
        self.assertEqual(self.sb(["ls", self.home + "/.cache"]).returncode, 0)
        r = self.sb(["cat", self.home + "/.cache/c"])
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("cache-data", r.stdout)
        # an explicitly allowed child of ~/.config is readable
        r = self.sb(["cat", self.home + "/.config/tool/conf"])
        self.assertEqual((r.returncode, r.stdout), (0, "tool-conf"), r.stderr)

    def test_listing_is_not_recursive_and_not_writable(self):
        r = self.sb(["ls", self.home + "/.config/tool/.."])   # fine: same dir
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotEqual(self.sb(["sh", "-c", f"echo x > {self.home}/.config/new"]).returncode, 0)
        self.assertFalse(os.path.exists(self.home + "/.config/new"))
        self.assertNotEqual(self.sb(["ls", self.home + "/.ssh"]).returncode, 0)   # denied dir stays so

    def test_git_profile_paths(self):
        r = self.sb(["cat", self.home + "/.gitconfig"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("name = T", r.stdout)
        self.assertEqual(self.sb(["cat", self.home + "/.config/git/ignore"]).stdout, "x\n")
        r = self.sb(["git", "--version"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("git version", r.stdout)
        r = self.sb(["git", "config", "--global", "user.name"])
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "T"), r.stderr)
        # the real work tree: init and commit-less status inside the rw workspace
        r = self.sb(["sh", "-c", "git init -q . && git status --short && echo ok"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.sb(["git", "config", "--global", "user.email", "x@y"]).returncode != 0, True)

    def test_ssh_profile_paths(self):
        for f in ("config", "known_hosts"):
            r = self.sb(["cat", f"{self.home}/.ssh/{f}"])
            self.assertEqual(r.returncode, 0, (f, r.stderr))
        r = self.sb(["cat", self.home + "/.ssh/id_ed25519"])
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("PRIVATEKEY", r.stdout)
        r = self.sb(["ssh", "-V"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("OpenSSH", r.stderr + r.stdout)

    def test_claude_style_startup_readdirs_every_cwd_ancestor(self):
        script = ('p=$PWD; while [ "$p" != / ]; do ls "$p" >/dev/null || { echo "FAIL $p"; exit 1; }; '
                  'p=$(dirname "$p"); done; ls / >/dev/null && echo walked')
        r = self.sb(["sh", "-c", script])
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "walked"), r.stdout + r.stderr)
        r = self.sb(["pwd"])
        self.assertEqual(os.path.realpath(r.stdout.strip()), self.ws)
        # ancestors of the workspace list names, not contents
        r = self.sb(["cat", os.path.join(self.base, "t.toml")])
        self.assertNotEqual(r.returncode, 0)

    def test_toolchains_run_under_auto_backend(self):
        for t in ("base-macos", "git", "ssh", "lang-python", "lang-node", "lang-rust", "keychain"):
            r = self.sb(["ls", "/"], tpl=t)
            self.assertEqual(r.returncode, 0, (t, r.stderr))

    def test_claude_and_codex_macos_templates_run(self):
        for t in ("claude-macos", "codex-macos"):
            r = self.sb(["ls", "/"], tpl=t, extra=["--workspace", self.ws])
            self.assertEqual(r.returncode, 0, (t, r.stderr))

    def test_profile_is_persisted_after_the_run_and_pruned(self):
        pdir = os.path.join(self.data, "sb", "profiles")
        r = self.sb(["true"], extra=["--verbose"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("seatbelt profile: " + pdir, r.stderr)
        files = [f for f in os.listdir(pdir) if f != "latest.sb"]
        self.assertEqual(len(files), 1)
        text = open(os.path.join(pdir, files[0])).read()
        self.assertTrue(text.startswith("(version 1)\n(deny default)"))
        self.assertEqual(os.path.realpath(os.path.join(pdir, "latest.sb")),
                         os.path.realpath(os.path.join(pdir, files[0])))
        # 25 more runs: only the newest KEEP_PROFILES stay
        for i in range(SB.KEEP_PROFILES + 5):
            self.assertEqual(self.sb(["true"]).returncode, 0)
        files = [f for f in os.listdir(pdir) if f != "latest.sb"]
        self.assertLessEqual(len(files), SB.KEEP_PROFILES)
        self.assertGreaterEqual(len(files), SB.KEEP_PROFILES - 1)
        self.assertTrue(os.path.exists(os.path.join(pdir, "latest.sb")))   # not dangling

    def test_dry_run_writes_nothing(self):
        r = self.sb(["true"], extra=["--dry-run"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.data, "sb", "profiles")))
        self.assertIn(os.path.join(self.data, "sb", "profiles"), r.stderr)

    def test_keychain_template_reads_a_scratch_keychain(self):
        # a throw-away keychain in the scratch $HOME, never the user's login keychain
        kd = os.path.join(self.home, "Library", "Keychains")
        os.makedirs(kd)
        kc = os.path.join(kd, "t.keychain-db")
        env = dict(os.environ, HOME=self.home)
        try:
            for cmd in (["create-keychain", "-p", "pw", kc],
                        ["add-generic-password", "-a", "me", "-s", "sbtest-svc", "-w", "s3cret", "-U", kc]):
                subprocess.run(["/usr/bin/security"] + cmd, env=env, check=True, capture_output=True,
                               timeout=60)
        except (OSError, subprocess.SubprocessError):
            self.skipTest("cannot create a scratch keychain here")
        self.addCleanup(subprocess.run, ["/usr/bin/security", "delete-keychain", kc], env=env,
                        capture_output=True)
        cmd = ["/usr/bin/security", "find-generic-password", "-s", "sbtest-svc", "-w", kc]
        r = self.sb(cmd)   # self.tpl has no keychain rule: the Security framework IPC stays denied
        self.assertNotEqual((r.returncode, r.stdout.strip()), (0, "s3cret"))
        kt = os.path.join(self.base, "kc.toml")
        with open(kt, "w") as f:
            f.write(f'extends = ["base-macos"]\n[[path]]\npath = "{kd}"\nmode = "rw"\n')
        r = self.sb(cmd, tpl=kt)
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "s3cret"), r.stderr)

    def test_doctor_reports_profile_dir(self):
        env = {"HOME": self.home, "PATH": "/usr/bin:/bin", "PYTHONPATH": ROOT, "XDG_DATA_HOME": self.data}
        r = subprocess.run([sys.executable, "-m", "sb", "doctor"], env=env, capture_output=True,
                           text=True, timeout=120)
        self.assertIn("seatbelt-profiles", r.stdout)
        self.assertIn(os.path.join(self.data, "sb", "profiles"), r.stdout)


if __name__ == "__main__":
    unittest.main()
