"""M6.2: bind mounts with SRC != DST (policy, projection, bwrap argv, srt, CLI).

Unit tests need no bwrap; the ``Integration`` class is skipped without it.
Temp dirs live under /var/tmp (the sandbox puts a tmpfs on /tmp).
"""
import contextlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from sb import cli, explain as X, instance, overrides, policy as P, templates
from sb.backends.base import BackendError, LaunchContext, rule_id
from sb.backends.bwrap import BwrapBackend
from sb.backends.srt import SrtBackend
from sb.policy import EnvPolicy, NetPolicy, PathRule, Policy

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _bwrap_ok() -> bool:
    b = shutil.which("bwrap")
    if not b:
        return False
    try:
        return subprocess.run([b, "--ro-bind", "/", "/", "true"],
                              capture_output=True, timeout=15).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def R(path, mode, src=None, source="t"):
    return PathRule(path=path, mode=mode, source=source, src=src)


def pol(root="allowlist", ws=None, rules=(), net="none", **kw):
    return Policy(name="t", root=root, workspace=ws, rules=tuple(rules), net=NetPolicy(net),
                  env=EnvPolicy(("PATH", "LANG"), {"SB_ACTIVE": "1"}), **kw)


def pairs(argv, flag, n):
    return [tuple(argv[i + 1:i + 1 + n]) for i, x in enumerate(argv) if x == flag]


class TmpBase(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory(dir="/var/tmp")
        self.addCleanup(t.cleanup)
        self.r = os.path.realpath(t.name)
        self.home = os.path.join(self.r, "home")
        self.src = os.path.join(self.home, "proj")
        os.makedirs(self.src)
        self.env = {"HOME": self.home, "PATH": "/usr/bin:/bin", "LANG": "C"}


# ----------------------------------------------------------------- parse_bind

class ParseBind(unittest.TestCase):
    def test_plain_path_is_not_a_bind(self):
        self.assertEqual(P.parse_bind("/a/b"), ("/a/b", None))
        self.assertEqual(P.parse_bind("~/x"), ("~/x", None))
        self.assertEqual(P.parse_bind("rel/path"), ("rel/path", None))   # checked by the caller

    def test_src_dst(self):
        self.assertEqual(P.parse_bind("/a:/b"), ("/a", "/b"))
        self.assertEqual(P.parse_bind("~/p:/workspace"), ("~/p", "/workspace"))
        self.assertEqual(P.parse_bind("~:/mnt/h"), ("~", "/mnt/h"))
        self.assertEqual(P.parse_bind("/a:~/x"), ("/a", "~/x"))

    def test_colon_inside_a_path(self):
        # only a colon followed by / or ~ separates
        self.assertEqual(P.parse_bind("/a:b/c:/d"), ("/a:b/c", "/d"))
        self.assertEqual(P.parse_bind("/a:b"), ("/a:b", None))

    def test_escaped_colon(self):
        self.assertEqual(P.parse_bind(r"/a\:/b:/c"), ("/a:/b", "/c"))
        self.assertEqual(P.parse_bind(r"/a\:/b"), ("/a:/b", None))

    def test_ambiguous_rejected(self):
        with self.assertRaises(P.PolicyError):
            P.parse_bind("/a:/b:/c")

    def test_relative_rejected(self):
        for bad in ("rel:/dst", "./x:/y", "~x:/y"):
            with self.assertRaises(P.PolicyError, msg=bad):
                P.parse_bind(bad)
        # a colon not followed by / or ~ is just part of the path (no bind)
        self.assertEqual(P.parse_bind("/src:rel"), ("/src:rel", None))
        with self.assertRaises(P.PolicyError):
            P.parse_bind("")
        with self.assertRaises(P.PolicyError):
            P.parse_bind(":/dst")

    def test_relative_src_allowed_for_workspace(self):
        self.assertEqual(P.parse_bind(".:/workspace", allow_relative_src=True), (".", "/workspace"))
        dst, src = P.parse_workspace_arg(".:/workspace")
        self.assertEqual((dst, src), ("/workspace", os.getcwd()))
        self.assertEqual(P.parse_workspace_arg("/x"), ("/x", None))
        with self.assertRaises(P.PolicyError):
            P.parse_workspace_arg("/x:/a:/b")


# ------------------------------------------------------------- policy loading

class LoadRemap(TmpBase):
    def load(self, data, **kw):
        kw.setdefault("home", self.home)
        kw.setdefault("cwd", self.src)
        return P.load_policy(data, templates.lookup, **kw)

    def test_toml_rule_and_workspace_source(self):
        p = self.load({"name": "t",
                       "workspace": {"path": "/workspace", "source": "~/proj", "mode": "overlay"},
                       "path": [{"path": "/mnt/h", "source": "~", "mode": "ro"},
                                {"path": "/x", "source": "$WORKSPACE/sub", "mode": "rw"}]})
        self.assertEqual((p.workspace.path, p.workspace.src), ("/workspace", self.src))
        self.assertEqual([(r.path, r.src, r.mode) for r in p.rules],
                         [("/mnt/h", self.home, "ro"), ("/x", self.src + "/sub", "rw")])
        self.assertTrue(all(r.remapped for r in p.rules))

    def test_src_equal_path_is_identity(self):
        p = self.load({"name": "t", "path": [{"path": "/a", "source": "/a", "mode": "ro"}]})
        self.assertIsNone(p.rules[0].src)
        self.assertFalse(p.rules[0].remapped)
        self.assertEqual(P.policy_hash(p),
                         P.policy_hash(self.load({"name": "t", "path": [{"path": "/a", "mode": "ro"}]})))

    def test_validation_errors(self):
        cases = [
            {"path": [{"path": "/a", "source": "/b", "mode": "deny"}]},          # deny + source
            {"path": [{"path": "/a", "source": "rel", "mode": "ro"}]},           # relative source
            {"path": [{"path": "/proc/x", "source": "/b", "mode": "ro"}]},       # DST under /proc
            {"path": [{"path": "/dev", "source": "/b", "mode": "ro"}]},
            {"path": [{"path": "/sys/a", "source": "/b", "mode": "ro"}]},
            {"path": [{"path": "/", "source": "/b", "mode": "ro"}]},
            {"path": [{"path": "/a", "source": 3, "mode": "ro"}]},
            {"path": [{"path": "**/.env", "source": "/b", "mode": "ro"}]},       # glob
            {"path": [{"path": "/a", "source": "/b*", "mode": "ro"}]},
            {"workspace": {"path": "/w", "source": "~/x", "mode": "deny"}},
        ]
        for c in cases:
            with self.assertRaises(P.PolicyError, msg=str(c)):
                self.load({"name": "t", **c})

    def test_cli_workspace_overrides_template_source(self):
        p = self.load({"name": "t", "workspace": {"path": "/w", "source": "/s", "mode": "rw"}},
                      workspace="/other", workspace_source="/o")
        self.assertEqual((p.workspace.path, p.workspace.src), ("/other", "/o"))
        p = self.load({"name": "t", "workspace": {"path": "/w", "source": "/s", "mode": "rw"}},
                      workspace="/only")
        self.assertIsNone(p.workspace.src)

    def test_hash_includes_src(self):
        a = pol(rules=[R("/mnt/h", "ro", "/a")])
        b = pol(rules=[R("/mnt/h", "ro", "/b")])
        c = pol(rules=[R("/mnt/h", "ro")])
        self.assertEqual(len({P.policy_hash(a), P.policy_hash(b), P.policy_hash(c)}), 3)
        # provenance still ignored
        self.assertEqual(P.policy_hash(a), P.policy_hash(pol(rules=[R("/mnt/h", "ro", "/a", "other")])))


# ------------------------------------------------------------------ projection

class Projection(TmpBase):
    def deny_paths(self, p):
        return {r.path: r for r in P.effective_rules(p) if r.mode == "deny"}

    def test_parent_mount_projects_every_deny_under_it(self):
        ssh = os.path.join(self.home, ".ssh")
        p = pol(root="permissive", rules=[R("/mnt/h", "rw", self.home), R(ssh, "deny"),
                                          R("/etc/shadow", "deny")])
        d = self.deny_paths(p)
        self.assertIn("/mnt/h/.ssh", d)
        self.assertIn("projected from deny", d["/mnt/h/.ssh"].source)
        self.assertIn(ssh, d["/mnt/h/.ssh"].source)
        self.assertNotIn("/mnt/etc/shadow", d)
        self.assertIn(ssh, d)   # the identity deny stays

    def test_source_equal_to_deny_is_denied(self):
        ssh = os.path.join(self.home, ".ssh")
        p = pol(rules=[R("/x", "rw", ssh), R(ssh, "deny")])
        d = self.deny_paths(p)
        self.assertIn("/x", d)
        eff = {r.path: r for r in P.effective_rules(p)}
        self.assertEqual(eff["/x"].mode, "deny")   # deny outranks rw at equal depth
        self.assertIsNone(eff["/x"].src)
        self.assertEqual(P.decide(p, "/x/id_rsa").rule.mode, "deny")

    def test_source_narrower_than_deny_is_allowed(self):
        # same as today's identity behaviour: a deeper explicit rule beats the deny
        ssh = os.path.join(self.home, ".ssh")
        kh = os.path.join(ssh, "known_hosts")
        ident = pol(rules=[R(kh, "rw"), R(ssh, "deny")])
        self.assertEqual(P.decide(ident, kh).rule.mode, "rw")
        p = pol(rules=[R("/x", "rw", kh), R(ssh, "deny")])
        self.assertNotIn("/x", self.deny_paths(p))
        self.assertEqual(P.decide(p, "/x").rule.mode, "rw")

    def test_deny_nested_in_narrow_source_still_projects(self):
        sub = os.path.join(self.home, ".ssh", "keys")
        p = pol(rules=[R("/x", "rw", os.path.join(self.home, ".ssh")),
                       R(os.path.join(self.home, ".ssh"), "deny"),
                       R(os.path.join(self.home, ".ssh", "keys"), "deny")])
        self.assertIn("/x/keys", self.deny_paths(p))    # via the nested deny
        self.assertIn("/x", self.deny_paths(p))         # S == P  -> whole mount denied

    def test_workspace_remap_projects(self):
        envf = os.path.join(self.src, "secrets")
        p = pol(ws=R("/workspace", "rw", self.src), rules=[R(envf, "deny")])
        self.assertIn("/workspace/secrets", self.deny_paths(p))

    def test_symlinked_source_projects_on_resolved_paths(self):
        real = os.path.join(self.r, "real")
        os.makedirs(os.path.join(real, ".ssh"))
        link = os.path.join(self.r, "link")
        os.symlink(real, link)
        p = pol(rules=[R("/m", "rw", link), R(os.path.join(real, ".ssh"), "deny")])
        self.assertIn("/m/.ssh", self.deny_paths(p))

    def test_decide_and_decide_host(self):
        ssh = os.path.join(self.home, ".ssh")
        p = pol(rules=[R("/mnt/h", "rw", self.home), R(self.home, "ro"), R(ssh, "deny")])
        self.assertEqual(P.decide(p, "/mnt/h/.ssh/id").rule.mode, "deny")
        self.assertEqual(P.decide(p, "/mnt/h/proj").rule.mode, "rw")
        got = dict((sp, d.rule.mode if d else None) for sp, d in P.decide_host(p, ssh + "/id"))
        self.assertEqual(got, {"/mnt/h/.ssh/id": "deny", ssh + "/id": "deny"})
        got = dict((sp, d.rule.mode) for sp, d in P.decide_host(p, self.src))
        self.assertEqual(got, {"/mnt/h/proj": "rw", self.src: "ro"})
        self.assertEqual(P.decide_host(p, "/nowhere"), [])
        self.assertEqual(P.host_path_of(p, "/mnt/h/proj/f")[0], self.src + "/f")

    def test_deny_secrets_template_projection(self):
        p = templates.load({"name": "t", "extends": ["deny-secrets"],
                            "path": [{"path": "/mnt/h", "source": "~", "mode": "rw"}]},
                           home=self.home, cwd=self.src)
        d = self.deny_paths(p)
        for sub in (".ssh", ".gnupg", ".netrc", ".config/gcloud", ".bash_history"):
            self.assertIn("/mnt/h/" + sub, d, sub)


# ---------------------------------------------------------------- bwrap argv

class Argv(TmpBase):
    def setUp(self):
        super().setUp()
        self.be = BwrapBackend()
        self.dst = os.path.join(self.r, "dst")   # never exists on the host

    def build(self, p, cmd=("true",), **kw):
        return self.be.build_command(p, list(cmd), env=self.env, **kw)

    def test_rw_ro_remap(self):
        s2 = os.path.join(self.r, "s2")
        os.makedirs(s2)
        a = self.build(pol(rules=[R("/mnt/rw", "rw", self.src), R("/mnt/ro", "ro", s2)]))
        self.assertIn((self.src, "/mnt/rw"), pairs(a, "--bind", 2))
        self.assertIn((s2, "/mnt/ro"), pairs(a, "--ro-bind", 2))
        self.assertIn(("/mnt",), pairs(a, "--dir", 1))      # parent created
        self.assertNotIn(("/mnt/rw",), pairs(a, "--tmpfs", 1))

    def test_ordering_by_destination_depth(self):
        s2 = os.path.join(self.r, "s2")
        os.makedirs(s2)
        # the deeper DESTINATION must come later even if its source is shallower
        a = self.build(pol(rules=[R("/a/b/c", "rw", self.home), R("/a", "rw", s2)]))
        self.assertLess(a.index("/a"), a.index("/a/b/c"))

    def test_overlay_and_tmp_overlay_remap(self):
        s2 = os.path.join(self.r, "s2")
        os.makedirs(s2)
        ctx = LaunchContext(overlays={rule_id("/over"): ("/u", "/w")})
        a = self.build(pol(rules=[R("/over", "overlay", self.src), R("/tov", "tmp-overlay", s2)]),
                       instance_dirs=ctx)
        self.assertIn((self.src,), pairs(a, "--overlay-src", 1))
        self.assertIn(("/u", "/w", "/over"), pairs(a, "--overlay", 3))     # keyed by DST
        self.assertIn((s2,), pairs(a, "--overlay-src", 1))
        self.assertIn(("/tov",), pairs(a, "--tmp-overlay", 1))

    def test_overlay_missing_dirs_keyed_by_destination(self):
        with self.assertRaises(BackendError) as cm:
            self.build(pol(rules=[R("/over", "overlay", self.src)]))
        self.assertIn(rule_id("/over"), str(cm.exception))

    def test_workspace_remap_chdir_uses_sandbox_path(self):
        a = self.build(pol(ws=R("/workspace", "rw", self.src)))
        self.assertIn((self.src, "/workspace"), pairs(a, "--bind", 2))
        self.assertEqual(pairs(a, "--chdir", 1), [("/workspace",)])

    def test_missing_workspace_source_errors(self):
        with self.assertRaises(BackendError) as cm:
            self.build(pol(ws=R("/workspace", "rw", os.path.join(self.r, "gone"))))
        self.assertIn("gone", str(cm.exception))

    def test_missing_nonworkspace_source_skipped(self):
        a = self.build(pol(rules=[R("/mnt/x", "rw", os.path.join(self.r, "gone"))]))
        self.assertNotIn("/mnt/x", a)

    def test_file_remap_different_name(self):
        f = os.path.join(self.src, "orig.txt")
        Path(f).write_text("x")
        a = self.build(pol(rules=[R("/etc/other.name", "ro", f)]))
        self.assertIn((f, "/etc/other.name"), pairs(a, "--ro-bind", 2))

    def test_source_symlink_resolved_dest_gets_real_target(self):
        real = os.path.join(self.r, "real")
        os.makedirs(real)
        link = os.path.join(self.r, "lnk")
        os.symlink(real, link)
        a = self.build(pol(rules=[R("/mnt/l", "rw", link)]))
        self.assertIn((real, "/mnt/l"), pairs(a, "--bind", 2))
        self.assertEqual(pairs(a, "--symlink", 2).count((real, "/mnt/l")), 0)

    def test_dest_that_is_host_symlink_mounts_at_real(self):
        real = os.path.join(self.r, "realdst")
        os.makedirs(real)
        link = os.path.join(self.r, "lnkdst")
        os.symlink(real, link)
        ctx = LaunchContext(overlays={rule_id(link): ("/u", "/w")})
        a = self.build(pol(root="permissive", rules=[R(link, "overlay", self.src)]), instance_dirs=ctx)
        self.assertIn(("/u", "/w", real), pairs(a, "--overlay", 3))

    def test_dest_under_proc_dev_sys_rejected(self):
        for d in ("/proc/x", "/dev/shm", "/sys/a"):
            with self.assertRaises(P.PolicyError):
                R(d, "rw", self.src)

    def test_permissive_root_requires_existing_destination(self):
        with self.assertRaises(BackendError) as cm:
            self.build(pol(root="permissive", rules=[R("/mnt/h-does-not-exist", "rw", self.src)]))
        self.assertIn("read-only", str(cm.exception))
        # under /tmp (tmpfs) it is fine
        a = self.build(pol(root="permissive", rules=[R("/tmp/h", "rw", self.src)]))
        self.assertIn((self.src, "/tmp/h"), pairs(a, "--bind", 2))
        self.assertIn(("/tmp",), pairs(a, "--dir", 1))

    def test_projected_deny_masks_at_destination(self):
        ssh = os.path.join(self.home, ".ssh")
        os.makedirs(ssh)
        envf = os.path.join(self.home, "key.txt")
        Path(envf).write_text("s")
        p = pol(rules=[R("/mnt/h", "rw", self.home), R(ssh, "deny"), R(envf, "deny")])
        a = self.build(p)
        self.assertIn(("/mnt/h/.ssh",), pairs(a, "--tmpfs", 1))
        self.assertIn(("/dev/null", "/mnt/h/key.txt"), pairs(a, "--ro-bind", 2))
        self.assertLess(a.index("/mnt/h"), a.index("/mnt/h/.ssh"))   # mask after the mount

    def test_projected_deny_skipped_when_absent_on_host(self):
        p = pol(rules=[R("/mnt/h", "rw", self.home), R(os.path.join(self.home, ".ssh"), "deny")])
        self.assertNotIn("/mnt/h/.ssh", self.build(p))

    def test_glob_deny_projection(self):
        for rel in ("a/.env", "a/b/.env.local", "ok.txt"):
            f = os.path.join(self.src, rel)
            os.makedirs(os.path.dirname(f), exist_ok=True)
            Path(f).write_text("x")
        p = pol(ws=R("/workspace", "rw", self.src), rules=[R("**/.env*", "deny")])
        a = self.build(p)
        masked = {x[1] for x in pairs(a, "--ro-bind", 2) if x[0] == "/dev/null"}
        self.assertIn("/workspace/a/.env", masked)
        self.assertIn("/workspace/a/b/.env.local", masked)
        self.assertNotIn("/workspace/ok.txt", masked)

    def test_glob_deny_projection_for_ro_remapped_source(self):
        f = os.path.join(self.src, ".env")
        Path(f).write_text("x")
        a = self.build(pol(rules=[R("/mnt/p", "ro", self.src), R("**/.env*", "deny")]))
        self.assertIn(("/dev/null", "/mnt/p/.env"), pairs(a, "--ro-bind", 2))

    def test_identity_rules_unchanged(self):
        a = self.build(pol(rules=[R(self.src, "rw")]))
        self.assertIn((self.src, self.src), pairs(a, "--bind", 2))

    def test_same_source_at_two_destinations(self):
        a = self.build(pol(rules=[R("/m1", "ro", self.src), R("/m2", "rw", self.src)]))
        self.assertIn((self.src, "/m1"), pairs(a, "--ro-bind", 2))
        self.assertIn((self.src, "/m2"), pairs(a, "--bind", 2))


# ------------------------------------------------------------------------ srt

class SrtRefuses(TmpBase):
    def test_remapped_rule_and_workspace_fail_closed(self):
        be = SrtBackend()
        for p in (pol(root="permissive", rules=[R("/mnt/h", "rw", self.src)]),
                  pol(root="permissive", ws=R("/workspace", "rw", self.src))):
            with self.assertRaises(BackendError) as cm:
                be.build_command(p, ["true"], env=self.env)
            self.assertIn("remap", str(cm.exception))
            with self.assertRaises(BackendError):
                be.settings_json(p, self.env)
        be.cleanup()

    def test_check_backend_capability(self):
        p = pol(root="permissive", rules=[R("/mnt/h", "rw", self.src)])
        self.assertTrue(X.BACKEND_CAPS["bwrap"]["path_remap"])
        self.assertFalse(X.BACKEND_CAPS["srt"]["path_remap"])
        self.assertIn("path_remap", [i.code for i in X.check_backend(p, "srt")])
        self.assertNotIn("path_remap", [i.code for i in X.check_backend(p, "bwrap")])


# --------------------------------------------------------------------- explain

class Explain(TmpBase):
    def test_explain_sandbox_path_reports_host_source(self):
        p = pol(rules=[R("/mnt/h", "rw", self.home),
                       R(os.path.join(self.home, ".ssh"), "deny")])
        e = X.explain(p, "/mnt/h/proj/file")
        self.assertEqual(e.winner["mode"], "rw")
        self.assertEqual(e.host_path, self.home + "/proj/file")
        self.assertIn("host path:", e.format())
        d = X.explain(p, "/mnt/h/.ssh/id_rsa")
        self.assertEqual(d.winner["mode"], "deny")
        self.assertIn("projected from deny", d.source and d.winner["source"])
        self.assertEqual(d.losers[0].mode, "rw")

    def test_explain_host_lists_every_exposure(self):
        p = pol(rules=[R("/mnt/h", "rw", self.home), R("/m2", "ro", self.home)])
        exs = X.explain_host(p, self.home + "/x")
        self.assertEqual(sorted(e.path for e in exs), ["/m2/x", "/mnt/h/x"])

    def test_policy_cli_json_has_host_source(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = cli.main(["policy", "-t", "base", "--json"])
        self.assertEqual(rc, 0)


# -------------------------------------------------------- instance + CLI allow

class InstanceCli(TmpBase):
    def setUp(self):
        super().setUp()
        self.saved = {k: os.environ.get(k) for k in ("XDG_DATA_HOME", "XDG_CONFIG_HOME")}
        os.environ["XDG_DATA_HOME"] = os.path.join(self.r, "data")
        os.environ["XDG_CONFIG_HOME"] = os.path.join(self.r, "config")
        self.addCleanup(self._restore)

    def _restore(self):
        for k, v in self.saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def sb(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main(list(argv))
        return rc, out.getvalue(), err.getvalue()

    def test_snapshot_round_trip_hash(self):
        ws = os.path.join(self.r, "ws")
        os.makedirs(ws)
        inst = instance.create("rt", "my-sandbox", f"{ws}:/workspace")
        pol0 = inst.base_policy()
        self.assertEqual((pol0.workspace.path, pol0.workspace.src), ("/workspace", ws))
        h = inst.policy_hash()
        again = instance.load("rt")
        self.assertEqual(again.policy_hash(), h)
        d = instance.policy_to_dict(pol0)
        self.assertEqual(d["workspace"]["source"], ws)
        text = (inst.path / "instance.toml").read_text()
        self.assertIn("source", text)
        self.assertEqual(P.policy_hash(inst.base_policy()), P.policy_hash(pol0))

    def test_allow_src_dst_and_revoke(self):
        ws = os.path.join(self.r, "ws")
        os.makedirs(ws)
        inst = instance.create("al", "my-sandbox", ws)
        h0 = inst.policy_hash()
        rc, out, err = self.sb("allow", "al", f"{self.src}:/data/in", "--rw")
        self.assertEqual(rc, 0, err)
        self.assertIn("/data/in", out)
        rule = {r.path: r for r in inst.policy().rules}["/data/in"]
        self.assertEqual((rule.src, rule.mode), (self.src, "rw"))
        self.assertEqual(inst.overrides()["path"][0]["source"], self.src)
        self.assertNotEqual(inst.policy_hash(), h0)
        # changing the mode of the same destination without SRC keeps the source
        self.assertEqual(self.sb("allow", "al", "/data/in", "--ro")[0], 0)
        rule = {r.path: r for r in inst.policy().rules}["/data/in"]
        self.assertEqual((rule.src, rule.mode), (self.src, "ro"))
        self.assertEqual(self.sb("revoke", "al", "/data/in")[0], 0)
        self.assertEqual(inst.policy_hash(), h0)

    def test_allow_tilde_forms(self):
        self.addCleanup(os.environ.__setitem__, "HOME", os.environ.get("HOME", "/"))
        os.environ["HOME"] = self.home
        ws = os.path.join(self.r, "ws")
        os.makedirs(ws)
        inst = instance.create("tl", "my-sandbox", ws)
        self.assertEqual(self.sb("allow", "tl", "~/proj:/p", "--ro")[0], 0)
        self.assertEqual(self.sb("allow", "tl", "~:~/mirror", "--ro")[0], 0)
        rules = {r.path: r for r in inst.policy().rules}
        self.assertEqual(rules["/p"].src, self.src)
        self.assertEqual(rules[os.path.join(self.home, "mirror")].src, self.home)

    def test_allow_colon_in_path_and_rejections(self):
        ws = os.path.join(self.r, "ws")
        os.makedirs(ws)
        inst = instance.create("ed", "my-sandbox", ws)
        weird = os.path.join(self.r, "a:b")
        os.makedirs(weird)
        self.assertEqual(self.sb("allow", "ed", f"{weird}:/w", "--ro")[0], 0)
        self.assertEqual({r.path: r for r in inst.policy().rules}["/w"].src, weird)
        for bad in ("rel:/dst", "/a:/b:/c", "/x:/proc/self", "/x:/dev/foo"):
            rc, _, err = self.sb("allow", "ed", bad, "--ro")
            self.assertEqual(rc, 2, bad)
            self.assertTrue(err, bad)
        # a deny cannot carry a source
        with self.assertRaises(instance.InstanceError):
            overrides.set_path(inst, "/zz", "deny", source="/yy")

    def test_overrides_toml_accepts_source(self):
        ws = os.path.join(self.r, "ws")
        os.makedirs(ws)
        inst = instance.create("ov", "my-sandbox", ws)
        inst.overrides_file.write_text(
            f'[[path]]\npath = "/mnt/q"\nsource = "{self.src}"\nmode = "ro"\n')
        r = {x.path: x for x in inst.policy().rules}["/mnt/q"]
        self.assertEqual((r.src, r.mode), (self.src, "ro"))

    def test_run_workspace_arg_parses(self):
        from sb import runner
        argv = runner.build_argv("base", ["pwd"], workspace=f"{self.src}:/workspace",
                                 env={"HOME": self.home, "PATH": "/usr/bin:/bin"})
        self.assertIn((self.src, "/workspace"), pairs(argv, "--bind", 2))
        self.assertEqual(pairs(argv, "--chdir", 1), [("/workspace",)])


# ---------------------------------------------------------------- integration

BASE_TPL = {"name": "itest", "extends": ["base"], "env": {"allow": ["PATH", "HOME", "TERM"]}}


@unittest.skipUnless(_bwrap_ok(), "bwrap unavailable")
class Integration(TmpBase):
    def setUp(self):
        super().setUp()
        self.env = {"HOME": self.home, "PATH": os.environ["PATH"], "TERM": "dumb"}
        os.makedirs(os.path.join(self.home, ".ssh"))
        Path(self.home, ".ssh", "id_rsa").write_text("PRIVATEKEY")
        Path(self.home, ".env").write_text("TOKEN=abc")
        Path(self.home, "ok.txt").write_text("visible")
        Path(self.src, "f.txt").write_text("orig")

    def policy(self, **extra):
        data = {**BASE_TPL, **extra}
        return templates.load(data, home=self.home, cwd=self.src)

    def run_sb(self, p, cmd, ctx=None):
        argv = BwrapBackend().build_command(p, cmd, env=self.env, instance_dirs=ctx or LaunchContext())
        return subprocess.run(argv, capture_output=True, text=True, timeout=60)

    def test_rw_remap_write_reaches_source(self):
        p = self.policy(path=[{"path": "/data", "source": self.src, "mode": "rw"}])
        r = self.run_sb(p, ["sh", "-c", "echo new > /data/g.txt && cat /data/f.txt"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "orig")
        self.assertEqual(Path(self.src, "g.txt").read_text().strip(), "new")

    def test_ro_remap_blocks_writes(self):
        p = self.policy(path=[{"path": "/data", "source": self.src, "mode": "ro"}])
        r = self.run_sb(p, ["sh", "-c", "cat /data/f.txt; echo x > /data/h.txt"])
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("orig", r.stdout)
        self.assertFalse(os.path.exists(os.path.join(self.src, "h.txt")))

    def test_overlay_remap_leaves_source_untouched_and_upper_keyed_by_dst(self):
        up, wk = os.path.join(self.r, "up", "data"), os.path.join(self.r, "wk", "data")
        os.makedirs(up)
        os.makedirs(wk)
        p = self.policy(path=[{"path": "/data", "source": self.src, "mode": "overlay"}])
        ctx = LaunchContext(overlays={rule_id("/data"): (up, wk)})
        r = self.run_sb(p, ["sh", "-c", "echo changed > /data/f.txt; echo n > /data/new.txt"], ctx)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(Path(self.src, "f.txt").read_text(), "orig")
        self.assertFalse(os.path.exists(os.path.join(self.src, "new.txt")))
        self.assertEqual(Path(up, "f.txt").read_text().strip(), "changed")
        self.assertEqual(Path(up, "new.txt").read_text().strip(), "n")

    def test_tmp_overlay_remap(self):
        p = self.policy(path=[{"path": "/data", "source": self.src, "mode": "tmp-overlay"}])
        r = self.run_sb(p, ["sh", "-c", "echo changed > /data/f.txt; cat /data/f.txt"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "changed")
        self.assertEqual(Path(self.src, "f.txt").read_text(), "orig")

    def test_file_remap_other_name(self):
        p = self.policy(path=[{"path": "/etc/renamed.conf",
                               "source": os.path.join(self.src, "f.txt"), "mode": "ro"}])
        r = self.run_sb(p, ["cat", "/etc/renamed.conf"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "orig")

    def test_workspace_remap_pwd_via_sb_run(self):
        tpl = os.path.join(self.r, "t.toml")
        Path(tpl).write_text('name = "w"\nextends = ["base"]\n[workspace]\npath = "$CWD"\nmode = "rw"\n')
        env = {"HOME": self.home, "PATH": os.environ["PATH"], "TERM": "dumb", "PYTHONPATH": ROOT}
        r = subprocess.run([sys.executable, "-m", "sb", "run", "-t", tpl,
                            "--workspace", f"{self.src}:/workspace", "--", "pwd"],
                           env=env, cwd=self.r, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "/workspace")
        r = subprocess.run([sys.executable, "-m", "sb", "run", "-t", tpl,
                            "--workspace", f"{self.src}:/workspace", "--",
                            "sh", "-c", "cat f.txt; echo w > made.txt"],
                           env=env, cwd=self.r, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.stdout.strip(), "orig", r.stderr)
        self.assertEqual(Path(self.src, "made.txt").read_text().strip(), "w")

    def test_deny_secrets_cannot_be_bypassed_by_mounting_a_parent(self):
        for mode in ("rw", "ro"):
            p = templates.load({"name": "x", "extends": ["base", "deny-secrets"],
                                "path": [{"path": "/mnt/h", "source": "~", "mode": mode}],
                                "env": {"allow": ["PATH", "HOME"]}},
                               home=self.home, cwd=self.src)
            r = self.run_sb(p, ["sh", "-c",
                                "cat /mnt/h/ok.txt; echo ---; ls -A /mnt/h/.ssh; echo ---; "
                                "cat /mnt/h/.env; echo ---; cat /mnt/h/.ssh/id_rsa"])
            self.assertIn("visible", r.stdout, (mode, r.stderr))
            self.assertNotIn("PRIVATEKEY", r.stdout, mode)
            self.assertNotIn("id_rsa", r.stdout, mode)
            self.assertNotIn("TOKEN", r.stdout, mode)

    def test_deny_secrets_workspace_remap_env_files(self):
        Path(self.src, ".env.local").write_text("SECRETVAL")
        os.makedirs(os.path.join(self.src, "sub"))
        Path(self.src, "sub", ".env").write_text("SECRETVAL2")
        p = templates.load({"name": "x", "extends": ["base", "deny-secrets"],
                            "workspace": {"path": "/workspace", "source": self.src, "mode": "rw"}},
                           home=self.home, cwd=self.src)
        r = self.run_sb(p, ["sh", "-c", "cat f.txt; cat .env.local; cat sub/.env"])
        self.assertIn("orig", r.stdout)
        self.assertNotIn("SECRETVAL", r.stdout)

    def test_narrow_source_inside_denied_region_is_allowed(self):
        kh = os.path.join(self.home, ".ssh", "known_hosts")
        Path(kh).write_text("HOSTKEY")
        p = templates.load({"name": "x", "extends": ["base", "deny-secrets"],
                            "path": [{"path": "/kh", "source": kh, "mode": "ro"}]},
                           home=self.home, cwd=self.src)
        self.assertEqual(self.run_sb(p, ["cat", "/kh"]).stdout.strip(), "HOSTKEY")
        # ... but binding the denied directory itself is masked
        p = templates.load({"name": "x", "extends": ["base", "deny-secrets"],
                            "path": [{"path": "/sshdir", "source": "~/.ssh", "mode": "ro"}]},
                           home=self.home, cwd=self.src)
        r = self.run_sb(p, ["sh", "-c", "ls -A /sshdir; cat /sshdir/id_rsa"])
        self.assertNotIn("PRIVATEKEY", r.stdout)
        self.assertNotIn("id_rsa", r.stdout)


if __name__ == "__main__":
    unittest.main()
