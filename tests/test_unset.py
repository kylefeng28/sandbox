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

HOME = "/home/u"
CWD = "/work/ws"


def load(name, tpls, **kw):
    kw.setdefault("home", HOME)
    kw.setdefault("cwd", CWD)
    return P.load_policy(name, lambda n: tpls[n], **kw)


def paths(pol):
    return sorted((r.path, r.mode) for r in pol.rules)


def T(*entries, extends=(), **extra):
    d = {"path": [dict(path=e[0], mode=e[1], **(e[2] if len(e) > 2 else {})) for e in entries]}
    if extends:
        d["extends"] = list(extends)
    d.update(extra)
    return d


def _bwrap_ok() -> bool:
    b = shutil.which("bwrap")
    if not b:
        return False
    try:
        return subprocess.run([b, "--ro-bind", "/", "/", "true"],
                              capture_output=True, timeout=15).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


class LoaderTest(unittest.TestCase):
    def test_child_removes_parent_rule(self):
        tpls = {"base": T(("~/.aws", "ro"), ("~/.cache", "rw")),
                "kid": T(("~/.aws", "unset"), extends=["base"])}
        pol = load("kid", tpls)
        self.assertEqual(paths(pol), [(HOME + "/.cache", "rw")])
        self.assertEqual(pol.unsets[0].path, HOME + "/.aws")
        self.assertEqual(pol.unsets[0].layer, "kid")
        self.assertEqual(pol.unsets[0].removed_sources, ("base",))

    def test_unset_never_reaches_backends(self):
        pol = load("kid", {"base": T(("~/.aws", "ro")),
                           "kid": T(("~/.aws", "unset"), extends=["base"])})
        self.assertTrue(all(r.mode in P.MODES for r in pol.rules))
        self.assertNotIn("unset", P.MODES)
        with self.assertRaises(P.PolicyError):
            P.PathRule("/x", "unset")

    def test_order_within_file(self):
        # unset before the rule: no effect; unset after: removes
        before = load("t", {"t": T(("/a", "unset"), ("/a", "ro"))})
        self.assertEqual(paths(before), [("/a", "ro")])
        after = load("t", {"t": T(("/a", "ro"), ("/a", "unset"))})
        self.assertEqual(paths(after), [])

    def test_later_layer_unaffected(self):
        # base unsets /a, but the child adds /a afterwards
        tpls = {"base": T(("/a", "ro"), ("/a", "unset")),
                "kid": T(("/a", "rw"), extends=["base"])}
        self.assertEqual(paths(load("kid", tpls)), [("/a", "rw")])

    def test_unset_removes_all_duplicates(self):
        tpls = {"b1": T(("/a", "ro")), "b2": T(("/a", "rw")),
                "kid": T(("/a", "unset"), extends=["b1", "b2"])}
        pol = load("kid", tpls)
        self.assertEqual(paths(pol), [])
        self.assertEqual(set(pol.unsets[0].removed_sources), {"b1", "b2"})

    def test_recursive(self):
        tpls = {"base": T(("/a", "ro"), ("/a/b", "rw"), ("/a/b/c", "deny"),
                          ("/ab", "ro"), ("/z", "ro"))}
        flat = load("kid", {**tpls, "kid": T(("/a", "unset"), extends=["base"])})
        self.assertEqual(paths(flat), [("/a/b", "rw"), ("/a/b/c", "deny"), ("/ab", "ro"), ("/z", "ro")])
        rec = load("kid", {**tpls, "kid": T(("/a", "unset", {"recursive": True}),
                                            extends=["base"])})
        self.assertEqual(paths(rec), [("/ab", "ro"), ("/z", "ro")])

    def test_recursive_key_needs_unset(self):
        with self.assertRaises(P.PolicyError):
            load("t", {"t": T(("/a", "ro", {"recursive": True}))})

    def test_tokens_expand_before_matching(self):
        tpls = {"base": T(("$HOME/.aws", "ro"), ("$WORKSPACE/out", "rw")),
                "kid": T(("~/.aws", "unset"), (CWD + "/out", "unset"), extends=["base"])}
        self.assertEqual(paths(load("kid", tpls)), [])

    def test_glob_and_token_literal_match(self):
        tpls = {"base": T(("**/.env*", "deny"), ("**/.env", "deny"), ("@PATH", "ro")),
                "kid": T(("**/.env*", "unset"), ("@PATH", "unset"), extends=["base"])}
        pol = load("kid", tpls, expand_path_token=lambda t: ["/bin", "/usr/bin"])
        self.assertEqual(paths(pol), [("**/.env", "deny")])
        # @PATH rules expanded into several paths are all dropped together
        self.assertEqual(len(pol.unsets[1].removed_sources), 2)

    def test_glob_not_removed_by_expanded_path_or_recursive(self):
        tpls = {"base": T(("/a/*.x", "deny"), ("/a/b", "ro")),
                "kid": T(("/a", "unset", {"recursive": True}), extends=["base"])}
        self.assertEqual(paths(load("kid", tpls)), [("/a/*.x", "deny")])

    def test_unset_then_readd_in_another_layer(self):
        tpls = {"base": T(("/a", "ro")),
                "mid": T(("/a", "unset"), extends=["base"]),
                "kid": T(("/a", "rw"), extends=["mid"])}
        pol = load("kid", tpls)
        self.assertEqual(paths(pol), [("/a", "rw")])
        self.assertIn("re-added later by kid", X.describe_unset(pol.unsets[0], pol))

    def test_diamond(self):
        tpls = {"top": T(("/a", "ro"), ("/t", "ro")),
                "l": T(("/a", "unset"), extends=["top"]),
                "r": T(("/r", "ro"), extends=["top"]),
                "kid": T(extends=["l", "r"])}
        # order: top, l(unset), top again (via r), r -> /a comes back via r's copy of top
        self.assertEqual(paths(load("kid", tpls)), [("/a", "ro"), ("/r", "ro"), ("/t", "ro"), ("/t", "ro")])
        tpls["kid"] = T(extends=["r", "l"])
        self.assertEqual(paths(load("kid", tpls)), [("/r", "ro"), ("/t", "ro"), ("/t", "ro")])

    def test_unset_workspace_errors(self):
        tpls = {"t": T((CWD, "unset"), workspace={"path": "$CWD", "mode": "rw"})}
        with self.assertRaisesRegex(P.PolicyError, r"\[workspace\]"):
            load("t", tpls)
        with self.assertRaisesRegex(P.PolicyError, r"\[workspace\]"):
            load("t", {"t": T(("$CWD", "unset"))})
        with self.assertRaisesRegex(P.PolicyError, r"\[workspace\]"):
            load("t", {"t": T(("/elsewhere", "unset"))}, workspace="/elsewhere")

    def test_unset_nothing_is_ok_and_remembered(self):
        pol = load("t", {"t": T(("/nope", "unset"), ("/a", "ro"))})
        self.assertEqual(paths(pol), [("/a", "ro")])
        self.assertEqual(pol.unsets[0].removed_sources, ())
        self.assertIn("matched no rule", X.describe_unset(pol.unsets[0], pol))

    def test_hash_equals_template_without_rule(self):
        with_rule = load("kid", {"base": T(("/a", "ro"), ("/b", "rw")),
                                 "kid": T(("/a", "unset"), extends=["base"])})
        never = load("kid", {"base": T(("/b", "rw")), "kid": T(extends=["base"])})
        self.assertEqual(P.policy_hash(with_rule), P.policy_hash(never))
        self.assertNotEqual(with_rule.unsets, never.unsets)

    def test_unset_with_bad_path_rejected(self):
        with self.assertRaises(P.PolicyError):
            load("t", {"t": T(("relative", "unset"))})


class RealTemplateTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir="/var/tmp")
        self.addCleanup(self.tmp.cleanup)
        self.old = os.environ.get("XDG_CONFIG_HOME")
        os.environ["XDG_CONFIG_HOME"] = self.tmp.name
        self.addCleanup(self._restore)
        d = Path(self.tmp.name) / "sb" / "templates"
        d.mkdir(parents=True)
        (d / "kid.toml").write_text(
            'extends = ["untrusted"]\n[[path]]\npath = "~/.mozilla"\nmode = "unset"\n')

    def _restore(self):
        if self.old is None:
            os.environ.pop("XDG_CONFIG_HOME", None)
        else:
            os.environ["XDG_CONFIG_HOME"] = self.old

    def test_child_of_untrusted(self):
        home = os.path.expanduser("~")
        parent = templates.load("untrusted", cwd="/work/ws")
        kid = templates.load("kid", cwd="/work/ws")
        self.assertEqual(P.decide(parent, home + "/.mozilla/x").rule.mode, "deny")
        self.assertIsNone(P.decide(kid, home + "/.mozilla/x"))
        self.assertEqual(P.decide(kid, home + "/.ssh/id").rule.mode, "deny")
        self.assertEqual(kid.unsets[0].removed_sources, ("deny-secrets",))
        ex = X.explain(kid, home + "/.mozilla")
        self.assertTrue(any("unset by template kid" in n and "deny-secrets" in n
                            for n in ex.unset_notes))
        self.assertIn("unset by template kid", ex.format())


class OverridesUnsetTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir="/var/tmp")
        self.addCleanup(self.tmp.cleanup)
        t = Path(self.tmp.name)
        self.ws = t / "ws"
        self.ws.mkdir()
        self.saved = {k: os.environ.get(k) for k in ("XDG_DATA_HOME", "XDG_CONFIG_HOME")}
        os.environ["XDG_DATA_HOME"] = str(t / "data")
        os.environ["XDG_CONFIG_HOME"] = str(t / "config")
        self.addCleanup(self._restore)
        self.inst = instance.create("u1", "untrusted", str(self.ws))
        self.ssh = os.path.expanduser("~/.ssh")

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

    def test_snapshot_has_no_unset(self):
        text = self.inst.snapshot_file.read_text()
        self.assertNotIn("unset", text)
        self.assertEqual(self.inst.base_policy().unsets, ())
        self.assertEqual(self.inst.policy().rules, self.inst.base_policy().rules)

    def test_unset_and_revoke(self):
        h0 = self.inst.policy_hash()
        rc, out, err = self.sb("unset", "u1", "~/.ssh")
        self.assertEqual(rc, 0, err)
        self.assertIn("note: removed deny rule", err)
        self.assertIn("widens access", err)
        pol = self.inst.policy()
        self.assertIsNone(P.decide(pol, self.ssh + "/id_rsa"))
        self.assertNotEqual(self.inst.policy_hash(), h0)
        self.assertEqual(pol.unsets[-1].layer, "<overrides>")
        self.assertEqual(self.inst.overrides()["path"][0]["mode"], "unset")
        # status shows the override
        rc, out, _ = self.sb("status", "u1")
        self.assertIn("unset", out)
        # explain
        rc, out, _ = self.sb("policy", "u1", "--explain", self.ssh)
        self.assertIn("unset by override file", out)
        rc, out, _ = self.sb("revoke", "u1", "~/.ssh")
        self.assertEqual(rc, 0)
        self.assertEqual(self.inst.policy_hash(), h0)

    def test_hash_equals_never_had_rule(self):
        self.sb("unset", "u1", "~/.ssh")
        other = instance.create("u2", "untrusted", str(self.ws))
        # drop the same rule at the template level for the comparison
        snap = other.base_policy()
        import dataclasses
        snap = dataclasses.replace(snap, rules=tuple(r for r in snap.rules if r.path != self.ssh))
        self.assertEqual(P.policy_hash(self.inst.policy()), P.policy_hash(snap))

    def test_recursive_and_order_with_allow(self):
        self.sb("allow", "u1", self.ssh + "/known", "--ro")
        self.sb("unset", "u1", "~/.ssh", "--recursive")
        pol = self.inst.policy()
        self.assertFalse(any(r.path.startswith(self.ssh) for r in pol.rules))
        # allow after unset is kept
        self.sb("allow", "u1", self.ssh + "/known2", "--ro")
        self.assertTrue(any(r.path == self.ssh + "/known2" for r in self.inst.policy().rules))

    def test_unset_replaces_same_path_entry(self):
        self.sb("deny", "u1", "/var/tmp/q")
        self.sb("unset", "u1", "/var/tmp/q")
        ent = self.inst.overrides()["path"]
        self.assertEqual([e["mode"] for e in ent], ["unset"])

    def test_unset_workspace_rejected_and_not_persisted(self):
        rc, _, err = self.sb("unset", "u1", str(self.ws))
        self.assertEqual(rc, 2)
        self.assertIn("[workspace]", err)
        self.assertFalse(self.inst.overrides().get("path"))

    def test_unset_nothing(self):
        rc, out, err = self.sb("unset", "u1", "/var/tmp/none")
        self.assertEqual(rc, 0)
        self.assertIn("no matching rule", out)
        self.assertNotIn("note:", err)

    def test_allow_mode_unset_rejected(self):
        with self.assertRaises(instance.InstanceError):
            overrides.set_path(self.inst, "/var/tmp/x", "unset")

    def test_no_note_for_non_deny(self):
        self.sb("allow", "u1", "/var/tmp/ro1", "--ro")
        rc, _, err = self.sb("unset", "u1", "/var/tmp/ro1")
        self.assertEqual(rc, 0)
        self.assertNotIn("note:", err)


@unittest.skipUnless(_bwrap_ok(), "bwrap not usable")
class IntegrationTest(unittest.TestCase):
    def test_unset_deny_makes_path_readable(self):
        with tempfile.TemporaryDirectory(dir="/var/tmp") as t:
            t = Path(t)
            root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            ws, share = t / "ws", t / "share"
            (share / "secret").mkdir(parents=True)
            ws.mkdir()
            (share / "secret" / "f").write_text("hello-unset")
            env = dict(os.environ, XDG_DATA_HOME=str(t / "data"),
                       XDG_CONFIG_HOME=str(t / "config"))
            saved = {k: os.environ.get(k) for k in ("XDG_DATA_HOME", "XDG_CONFIG_HOME")}
            os.environ.update(XDG_DATA_HOME=env["XDG_DATA_HOME"],
                              XDG_CONFIG_HOME=env["XDG_CONFIG_HOME"])
            try:
                inst = instance.create("i1", "untrusted", str(ws))
                overrides.set_path(inst, str(share), "ro")
                # a deny that lives in the snapshot (as if inherited from a template)
                snap = inst.snapshot_file
                snap.write_text(snap.read_text()
                                + f'\n[[path]]\npath = "{share}/secret"\nmode = "deny"\n')

                def cat():
                    return subprocess.run(
                        [sys.executable, "-m", "sb", "exec", "i1", "--",
                         "cat", str(share / "secret" / "f")],
                        cwd=root, env=env, capture_output=True, text=True, timeout=60)
                r0 = cat()
                self.assertNotEqual(r0.returncode, 0)
                self.assertNotIn("hello-unset", r0.stdout)
                overrides.set_unset(inst, str(share / "secret"))
                r1 = cat()
                self.assertEqual(r1.returncode, 0, r1.stderr)
                self.assertIn("hello-unset", r1.stdout)
            finally:
                for k, v in saved.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v


if __name__ == "__main__":
    unittest.main()
