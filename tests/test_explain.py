import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path

from sb import cli, explain as X, instance, policy as P


def pol(rules, root="allowlist", ws=None, **kw):
    return P.Policy(name="t", root=root, rules=tuple(P.PathRule(p, m, s) for p, m, s in rules),
                    workspace=ws, **kw)


class ExplainTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir="/var/tmp")
        self.addCleanup(self.tmp.cleanup)
        self.t = Path(self.tmp.name)

    def test_winner_and_losers(self):
        p = pol([("/data", "rw", "base"), ("/data/proj", "ro", "mine"), ("/other", "ro", "x")])
        e = X.explain(p, "/data/proj/f.txt")
        self.assertEqual(e.winner["path"], "/data/proj")
        self.assertEqual(e.winner["mode"], "ro")
        self.assertIn("'mine'", e.source)
        self.assertEqual([(l.path, l.source) for l in e.losers], [("/data", "base")])
        self.assertIn("less specific", e.losers[0].reason)
        self.assertIn("/data/proj", e.format())

    def test_tie_break_deny_beats_rw(self):
        p = pol([("/a", "rw", "l1"), ("/a", "deny", "l2")])
        e = X.explain(p, "/a/x")
        self.assertEqual(e.winner["mode"], "deny")
        self.assertIn("tie-break", e.losers[0].reason)
        self.assertTrue(e.hidden)
        self.assertFalse(e.exists_in_sandbox)

    def test_equal_rank_later_wins(self):
        p = pol([("/a", "ro", "l1"), ("/a", "ro", "l2")])
        e = X.explain(p, "/a")
        self.assertEqual(e.winner["source"], "l2")
        self.assertIn("later rule", e.losers[0].reason)

    def test_glob_deny(self):
        p = pol([("/home/u", "rw", "base"), ("**/.env", "deny", "deny-secrets")])
        e = X.explain(p, "/home/u/proj/.env")
        self.assertEqual(e.winner["path"], "**/.env")
        self.assertEqual(e.winner["mode"], "deny")
        e2 = X.explain(p, "/home/u/proj/main.py")
        self.assertEqual(e2.winner["mode"], "rw")

    def test_no_rule_visibility(self):
        a = X.explain(pol([]), "/usr/bin/env")
        self.assertIsNone(a.winner)
        self.assertTrue(a.exists_in_sandbox)
        b = X.explain(pol([]), "/srv/secret")
        self.assertFalse(b.exists_in_sandbox)
        self.assertIn("absent", b.visibility)
        c = X.explain(pol([], root="permissive"), "/srv/secret")
        self.assertTrue(c.exists_in_sandbox)

    def test_symlink_resolved(self):
        real = self.t / "real"
        real.mkdir()
        (real / "f").write_text("x")
        link = self.t / "link"
        link.symlink_to(real)
        p = pol([(str(real), "ro", "tpl")])
        e = X.explain(p, str(link / "f"))
        self.assertTrue(e.is_symlink)
        self.assertEqual(e.real_path, str(real / "f"))
        self.assertIsNone(e.winner)
        self.assertEqual(e.real_winner["path"], str(real))
        self.assertTrue(e.exists_in_sandbox)

    def test_missing_on_host(self):
        e = X.explain(pol([("/nonexistent-zzz", "ro", "t")]), "/nonexistent-zzz/a")
        self.assertFalse(e.exists_in_sandbox)
        self.assertFalse(e.hidden)

    def test_override_provenance(self):
        old = {k: os.environ.get(k) for k in ("XDG_DATA_HOME", "XDG_CONFIG_HOME")}
        os.environ["XDG_DATA_HOME"] = str(self.t / "data")
        os.environ["XDG_CONFIG_HOME"] = str(self.t / "config")

        def restore():
            for k, v in old.items():
                os.environ.pop(k, None) if v is None else os.environ.__setitem__(k, v)
        self.addCleanup(restore)
        ws = self.t / "ws"
        ws.mkdir()
        target = self.t / "extra"
        target.mkdir()
        inst = instance.create("ex1", "my-sandbox", str(ws))
        inst.overrides_file.write_text(f'[[path]]\npath = "{target}"\nmode = "rw"\n')
        e = X.explain(inst.policy(), str(target / "f"), overrides=inst.overrides_file)
        self.assertEqual(e.winner["source"], "<overrides>")
        self.assertIn("override file", e.source)
        self.assertIn(str(inst.overrides_file), e.source)
        # a template-sourced path is attributed to the template, not overrides
        e2 = X.explain(inst.policy(), str(ws / "a"))
        self.assertNotIn("override", e2.source)

        # CLI
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli.main(["policy", "ex1", "--explain", str(target / "f"), "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(buf.getvalue())["explain"]["winner"]["source"], "<overrides>")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(cli.main(["policy", "ex1"]), 0)
        self.assertIn("SOURCE", buf.getvalue())
        self.assertIn("<overrides>", buf.getvalue())

    def test_template_without_instance(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli.main(["policy", "-t", "untrusted"])
        self.assertEqual(rc, 0)
        self.assertIn("root:    allowlist", buf.getvalue())
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["policy", "-t", "untrusted", "--backend", "srt", "--check"]), 1)
        self.assertIn("ERROR", buf.getvalue())

    def test_cli_needs_one_source(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["policy"]), 2)


class CheckBackendTest(unittest.TestCase):
    def codes(self, issues, sev=None):
        return {i.code for i in issues if sev is None or i.severity == sev}

    def test_bwrap_supports_all(self):
        p = pol([("/a", "overlay", "t"), ("/b", "tmp-overlay", "t"), ("/c", "deny", "t")],
                limits=P.Limits(memory="1G"))
        self.assertEqual(X.check_backend(p, "bwrap"), [])

    def test_srt_findings(self):
        p = pol([("/a", "overlay", "t"), ("/b", "tmp-overlay", "t"), ("/c", "ro", "t")],
                limits=P.Limits(tasks=10))
        issues = X.check_backend(p, "srt")
        errs = [i for i in issues if i.severity == "error"]
        self.assertEqual({i.rule for i in errs if i.code == "overlay"},
                         {"overlay /a", "tmp-overlay /b"})
        self.assertIn("root", self.codes(issues, "error"))
        self.assertIn("seccomp", self.codes(issues, "warn"))
        self.assertIn("rlimits", self.codes(issues, "error"))

    def test_srt_net_full_and_nested(self):
        issues = X.check_backend(pol([("/a", "rw", "t")], root="permissive",
                                      net=P.NetPolicy("full"), nested=True), "srt")
        self.assertIn("net", self.codes(issues, "error"))
        self.assertIn("nested", self.codes(issues, "warn"))
        self.assertNotIn("nested", self.codes(issues, "error"))
        self.assertEqual(X.BACKEND_CAPS["srt"]["net"], {"none"})

    def test_srt_permissive_simple_ok(self):
        issues = X.check_backend(pol([("/a", "rw", "t")], root="permissive"), "srt")
        self.assertEqual(self.codes(issues, "error"), set())

    def test_unknown_backend(self):
        with self.assertRaises(X.ExplainError):
            X.check_backend(pol([]), "firejail")

    def test_auto_is_bwrap(self):
        self.assertEqual(X.check_backend(pol([("/a", "overlay", "t")]), "auto"), [])


if __name__ == "__main__":
    unittest.main()
