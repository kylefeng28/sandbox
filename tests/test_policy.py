import os
import tempfile
import unittest

from sb.policy import (Decision, PathRule, PolicyError, decide, effective_rules,
                       load_policy, policy_hash)

H, C = "/home/u", "/work/proj"


def mk(templates, name="t", **kw):
    def lookup(n):
        return templates[n]
    kw.setdefault("home", H)
    kw.setdefault("cwd", C)
    return load_policy(dict(templates[name], name=name), lookup, **kw)


def P(rules, **extra):
    d = {"name": "t", "path": [{"path": p, "mode": m} for p, m in rules]}
    d.update(extra)
    return mk({"t": d})


class Precedence(unittest.TestCase):
    def test_longest_wins(self):
        p = P([("/home/u", "ro"), ("/home/u/.ssh", "deny"), ("/home/u/.ssh/pub", "ro")])
        self.assertEqual(decide(p, "/home/u/x").rule.mode, "ro")
        self.assertEqual(decide(p, "/home/u/.ssh/id").rule.mode, "deny")
        self.assertEqual(decide(p, "/home/u/.ssh/pub/a").rule.mode, "ro")

    def test_tie_order(self):
        for modes, want in [(["rw", "ro"], "ro"), (["ro", "overlay"], "overlay"),
                            (["overlay", "deny", "rw"], "deny"),
                            (["rw", "tmp-overlay"], "tmp-overlay")]:
            p = P([("/a", m) for m in modes])
            self.assertEqual(decide(p, "/a/b").rule.mode, want, modes)
            self.assertEqual([r.mode for r in effective_rules(p)], [want])

    def test_no_match_and_prefix_boundary(self):
        p = P([("/a/b", "rw")])
        self.assertIsNone(decide(p, "/a"))
        self.assertIsNone(decide(p, "/a/bc"))
        self.assertEqual(decide(p, "/a/b").rule.mode, "rw")

    def test_effective_sorted_by_depth(self):
        p = P([("/a/b/c", "rw"), ("/a", "ro"), ("/a/b", "deny")])
        self.assertEqual([r.path for r in effective_rules(p)], ["/a", "/a/b", "/a/b/c"])

    def test_workspace_participates(self):
        p = P([("/work/proj/.git", "ro")], workspace={"path": "$CWD", "mode": "overlay"})
        self.assertEqual(decide(p, "/work/proj/src").rule.mode, "overlay")
        self.assertEqual(decide(p, "/work/proj/.git/HEAD").rule.mode, "ro")

    def test_glob_deny(self):
        p = P([("/work", "rw"), ("**/.env*", "deny")])
        self.assertEqual(decide(p, "/work/app/.env.local").rule.mode, "deny")
        self.assertEqual(decide(p, "/work/app/main.py").rule.mode, "rw")

    def test_provenance(self):
        t = {"base": {"path": [{"path": "/x", "mode": "ro"}]},
             "t": {"extends": ["base"], "path": [{"path": "/x/y", "mode": "rw"}]}}
        p = mk(t)
        self.assertEqual(decide(p, "/x/q"), Decision(PathRule("/x", "ro", "base"), "base"))
        self.assertEqual(decide(p, "/x/y/z").provenance, "t")


class Extends(unittest.TestCase):
    def test_order_and_override(self):
        t = {"a": {"backend": "srt", "root": "permissive", "path": [{"path": "/a", "mode": "ro"}],
                   "limits": {"memory": "1G", "tasks": 10}},
             "b": {"backend": "bwrap", "path": [{"path": "/b", "mode": "ro"}],
                   "net": {"mode": "full"}, "limits": {"memory": "2G"}},
             "t": {"extends": ["a", "b"], "net": {"mode": "none"},
                   "path": [{"path": "/c", "mode": "rw"}]}}
        p = mk(t)
        self.assertEqual(p.backend, "bwrap")      # later base overrides earlier
        self.assertEqual(p.root, "permissive")
        self.assertEqual(p.net.mode, "none")      # child overrides
        self.assertEqual([r.path for r in p.rules], ["/a", "/b", "/c"])
        self.assertEqual((p.limits.memory, p.limits.tasks), ("2G", 10))

    def test_env_merge(self):
        t = {"a": {"env": {"allow": ["PATH", "HOME"], "set": {"A": "1", "B": "1"}}},
             "t": {"extends": "a", "env": {"allow": ["HOME", "TERM"], "set": {"B": "2"}}}}
        p = mk(t)
        self.assertEqual(p.env.allow, ("PATH", "HOME", "TERM"))
        self.assertEqual(p.env.set, {"A": "1", "B": "2"})

    def test_env_allow_secrets_union(self):
        t = {"a": {"env": {"allow_secrets": ["X_TOKEN"]}},
             "t": {"extends": "a", "env": {"allow_secrets": ["X_TOKEN", "Y_TOKEN"]}}}
        self.assertEqual(mk(t).env.allow_secrets, ("X_TOKEN", "Y_TOKEN"))

    def test_diamond_ok(self):
        t = {"base": {}, "a": {"extends": ["base"]}, "b": {"extends": ["base"]},
             "t": {"extends": ["a", "b"]}}
        mk(t)

    def test_cycle(self):
        t = {"a": {"extends": ["b"]}, "b": {"extends": ["a"]}, "t": {"extends": ["a"]}}
        with self.assertRaisesRegex(PolicyError, "cycle.*t -> a -> b -> a"):
            mk(t)

    def test_self_cycle(self):
        with self.assertRaisesRegex(PolicyError, "cycle"):
            mk({"t": {"extends": ["t"]}})

    def test_missing_base(self):
        with self.assertRaisesRegex(PolicyError, "nope"):
            mk({"t": {"extends": ["nope"]}})

    def test_load_by_name_and_file(self):
        t = {"x": {"net": {"mode": "full"}}}
        self.assertEqual(load_policy("x", t.__getitem__, home=H, cwd=C).net.mode, "full")
        with tempfile.TemporaryDirectory() as d:
            f = os.path.join(d, "mine.toml")
            open(f, "w").write('extends=["x"]\n[[path]]\npath="/q"\nmode="ro"\n')
            p = load_policy(f, t.__getitem__, home=H, cwd=C)
            self.assertEqual((p.name, p.net.mode, p.rules[0].path), ("mine", "full", "/q"))
            open(f, "w").write("bad = [")
            with self.assertRaisesRegex(PolicyError, "invalid TOML"):
                load_policy(f, t.__getitem__)


class Tokens(unittest.TestCase):
    def test_expand(self):
        p = P([("~/.ssh", "deny"), ("$HOME/a", "ro"), ("$WORKSPACE/x", "rw"), ("$CWD/../y", "ro")],
              workspace={"path": "/ws", "mode": "rw"})
        self.assertEqual([r.path for r in p.rules],
                         ["/home/u/.ssh", "/home/u/a", "/ws/x", "/work/y"])
        self.assertEqual(p.workspace.path, "/ws")

    def test_workspace_cwd_and_override(self):
        t = {"t": {"workspace": {"path": "$CWD", "mode": "overlay"}}}
        self.assertEqual(mk(t).workspace, PathRule("/work/proj", "overlay", "t"))
        p = mk(t, workspace="/other")
        self.assertEqual((p.workspace.path, p.workspace.mode), ("/other", "overlay"))

    def test_path_token_kept_or_hooked(self):
        t = {"t": {"path": [{"path": "@PATH", "mode": "ro"}]}}
        self.assertEqual(mk(t).rules[0].path, "@PATH")
        p = mk(t, expand_path_token=lambda tok: ["/bin", "/usr/bin"])
        self.assertEqual([r.path for r in p.rules], ["/bin", "/usr/bin"])

    def test_unknown_token_and_relative(self):
        with self.assertRaisesRegex(PolicyError, "unknown token"):
            P([("$FOO/x", "ro")])
        with self.assertRaisesRegex(PolicyError, "not absolute"):
            P([("rel/x", "ro")])

    def test_normalization(self):
        self.assertEqual(P([("/a//b/../c/", "ro")]).rules[0].path, "/a/c")


class Validation(unittest.TestCase):
    def test_bad_mode_hint(self):
        with self.assertRaisesRegex(PolicyError, "did you mean 'overlay'"):
            P([("/a", "overlai")])

    def test_unknown_keys(self):
        with self.assertRaisesRegex(PolicyError, "did you mean 'extends'"):
            mk({"t": {"extend": []}})
        with self.assertRaisesRegex(PolicyError, "unknown key 'memry'"):
            mk({"t": {"limits": {"memry": "1G"}}})

    def test_proxy(self):
        with self.assertRaisesRegex(PolicyError, "not supported in v1"):
            mk({"t": {"net": {"mode": "proxy"}}})

    def test_bad_values(self):
        for bad in ({"backend": "docker"}, {"root": "x"}, {"net": {"mode": "x"}},
                    {"limits": {"tasks": "many"}}, {"path": [{"path": "/a"}]},
                    {"env": {"allow": "PATH"}}, {"nested": "yes"}):
            with self.assertRaises(PolicyError, msg=str(bad)):
                mk({"t": bad})

    def test_error_names_layer(self):
        t = {"base": {"backend": "zzz"}, "t": {"extends": ["base"]}}
        with self.assertRaisesRegex(PolicyError, "^base:"):
            mk(t)


class Hash(unittest.TestCase):
    def test_stable_and_order_independent(self):
        a = P([("/a", "ro"), ("/b", "rw")])
        b = P([("/b", "rw"), ("/a", "ro")])
        self.assertEqual(policy_hash(a), policy_hash(b))
        self.assertEqual(len(policy_hash(a)), 64)

    def test_changes(self):
        base = policy_hash(P([("/a", "ro")]))
        self.assertNotEqual(base, policy_hash(P([("/a", "rw")])))
        self.assertNotEqual(base, policy_hash(P([("/a", "ro")], net={"mode": "full"})))
        self.assertNotEqual(base, policy_hash(P([("/a", "ro")], limits={"tasks": 5})))

    def test_ignores_provenance_and_name(self):
        a = mk({"t": {"path": [{"path": "/a", "mode": "ro"}]}})
        b = mk({"z": {"name": "z", "path": [{"path": "/a", "mode": "ro"}]}}, name="z")
        self.assertEqual(policy_hash(a), policy_hash(b))


if __name__ == "__main__":
    unittest.main()
