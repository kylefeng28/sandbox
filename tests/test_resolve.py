import os
import tempfile
import unittest

from sb import resolve


class T(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.r = os.path.realpath(self._t.name)
        self.addCleanup(self._t.cleanup)

    def mk(self, rel, content="x", mode=0o755):
        p = os.path.join(self.r, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(content)
        os.chmod(p, mode)
        return p

    def ln(self, target, rel):
        p = os.path.join(self.r, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        os.symlink(target, p)
        return p

    def test_path_entries(self):
        a = os.path.join(self.r, "a"); os.makedirs(a)
        s = os.pathsep.join([a, "/nonexistent-zzz", a, "", "relative"])
        self.assertEqual(resolve.path_entries(s), [a])

    def test_expand_home(self):
        self.assertEqual(resolve.expand_home("~/x", home="/h"), "/h/x")
        self.assertEqual(resolve.expand_home("~", home="/h"), "/h")
        self.assertEqual(resolve.expand_home("/a/~"), "/a/~")

    def test_symlink_chain(self):
        real = self.mk("opt/tool/bin/tool")
        self.ln(real, "mid/tool")
        self.ln(os.path.join(self.r, "mid/tool"), "bin/tool")
        out = resolve.resolve_path_dir(os.path.join(self.r, "bin"))
        self.assertEqual(out, [(os.path.join(self.r, "opt/tool/bin"), "ro")])

    def test_relative_link_same_dir_needs_nothing(self):
        self.mk("bin/real")
        self.ln("real", "bin/alias")
        self.assertEqual(resolve.resolve_path_dir(os.path.join(self.r, "bin")), [])

    def test_nix_prefix(self):
        real = self.mk("nix/store/abc-foo-1.0/bin/foo")
        self.ln(real, "bin/foo")
        out = resolve.resolve_path_dir(os.path.join(self.r, "bin"))
        self.assertEqual(out, [(os.path.join(self.r, "nix/store/abc-foo-1.0"), "ro")])

    def test_mise_prefix_and_collapse(self):
        base = "share/mise/installs/node/20.1"
        self.ln(self.mk(base + "/bin/node"), "bin/node")
        self.ln(self.mk(base + "/bin/npm"), "bin/npm")
        out = resolve.resolve_path_dir(os.path.join(self.r, "bin"))
        self.assertEqual(out, [(os.path.join(self.r, base), "ro")])

    def test_broken_and_loop(self):
        self.ln("/nonexistent/zzz", "bin/dead")
        self.ln("b", "bin/a"); self.ln("a", "bin/b")
        d = os.path.join(self.r, "bin")
        self.assertEqual(resolve.resolve_path_dir(d), [])
        bad = dict(resolve.report_unresolved([d]))
        self.assertEqual(bad[os.path.join(d, "dead")], "/nonexistent/zzz")
        self.assertIn(os.path.join(d, "a"), bad)

    def test_symlinked_path_dir(self):
        self.mk("real/bin/x")
        self.ln(os.path.join(self.r, "real/bin"), "link")
        out = resolve.resolve_path_dir(os.path.join(self.r, "link"))
        self.assertEqual(out, [(os.path.join(self.r, "real/bin"), "ro")])

    def test_expand_globs(self):
        self.mk("ws/.env"); self.mk("ws/sub/deep/.env.local"); self.mk("ws/ok.txt")
        ws = os.path.join(self.r, "ws")
        out = resolve.expand_globs(["**/.env*", "**/nothing*"], [ws, "/nonexistent-zzz"])
        self.assertEqual(out, [os.path.join(ws, ".env"),
                               os.path.join(ws, "sub/deep/.env.local")])
        absout = resolve.expand_globs([os.path.join(ws, "*.txt"), "/nope/x"], [])
        self.assertEqual(absout, [os.path.join(ws, "ok.txt")])

    def test_expand_globs_cap(self):
        for i in range(10):
            self.mk(f"ws/f{i}")
        out = resolve.expand_globs(["**/f*"], [os.path.join(self.r, "ws")], max_files=3)
        self.assertEqual(len(out), 3)


if __name__ == "__main__":
    unittest.main()
