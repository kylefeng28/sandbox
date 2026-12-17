import contextlib
import glob
import io
import os
import tempfile
import unittest
from unittest import mock

from sb import cli, preview
from sb.backends.srt import SrtBackend
from sb.backends.base import BackendError

SECRET_AWS = "AKIAFAKEsecretvalue123"
SECRET_GH = "ghp_fakeTOKENvalue456"

PERM_TOML = '''
name = "pv-perm"
root = "permissive"
net = { mode = "none" }
[env]
allow = ["PATH", "AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "LANG"]
allow_secrets = ["AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN"]
[env.set]
SB_PV = "fixed-value"
[workspace]
mode = "rw"
'''

OVERLAY_TOML = '''
name = "pv-overlay"
root = "allowlist"
net = { mode = "none" }
[[path]]
path = "/usr"
mode = "ro"
[workspace]
mode = "overlay"
'''


def srt_files():
    return set(glob.glob(os.path.join(tempfile.gettempdir(), "sb-srt-*.json")))


class PreviewBase(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory(dir="/var/tmp" if os.path.isdir("/var/tmp") else None)
        self.addCleanup(t.cleanup)
        self.r = os.path.realpath(t.name)
        cfg = os.path.join(self.r, "cfg", "sb", "templates")
        os.makedirs(cfg)
        for n, body in (("pv-perm", PERM_TOML), ("pv-overlay", OVERLAY_TOML)):
            with open(os.path.join(cfg, n + ".toml"), "w") as f:
                f.write(body)
        self.ws = os.path.join(self.r, "ws")
        os.makedirs(self.ws)
        env = {"XDG_CONFIG_HOME": os.path.join(self.r, "cfg"),
               "XDG_DATA_HOME": os.path.join(self.r, "data"),
               "XDG_STATE_HOME": os.path.join(self.r, "state"),
               "AWS_SECRET_ACCESS_KEY": SECRET_AWS, "GITHUB_TOKEN": SECRET_GH}
        p = mock.patch.dict(os.environ, env)
        p.start()
        self.addCleanup(p.stop)

    def sb(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main(list(argv))
        return rc, out.getvalue(), err.getvalue()


@unittest.skipUnless(os.path.exists("/usr/bin/bwrap") or any(
    os.path.exists(p + "/bwrap") for p in os.environ.get("PATH", "").split(":")), "needs bwrap")
class BwrapPreview(PreviewBase):
    def test_structure_and_redaction(self):
        rc, out, err = self.sb("policy", "-t", "pv-perm", "--show", "bwrap", "--workspace", self.ws)
        self.assertEqual(rc, 0, err)
        self.assertTrue(out.startswith("bwrap"))
        for s in ("--unshare-all", "--ro-bind", "--clearenv", "--chdir " + self.ws, "-- bash"):
            self.assertIn(s, out)
        self.assertIn("--setenv SB_PV fixed-value", out)
        self.assertIn("--setenv GITHUB_TOKEN '<value from host, hidden>'", out)
        self.assertIn("\\\n", out)
        self.assertIn("THIS host", err)
        self.assertNotIn(SECRET_AWS, out + err)
        self.assertNotIn(SECRET_GH, out + err)

    def test_dry_run_matches_show_and_does_not_execute(self):
        marker = os.path.join(self.r, "marker")
        _, shown, _ = self.sb("policy", "-t", "pv-perm", "--show", "bwrap",
                              "--workspace", self.ws, "--show-runtime")
        rc, dry, err = self.sb("run", "-t", "pv-perm", "--workspace", self.ws, "--dry-run",
                               "--backend", "bwrap", "--", "touch", marker)
        self.assertEqual(rc, 0, err)
        self.assertFalse(os.path.exists(marker))
        self.assertIn("-- touch " + marker, dry)
        self.assertEqual(dry.replace("-- touch " + marker, "-- bash"), shown)
        self.assertNotIn(SECRET_AWS, dry + err)
        self.assertNotIn(SECRET_GH, dry + err)

    def test_dry_run_converts_overlay_to_tmp_overlay(self):
        rc, out, err = self.sb("run", "-t", "pv-overlay", "--workspace", self.ws, "--dry-run",
                               "--backend", "bwrap", "--", "true")
        self.assertEqual(rc, 0, err)
        self.assertIn("--tmp-overlay", out)
        self.assertNotIn("--overlay ", out)

    def test_instance_preview_creates_nothing(self):
        from sb import instance
        _, _, _ = self.sb("template", "ls")
        try:
            inst = instance.create("pv1", "pv-overlay", workspace=self.ws)
        except TypeError:
            self.skipTest("instance.create signature differs")
        before = sorted(str(p) for p in inst.path.rglob("*"))
        rc, out, err = self.sb("policy", "pv1", "--show", "bwrap")
        self.assertEqual(rc, 0, err)
        self.assertIn("--overlay", out)
        self.assertFalse(inst.upper_dir(self.ws).exists())
        self.assertFalse(inst.work_dir(self.ws).exists())
        self.assertEqual(before, sorted(str(p) for p in inst.path.rglob("*")))


class SrtPreview(PreviewBase):
    def test_srt_json_golden_and_cleanup(self):
        before = srt_files()
        rc, out, err = self.sb("policy", "-t", "pv-perm", "--show", "srt", "--workspace", self.ws)
        self.assertEqual(rc, 0, err)
        self.assertEqual(srt_files(), before)
        self.assertIn('"allowedDomains": []', out)
        self.assertIn(f'"allowWrite": [\n      "{self.ws}"\n    ]', out)
        self.assertIn("--settings <settings.json>", out)
        self.assertIn("SB_PV=fixed-value", out)
        self.assertNotIn(SECRET_AWS, out + err)
        self.assertNotIn(SECRET_GH, out + err)

    def test_srt_cannot_honor_overlay(self):
        before = srt_files()
        rc, out, err = self.sb("policy", "-t", "pv-overlay", "--show", "srt", "--workspace", self.ws)
        self.assertNotEqual(rc, 0)
        self.assertEqual(out, "")
        self.assertIn("srt", err)
        self.assertRegex(err, "overlay|allowlist")
        self.assertEqual(srt_files(), before)

    def test_build_failure_leaves_no_file(self):
        before = srt_files()
        with self.assertRaises(BackendError):
            from sb import templates
            pol = templates.load("pv-overlay", workspace=self.ws, home=self.r)
            preview.preview_policy(pol, SrtBackend())
        self.assertEqual(srt_files(), before)


class Render(unittest.TestCase):
    def test_render_bwrap_quotes_and_hides(self):
        s = preview.render_bwrap(["bwrap", "--setenv", "A", "secret", "--setenv", "B", "ok v",
                                  "--ro-bind", "/a b", "/a b", "--", "sh", "-c", "echo hi"],
                                 {"B": "ok v"})
        self.assertNotIn("secret", s)
        self.assertIn("--setenv B 'ok v'", s)
        self.assertIn("--ro-bind '/a b' '/a b'", s)
        self.assertTrue(s.rstrip().endswith("-- sh -c 'echo hi'"))


if __name__ == "__main__":
    unittest.main()
