"""Env allowlist + secret scrubbing (M2.1)."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from sb.envscrub import build_env, is_secret_name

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


class ScrubUnit(unittest.TestCase):
    def test_secret_names(self):
        for n in ("AWS_ACCESS_KEY_ID", "AWS_PROFILE", "GITHUB_TOKEN", "GH_TOKEN",
                  "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "FOO_TOKEN", "DB_PASSWORD",
                  "APP_SECRET", "SSH_AUTH_SOCK", "GPG_AGENT_INFO",
                  "DBUS_SESSION_BUS_ADDRESS", "aws_secret_access_key"):
            self.assertTrue(is_secret_name(n), n)

    def test_benign_names(self):
        for n in ("PATH", "HOME", "LANG", "TERM", "SB_ACTIVE", "TOKENIZERS", "EDITOR"):
            self.assertFalse(is_secret_name(n), n)

    def test_build_env(self):
        host = {"PATH": "/bin", "GITHUB_TOKEN": "x", "AWS_REGION": "r", "OTHER": "o"}
        got = build_env(host, ["PATH", "GITHUB_TOKEN", "AWS_REGION", "MISSING"])
        self.assertEqual(got, {"PATH": "/bin"})
        got = build_env(host, ["PATH", "GITHUB_TOKEN"], ["GITHUB_TOKEN"])
        self.assertEqual(got, {"PATH": "/bin", "GITHUB_TOKEN": "x"})
        # not allowlisted -> dropped even if listed in allow_secrets
        self.assertEqual(build_env(host, ["PATH"], ["GITHUB_TOKEN"]), {"PATH": "/bin"})


@unittest.skipUnless(_bwrap_ok(), "bwrap unavailable")
class EnvIntegration(unittest.TestCase):
    def setUp(self):
        self.base = tempfile.mkdtemp(dir="/var/tmp", prefix="sbenv-")
        self.addCleanup(shutil.rmtree, self.base, True)
        self.home = os.path.join(self.base, "home")
        self.ws = os.path.join(self.home, "proj")
        os.makedirs(self.ws)

    def run_sb(self, template, extra_env):
        env = {"HOME": self.home, "PATH": os.environ["PATH"], "TERM": "dumb",
               "PYTHONPATH": ROOT, "AWS_ACCESS_KEY_ID": "AKIAFAKE",
               "GITHUB_TOKEN": "ghp_fake", "MY_SECRET": "s3"}
        env.update(extra_env)
        argv = [sys.executable, "-m", "sb", "run", "-t", template,
                "--workspace", self.ws, "--", "env"]
        return subprocess.run(argv, env=env, cwd=self.ws, capture_output=True,
                              text=True, timeout=60)

    def test_untrusted_does_not_leak(self):
        r = self.run_sb("untrusted", {})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("AKIAFAKE", r.stdout)
        self.assertNotIn("ghp_fake", r.stdout)
        self.assertIn("SB_ACTIVE=1", r.stdout)

    def test_scrub_even_if_allowlisted(self):
        tpl = os.path.join(self.base, "t.toml")
        with open(tpl, "w") as f:
            f.write('name = "t"\nextends = ["untrusted"]\n[env]\n'
                    'allow = ["AWS_ACCESS_KEY_ID", "GITHUB_TOKEN", "MY_SECRET"]\n'
                    'allow_secrets = ["MY_SECRET"]\n')
        r = self.run_sb(tpl, {})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("AKIAFAKE", r.stdout)
        self.assertNotIn("ghp_fake", r.stdout)
        self.assertIn("MY_SECRET=s3", r.stdout)
        self.assertIn("SB_ACTIVE=1", r.stdout)


if __name__ == "__main__":
    unittest.main()
