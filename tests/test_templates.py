import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sb import policy, templates

BUILTINS = ["base", "claude", "opencode", "aws-ro", "lang-python", "lang-node",
            "lang-rust", "git", "deny-secrets", "untrusted", "my-sandbox"]


class TemplateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        p = mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": self.tmp.name})
        p.start()
        self.addCleanup(p.stop)
        self.addCleanup(self.tmp.cleanup)

    def test_all_builtins_load_and_resolve(self):
        names = dict(templates.list_templates())
        for n in BUILTINS:
            self.assertEqual(names.get(n), "builtin", n)
            pol = templates.load(n, home="/home/x", cwd="/work/proj",
                                 expand_path_token=lambda t: ["/usr/bin", "/home/x/.local/bin"])
            self.assertIsInstance(policy.effective_rules(pol), list)

    def test_path_token_kept_without_expander(self):
        pol = templates.load("base", home="/h", cwd="/w")
        self.assertIn("@PATH", [r.path for r in pol.rules])
        self.assertEqual(pol.net.mode, "none")

    def test_deny_secrets(self):
        pol = templates.load("deny-secrets", home="/h", cwd="/w")
        for p in ["/h/.ssh/id_rsa", "/h/.gnupg", "/h/.netrc", "/h/.config/gcloud/x",
                  "/h/.mozilla", "/h/.config/google-chrome", "/h/.config/chromium",
                  "/h/.local/share/keyrings", "/h/.bash_history", "/h/.zsh_history",
                  "/h/.local/share/fish/fish_history", "/w/sub/.env.local"]:
            d = policy.decide(pol, p)
            self.assertIsNotNone(d, p)
            self.assertEqual(d.rule.mode, "deny", p)

    def test_untrusted(self):
        pol = templates.load("untrusted", home="/h", cwd="/w")
        self.assertEqual(pol.root, "allowlist")
        self.assertEqual(pol.workspace.mode, "overlay")
        # No rule exposes the real $HOME: the allowlist root provides an empty scratch home.
        self.assertIsNone(policy.decide(pol, "/h/foo"))
        self.assertEqual(policy.decide(pol, "/h/.ssh/k").rule.mode, "deny")

    def test_user_dir_wins(self):
        d = Path(self.tmp.name) / "sb" / "templates"
        d.mkdir(parents=True)
        (d / "git.toml").write_text('name="git"\n[[path]]\npath="/custom"\nmode="ro"\n')
        (d / "mine.toml").write_text('extends=["git"]\n')
        self.assertEqual(dict(templates.list_templates())["git"], "user")
        self.assertEqual(dict(templates.list_templates())["mine"], "user")
        pol = templates.load("mine", home="/h", cwd="/w")
        self.assertEqual([r.path for r in pol.rules], ["/custom"])

    def test_missing(self):
        with self.assertRaises(KeyError):
            templates.lookup("nope")
        with self.assertRaises(policy.PolicyError):
            templates.load("nope")
        with self.assertRaises(KeyError):
            templates.lookup("../x")


if __name__ == "__main__":
    unittest.main()
