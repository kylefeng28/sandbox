import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sb import policy, runner, templates

BUILTINS = ["base-coding-agent", "coding-agent", "claude", "codex", "base", "opencode", "aws-ro", "lang-python", "lang-node",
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

    def test_old_agent_names_resolve_for_existing_instances(self):
        for name in ("claude", "codex"):
            self.assertNotIn(name + "-agent", dict(templates.list_templates()))
            self.assertEqual(templates.lookup(name + "-agent"), templates.lookup(name))

    def test_one_shot_file_overlay(self):
        pol = runner.ephemeral_policy(templates.load("claude", home="/h", cwd="/w"))
        self.assertEqual(policy.decide(pol, "/h/.claude.json").rule.mode, "tmp-file-overlay")
        self.assertEqual(policy.decide(pol, "/h/.claude").rule.mode, "tmp-overlay")

    def test_my_sandbox_inherits_claude(self):
        pol = templates.load("my-sandbox", home="/h", cwd="/w")
        self.assertEqual(policy.decide(pol, "/h/.claude/skills/a").rule.mode, "overlay")
        self.assertEqual(policy.decide(pol, "/h/.claude.json").rule.mode, "file-overlay")
        self.assertEqual(pol.net.mode, "none")
        self.assertEqual(pol.root, "permissive")

    def test_agent_profiles(self):
        profiles = {"opencode": [], "base-coding-agent": [], "claude": ["claude"],
                    "codex": ["codex"], "coding-agent": ["claude", "codex"]}
        for name, tools in profiles.items():
            with self.subTest(name=name):
                pol = templates.load(name, home="/h", cwd="/h/project")
                self.assertEqual(pol.root, "allowlist")
                self.assertEqual(pol.net.mode, "full")
                self.assertEqual(pol.workspace.path, "/h/project")
                self.assertEqual(pol.workspace.mode, "overlay")
                self.assertNotIn("PATH", pol.env.allow)
                self.assertFalse(pol.env.allow_secrets)
                expected = {"/h/" + f: "ro" for f in [
                    ".gitconfig", ".config/git/config", ".config/git/ignore",
                    ".config/git/attributes"]}
                expected.update({"/h/" + f: "tmp-overlay" for f in [
                    ".cache/uv", ".cargo/registry", ".cargo/git", ".npm/_cacache"]})
                search = "/agent-bin:/usr/local/bin:/usr/bin:/bin"
                if "claude" in tools:
                    expected["/h/.claude.json"] = "file-overlay"
                if name in ("opencode", "coding-agent"):
                    search = "/opt/opencode/bin:" + search
                    expected["/opt/opencode/bin"] = "ro"
                    self.assertEqual(policy.decide(pol, "/opt/opencode/bin").rule.src,
                                     "/h/.opencode/bin")
                    expected["/h/.local/share/opencode"] = "overlay"
                    for config in ("cli.json", "opencode.jsonc"):
                        expected["/h/.config/opencode/" + config] = "file-overlay"
                    self.assertEqual(policy.decide(pol, "/h/.config/opencode/service.json").rule.mode,
                                     "deny")
                if "codex" in tools:
                    for config in ("auth.json", "auth.json.lock", "auth.lock"):
                        expected["/h/.codex/" + config] = "file-overlay"
                    for directory in ("app-server-control", "app-server-daemon"):
                        path = "/h/.codex/" + directory + "/daemon.sock"
                        self.assertEqual(policy.decide(pol, path).rule.mode, "deny")
                    search = "/opt/codex/bin:" + search
                    expected["/opt/codex"] = "ro"
                    self.assertEqual(policy.decide(pol, "/opt/codex/bin/codex").rule.src,
                                     "/h/.codex/packages/standalone/current")
                self.assertEqual(pol.env.set["PATH"], search)
                for tool in tools:
                    root = "/h/." + tool
                    expected[root] = "overlay"
                    for child in ("skills/a", "plugins/b", "settings.json"):
                        self.assertEqual(policy.decide(pol, root + "/" + child).rule.mode,
                                         "overlay")
                    for child in ("sessions/a", "history.jsonl"):
                        self.assertEqual(policy.decide(pol, root + "/" + child).rule.mode,
                                         "deny")
                    dest = "/agent-bin/" + tool
                    expected[dest] = "ro"
                    self.assertEqual(policy.decide(pol, dest).rule.src, "/h/.local/bin/" + tool)
                self.assertEqual({r.path: r.mode for r in pol.rules if r.mode != "deny"},
                                 expected)
                self.assertEqual(policy.decide(pol, "/h/project/.env").rule.mode, "deny")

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
