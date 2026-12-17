"""Unit tests for docs/examples/sb-bash-hook.py."""
import importlib.util
import json
import os
import shlex
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PATH = os.path.join(ROOT, "docs", "examples", "sb-bash-hook.py")
spec = importlib.util.spec_from_file_location("sb_bash_hook", PATH)
hook = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hook)


class Rewrite(unittest.TestCase):
    def test_bash_rewritten_and_roundtrips(self):
        cmd = "echo 'it'\"s\" $HOME; ls | wc -l"
        out = hook.rewrite({"tool_name": "Bash",
                            "tool_input": {"command": cmd, "description": "d", "timeout": 5}},
                           "inst1")
        h = out["hookSpecificOutput"]
        self.assertEqual(h["hookEventName"], "PreToolUse")
        self.assertEqual(h["permissionDecision"], "allow")
        ui = h["updatedInput"]
        self.assertEqual(ui["description"], "d")
        self.assertEqual(ui["timeout"], 5)
        argv = shlex.split(ui["command"])
        self.assertEqual(argv[:5], ["sb", "exec", "inst1", "--", "bash"])
        self.assertEqual(argv[5:], ["-c", cmd])

    def test_instance_name_quoted(self):
        out = hook.rewrite({"tool_name": "Bash", "tool_input": {"command": "x"}}, "a b;c")
        argv = shlex.split(out["hookSpecificOutput"]["updatedInput"]["command"])
        self.assertEqual(argv[2], "a b;c")

    def test_other_tools_untouched(self):
        self.assertIsNone(hook.rewrite({"tool_name": "Read", "tool_input": {"file_path": "/x"}}, "i"))

    def test_missing_command_untouched(self):
        self.assertIsNone(hook.rewrite({"tool_name": "Bash", "tool_input": {}}, "i"))

    def test_script_stdin_stdout(self):
        p = subprocess.run([sys.executable, PATH], capture_output=True, text=True,
                           input=json.dumps({"tool_name": "Bash", "tool_input": {"command": "ls"}}),
                           env={**os.environ, "SB_INSTANCE": "zz"})
        self.assertEqual(p.returncode, 0)
        self.assertIn("exec zz -- bash -c ls",
                      json.loads(p.stdout)["hookSpecificOutput"]["updatedInput"]["command"])

    def test_script_bad_input_fails_closed(self):
        p = subprocess.run([sys.executable, PATH], capture_output=True, text=True, input="nope")
        self.assertEqual((p.returncode, p.stdout), (2, ""))
        self.assertIn("unsandboxed", p.stderr)

    def test_decision_ask(self):
        out = hook.rewrite({"tool_name": "Bash", "tool_input": {"command": "x"}}, "i",
                           decision="ask")
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "ask")

    def test_bad_decision_fails_closed(self):
        p = subprocess.run([sys.executable, PATH], capture_output=True, text=True,
                           input=json.dumps({"tool_name": "Bash", "tool_input": {"command": "ls"}}),
                           env={**os.environ, "SB_HOOK_DECISION": "yolo"})
        self.assertEqual(p.returncode, 2)


if __name__ == "__main__":
    unittest.main()
