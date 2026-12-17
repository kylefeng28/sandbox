import contextlib
import io
import unittest

from sb import cli

COMMANDS = ["run", "template", "create", "launch", "exec", "ps", "status", "allow", "deny",
            "net", "policy", "diff", "commit", "reset", "fork", "rebase", "rm", "learn", "doctor"]


class CliTest(unittest.TestCase):
    def test_help_lists_all_commands(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as cm:
            cli.main(["--help"])
        self.assertEqual(cm.exception.code, 0)
        for c in COMMANDS:
            self.assertIn(c, out.getvalue())

    def test_no_args_prints_usage(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            rc = cli.main([])
        self.assertEqual(rc, 2)
        self.assertIn("usage: sb", out.getvalue())

    def test_every_command_is_dispatchable(self):
        import argparse
        parser = cli.build_parser()
        sub = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
        for name in COMMANDS:
            fn = sub.choices[name].get_default("func")
            self.assertIsNotNone(fn, name)
            self.assertNotIn("_stub", fn.__qualname__, f"{name} is still a stub")


if __name__ == "__main__":
    unittest.main()
