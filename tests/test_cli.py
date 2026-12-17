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

    def test_stub_exits_2(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = cli.main(["doctor"])
        self.assertEqual(rc, 2)
        self.assertIn("not implemented", err.getvalue())

    def test_stub_with_args(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["run", "-t", "x", "--", "ls"]), 2)
            self.assertEqual(cli.main(["allow", "n", "/p", "--rw"]), 2)


if __name__ == "__main__":
    unittest.main()
