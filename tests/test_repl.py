import io
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from sb import instance, repl


def _bwrap_ok() -> bool:
    b = shutil.which("bwrap")
    if not b:
        return False
    try:
        return subprocess.run([b, "--ro-bind", "/", "/", "true"],
                              capture_output=True, timeout=15).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


class ReplBase(unittest.TestCase):
    template = "my-sandbox"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir="/var/tmp")
        self.addCleanup(self.tmp.cleanup)
        t = Path(self.tmp.name)
        self.t = t
        self.ws = t / "ws"
        self.ws.mkdir()
        self.saved = {k: os.environ.get(k) for k in ("XDG_DATA_HOME", "XDG_CONFIG_HOME")}
        os.environ["XDG_DATA_HOME"] = str(t / "data")
        os.environ["XDG_CONFIG_HOME"] = str(t / "config")
        self.addCleanup(self._restore)
        self.inst = instance.create("r1", self.template, str(self.ws))

    def _restore(self):
        for k, v in self.saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def drive(self, lines, runner):
        it = iter(lines)
        prompts = []

        def inp(p):
            prompts.append(p)
            try:
                return next(it)
            except StopIteration:
                raise EOFError

        out, err = io.StringIO(), io.StringIO()
        r = repl.Repl("r1", input_fn=inp, out=out, err=err, runner=runner)
        rc = r.loop()
        return rc, out.getvalue(), err.getvalue(), prompts, r


class ReplUnitTest(ReplBase):
    def setUp(self):
        super().setUp()
        self.calls = []

        def fake(name, cmd, env=None, cwd=None):
            self.calls.append((name, list(cmd), cwd))
            return 0
        self.fake = fake

    def test_runs_commands_and_eof(self):
        rc, _, _, prompts, _ = self.drive(["echo 'a b' c", "", "# note"], self.fake)
        self.assertEqual(rc, 0)
        self.assertEqual(self.calls, [("r1", ["echo", "a b", "c"], str(self.ws))])
        self.assertEqual(prompts[0], "sb:r1> ")

    def test_quit_and_exit(self):
        self.drive([":quit", "ls"], self.fake)
        self.drive(["exit", "ls"], self.fake)
        self.assertEqual(self.calls, [])

    def test_allow_changes_policy_and_prompt_stale(self):
        self.inst.update_state(launch_hash=self.inst.policy_hash())
        d = self.t / "extra"
        d.mkdir()
        rc, out, err, prompts, _ = self.drive([f":allow {d} rw", "true", "true"], self.fake)
        self.assertIn("allowed", out)
        self.assertEqual(prompts[0], "sb:r1> ")
        self.assertEqual(prompts[1], "sb:r1*> ")  # stale after :allow
        self.assertEqual(self.inst.overrides()["path"][0]["mode"], "rw")
        self.assertEqual(len(self.calls), 2)

    def test_colon_commands(self):
        d = self.t / "x"
        lines = [f":allow {d}", f":deny {d}", f":revoke {d}", ":net full", ":net none",
                 ":policy", f":policy --explain {d}", ":status", ":diff", ":diff --stat",
                 ":diff --stat --include-non-workspace", ":commit --include-non-workspace",
                 ":reset", ":commit --yes", ":help", ":bogus", ":allow", ":net maybe"]
        rc, out, err, _, _ = self.drive(lines, self.fake)
        self.assertEqual(rc, 0)
        self.assertIn("denied", out)
        self.assertIn("revoked", out)
        self.assertIn("net: full", out)
        self.assertIn("MODE", out)
        self.assertIn("name:", out)
        self.assertIn(":quit", out)
        self.assertIn("unknown command :bogus", err)
        self.assertIn("usage: :allow", err)
        self.assertIn("usage: :net", err)
        self.assertEqual(self.calls, [])

    def test_cd(self):
        (self.ws / "sub").mkdir()
        self.drive(["cd sub", "pwd", "cd ..", "pwd", "cd /", "cd nope", "cd"], self.fake)
        self.assertEqual([c[2] for c in self.calls], [str(self.ws / "sub"), str(self.ws)])

    def test_cd_errors(self):
        _, _, err, _, _ = self.drive(["cd /", "cd nope"], self.fake)
        self.assertIn("outside the workspace", err)
        self.assertIn("not a directory", err)

    def test_runner_errors_do_not_kill_repl(self):
        from sb.backends.base import BackendError

        def bad(name, cmd, env=None, cwd=None):
            raise BackendError("boom")
        rc, _, err, _, r = self.drive(["x", "y"], bad)
        self.assertEqual(rc, 0)
        self.assertIn("boom", err)

    def test_keyboard_interrupt(self):
        seq = iter([KeyboardInterrupt, "true"])

        def inp(p):
            v = next(seq, EOFError)
            if isinstance(v, type):
                raise v
            return v
        out, err = io.StringIO(), io.StringIO()
        r = repl.Repl("r1", input_fn=inp, out=out, err=err, runner=self.fake)
        self.assertEqual(r.loop(), 0)
        self.assertEqual(len(self.calls), 1)

        def interrupted(name, cmd, env=None, cwd=None):
            raise KeyboardInterrupt
        r2 = repl.Repl("r1", input_fn=lambda p: "sleep 9", out=out, err=err, runner=interrupted)
        self.assertTrue(r2.run_line("sleep 9"))
        self.assertEqual(r2.last_rc, 130)

    def test_parse_error(self):
        _, _, err, _, _ = self.drive(["echo 'unterminated"], self.fake)
        self.assertIn("parse error", err)
        self.assertEqual(self.calls, [])


@unittest.skipUnless(_bwrap_ok(), "bwrap unavailable")
class ReplIntegrationTest(ReplBase):
    template = "untrusted"  # allowlist root: unlisted host paths are invisible

    def test_allow_and_deny_apply_to_next_command(self):
        from sb import launch
        d = self.t / "secretdata"
        d.mkdir()
        (d / "f.txt").write_text("hello-repl")
        marker = self.ws / "marks"
        script = f"if cat {d}/f.txt >/dev/null 2>&1; then echo READ; else echo NOREAD; fi"

        def runner(name, cmd, env=None, cwd=None):
            return launch.run_instance(name, cmd, env, cwd=cwd)

        lines = [
            f"sh -c '{script}'",
            f":allow {d} ro",
            f"sh -c '{script}'",
            f":deny {d}",
            f"sh -c '{script}'",
        ]
        # capture child stdout via a wrapper that redirects into a file
        results = []

        def capturing(name, cmd, env=None, cwd=None):
            with open(marker, "w") as f:
                import contextlib
                import sys
                sys.stdout.flush()
                saved = os.dup(1)
                os.dup2(f.fileno(), 1)
                try:
                    rc = runner(name, cmd, env, cwd)
                finally:
                    os.dup2(saved, 1)
                    os.close(saved)
            results.append(marker.read_text().strip())
            return rc

        rc, out, err, _, _ = self.drive(lines, capturing)
        self.assertEqual(rc, 0, err)
        self.assertEqual(results, ["NOREAD", "READ", "NOREAD"], err)


if __name__ == "__main__":
    unittest.main()
