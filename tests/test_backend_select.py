"""Backend selection (M4.2): unit tests with injected probes + srt integration."""
import glob
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from sb import backends
from sb.backends import Probes, get_backend, resolve_name
from sb.backends.base import BackendError
from sb.backends.bwrap import BwrapBackend
from sb.backends.seatbelt import SeatbeltBackend
from sb.backends.srt import SrtBackend
from sb.policy import Limits, PathRule, Policy

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def probes(bwrap=True, srt=True, system="Linux", seatbelt=True):
    return Probes(system=lambda: system,
                  which=lambda n: f"/usr/bin/{n}" if (n == "bwrap" and bwrap) or (n == "srt" and srt)
                  or (n == "sandbox-exec" and seatbelt) else None,
                  run=lambda argv: 0)


def pol(mode="rw", root="permissive", **kw):
    return Policy(name="t", root=root, rules=(PathRule("/a", mode, "t"),), **kw)


class SelectTest(unittest.TestCase):
    def test_explicit_passthrough(self):
        self.assertEqual(resolve_name("bwrap"), "bwrap")
        self.assertEqual(resolve_name("srt"), "srt")
        self.assertIsInstance(get_backend("srt"), SrtBackend)
        self.assertIsInstance(get_backend("bwrap"), BwrapBackend)

    def test_unknown(self):
        with self.assertRaises(BackendError):
            resolve_name("firejail")

    def test_auto_linux_prefers_bwrap(self):
        self.assertEqual(resolve_name("auto", pol(), probes=probes()), "bwrap")
        self.assertEqual(resolve_name("auto", pol("overlay"), probes=probes()), "bwrap")
        self.assertIsInstance(get_backend(pol(), probes=probes()), BwrapBackend)

    def test_auto_uses_platform_override(self):
        self.assertEqual(resolve_name("auto", pol(), platform="darwin", probes=probes(system="Linux")), "seatbelt")

    def test_auto_linux_falls_back_to_srt_when_bwrap_broken(self):
        self.assertEqual(resolve_name("auto", pol(), probes=probes(bwrap=False)), "srt")

    def test_auto_linux_no_bwrap_policy_needs_overlay(self):
        with self.assertRaises(BackendError):
            resolve_name("auto", pol("overlay"), probes=probes(bwrap=False))

    def test_auto_linux_nothing_works(self):
        with self.assertRaises(BackendError):
            resolve_name("auto", pol(), probes=probes(bwrap=False, srt=False))

    def test_auto_macos_picks_seatbelt(self):
        for p in (pol(), pol(root="allowlist")):
            self.assertEqual(resolve_name("auto", p, probes=probes(system="Darwin")), "seatbelt")
        self.assertIsInstance(get_backend(pol(), probes=probes(system="Darwin")), SeatbeltBackend)
        # srt stays selectable explicitly, and is not required for auto
        self.assertEqual(resolve_name("auto", pol(), probes=probes(system="Darwin", srt=False)), "seatbelt")
        self.assertEqual(resolve_name("srt"), "srt")

    def test_auto_macos_unsupported_policy_errors(self):
        for p in (pol(limits=Limits(memory="1G")),):
            with self.subTest(p=p), self.assertRaises(BackendError) as cm:
                resolve_name("auto", p, probes=probes(system="Darwin"))
            self.assertIn("seatbelt", str(cm.exception))

    def test_auto_macos_overlay_errors_actionably(self):
        # seatbelt can neither overlay nor bind-mount: auto fails closed with advice
        for m in ("overlay", "file-overlay", "tmp-overlay", "tmp-file-overlay"):
            with self.subTest(mode=m), self.assertRaises(BackendError) as cm:
                resolve_name("auto", pol(m), probes=probes(system="Darwin"))
            msg = str(cm.exception)
            self.assertIn(m, msg)
            self.assertIn("/a", msg)
            self.assertIn("cannot overlay", msg)
            self.assertIn('platform = "linux"', msg)

    def test_auto_macos_without_sandbox_exec(self):
        with self.assertRaises(BackendError):
            resolve_name("auto", pol(), probes=probes(system="Darwin", seatbelt=False))

    def test_policy_backend_field_used(self):
        p = Policy(name="t", backend="srt", root="permissive")
        self.assertIsInstance(get_backend(p, probes=probes()), SrtBackend)

    def test_run_child_exit_code_and_signal(self):
        self.assertEqual(backends.run_child(["sh", "-c", "exit 5"]), 5)
        self.assertEqual(backends.run_child(["sh", "-c", "kill -TERM $$"]), 128 + 15)


def _srt_ok() -> bool:
    b = shutil.which("srt")
    if not b:
        return False
    try:
        r = subprocess.run([b, "echo", "ok"], capture_output=True, timeout=60)
        return r.returncode == 0 and b"ok" in r.stdout
    except (OSError, subprocess.SubprocessError):
        return False


TEMPLATE = """
name = "srt-itest"
backend = "srt"
root = "permissive"

[workspace]
path = "$CWD"
mode = "rw"

[net]
mode = "none"

[env]
allow = ["PATH", "HOME", "TERM"]
"""


@unittest.skipUnless(_srt_ok(), "srt unavailable")
class SrtIntegration(unittest.TestCase):
    def setUp(self):
        self.base = tempfile.mkdtemp(dir="/var/tmp", prefix="sbsrt-")
        self.addCleanup(shutil.rmtree, self.base, True)
        self.ws = os.path.join(self.base, "ws")
        os.makedirs(self.ws)
        self.tpl = os.path.join(self.base, "t.toml")
        with open(self.tpl, "w") as f:
            f.write(TEMPLATE)

    def sb(self, cmd, *extra):
        env = {"HOME": self.base, "PATH": os.environ["PATH"], "TERM": "dumb", "PYTHONPATH": ROOT}
        return subprocess.run([sys.executable, "-m", "sb", "run", "--backend", "srt", "-t", self.tpl,
                               "--workspace", self.ws, *extra, "--"] + cmd,
                              env=env, cwd=self.ws, capture_output=True, text=True, timeout=120)

    def test_echo(self):
        r = self.sb(["sh", "-c", "echo ok"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("ok", r.stdout)

    def test_exit_code_and_cwd(self):
        self.assertEqual(self.sb(["sh", "-c", "exit 7"]).returncode, 7)
        r = self.sb(["pwd"])
        self.assertEqual(os.path.realpath(r.stdout.strip()), os.path.realpath(self.ws), r.stderr)

    def test_unsupported_policy_is_clear_error(self):
        r = self.sb(["true"], "--net", "full")
        self.assertEqual(r.returncode, 2)
        self.assertIn("unrestricted network", r.stderr)

    def test_settings_file_cleaned_up(self):
        pat = os.path.join(tempfile.gettempdir(), "sb-srt-*.json")
        before = set(glob.glob(pat))
        self.assertEqual(self.sb(["true"]).returncode, 0)
        self.assertEqual(set(glob.glob(pat)) - before, set())


if __name__ == "__main__":
    unittest.main()
