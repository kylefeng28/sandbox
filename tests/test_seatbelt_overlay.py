"""Seatbelt (macOS) can neither overlay nor bind-mount: every overlay mode fails
closed with an actionable message, while bwrap accepts the same policy."""
import unittest

from sb import explain
from sb.backends.base import BackendError
from sb.backends.seatbelt import SeatbeltBackend
from sb.policy import NetPolicy, OVERLAY_MODES, PathRule, Policy

ENV = {"PATH": "/opt/sbtest-bin", "HOME": "/opt/sbtest-home"}


def pol(mode, workspace=False):
    r = PathRule(path="/opt/sbtest/o", mode=mode, source="t")
    return Policy(name="t", root="allowlist", net=NetPolicy("none"),
                  rules=() if workspace else (r,), workspace=r if workspace else None)


class OverlayRejected(unittest.TestCase):
    def test_every_overlay_mode_is_an_error_on_seatbelt(self):
        for mode in OVERLAY_MODES:
            for ws in (False, True):
                with self.subTest(mode=mode, workspace=ws):
                    errs = [i for i in explain.check_backend(pol(mode, ws), "seatbelt")
                            if i.severity == "error"]
                    self.assertEqual([i.code for i in errs], ["overlay"])
                    msg = errs[0].message
                    self.assertIn(mode, msg)
                    self.assertIn("/opt/sbtest/o", msg)
                    self.assertIn("cannot overlay", msg)
                    self.assertIn("bind-mount", msg)
                    self.assertIn("ro/rw", msg)
                    self.assertIn('platform = "linux"', msg)

    def test_accepted_by_bwrap(self):
        for mode in OVERLAY_MODES:
            with self.subTest(mode=mode):
                self.assertEqual([i for i in explain.check_backend(pol(mode), "bwrap")
                                  if i.severity == "error"], [])

    def test_build_command_and_profile_fail_closed(self):
        for mode in OVERLAY_MODES:
            with self.subTest(mode=mode):
                with self.assertRaisesRegex(BackendError, "cannot overlay"):
                    SeatbeltBackend(create_tmp=False).build_command(pol(mode), ["true"], env=ENV)
                with self.assertRaisesRegex(BackendError, "cannot overlay"):
                    SeatbeltBackend(create_tmp=False).profile(pol(mode), ENV, "/opt/sbtest-tmp")

    def test_remap_message_is_consistent(self):
        p = Policy(name="t", root="allowlist", net=NetPolicy("none"),
                   rules=(PathRule("/opt/sbtest/dst", "rw", "t", src="/opt/sbtest/src"),))
        (i,) = [i for i in explain.check_backend(p, "seatbelt") if i.severity == "error"]
        self.assertIn("cannot bind-mount", i.message)
        self.assertIn("/opt/sbtest/src:/opt/sbtest/dst", i.message)
        with self.assertRaisesRegex(BackendError, "cannot bind-mount"):
            SeatbeltBackend(create_tmp=False).profile(p, ENV, "/opt/sbtest-tmp")


if __name__ == "__main__":
    unittest.main()
