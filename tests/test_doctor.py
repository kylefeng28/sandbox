import unittest
from unittest import mock

from sb import doctor
from sb.doctor import FAIL, OK, WARN, Probes


def probes(**kw):
    def run(argv):
        if "--version" in argv:
            return 0, "bubblewrap 0.11.0\n"
        if "--help" in argv:
            return 0, "--overlay-src --tmp-overlay --overlay"
        return 0, ""
    base = dict(which=lambda n: f"/usr/bin/{n}", run=run,
                read=lambda p: "0", system=lambda: "Linux",
                release=lambda: "6.8.0-generic", path=lambda: "",
                git_pins=lambda: {})
    base.update(kw)
    return Probes(**base)


def status(checks):
    return {c.name: c.status for c in checks}


class DoctorTest(unittest.TestCase):
    def test_all_ok(self):
        s = status(doctor.run_checks(probes()))
        self.assertNotIn(FAIL, s.values())
        self.assertNotIn(WARN, s.values())

    def test_missing_bwrap_fails(self):
        s = status(doctor.run_checks(probes(which=lambda n: None)))
        self.assertEqual(s["bwrap"], FAIL)
        self.assertEqual(s["srt"], WARN)
        self.assertEqual(s["strace"], WARN)

    def test_old_bwrap(self):
        run = lambda a: (0, "bubblewrap 0.9.0") if "--version" in a else (0, "")
        self.assertEqual(status(doctor.run_checks(probes(run=run)))["bwrap"], FAIL)

    def test_userns_blocked(self):
        def run(a):
            if "--version" in a:
                return 0, "bubblewrap 0.11.0"
            if "--help" in a:
                return 0, "--overlay-src --tmp-overlay"
            return 1, "setting up uid map: Permission denied"
        s = status(doctor.run_checks(probes(run=run)))
        self.assertEqual(s["userns"], FAIL)
        self.assertEqual(s["overlay"], FAIL)

    def test_no_overlay_flags(self):
        run = lambda a: (0, "bubblewrap 0.11.0") if "--version" in a else (0, "usage")
        self.assertEqual(status(doctor.run_checks(probes(run=run)))["overlay"], FAIL)

    def test_old_kernel(self):
        s = status(doctor.run_checks(probes(release=lambda: "5.4.0-foo")))
        self.assertEqual(s["kernel"], FAIL)

    def test_apparmor_restricted(self):
        s = status(doctor.run_checks(probes(read=lambda p: "1\n")))
        self.assertEqual(s["apparmor-userns"], WARN)

    def test_unresolved_symlinks_warn(self):
        with mock.patch.object(doctor.resolve, "report_unresolved",
                               return_value=[("/x/l", "/gone")]):
            s = status(doctor.run_checks(probes()))
        self.assertEqual(s["path-symlinks"], WARN)

    def test_exit_code_and_table(self):
        import contextlib, io
        out = io.StringIO()
        with mock.patch.object(doctor, "run_checks",
                               return_value=[doctor.Check("a", OK), doctor.Check("b", FAIL, "bad")]), \
                contextlib.redirect_stdout(out):
            self.assertEqual(doctor.run(), 1)
        self.assertIn("FAIL", out.getvalue())
        self.assertIn("CHECK", out.getvalue())

    def test_macos_without_bwrap_is_warn(self):
        s = status(doctor.run_checks(probes(which=lambda n: None, system=lambda: "Darwin")))
        self.assertEqual(s["bwrap"], WARN)


if __name__ == "__main__":
    unittest.main()
