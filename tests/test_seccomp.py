"""seccomp filter (M2.2): BPF structure unit tests + sandboxed integration tests."""
import errno
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

from sb import seccomp as S

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def decode(blob):
    return [struct.unpack_from("<HBBI", blob, i) for i in range(0, len(blob), 8)]


class BpfStructure(unittest.TestCase):
    def test_both_arches_wellformed(self):
        for arch in ("x86_64", "aarch64"):
            for nested in (False, True):
                blob = S.build_filter(arch, nested)
                self.assertEqual(len(blob) % 8, 0)
                prog = decode(blob)
                self.assertLessEqual(len(prog), 4096)
                for pc, (code, jt, jf, k) in enumerate(prog):
                    if code in (S.BPF_JEQ_K, S.BPF_JGE_K, S.BPF_JSET_K):
                        self.assertLess(pc + 1 + jt, len(prog))
                        self.assertLess(pc + 1 + jf, len(prog))
                self.assertEqual(prog[-1][0], S.BPF_RET_K)  # ends in a return

    def test_arch_checked_first(self):
        for arch in ("x86_64", "aarch64"):
            prog = decode(S.build_filter(arch))
            self.assertEqual(prog[0], (S.BPF_LD_W_ABS, 0, 0, S.OFF_ARCH))
            code, jt, jf, k = prog[1]
            self.assertEqual((code, jt, k), (S.BPF_JEQ_K, 0, S.AUDIT_ARCH[arch]))
            kill = prog[1 + 1 + jf]
            self.assertEqual(kill, (S.BPF_RET_K, 0, 0, S.RET_KILL_PROCESS))

    def test_every_blocked_syscall_present(self):
        for arch, table in S.SYSCALLS.items():
            ks = {k for (c, _, _, k) in decode(S.build_filter(arch)) if c == S.BPF_JEQ_K}
            for name in S.BLOCKLIST + S.MOUNT_SYSCALLS:
                self.assertIn(table[name], ks, f"{arch}:{name}")

    def test_nested_drops_userns_rules(self):
        for arch, table in S.SYSCALLS.items():
            strict = decode(S.build_filter(arch, False))
            nested = decode(S.build_filter(arch, True))
            self.assertLess(len(nested), len(strict))
            nks = {k for (c, _, _, k) in nested if c == S.BPF_JEQ_K}
            for name in ("clone", "clone3", "unshare", "mount", "umount2", "pivot_root"):
                self.assertNotIn(table[name], nks)
            for name in S.BLOCKLIST:
                self.assertIn(table[name], nks)
            self.assertTrue(any(c == S.BPF_JSET_K and k == S.CLONE_NEWUSER
                                for c, _, _, k in strict))

    def test_tables_distinct_numbers(self):
        for arch, table in S.SYSCALLS.items():
            self.assertEqual(len(set(table.values())), len(table), arch)

    def test_unsupported_arch(self):
        with self.assertRaises(ValueError):
            S.build_filter("riscv64")

    def test_open_filter_fd(self):
        class Pol:
            nested = False
        fd = S.open_filter_fd(Pol())
        try:
            self.assertTrue(os.get_inheritable(fd))
            self.assertEqual(os.read(fd, 1 << 16), S.build_filter(S.normalize_arch(), False))
        finally:
            os.close(fd)

    def test_setup_escape_hatch(self):
        class Pol:
            nested = False
        old = os.environ.get("SB_NO_SECCOMP")
        os.environ["SB_NO_SECCOMP"] = "1"
        try:
            self.assertEqual(S.setup(Pol()), (None, {}))
        finally:
            if old is None:
                del os.environ["SB_NO_SECCOMP"]
            else:
                os.environ["SB_NO_SECCOMP"] = old


def _bwrap_ok() -> bool:
    b = shutil.which("bwrap")
    if not b:
        return False
    try:
        return subprocess.run([b, "--ro-bind", "/", "/", "true"],
                              capture_output=True, timeout=15).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


TEMPLATE = """
name = "sctest"
extends = ["base"]
root = "permissive"
nested = {nested}

[workspace]
path = "$CWD"
mode = "rw"

[env]
allow = ["PATH", "HOME", "TERM"]
"""

PROBE = """
import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
what = sys.argv[1]
if what == "ptrace":
    r = libc.ptrace(0, 0, 0, 0)       # PTRACE_TRACEME
elif what == "userns":
    r = libc.unshare(0x10000000)
elif what == "clone3":
    r = libc.syscall(435, 0, 0)
print(r, ctypes.get_errno())
"""


@unittest.skipUnless(_bwrap_ok(), "bwrap unavailable")
@unittest.skipUnless(S.enabled(), "seccomp unsupported here")
class SeccompIntegration(unittest.TestCase):
    def setUp(self):
        self.base = tempfile.mkdtemp(dir="/var/tmp", prefix="sbsc-")
        self.addCleanup(shutil.rmtree, self.base, True)
        self.home = os.path.join(self.base, "home")
        self.ws = os.path.join(self.home, "proj")
        os.makedirs(self.ws)

    def sb(self, cmd, nested=False, no_seccomp=False):
        tpl = os.path.join(self.base, "t.toml")
        with open(tpl, "w") as f:
            f.write(TEMPLATE.format(nested="true" if nested else "false"))
        env = {"HOME": self.home, "PATH": os.environ["PATH"], "TERM": "dumb",
               "PYTHONPATH": ROOT}
        if no_seccomp:
            env["SB_NO_SECCOMP"] = "1"
        argv = [sys.executable, "-m", "sb", "run", "-t", tpl, "--workspace", self.ws]
        return subprocess.run(argv + ["--"] + cmd, env=env, cwd=self.ws,
                              capture_output=True, text=True, timeout=120)

    def probe(self, what, **kw):
        r = self.sb([sys.executable, "-c", PROBE, what], **kw)
        self.assertEqual(r.returncode, 0, r.stderr)
        ret, err = map(int, r.stdout.split())
        return ret, err

    def test_ptrace_eperm(self):
        self.assertEqual(self.probe("ptrace"), (-1, errno.EPERM))

    def test_ptrace_allowed_with_escape_hatch(self):
        ret, err = self.probe("ptrace", no_seccomp=True)
        self.assertNotEqual(err, errno.EPERM if ret == -1 else -1)

    def test_clone3_enosys(self):
        self.assertEqual(self.probe("clone3"), (-1, errno.ENOSYS))

    def test_userns_denied(self):
        self.assertEqual(self.probe("userns"), (-1, errno.EPERM))

    def test_nested_allows_userns_rule(self):
        # Whatever the kernel decides, nested must behave like no filter at all.
        self.assertEqual(self.probe("userns", nested=True),
                         self.probe("userns", no_seccomp=True))
        self.assertEqual(self.probe("ptrace", nested=True), (-1, errno.EPERM))

    def test_nested_bwrap(self):
        cmd = ["bwrap", "--ro-bind", "/", "/", "--", "true"]
        self.assertNotEqual(self.sb(cmd).returncode, 0)
        baseline = self.sb(cmd, no_seccomp=True)
        if baseline.returncode:
            self.skipTest(f"host cannot run nested bwrap: {baseline.stderr}")
        result = self.sb(cmd, nested=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_python_runs(self):
        r = self.sb([sys.executable, "-c", "import subprocess,threading;"
                     "subprocess.check_call(['true']);"
                     "t=threading.Thread(target=lambda:None);t.start();t.join();print('ok')"])
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "ok"), r.stderr)

    @unittest.skipUnless(shutil.which("git"), "git missing")
    def test_git_runs(self):
        r = self.sb(["sh", "-c", "git init -q . && git -c user.name=a -c user.email=a@b "
                     "commit -q --allow-empty -m x && git log --oneline | wc -l"])
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "1"), r.stderr)

    @unittest.skipUnless(shutil.which("cc") or shutil.which("gcc"), "no C compiler")
    def test_cc_compile(self):
        cc = shutil.which("cc") or shutil.which("gcc")
        with open(os.path.join(self.ws, "a.c"), "w") as f:
            f.write("int main(void){return 0;}\n")
        r = self.sb([cc, "a.c", "-o", "a.out"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(os.path.exists(os.path.join(self.ws, "a.out")))


if __name__ == "__main__":
    unittest.main()
