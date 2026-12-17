import contextlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from unittest import mock

from sb import cli, learn, seccomp

HOME = "/home/u"
WS = "/home/u/proj"
BASE = ["/usr", "/bin", "/lib", "/etc/ssl", "/etc/passwd"]

FIXTURE = r'''
100  execve("/usr/bin/tool", ["tool"], 0x7ffd /* 30 vars */) = 0
100  openat(AT_FDCWD, "/etc/ld.so.cache", O_RDONLY|O_CLOEXEC) = 3</etc/ld.so.cache>
100  openat(AT_FDCWD, "/usr/lib/libc.so.6", O_RDONLY|O_CLOEXEC) = 3</usr/lib/libc.so.6>
100  openat(AT_FDCWD, "/home/u/.config/tool/a.toml", O_RDONLY) = 3</home/u/.config/tool/a.toml>
100  openat(AT_FDCWD, "/home/u/.config/tool/b.toml", O_RDONLY) = 3</home/u/.config/tool/b.toml>
100  openat(AT_FDCWD, "/home/u/.config/tool/c.toml", O_RDONLY) = 3</home/u/.config/tool/c.toml>
100  openat(AT_FDCWD, "/home/u/.config/tool/missing.toml", O_RDONLY) = -1 ENOENT (No such file or directory)
100  stat("/home/u", {st_mode=S_IFDIR|0755, ...}) = 0
100  stat("/home/u/.config", {st_mode=S_IFDIR|0755, ...}) = 0
100  openat(AT_FDCWD, "/home/u/proj/out.txt", O_WRONLY|O_CREAT|O_TRUNC, 0666) = 4</home/u/proj/out.txt>
100  openat(AT_FDCWD, "/home/u/.cache/tool/idx", O_WRONLY|O_CREAT, 0644) = 4</home/u/.cache/tool/idx>
100  openat(AT_FDCWD, "/proc/self/status", O_RDONLY) = 5</proc/self/status>
100  openat(AT_FDCWD, "/etc/shadow", O_RDONLY) = -1 EACCES (Permission denied)
100  socket(AF_INET, SOCK_STREAM, IPPROTO_IP) = 6<TCP:[1]>
100  connect(6<TCP:[1]>, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("93.184.216.34")}, 16) = -1 EINPROGRESS (Operation now in progress)
100  +++ exited with 0 +++
'''


def synth(text, **kw):
    tr = learn.parse_trace(text, WS)
    return learn.synthesize(tr, workspace=WS, home=HOME, base_paths=BASE, **kw)


class ParserTest(unittest.TestCase):
    def paths(self, text, kind=None, ok=None):
        return [a.path for a in learn.parse_trace(text, WS).accesses
                if (kind is None or a.kind == kind) and (ok is None or a.ok == ok)]

    def test_unquote(self):
        self.assertEqual(learn.unquote(r'"/a b\n\"q\"\\\x41\101"'), '/a b\n"q"\\AA')
        self.assertIsNone(learn.unquote('"/trunc"...'))
        self.assertIsNone(learn.unquote("0x1234"))

    def test_split_args(self):
        self.assertEqual(learn.split_args('AT_FDCWD, "/a,b", {x=1, y=[2,3]}, O_RDONLY'),
                         ["AT_FDCWD", '"/a,b"', "{x=1, y=[2,3]}", "O_RDONLY"])

    def test_open_modes_and_errors(self):
        tr = learn.parse_trace(FIXTURE, WS)
        by = {a.path: a for a in tr.accesses}
        self.assertEqual(by["/etc/ld.so.cache"].kind, "open")
        self.assertEqual(by["/home/u/proj/out.txt"].kind, "create")
        miss = by["/home/u/.config/tool/missing.toml"]
        self.assertFalse(miss.ok)
        self.assertEqual(miss.errno, "ENOENT")
        self.assertEqual(by["/etc/shadow"].errno, "EACCES")
        self.assertEqual(by["/usr/bin/tool"].kind, "exec")

    def test_write_without_creat(self):
        t = '1  openat(AT_FDCWD, "/v/f", O_RDWR) = 3</v/f>\n1  open("/v/g", O_WRONLY|O_APPEND) = 3</v/g>\n'
        self.assertEqual(self.paths(t, "write"), ["/v/f", "/v/g"])

    def test_no_pid_prefix(self):
        self.assertEqual(self.paths('openat(AT_FDCWD, "/x/y", O_RDONLY) = 3</x/y>\n'), ["/x/y"])

    def test_unfinished_resumed(self):
        t = ('7  openat(AT_FDCWD, "/a/b", O_RDONLY <unfinished ...>\n'
             '8  openat(AT_FDCWD, "/c/d", O_WRONLY|O_CREAT <unfinished ...>\n'
             '7  <... openat resumed>) = 3</a/b>\n'
             '8  <... openat resumed>, 0644) = -1 EACCES (Permission denied)\n')
        tr = learn.parse_trace(t, WS)
        got = {a.path: (a.kind, a.ok) for a in tr.accesses}
        self.assertEqual(got, {"/a/b": ("open", True), "/c/d": ("create", False)})

    def test_unfinished_after_comma(self):
        t = ('7  stat("/q/r", <unfinished ...>\n'
             '7  <... stat resumed>{st_mode=S_IFREG|0644, ...}) = 0\n')
        self.assertEqual(self.paths(t, "stat", True), ["/q/r"])

    def test_relative_paths_and_chdir(self):
        t = ('1  openat(AT_FDCWD, "rel.txt", O_RDONLY) = 3</home/u/proj/rel.txt>\n'
             '1  chdir("/opt/x") = 0\n'
             '1  openat(AT_FDCWD, "../y/z", O_RDONLY) = 3</opt/y/z>\n'
             '1  chdir("/nope") = -1 ENOENT (No such file or directory)\n'
             '1  stat("w", {...}) = 0\n')
        ps = set(self.paths(t))
        self.assertIn("/home/u/proj/rel.txt", ps)
        self.assertIn("/opt/y/z", ps)
        self.assertIn("/opt/x/w", ps)

    def test_child_inherits_cwd(self):
        t = ('1  chdir("/srv/app") = 0\n'
             '1  clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|SIGCHLD) = 2\n'
             '2  stat("f", {...}) = 0\n'
             '1  vfork() = 3\n'
             '3  stat("g", {...}) = 0\n')
        self.assertEqual(self.paths(t), ["/srv/app/f", "/srv/app/g"])

    def test_dirfd_resolution(self):
        t = ('1  openat(AT_FDCWD, "/d", O_RDONLY|O_DIRECTORY) = 5</d>\n'
             '1  newfstatat(5</d>, "file", {...}, 0) = 0\n'
             '1  newfstatat(9<pipe:[1]>, "weird", {...}, 0) = 0\n')
        self.assertIn("/d/file", self.paths(t))
        self.assertNotIn("weird", " ".join(self.paths(t)))

    def test_symlink_target_recorded(self):
        t = '1  openat(AT_FDCWD, "/l/link", O_RDONLY) = 3</real/target>\n'
        self.assertEqual(self.paths(t), ["/l/link", "/real/target"])

    def test_pseudo_fd_ignored(self):
        t = '1  openat(AT_FDCWD, "/l/x", O_RDONLY) = 3<anon_inode:[eventfd]>\n'
        self.assertEqual(self.paths(t), ["/l/x"])

    def test_rename_both_paths(self):
        t = '1  rename("/a/old", "/a/new") = 0\n'
        self.assertEqual(self.paths(t, "create"), ["/a/old", "/a/new"])

    def test_eexist_mkdir_not_a_write(self):
        t = '1  mkdir("/a/d", 0777) = -1 EEXIST (File exists)\n'
        tr = learn.parse_trace(t, WS)
        self.assertEqual(tr.accesses[0].kind, "stat")

    def test_network_classification(self):
        t = ('1  connect(3<UDP:[1]>, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("127.0.0.53")}, 16) = 0\n'
             '1  connect(3<TCPv6:[1]>, {sa_family=AF_INET6, sin6_port=htons(80), sin6_flowinfo=htonl(0), '
             'inet_pton(AF_INET6, "::1", &sin6_addr), sin6_scope_id=0}, 28) = 0\n'
             '1  bind(4<TCP:[2]>, {sa_family=AF_INET, sin_port=htons(8080), sin_addr=inet_addr("0.0.0.0")}, 16) = 0\n'
             '1  connect(5<UNIX:[3]>, {sa_family=AF_UNIX, sun_path="/run/sock"}, 110) = 0\n'
             '1  connect(5<UNIX:[3]>, {sa_family=AF_UNIX, sun_path=@"abstract"}, 110) = 0\n'
             '1  connect(5, {sa_family=AF_NETLINK, nl_pid=0, nl_groups=00000000}, 12) = 0\n')
        tr = learn.parse_trace(t, WS)
        self.assertEqual(tr.net_local, {"127.0.0.53", "::1"})
        self.assertEqual(tr.net_remote, {"0.0.0.0"})
        self.assertEqual([a.path for a in tr.accesses], ["/run/sock"])
        self.assertEqual(tr.accesses[0].kind, "sock")

    def test_noise_lines_ignored(self):
        t = ('1  --- SIGCHLD {si_signo=SIGCHLD} ---\n'
             '1  +++ killed by SIGKILL +++\n'
             'garbage\n\n'
             '1  openat(AT_FDCWD, "/ok", O_RDONLY) = 3</ok>\n')
        self.assertEqual(self.paths(t), ["/ok"])

    def test_truncated_path_skipped(self):
        self.assertEqual(self.paths('1  openat(AT_FDCWD, "/very/lo"..., O_RDONLY) = 3\n'), [])


class SynthesisTest(unittest.TestCase):
    def test_fixture(self):
        p = synth(FIXTURE)
        # three siblings collapsed into the tool's config dir; /home/u, .config (stat-only
        # ancestors), /usr, /etc/ld.so.cache?, /proc, workspace are all absent
        self.assertIn("/home/u/.config/tool", p.ro)
        self.assertNotIn("/home/u", p.ro)
        self.assertNotIn("/home/u/.config", p.ro)
        self.assertFalse([r for r in p.ro if r.startswith(("/usr", "/proc", WS))])
        self.assertIn("/etc/ld.so.cache", p.ro)         # not part of the test BASE
        self.assertEqual(p.rw, ["/home/u/.cache/tool"])  # created file -> parent dir
        self.assertEqual(p.net, "full")
        self.assertEqual(p.missing, ["/home/u/.config/tool/missing.toml"])
        self.assertEqual(p.denied, ["/etc/shadow"])

    def test_net_none_when_loopback_only(self):
        t = ('1  connect(3, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("127.0.0.1")}, 16) = 0\n')
        p = synth(t)
        self.assertEqual(p.net, "none")
        self.assertEqual(p.net_local, ["127.0.0.1"])

    def test_never_collapses_to_broad(self):
        t = "".join(f'1  openat(AT_FDCWD, "/usr/share/x{i}", O_RDONLY) = 3</usr/share/x{i}>\n' for i in range(5))
        t += "".join(f'1  openat(AT_FDCWD, "/opt/p{i}", O_RDONLY) = 3</opt/p{i}>\n' for i in range(5))
        t += "".join(f'1  openat(AT_FDCWD, "/home/u/f{i}", O_RDONLY) = 3</home/u/f{i}>\n' for i in range(5))
        p = synth(t)
        for bad in ("/", "/home", "/home/u", "/usr", "/opt", "/usr/share"):
            self.assertNotIn(bad, p.ro)
        self.assertEqual(sorted(p.ro), sorted([f"/home/u/f{i}" for i in range(5)] +
                                              [f"/opt/p{i}" for i in range(5)]))

    def test_collapse_cascades(self):
        paths = [f"/data/a/b{i}/f{j}" for i in range(3) for j in range(3)]
        self.assertEqual(learn.collapse(paths, HOME), ["/data/a"])

    def test_collapse_respects_min_group(self):
        paths = ["/data/a/x", "/data/a/y"]
        self.assertEqual(learn.collapse(paths, HOME), paths)

    def test_other_user_home_not_collapsed(self):
        paths = [f"/home/bob/f{i}" for i in range(4)]
        self.assertEqual(learn.collapse(paths, HOME), sorted(paths))

    def test_write_covers_read(self):
        t = ('1  openat(AT_FDCWD, "/var/data/db", O_RDONLY) = 3</var/data/db>\n'
             '1  openat(AT_FDCWD, "/var/data/db", O_WRONLY|O_TRUNC) = 3</var/data/db>\n')
        p = synth(t)
        self.assertEqual(p.rw, ["/var/data/db"])
        self.assertEqual(p.ro, [])

    def test_broad_create_parent_noted(self):
        t = '1  openat(AT_FDCWD, "/home/u/.newrc", O_WRONLY|O_CREAT, 0600) = 3</home/u/.newrc>\n'
        p = synth(t)
        self.assertEqual(p.rw, ["/home/u/.newrc"])
        self.assertTrue(p.notes)

    def test_workspace_and_tmp_dropped(self):
        t = ('1  openat(AT_FDCWD, "/home/u/proj/src/a.c", O_RDONLY) = 3</home/u/proj/src/a.c>\n'
             '1  openat(AT_FDCWD, "/tmp/x", O_WRONLY|O_CREAT, 0600) = 3</tmp/x>\n'
             '1  unlink("/dev/shm/y") = 0\n')
        p = synth(t)
        self.assertEqual((p.ro, p.rw), ([], []))

    def test_unix_socket_is_rw(self):
        t = '1  connect(3<UNIX:[1]>, {sa_family=AF_UNIX, sun_path="/run/user/1000/agent.sock"}, 110) = 0\n'
        self.assertEqual(synth(t).rw, ["/run/user/1000/agent.sock"])

    def test_ancestor_stat_only_dropped_but_opened_kept(self):
        t = ('1  stat("/srv/app", {...}) = 0\n'
             '1  openat(AT_FDCWD, "/srv/app/conf", O_RDONLY) = 3</srv/app/conf>\n')
        self.assertEqual(synth(t).ro, ["/srv/app/conf"])
        t2 = t + '1  openat(AT_FDCWD, "/srv/app", O_RDONLY|O_DIRECTORY) = 4</srv/app>\n'
        self.assertEqual(synth(t2).ro, ["/srv/app"])


class RenderTest(unittest.TestCase):
    def test_roundtrip_valid_template(self):
        p = synth(FIXTURE)
        text = learn.render(p, home=HOME, cmd=["tool", "--x"])
        data = tomllib.loads(text)
        self.assertEqual(data["extends"], ["base"])
        self.assertEqual(data["net"], {"mode": "full"})
        paths = {(r["path"], r["mode"]) for r in data["path"]}
        self.assertIn(("~/.config/tool", "ro"), paths)
        self.assertIn(("~/.cache/tool", "rw"), paths)
        self.assertIn("# Lookups that failed with ENOENT", text)
        self.assertIn("missing.toml", text)
        self.assertIn("/etc/shadow", text)
        from sb import templates
        pol = templates.load(data, home=HOME, workspace=WS)
        self.assertEqual(pol.net.mode, "full")
        self.assertEqual(pol.root, "allowlist")

    def test_empty_proposal(self):
        text = learn.render(learn.Proposal(), home=HOME)
        d = tomllib.loads(text)
        self.assertEqual(d["net"], {"mode": "none"})
        self.assertEqual(d["path"] if "path" in d else [], [])

    def test_missing_list_truncated(self):
        p = learn.Proposal(missing=[f"/m/{i}" for i in range(100)])
        text = learn.render(p, home=HOME, max_listed=5)
        self.assertIn("... and 95 more", text)
        tomllib.loads(text)


class SeccompTest(unittest.TestCase):
    def test_allow_ptrace_shrinks_filter(self):
        a = seccomp.build_filter("x86_64")
        b = seccomp.build_filter("x86_64", allow_ptrace=True)
        self.assertEqual(len(a) - len(b), 8)


class CliTest(unittest.TestCase):
    def test_missing_strace_hint(self):
        err = io.StringIO()
        with mock.patch("shutil.which", return_value=None), contextlib.redirect_stderr(err):
            rc = cli.main(["learn", "--", "true"])
        self.assertEqual(rc, 2)
        self.assertIn("strace", err.getvalue())
        self.assertIn("install", err.getvalue())

    def test_no_command(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(cli.main(["learn"]), 2)

    def test_options_before_dashdash(self):
        args = cli.build_parser().parse_args(["learn", "-o", "x.toml", "--workspace", "/w", "--", "ls", "-l"])
        self.assertEqual((args.output, args.workspace), ("x.toml", "/w"))
        self.assertEqual([c for c in args.cmd if c != "--"], ["ls", "-l"])


def _bwrap_ok():
    b = shutil.which("bwrap")
    if not b:
        return False
    try:
        return subprocess.run([b, "--ro-bind", "/", "/", "true"], capture_output=True,
                              timeout=15).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


@unittest.skipUnless(shutil.which("strace") and _bwrap_ok(), "needs strace and a working bwrap")
class IntegrationTest(unittest.TestCase):
    def test_learned_template_runs_same_command(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        env = dict(os.environ, PYTHONPATH=root)
        with tempfile.TemporaryDirectory() as ws:
            open(os.path.join(ws, "in.txt"), "w").write("hello\n")
            out = os.path.join(ws, "learned.toml")
            cmd = ["cat", "in.txt"]
            r = subprocess.run([sys.executable, "-m", "sb", "learn", "-o", out,
                                "--workspace", ws, "--", *cmd],
                               cwd=ws, env=env, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            tomllib.loads(open(out).read())
            r = subprocess.run([sys.executable, "-m", "sb", "run", "-t", out,
                                "--workspace", ws, "--", *cmd],
                               cwd=ws, env=env, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout, "hello\n")


if __name__ == "__main__":
    unittest.main()
