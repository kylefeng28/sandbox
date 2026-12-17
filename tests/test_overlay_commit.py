import os
import stat
import tempfile
import unittest

from sb.overlay import commit, normalize_paths, reset, walk_upper


def write(path, data, mode=None):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(data)
    if mode is not None:
        os.chmod(path, mode)


def read(path):
    with open(path) as f:
        return f.read()


def snapshot(lower):
    snap = {}
    for root, dirs, files in os.walk(lower):
        for n in files + dirs:
            p = os.path.join(root, n)
            st = os.lstat(p)
            snap[os.path.relpath(p, lower)] = [st.st_mtime_ns, st.st_size]
    return snap


def whiteout(path):
    try:
        os.mknod(path, stat.S_IFCHR | 0o000, os.makedev(0, 0))
        return True
    except OSError:
        return False


class Base(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory(dir="/var/tmp" if os.path.isdir("/var/tmp") else None)
        self.addCleanup(t.cleanup)
        self.r = os.path.realpath(t.name)
        self.lower = os.path.join(self.r, "lower")
        self.upper = os.path.join(self.r, "upper")
        os.makedirs(self.lower)
        os.makedirs(self.upper)

    def L(self, p):
        return os.path.join(self.lower, p)

    def U(self, p):
        return os.path.join(self.upper, p)


class Apply(Base):
    def test_add_modify_and_cleanup(self):
        write(self.L("mod"), "old\n")
        write(self.U("mod"), "new\n", 0o640)
        write(self.U("sub/new.txt"), "hi\n")
        res = commit(self.upper, self.lower)
        self.assertTrue(res.ok, res)
        self.assertEqual(read(self.L("mod")), "new\n")
        self.assertEqual(stat.S_IMODE(os.stat(self.L("mod")).st_mode), 0o640)
        self.assertEqual(read(self.L("sub/new.txt")), "hi\n")
        self.assertEqual(os.listdir(self.upper), [])
        self.assertEqual([n for n in os.listdir(self.lower) if n.startswith(".sb-")], [])

    def test_symlink_and_type_change(self):
        write(self.L("x"), "file\n")
        os.symlink("target", self.U("x"))
        os.symlink("elsewhere", self.U("link"))
        res = commit(self.upper, self.lower)
        self.assertTrue(res.ok, res)
        self.assertEqual(os.readlink(self.L("x")), "target")
        self.assertEqual(os.readlink(self.L("link")), "elsewhere")

    def test_dir_replaced_by_file(self):
        write(self.L("d/inner"), "a")
        write(self.U("d"), "now a file")
        res = commit(self.upper, self.lower)
        self.assertTrue(res.ok, res)
        self.assertEqual(read(self.L("d")), "now a file")

    def test_delete_whiteout(self):
        write(self.L("gone"), "a")
        write(self.L("gonedir/x"), "a")
        if not (whiteout(self.U("gone")) and whiteout(self.U("gonedir"))):
            self.skipTest("cannot mknod")
        res = commit(self.upper, self.lower)
        self.assertTrue(res.ok, res)
        self.assertFalse(os.path.lexists(self.L("gone")))
        self.assertFalse(os.path.lexists(self.L("gonedir")))
        self.assertEqual(os.listdir(self.upper), [])

    def test_opaque_replace(self):
        write(self.L("d/old"), "a")
        write(self.L("keep"), "k")
        write(self.U("d/fresh"), "b")
        try:
            os.setxattr(self.U("d"), "user.overlay.opaque", b"y")
        except OSError:
            self.skipTest("xattrs unsupported")
        res = commit(self.upper, self.lower)
        self.assertTrue(res.ok, res)
        self.assertEqual(sorted(os.listdir(self.L("d"))), ["fresh"])
        self.assertTrue(os.path.exists(self.L("keep")))
        self.assertEqual(os.listdir(self.upper), [])

    def test_dry_run(self):
        write(self.U("a"), "1")
        res = commit(self.upper, self.lower, dry_run=True)
        self.assertEqual([c.rel_path for c in res.applied], ["a"])
        self.assertFalse(os.path.exists(self.L("a")))
        self.assertTrue(os.path.exists(self.U("a")))

    def test_dir_mode_preserved_readonly(self):
        os.makedirs(self.U("ro"))
        write(self.U("ro/f"), "x")
        os.chmod(self.U("ro"), 0o555)
        res = commit(self.upper, self.lower)
        self.assertTrue(res.ok, res)
        self.assertEqual(stat.S_IMODE(os.stat(self.L("ro")).st_mode), 0o555)
        os.chmod(self.L("ro"), 0o755)
        self.assertEqual(read(self.L("ro/f")), "x")


class Conflicts(Base):
    def test_conflict_when_lower_changed(self):
        write(self.L("f"), "old\n")
        snap = snapshot(self.lower)
        write(self.U("f"), "agent\n")
        write(self.L("f"), "host edit!\n")       # size changes
        res = commit(self.upper, self.lower, lower_snapshot=snap)
        self.assertFalse(res.ok)
        self.assertEqual([c.rel_path for c, _ in res.conflicts], ["f"])
        self.assertEqual(read(self.L("f")), "host edit!\n")
        self.assertTrue(os.path.exists(self.U("f")))   # kept for retry

    def test_conflict_mtime_only(self):
        write(self.L("f"), "old\n")
        snap = snapshot(self.lower)
        write(self.U("f"), "new!\n")
        st = os.stat(self.L("f"))
        os.utime(self.L("f"), ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000_000))
        res = commit(self.upper, self.lower, lower_snapshot=snap)
        self.assertEqual(len(res.conflicts), 1)

    def test_force_overrides(self):
        write(self.L("f"), "old\n")
        snap = snapshot(self.lower)
        write(self.U("f"), "agent\n")
        write(self.L("f"), "host edit!\n")
        res = commit(self.upper, self.lower, lower_snapshot=snap, force=True)
        self.assertTrue(res.ok)
        self.assertEqual(read(self.L("f")), "agent\n")

    def test_no_conflict_when_unchanged(self):
        write(self.L("f"), "old\n")
        snap = snapshot(self.lower)
        write(self.U("f"), "agent\n")
        res = commit(self.upper, self.lower, lower_snapshot=snap)
        self.assertTrue(res.ok)

    def test_added_but_exists_in_lower(self):
        write(self.L("other"), "o")
        snap = snapshot(self.lower)
        write(self.L("n"), "host created")
        write(self.U("n"), "agent created")
        res = commit(self.upper, self.lower, lower_snapshot=snap)
        self.assertEqual(len(res.conflicts), 1)

    def test_deleted_lower_changed(self):
        write(self.L("g"), "a")
        snap = snapshot(self.lower)
        if not whiteout(self.U("g")):
            self.skipTest("cannot mknod")
        write(self.L("g"), "changed on host")
        res = commit(self.upper, self.lower, lower_snapshot=snap)
        self.assertEqual(len(res.conflicts), 1)
        self.assertTrue(os.path.exists(self.L("g")))

    def test_no_snapshot_skips_check(self):
        write(self.L("f"), "old\n")
        write(self.U("f"), "agent\n")
        write(self.L("f"), "host edit!\n")
        self.assertTrue(commit(self.upper, self.lower).ok)


class Flagged(Base):
    def setUp(self):
        super().setUp()
        write(self.U("plain.txt"), "p")
        write(self.U(".git/hooks/pre-commit"), "#!/bin/sh\n", 0o755)

    def test_refused_without_confirmation(self):
        res = commit(self.upper, self.lower)
        self.assertFalse(res.ok)
        self.assertEqual([c.rel_path for c in res.refused_flagged], [".git/hooks/pre-commit"])
        self.assertEqual(read(self.L("plain.txt")), "p")
        self.assertFalse(os.path.exists(self.L(".git/hooks/pre-commit")))
        self.assertTrue(os.path.exists(self.U(".git/hooks/pre-commit")))

    def test_confirm_true(self):
        res = commit(self.upper, self.lower, confirm_flagged=True)
        self.assertTrue(res.ok)
        self.assertTrue(os.access(self.L(".git/hooks/pre-commit"), os.X_OK))

    def test_confirm_callable_receives_flagged(self):
        seen = []
        res = commit(self.upper, self.lower,
                     confirm_flagged=lambda fl: seen.append([c.rel_path for c in fl]) or False)
        self.assertEqual(seen, [[".git/hooks/pre-commit"]])
        self.assertFalse(res.ok)
        self.assertFalse(os.path.exists(self.L(".git/hooks/pre-commit")))


class Selective(Base):
    def test_selected_files_only(self):
        write(self.U("a/x"), "1")
        write(self.U("a/y"), "2")
        write(self.U("b"), "3")
        res = commit(self.upper, self.lower, ["a/x"])
        self.assertTrue(res.ok)
        self.assertTrue(os.path.exists(self.L("a/x")))
        self.assertFalse(os.path.exists(self.L("a/y")))
        self.assertFalse(os.path.exists(self.L("b")))
        self.assertTrue(os.path.exists(self.U("a/y")))
        self.assertFalse(os.path.exists(self.U("a/x")))

    def test_selected_directory_subtree(self):
        write(self.U("a/x"), "1")
        write(self.U("a/deep/y"), "2")
        write(self.U("b"), "3")
        commit(self.upper, self.lower, ["a"])
        self.assertTrue(os.path.exists(self.L("a/deep/y")))
        self.assertFalse(os.path.exists(self.L("b")))
        self.assertEqual(os.listdir(self.upper), ["b"])

    def test_absolute_inside_lower(self):
        write(self.U("a"), "1")
        write(self.U("b"), "2")
        commit(self.upper, self.lower, [self.L("a")])
        self.assertTrue(os.path.exists(self.L("a")))
        self.assertFalse(os.path.exists(self.L("b")))

    def test_prefix_is_not_substring(self):
        write(self.U("ab"), "1")
        commit(self.upper, self.lower, ["a"])
        self.assertFalse(os.path.exists(self.L("ab")))


class Traversal(Base):
    def test_rejected(self):
        write(self.U("a"), "1")
        for p in ["../x", "a/../../x", "/etc/passwd", self.r + "/other"]:
            with self.assertRaises(ValueError, msg=p):
                commit(self.upper, self.lower, [p])
            with self.assertRaises(ValueError, msg=p):
                reset(self.upper, [p])
        self.assertTrue(os.path.exists(self.U("a")))

    def test_normalize(self):
        self.assertIsNone(normalize_paths(None, "/x"))
        self.assertIsNone(normalize_paths(["."], "/x"))
        self.assertEqual(normalize_paths(["a//b/", "/x/c"], "/x"), ["a/b", "c"])


class Reset(Base):
    def test_reset_all_and_work(self):
        write(self.U("a/b"), "1")
        os.makedirs(self.U("ro"))
        write(self.U("ro/f"), "x")
        os.chmod(self.U("ro"), 0o500)
        work = os.path.join(self.r, "work")
        os.makedirs(os.path.join(work, "work"))
        n = reset(self.upper, work_dir=work)
        self.assertEqual(n, 2)
        self.assertEqual(os.listdir(self.upper), [])
        self.assertEqual(os.listdir(work), [])
        self.assertTrue(os.path.isdir(self.upper))

    def test_reset_selected(self):
        write(self.U("a/b"), "1")
        write(self.U("c"), "2")
        reset(self.upper, ["a"])
        self.assertEqual(os.listdir(self.upper), ["c"])

    def test_does_not_follow_symlinks(self):
        outside = os.path.join(self.r, "outside")
        write(os.path.join(outside, "keep"), "k")
        os.symlink(outside, self.U("lnk"))
        reset(self.upper)
        self.assertTrue(os.path.exists(os.path.join(outside, "keep")))
        os.symlink(outside, self.U("lnk"))
        with self.assertRaises(ValueError):
            reset(self.upper, ["lnk/keep"])
        self.assertTrue(os.path.exists(os.path.join(outside, "keep")))

    def test_upper_symlink_refused(self):
        os.symlink(self.lower, os.path.join(self.r, "u2"))
        write(self.L("f"), "x")
        with self.assertRaises(ValueError):
            reset(os.path.join(self.r, "u2"))
        self.assertTrue(os.path.exists(self.L("f")))

    def test_walk_after_reset_empty(self):
        write(self.U("a"), "1")
        reset(self.upper)
        self.assertEqual(walk_upper(self.upper, self.lower), [])


if __name__ == "__main__":
    unittest.main()
