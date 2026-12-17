import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sb import overlay as O
from sb.backends import clone as C


def write(path, data, mode=None):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(data)
    if mode is not None:
        os.chmod(path, mode)


def read(path):
    with open(path) as f:
        return f.read()


class FakeInstance:
    def __init__(self, root):
        self.root = Path(root)

    def upper_dir(self, rule_path):
        return self.root / "upper" / "ws-abc123"


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(dir="/var/tmp", prefix="sb-clone-test-")
        self.addCleanup(lambda: O._chmod_rmtree(self.tmp))
        self.lower = os.path.join(self.tmp, "lower")
        write(os.path.join(self.lower, "a.txt"), "alpha\n")
        write(os.path.join(self.lower, "sub/b.txt"), "beta\n")
        write(os.path.join(self.lower, "sub/deep/c.txt"), "gamma\n")
        write(os.path.join(self.lower, "gone/x.txt"), "x\n")
        os.symlink("a.txt", os.path.join(self.lower, "link"))
        self.inst = FakeInstance(os.path.join(self.tmp, "inst"))
        self.co = C.CloneOverlay(self.lower, self.inst)
        self.clone = str(self.co.prepare())

    def kinds(self):
        return sorted((c.kind, c.rel_path) for c in self.co.changes())


class TestDetection(Base):
    def test_prepare_clones_and_records_manifest(self):
        self.assertEqual(read(os.path.join(self.clone, "sub/b.txt")), "beta\n")
        m = self.co.manifest()
        self.assertEqual(m["a.txt"]["t"], "f")
        self.assertEqual(len(m["a.txt"]["sha256"]), 64)
        self.assertEqual(m["link"]["link"], "a.txt")
        self.assertEqual(m["sub"]["t"], "d")
        self.assertEqual(self.kinds(), [])

    def test_large_file_has_no_hash(self):
        with mock.patch.object(C, "HASH_LIMIT", 3):
            m = C.build_manifest(self.clone)
        self.assertNotIn("sha256", m["a.txt"])

    def test_add_modify_delete(self):
        write(os.path.join(self.clone, "new/n.txt"), "n\n")
        write(os.path.join(self.clone, "a.txt"), "ALPHA\n")
        os.unlink(os.path.join(self.clone, "sub/b.txt"))
        shutil.rmtree(os.path.join(self.clone, "gone"))
        self.assertEqual(self.kinds(), [
            ("added", "new/n.txt"), ("deleted", "gone"),
            ("deleted", "sub/b.txt"), ("dir-added", "new"),
            ("modified", "a.txt")])

    def test_rename_is_delete_plus_add(self):
        os.rename(os.path.join(self.clone, "a.txt"), os.path.join(self.clone, "z.txt"))
        self.assertEqual(self.kinds(), [("added", "z.txt"), ("deleted", "a.txt")])

    def test_same_size_modification_detected_by_hash(self):
        p = os.path.join(self.clone, "a.txt")
        st = os.stat(p)
        write(p, "ALPHA\n")
        os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))  # same size and mtime
        self.assertEqual(self.kinds(), [("modified", "a.txt")])

    def test_touch_only_not_reported(self):
        os.utime(os.path.join(self.clone, "a.txt"), ns=(1, 1))
        self.assertEqual(self.kinds(), [])

    def test_chmod_detected(self):
        os.chmod(os.path.join(self.clone, "a.txt"), 0o755)
        self.assertEqual(self.kinds(), [("modified", "a.txt")])

    def test_symlink_retarget(self):
        os.unlink(os.path.join(self.clone, "link"))
        os.symlink("sub/b.txt", os.path.join(self.clone, "link"))
        self.assertEqual(self.kinds(), [("modified", "link")])

    def test_file_replaces_dir_collapses_children(self):
        shutil.rmtree(os.path.join(self.clone, "sub"))
        write(os.path.join(self.clone, "sub"), "now a file\n")
        self.assertEqual(self.kinds(), [("type-changed", "sub")])

    def test_view_hardlinks_and_sidecar(self):
        write(os.path.join(self.clone, "a.txt"), "ALPHA\n")
        os.unlink(os.path.join(self.clone, "link"))
        v = C.to_upper_view(self.clone, self.lower, self.co.manifest(),
                            os.path.join(self.tmp, "view"))
        self.assertEqual(os.listdir(v), ["a.txt"])
        self.assertEqual(os.stat(os.path.join(v, "a.txt")).st_ino,
                         os.stat(os.path.join(self.clone, "a.txt")).st_ino)
        self.assertEqual(C.read_deleted(v), {"link"})

    def test_view_default_tempdir(self):
        v = C.to_upper_view(self.clone, self.lower, self.co.manifest())
        self.addCleanup(lambda: (O._chmod_rmtree(v), os.path.lexists(v + ".deleted.json")
                                 and os.unlink(v + ".deleted.json")))
        self.assertTrue(v.startswith("/var/tmp/"))

    def test_diff_text(self):
        write(os.path.join(self.clone, "a.txt"), "ALPHA\n")
        os.unlink(os.path.join(self.clone, "sub/b.txt"))
        out = self.co.diff()
        self.assertIn("a.txt", out)
        self.assertIn("-alpha", out)
        self.assertIn("sub/b.txt", out)


class TestCommitReset(Base):
    def test_commit_round_trip(self):
        write(os.path.join(self.clone, "new/n.txt"), "n\n")
        write(os.path.join(self.clone, "a.txt"), "ALPHA\n")
        os.unlink(os.path.join(self.clone, "sub/b.txt"))
        shutil.rmtree(os.path.join(self.clone, "gone"))
        res = self.co.commit(lower_snapshot=self.co.lower_snapshot())
        self.assertTrue(res.ok, (res.conflicts, res.errors))
        self.assertEqual(read(os.path.join(self.lower, "a.txt")), "ALPHA\n")
        self.assertEqual(read(os.path.join(self.lower, "new/n.txt")), "n\n")
        self.assertFalse(os.path.exists(os.path.join(self.lower, "sub/b.txt")))
        self.assertFalse(os.path.exists(os.path.join(self.lower, "gone")))
        self.assertEqual(self.kinds(), [])          # re-baselined
        # a later edit still works against the new baseline
        write(os.path.join(self.clone, "a.txt"), "again\n")
        res = self.co.commit(lower_snapshot=self.co.lower_snapshot())
        self.assertTrue(res.ok)
        self.assertEqual(read(os.path.join(self.lower, "a.txt")), "again\n")

    def test_commit_selected_paths_only(self):
        write(os.path.join(self.clone, "a.txt"), "ALPHA\n")
        os.unlink(os.path.join(self.clone, "sub/b.txt"))
        self.co.commit(["a.txt"])
        self.assertEqual(read(os.path.join(self.lower, "a.txt")), "ALPHA\n")
        self.assertTrue(os.path.exists(os.path.join(self.lower, "sub/b.txt")))
        self.assertEqual(self.kinds(), [("deleted", "sub/b.txt")])

    def test_commit_dry_run_changes_nothing(self):
        write(os.path.join(self.clone, "a.txt"), "ALPHA\n")
        res = self.co.commit(dry_run=True)
        self.assertEqual([c.rel_path for c in res.applied], ["a.txt"])
        self.assertEqual(read(os.path.join(self.lower, "a.txt")), "alpha\n")

    def test_conflict_when_lower_changed(self):
        write(os.path.join(self.clone, "a.txt"), "ALPHA\n")
        write(os.path.join(self.lower, "a.txt"), "host edit!\n")
        res = self.co.commit(lower_snapshot=self.co.lower_snapshot())
        self.assertEqual([c.rel_path for c, _ in res.conflicts], ["a.txt"])
        self.assertEqual(read(os.path.join(self.lower, "a.txt")), "host edit!\n")

    def test_flagged_refused_then_confirmed(self):
        write(os.path.join(self.clone, ".envrc"), "export X=1\n")
        res = self.co.commit()
        self.assertEqual([c.rel_path for c in res.refused_flagged], [".envrc"])
        self.assertFalse(os.path.exists(os.path.join(self.lower, ".envrc")))
        res = self.co.commit(confirm_flagged=True)
        self.assertTrue(res.ok)
        self.assertTrue(os.path.exists(os.path.join(self.lower, ".envrc")))

    def test_reset_all(self):
        write(os.path.join(self.clone, "a.txt"), "ALPHA\n")
        write(os.path.join(self.clone, "new.txt"), "n\n")
        shutil.rmtree(os.path.join(self.clone, "gone"))
        self.assertEqual(self.co.reset(), 3)
        self.assertEqual(self.kinds(), [])
        self.assertEqual(read(os.path.join(self.clone, "a.txt")), "alpha\n")
        self.assertTrue(os.path.exists(os.path.join(self.clone, "gone/x.txt")))
        self.assertEqual(read(os.path.join(self.lower, "a.txt")), "alpha\n")

    def test_reset_selected(self):
        write(os.path.join(self.clone, "a.txt"), "ALPHA\n")
        os.unlink(os.path.join(self.clone, "sub/b.txt"))
        self.assertEqual(self.co.reset(["sub"]), 1)
        self.assertEqual(self.kinds(), [("modified", "a.txt")])
        self.assertEqual(read(os.path.join(self.clone, "sub/b.txt")), "beta\n")

    def test_reset_rejects_traversal(self):
        with self.assertRaises(ValueError):
            self.co.reset(["../x"])

    def test_prepare_is_idempotent_and_keeps_edits(self):
        write(os.path.join(self.clone, "a.txt"), "ALPHA\n")
        self.co.prepare()
        self.assertEqual(self.kinds(), [("modified", "a.txt")])
        self.co.prepare(fresh=True)
        self.assertEqual(self.kinds(), [])

    def test_missing_lower(self):
        co = C.CloneOverlay(os.path.join(self.tmp, "nope"),
                            FakeInstance(os.path.join(self.tmp, "inst2")))
        with self.assertRaises(C.CloneError):
            co.prepare()


class TestDarwinMock(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(dir="/var/tmp", prefix="sb-clone-test-")
        self.addCleanup(lambda: O._chmod_rmtree(self.tmp))
        self.lower = os.path.join(self.tmp, "lower")
        write(os.path.join(self.lower, "a.txt"), "alpha\n")
        self.inst = FakeInstance(os.path.join(self.tmp, "inst"))

    def test_platform_helpers(self):
        with mock.patch.object(C.sys, "platform", "darwin"):
            self.assertTrue(C.is_supported_overlay_platform())
        with mock.patch.object(C.sys, "platform", "linux"):
            self.assertFalse(C.is_supported_overlay_platform())

    def test_copy_argv(self):
        with mock.patch.object(C.sys, "platform", "darwin"):
            self.assertEqual(C.copy_argv("/s", "/d"), ["cp", "-c", "-R", "-p", "/s", "/d"])
        with mock.patch.object(C.sys, "platform", "linux"):
            self.assertEqual(C.copy_argv("/s", "/d"),
                             ["cp", "-a", "--reflink=auto", "/s", "/d"])

    def test_prepare_uses_cp_c_R_on_darwin(self):
        calls = []

        def fake_run(argv):
            calls.append(argv)
            # emulate the clone with a portable copy
            subprocess.run(["cp", "-a", argv[-2], argv[-1]], check=True)

        co = C.CloneOverlay(self.lower, self.inst)
        with mock.patch.object(C.sys, "platform", "darwin"), \
                mock.patch.object(C, "_run", fake_run):
            clone = co.prepare()
        self.assertEqual(calls, [["cp", "-c", "-R", "-p", os.path.realpath(self.lower),
                                  str(clone)]])
        self.assertEqual(clone.name, "ws-abc123.clone")
        self.assertEqual(read(os.path.join(clone, "a.txt")), "alpha\n")
        self.assertTrue(co.manifest_file.exists())

    def test_reset_subtree_copies_with_cp_c_on_darwin(self):
        calls = []

        def fake_run(argv):
            calls.append(argv)
            subprocess.run(["cp", "-a", argv[-2], argv[-1]], check=True)

        co = C.CloneOverlay(self.lower, self.inst)
        with mock.patch.object(C.sys, "platform", "darwin"), \
                mock.patch.object(C, "_run", fake_run):
            clone = co.prepare()
            write(os.path.join(clone, "a.txt"), "x\n")
            calls.clear()
            co.reset(["a.txt"])
        self.assertEqual(calls[0][:4], ["cp", "-c", "-R", "-p"])
        self.assertEqual(read(os.path.join(clone, "a.txt")), "alpha\n")

    def test_failed_copy_raises(self):
        co = C.CloneOverlay(self.lower, self.inst)
        bad = subprocess.CompletedProcess([], 1, "", "boom")
        with mock.patch.object(C.subprocess, "run", return_value=bad):
            with self.assertRaises(C.CloneError):
                co.prepare()


class TestOverlayDeletedHook(unittest.TestCase):
    def test_walk_upper_deleted_param(self):
        tmp = tempfile.mkdtemp(dir="/var/tmp", prefix="sb-clone-test-")
        self.addCleanup(lambda: O._chmod_rmtree(tmp))
        lower, upper = os.path.join(tmp, "l"), os.path.join(tmp, "u")
        write(os.path.join(lower, "f"), "1")
        os.makedirs(upper)
        ch = O.walk_upper(upper, lower, ["f", "missing"])
        self.assertEqual([(c.kind, c.rel_path) for c in ch], [("deleted", "f")])
        self.assertEqual(O.walk_upper(upper, lower), [])


if __name__ == "__main__":
    unittest.main()
