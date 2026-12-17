import tomllib
import unittest

from sb import tomlw


class TomlWriterTests(unittest.TestCase):
    def rt(self, d):
        return tomllib.loads(tomlw.dumps(d))

    def test_scalars(self):
        d = {"s": 'a "q" \\ \n\t\x01 é', "b": True, "f": False, "i": -3, "x": 1.5}
        self.assertEqual(self.rt(d), d)

    def test_lists_and_inline(self):
        d = {"l": ["a", "b"], "e": [], "mixed": [1, {"a": 1}], "nested": [[1], [2, 3]]}
        self.assertEqual(self.rt(d), d)

    def test_tables_and_aot(self):
        d = {"name": "x", "workspace": {"path": "/w", "mode": "rw"},
             "path": [{"path": "/a", "mode": "ro"}, {"path": "/b", "mode": "deny"}],
             "env": {"allow": ["A"], "set": {"K": "v", "we ird": "1"}}}
        self.assertEqual(self.rt(d), d)

    def test_empty_subtable_and_none(self):
        d = {"env": {"set": {}}, "skip": None}
        self.assertEqual(self.rt(d), {"env": {"set": {}}})

    def test_odd_keys(self):
        d = {"a.b": 1, "t": {"k k": {"z": 2}}}
        self.assertEqual(self.rt(d), d)

    def test_empty(self):
        self.assertEqual(tomlw.dumps({}), "")

    def test_bad_type(self):
        with self.assertRaises(TypeError):
            tomlw.dumps({"a": object()})


if __name__ == "__main__":
    unittest.main()
