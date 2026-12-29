import io
import json
import stat
import tempfile
import unittest
import zipfile
from pathlib import Path

from prepare_ryuk import checked_name, digest, exact_tree, go_h1, tests_in, tree_files, upstream


class SourceFixtureTest(unittest.TestCase):
    def spec_archive(self, extra=(), module="example.org/fixture", version="v0.2.0"):
        files = {"go.mod": b"module example.org/fixture\n", "LICENSE": b"example synthetic license\n"}
        buf = io.BytesIO()
        prefix = module + "@" + version + "/"
        with zipfile.ZipFile(buf, "w") as z:
            for k, v in files.items():
                z.writestr(prefix + k, v)
            for name, mode in extra:
                zi = zipfile.ZipInfo(prefix + name)
                zi.external_attr = mode << 16
                z.writestr(zi, b"untrusted")
        archive = buf.getvalue()
        spec = {"sourceBytes": len(archive), "sourceSha256": digest(archive),
                "origin": {"Hash": "a" * 40}, "version": version, "module": module,
                "sourceSum": go_h1({prefix + k: v for k, v in files.items()}),
                "goModSum": go_h1({"go.mod": files["go.mod"]}),
                "upstream": {k: digest(v) for k, v in files.items()},
                "licenseSha256": digest(files["LICENSE"])}
        return files, archive, spec, {"Origin": spec["origin"], "Version": version}

    def test_archive_and_content_identity(self):
        fs, archive, spec, info = self.spec_archive()
        self.assertEqual(upstream(archive, info, spec), fs)
        for field, value in (("sourceBytes", 1), ("sourceSha256", "f" * 64),
                             ("sourceSum", "h1:other"), ("goModSum", "h1:other"),
                             ("licenseSha256", "f" * 64), ("upstream", {})):
            with self.subTest(field=field), self.assertRaises(ValueError):
                upstream(archive, info, {**spec, field: value})

    def test_origin_is_not_only_a_version(self):
        _, archive, spec, info = self.spec_archive()
        with self.assertRaises(ValueError):
            upstream(archive, {**info, "Origin": {"Hash": "b" * 40}}, spec)

    def test_traversal_canonical_and_git(self):
        for name in ("../x", "x//y", "/x", "x\\y", "x/./y", ".git/config", ".GIT/HEAD", "x:y"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                checked_name(name)

    def test_link_and_outside_archive_names_rejected(self):
        for name, mode in (("linked", stat.S_IFLNK | 0o777), ("../bad", stat.S_IFREG)):
            _, a, s, i = self.spec_archive(((name, mode),))
            with self.assertRaises(ValueError):
                upstream(a, i, s)

    def test_complete_source_postcondition(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            (t / "s.go").write_bytes(b"expected")
            expect = {"s.go": digest(b"expected")}
            exact_tree(tree_files(t), expect)
            (t / "s.go").write_bytes(b"altered")
            with self.assertRaises(ValueError):
                exact_tree(tree_files(t), expect)
            (t / "s.go").write_bytes(b"expected")
            (t / "extra.bin").write_bytes(b"")
            with self.assertRaises(ValueError):
                exact_tree(tree_files(t), expect)

    def test_registration_is_not_a_test_result(self):
        d = {"example_test.go": b'func TestOriginal(t *testing.T) {\n t.Run("x", cb)\n t.Run("x", cb)\n}'}
        self.assertEqual(tests_in(d), (["TestOriginal"], ["x", "x"]))

    def test_declared_inputs_are_precise_public_coordinates(self):
        from prepare_ryuk import BUNDLE
        spec = json.loads((BUNDLE / "source-lock.json").read_bytes())
        rows = spec["selected"]
        self.assertEqual(len(rows), len({(r["module"], r["version"]) for r in rows}))
        self.assertEqual(len(rows), 47)
        for r in rows:
            self.assertGreater(r["zipBytes"], 0)
            for key in ("zipSha256", "goModSha256"):
                self.assertRegex(r[key], r"^[0-9a-f]{64}$")
            for key in ("sum", "goModSum"):
                self.assertRegex(r[key], r"^h1:[A-Za-z0-9+/]{43}=$")


if __name__ == "__main__":
    unittest.main()
