import hashlib
import sys
import tempfile
import unittest
from pathlib import Path
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"verification"))
from maven_toolchain import entries, check_version, unpack


class MavenToolchainTests(unittest.TestCase):
    def test_real_paths_exact_identity_and_missing_or_extra_jar_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            home=Path(tmp);(home/"lib").mkdir();(home/"boot").mkdir()
            jar=home/"lib/a.jar";jar.write_bytes(b"demo")
            spec={"jars":[{"path":"lib/a.jar","package":"org.example:a","version":"1","sha256":hashlib.sha256(b"demo").hexdigest()}]}
            result=entries(home,spec,"0"*40)
            self.assertEqual(result["components"][0]["purl"],"pkg:maven/org.example/a@1")
            other=home/"boot/new.jar";other.write_bytes(b"demo")
            with self.assertRaises(ValueError):entries(home,spec,"0"*40)
            other.unlink();jar.write_bytes(b"tampered")
            with self.assertRaises(ValueError):entries(home,spec,"0"*40)
            jar.unlink()
            with self.assertRaises(ValueError):entries(home,spec,"0"*40)

    def test_lifecycle_header_must_bind_version_and_home(self):
        spec={"version":"3.10.3"}
        home=Path(tempfile.gettempdir()).resolve()
        good=f"Apache Maven 3.10.3 ({'0'*40})\nMaven home: {home}\n[INFO] BUILD SUCCESS\n"
        self.assertEqual(check_version(good,spec,home),str(home))
        for source, expected in [(good.replace("3.10.3","3.9.4"),home),(good,home/"other"),(good+"Maven home: other",home)]:
            with self.assertRaises(ValueError):check_version(source,spec,expected)

    def test_archive_before_unpack_and_path_confinement(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);archive=root/"test.zip"
            with ZipFile(archive,"w") as z:z.writestr("apache-maven-3.10.3/bin/mvn",b"demo")
            blob=archive.read_bytes()
            spec={"version":"3.10.3","bytes":len(blob),"sha256":hashlib.sha256(blob).hexdigest(),"sha512":hashlib.sha512(blob).hexdigest()}
            self.assertEqual((unpack(archive,root/"a",spec)/"bin/mvn").read_bytes(),b"demo")
            with self.assertRaises(ValueError):unpack(archive,root/"b",dict(spec,sha512="0"*128))
            with ZipFile(archive,"w") as z:z.writestr("../unowned",b"no")
            blob=archive.read_bytes()
            bad=dict(spec,bytes=len(blob),sha256=hashlib.sha256(blob).hexdigest(),sha512=hashlib.sha512(blob).hexdigest())
            with self.assertRaises(ValueError):unpack(archive,root/"c",bad)
            self.assertFalse((root/"unowned").exists())


if __name__=="__main__":unittest.main()
