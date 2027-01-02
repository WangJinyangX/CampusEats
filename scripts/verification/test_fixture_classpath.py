import sys
from pathlib import Path
import tempfile
import unittest
import zipfile
sys.path.insert(0,str(Path(__file__).resolve().parent))
from check_fixture_pilot import verify_fixture_classpath


class FixtureClasspathTest(unittest.TestCase):
    def test_rejects_empty_missing_and_a_superseded_launcher_hidden_under_another_filename(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "renamed.jar"
            for paths in ([],[p]):
                with self.assertRaises(ValueError): verify_fixture_classpath(paths)
            with zipfile.ZipFile(p,"w") as z: z.writestr("org/testcontainers/DockerClientFactory.class",b"mock")
            with self.assertRaisesRegex(ValueError,"superseded"): verify_fixture_classpath([p])

    def test_client_name_or_class_is_not_enough_without_the_official_byte_identity(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "toxiproxy-java-2.1.11.jar"
            with zipfile.ZipFile(p,"w") as z: z.writestr("eu/rekawek/toxiproxy/ToxiproxyClient.class",b"mock")
            with self.assertRaisesRegex(ValueError,"official proxy"): verify_fixture_classpath([p])


if __name__ == "__main__": unittest.main()
