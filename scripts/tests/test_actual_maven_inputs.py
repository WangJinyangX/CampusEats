import hashlib
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from zipfile import ZipFile

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"verification"))
from actual_maven_inputs import collect


class ActualMavenInputsTest(unittest.TestCase):
    def test_executed_plugin_and_classified_dependencies_are_bound_to_file_bytes(self):
        with TemporaryDirectory() as tmp:
            base=Path(tmp);root=base/"empty-before-invocation";root.mkdir()
            p=root/"org"/"example"/"generator"/"1.2"/"generator-1.2.jar";p.parent.mkdir(parents=True)
            with ZipFile(p,"w") as z:
                z.writestr("META-INF/maven/plugin.xml","<plugin><groupId>org.example</groupId><artifactId>generator</artifactId><version>1.2</version><goalPrefix>generate</goalPrefix></plugin>")
            q=root/"org"/"example"/"thing"/"3.0"/"thing-3.0-linux.jar";q.parent.mkdir(parents=True)
            with ZipFile(q,"w") as z:z.writestr("actual.class",b"fixture")
            (q.parent/"thing-3.0.pom").write_text("<project/>","utf8")
            (q.parent/"_remote.repositories").write_text("test repo","utf8")
            log=base/"log";log.write_text("[INFO] --- generate:1.2:write (default) @ demo ---\n[INFO] BUILD SUCCESS\n","utf8")
            bom,info=collect(root,log,"a"*40)
            self.assertEqual(info["actualArtifacts"],3)
            self.assertEqual(info["executedGoals"],[{"goal":"generate:1.2:write","plugin":"pkg:maven/org.example/generator@1.2"}])
            artifact=next(r for r in bom["components"] if r["purl"].endswith("?classifier=linux"))
            self.assertEqual(artifact["hashes"][0]["content"],hashlib.sha256(q.read_bytes()).hexdigest())
            self.assertEqual(info["resolverAuxiliaryFiles"],["org/example/thing/3.0/_remote.repositories"])
            self.assertFalse(any("jetty" in c["purl"] for c in bom["components"]))

    def test_missing_plugin_descriptor_or_failed_build_cannot_pass(self):
        with TemporaryDirectory() as tmp:
            base=Path(tmp);root=base/"repo";root.mkdir()
            q=root/"org"/"example"/"x"/"3.0"/"x-3.0.jar";q.parent.mkdir(parents=True)
            with ZipFile(q,"w") as z:z.writestr("a.class",b"x")
            for logdata in ("[INFO] --- site:3.22.0:run (default) @ demo ---\n[INFO] BUILD SUCCESS\n",
                            "[INFO] --- site:3.22.0:run (default) @ demo ---\n[INFO] BUILD FAILURE\n"):
                log=base/"log";log.write_text(logdata,"utf8")
                with self.assertRaises(ValueError):collect(root,log,"b"*40)
