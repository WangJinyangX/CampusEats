import hashlib
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from zipfile import ZipFile

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"verification"))
from actual_maven_inputs import collect, central_prefixes, embedded_jackson
from io import BytesIO
import struct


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


    def test_official_central_prefix_set_is_evidenced_not_an_artifact(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            raw = b"## repository-prefixes/2.0\n/.meta\n/org/apache\n"
            p = root / "prefixes-central.txt"
            p.write_bytes(raw)
            observed = central_prefixes(p)
            self.assertEqual(observed["entries"], 2)
            self.assertEqual(observed["sha256"], hashlib.sha256(raw).hexdigest())
            for bad in (raw.replace(b"2.0", b"unknown"), raw + b"jar-without-prefix", raw + b"/../other", raw + b"\x00"):
                p.write_bytes(bad)
                with self.assertRaises(ValueError):
                    central_prefixes(p)

    def test_other_meta_files_are_not_accepted_as_central_prefixes(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            (root / ".meta").mkdir(parents=True)
            (root / ".meta" / "prefixes-other.txt").write_text("## repository-prefixes/2.0\n/org", "ascii")
            log = Path(tmp) / "log"
            log.write_text("[INFO] --- generate:1.2:write (default) @ demo ---\n[INFO] BUILD SUCCESS\n", "utf8")
            with self.assertRaisesRegex(ValueError, "Unrecognized resolver file"):
                collect(root, log, "a" * 40)


    def test_shaded_marker_is_independently_audited_and_bound_to_real_bytes(self):
        def jar(strings):
            payload=bytes.fromhex("cafebabe00000041")+struct.pack(">H",len(strings)+1)
            for text in strings:
                word=text.encode("ascii");payload+=bytes([1])+struct.pack(">H",len(word))+word
            stream=BytesIO()
            with ZipFile(stream,"w") as z:
                z.writestr("fixture/shaded/com/fasterxml/jackson/core/json/PackageVersion.class",payload)
            return stream,payload
        coord=["com.fasterxml.jackson.core","jackson-core","2.18.4"]
        contents,payload=jar(coord)
        with ZipFile(contents) as z:
            rows=embedded_jackson(z,"pkg:maven/org.example/fixture@1","0"*64)
            self.assertEqual(rows[0]["purl"],"pkg:maven/com.fasterxml.jackson.core/jackson-core@2.18.4")
            self.assertIn({"name":"campuseats:version-marker-sha256","value":hashlib.sha256(payload).hexdigest()},rows[0]["properties"])
        with ZipFile(jar(["fixture.shaded.com.fasterxml.jackson.core",*coord[1:]])[0]) as z:
            self.assertEqual(len(embedded_jackson(z,"pkg:maven/org.example/fixture@1","0"*64)),1)
        for invalid in (coord[:-1],coord+["2.18.12"],["wrong.group","jackson-core","2.18.4"]):
            with ZipFile(jar(invalid)[0]) as z, self.assertRaisesRegex(ValueError,"Cannot establish"):
                embedded_jackson(z,"pkg:maven/org.example/fixture@1","0"*64)

    def test_two_central_aliases_must_bind_to_logged_names_and_identical_content(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)/"repo";meta=root/".meta";meta.mkdir(parents=True)
            g=root/"org"/"example"/"generator"/"1.2"/"generator-1.2.jar";g.parent.mkdir(parents=True)
            with ZipFile(g,"w") as z:
                z.writestr("META-INF/maven/plugin.xml","<plugin><groupId>org.example</groupId><artifactId>generator</artifactId><version>1.2</version><goalPrefix>generate</goalPrefix></plugin>")
            text="## repository-prefixes/2.0\n/org/apache\n"
            for name in ("central","maven-central"):
                (meta/("prefixes-"+name+".txt")).write_text(text,"ascii")
            log=Path(tmp)/"log"
            notices="".join(f"[INFO] Loaded 1 auto-discovered prefixes for remote repository {a} (prefixes-{a}.txt)\n" for a in ("central","maven-central"))
            outcome="[INFO] --- generate:1.2:write (default) @ demo ---\n[INFO] BUILD SUCCESS\n"
            log.write_text(notices+outcome,"utf8")
            _,info=collect(root,log,"a"*40)
            self.assertEqual(len(info["centralPrefixMetadata"]),2)
            log.write_text(notices.replace("Loaded 1","Loaded 2")+outcome,"utf8")
            with self.assertRaisesRegex(ValueError,"Unbound"):collect(root,log,"a"*40)
            log.write_text(notices+outcome,"utf8")
            (meta/"prefixes-central.txt").write_text(text.replace("apache","other"),"ascii")
            with self.assertRaisesRegex(ValueError,"different content"):collect(root,log,"a"*40)
