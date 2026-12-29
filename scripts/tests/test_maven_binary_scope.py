import hashlib
import json
import os
import xml.etree.ElementTree as ET
from io import BytesIO
from pathlib import Path
import sys
import tempfile
import unittest
from zipfile import ZipFile

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"verification"))
from maven_binary_scope import collect,jar_index,bind_scopes

REV="5"*40
def pack(entries):
    out=BytesIO()
    with ZipFile(out,"w") as z:
        for name,blob in entries:z.writestr(name,blob)
    return out.getvalue()

class ActualMavenBinaryCoverage(unittest.TestCase):
    def setUp(self):
        self.files=tempfile.TemporaryDirectory();self.addCleanup(self.files.cleanup)
        self.root=Path(self.files.name);self.roots={k:self.root/k for k in ("resolver","launcher")}
        self.boms={k:{"bomFormat":"CycloneDX","metadata":{"component":{"version":REV}},"components":[]} for k in self.roots}
        self.purl="pkg:maven/com.example/mock-plugin@1"
        for k,path,raw,property_name,purl in (
            ("resolver","x/parent.pom",b"<project/>","campuseats:actual-resolved-path","pkg:maven/com.example/parent@1?type=pom"),
            ("resolver","x/plugin.jar",pack([("META-INF/maven/plugin.xml",b"<plugin/>"),("internal/org/apache/commons/io/Marker.class",b"1")]),"campuseats:actual-resolved-path",self.purl),
            ("launcher","boot/launcher.jar",pack([("META-INF/versions/17/okhttp3/Transport.class",b"2")]),"campuseats:distribution-path","pkg:maven/com.example/launcher@1")
        ):
            f=self.roots[k]/path;f.parent.mkdir(parents=True,exist_ok=True);f.write_bytes(raw)
            self.boms[k]["components"].append({"group":"com.example","name":"thing","version":"1","purl":purl,"bom-ref":purl,
                "hashes":[{"alg":"SHA-256","content":hashlib.sha256(raw).hexdigest()}],"properties":[{"name":property_name,"value":path}]})
        self.product=self.root/"app.jar";self.product.write_bytes(pack([("BOOT-INF/lib/inner.jar",pack([("okhttp3/Transport.class",b"x")])),("BOOT-INF/classes/com/example/Application.class",b"p")]))
        self.goals={"source":REV,"successfulBuildLogSha256":"c"*64,"actualArtifacts":2,"embeddedComponents":0,"executedGoals":[{"goal":"mock:1:verify","plugin":self.purl}]}
    def run_collect(self):return collect(self.boms,self.roots,REV,self.product,self.goals)
    def test_product_resolver_launcher_and_actual_plugin(self):
        result=self.run_collect()
        self.assertEqual(len(result["ledger"]),3);self.assertEqual(len(result["pluginGoals"]),1)
        self.assertEqual(result["application"]["index"]["nested"][0]["index"]["families"][0]["classes"],["okhttp3/Transport.class"])
        entries=[g for z in result["archives"].values() for g in z["families"]]
        self.assertIn(("internal/",["org/apache/commons/io/Marker.class"]),[(x["prefix"],x["classes"]) for x in entries])
        self.assertIn(("",["okhttp3/Transport.class"]),[(x["prefix"],x["classes"]) for x in entries])
    def test_changed_bytes_or_other_revision_rejected(self):
        self.boms["launcher"]["metadata"]["component"]["version"]="c"*40
        with self.assertRaisesRegex(ValueError,"identity"):self.run_collect()
        self.boms["launcher"]["metadata"]["component"]["version"]=REV
        (self.roots["resolver"]/"x/plugin.jar").write_bytes(b"other")
        with self.assertRaisesRegex(ValueError,"match this run"):self.run_collect()
    def test_invented_nested_component_rejected(self):
        self.boms["resolver"]["components"].append({"bom-ref":"urn:campuseats:embedded:invented"})
        with self.assertRaisesRegex(ValueError,"denominator"):self.run_collect()
    def test_unbound_plugin_or_wrong_count_rejected(self):
        self.goals["executedGoals"][0]["plugin"]="pkg:maven/com.example/new@1"
        with self.assertRaisesRegex(ValueError,"plugin bytes"):self.run_collect()
        self.goals["actualArtifacts"]=999
        with self.assertRaisesRegex(ValueError,"denominator"):self.run_collect()
    def test_invalid_member_and_unbundled_product_rejected(self):
        with self.assertRaisesRegex(ValueError,"unsafe"):jar_index(pack([("../a.class",b"a")]))
        self.product.write_bytes(pack([("p/X.class",b"p")]))
        with self.assertRaisesRegex(ValueError,"Unpackaged"):self.run_collect()
    def test_alien_path_cannot_satisfy_real_input(self):
        self.boms["resolver"]["components"][0]["properties"][0]["value"]="../launcher.jar"
        with self.assertRaisesRegex(ValueError,"input path"):self.run_collect()
    def test_real_fork_classpath_reactor_bytes_and_unknown_dependency(self):
        ws=self.root/"project";ws.mkdir()
        (ws/"pom.xml").write_text('<project xmlns="http://maven.apache.org/POM/4.0.0"><version>1</version></project>')
        boms={}
        for role,doc in self.boms.items():
            f=self.root/(role+".json");f.write_text(json.dumps(doc));boms[role]=f
        for module in ("campuseats-common","campuseats-api"):
            t=ws/module/"target";t.mkdir(parents=True)
            (t/(module+"-1.jar")).write_bytes(pack([("com/campuseats/"+module+".class",b"abc")]))
        target=ws/"campuseats-server"/"target";reports=target/"surefire-reports";reports.mkdir(parents=True);cd=target/"classes";cd.mkdir()
        f=self.roots["resolver"]/"x/plugin.jar";report=reports/"TEST-Real.xml"
        def record(physical):
            test=ET.Element("testsuite",name="Real");pr=ET.SubElement(test,"properties")
            ET.SubElement(pr,"property",name="java.class.path",value=os.pathsep.join(map(str,physical)))
            report.write_bytes(ET.tostring(test))
        record([cd,f]);bound=bind_scopes(self.run_collect(),ws,boms)
        self.assertEqual(len(bound["testClasspath"]),1);self.assertEqual(bound["surefireSuites"]["Real"]["size"],2)
        self.assertEqual(set(v["module"] for v in bound["reactorModules"].values()),{"campuseats-api","campuseats-common"})
        foreign_t=self.root/"foreign.jar";foreign_t.write_bytes(pack([("Foreign.class",b"z")]))
        record([cd,foreign_t])
        with self.assertRaisesRegex(ValueError,"physical closure"):bind_scopes(self.run_collect(),ws,boms)

    def test_old_embedded_count_cannot_disappear(self):
        self.goals["embeddedComponents"]=1
        with self.assertRaisesRegex(ValueError,"denominator"):self.run_collect()

if __name__=="__main__":unittest.main()
