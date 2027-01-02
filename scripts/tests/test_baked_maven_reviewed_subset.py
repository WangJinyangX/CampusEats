import hashlib
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"verification"))
from baked_maven_reviewed_subset import (Mismatch, copy_identity, material_rows, ognl_public_diagnostic,
                                        physical_subset, trivy_jar_join)


REV="a"*40
STAGE="sha256:"+"b"*64
FINAL="sha256:"+"c"*64
APP={"sha256":"d"*64,"bytes":80}
G="public.example";A="artifact";V="1.2.3"
PURL="pkg:maven/"+G+"/"+A+"@"+V
FAMILY=G+":"+A
REL="public/example/artifact/1.2.3/artifact-1.2.3.pom"
HP="e"*64;HJ="f"*64
PLUGIN_PURL="pkg:maven/public.example/plugin@1.2.3"
PLUGIN_REL="public/example/plugin/1.2.3/plugin-1.2.3.jar"
ALIAS="CVE-2026-113730";ADVISORY="GHSA-aaaa-bbbb-cccc"


def item(role,path,digest,artifact=A,purl=PURL):
    return {"group":G,"name":artifact,"version":V,"purl":purl,
            "hashes":[{"alg":"SHA-256","content":digest}],
            "properties":[{"name":"campuseats:actual-resolved-path" if role=="resolver" else
                           "campuseats:distribution-path","value":path}]}


def bom(*rows):
    return {"bomFormat":"CycloneDX","metadata":{"component":{"version":REV}},"components":list(rows)}


def sample():
    # Distinct affected descriptor and approved plugin/library.
    descriptor=item("resolver",REL,HP)
    plug=item("resolver",PLUGIN_REL,HJ,artifact="plugin",purl=PLUGIN_PURL)
    extra=item("resolver","public/example/testing/1.2.3/testing-1.2.3.jar","b"*64,
               artifact="testing",purl="pkg:maven/public.example/testing@1.2.3")
    launcher=item("launcher","lib/tool.jar","c"*64,artifact="tool",purl="pkg:maven/public.example/tool@1.2.3")
    old={"resolver":bom(descriptor,plug,extra),"launcher":bom(launcher)}
    new={"resolver":bom(descriptor,plug),"launcher":bom(launcher)}
    ledger=[]
    for role,d in old.items():ledger.extend(material_rows(d,role,REV)[0].values())
    goal={"goal":"x:1.2.3:package","plugin":PLUGIN_PURL}
    scope={"source":REV,"ledger":ledger,"embedded":[],"pluginGoals":[dict(goal,sha256=HJ)],"application":APP}
    goals={"source":REV,"successfulBuildLogSha256":"a"*64,"actualArtifacts":2,
           "embeddedComponents":0,"executedGoals":[goal]}
    return old,new,scope,goals


class BakedExactTests(unittest.TestCase):
    def test_subset_and_actual_plugin(self):
        old,new,scope,goals=sample()
        self.assertEqual(physical_subset(scope,old,new,goals,REV)["actualBakedArtifactRows"],3)
        new["resolver"]["components"][0]["hashes"][0]["content"]="0"*64
        with self.assertRaises(Mismatch):physical_subset(scope,old,new,goals,REV)

    def test_unreviewed_goal(self):
        old,new,scope,goals=sample()
        goals["executedGoals"]=[dict(goals["executedGoals"][0],goal="x:1.2.3:other")]
        with self.assertRaises(Mismatch):physical_subset(scope,old,new,goals,REV)

    def test_copy_exact_not_inferred_from_class_count(self):
        paths=[("campuseats-server.jar","app.jar"),("bom.json","sbom.cdx.json"),
               ("runtime-manifest.sha256","runtime-manifest.sha256")]
        rows=[{"source":"/workspace/campuseats-server/target/"+a,"destination":"/app/"+b,
               "entries":1,"sha256":hashlib.sha256(a.encode()).hexdigest()} for a,b in paths]
        rows[0].update(fileSha256=APP["sha256"],fileBytes=APP["bytes"])
        data={"stage":STAGE,"final":FINAL,"copies":rows}
        copy_identity(data,STAGE,FINAL,APP)
        rows[0]["fileSha256"]="c"*64
        with self.assertRaises(Mismatch):copy_identity(data,STAGE,FINAL,APP)

    def test_known_ognl_diagnostic_only(self):
        purl="pkg:maven/ognl/ognl@3.4.12"
        ownerpath="workspace/build-evidence/repository/public/example/owner/1.2.3/owner-1.2.3.jar"
        identity={"VulnerabilityID":"CVE-2026-113730","Severity":"MEDIUM","DataSource":{"ID":"ghsa"},
                  "Status":"fixed","PkgName":"ognl:ognl","InstalledVersion":"3.4.12",
                  "FixedVersion":"3.4.13","PkgIdentifier":{"PURL":purl},"PkgPath":ownerpath}
        result={"Packages":[{"Name":"ognl:ognl","Version":"3.4.12","FilePath":ownerpath,
                             "Identifier":{"PURL":purl}}]}
        physical={ownerpath:{"family":"public.example:owner","version":"1.2.3","sha256":"a"*64}}
        scope={"application":{"index":{"nested":[]}},"packagedInputs":{"ordinary":{}}}
        proof=ognl_public_diagnostic(identity,result,physical,scope)
        self.assertTrue(proof["publicCoordinateObserved"] and proof["notRiskAcceptance"])
        self.assertEqual(proof["reportedContainerArtifact"],"public.example:owner")
        self.assertEqual(proof["officialFixedVersion"],"3.4.13")
        self.assertEqual(proof["reportedInventoryContainerArtifacts"],
                         [{"family":"public.example:owner","version":"1.2.3","sha256":"a"*64}])
        unknown_path=ognl_public_diagnostic(dict(identity,PkgPath=None),result,physical,scope)
        self.assertFalse(unknown_path["reportedContainerArtifactObserved"])
        self.assertEqual(unknown_path["reportedInventoryContainerArtifacts"],
                         proof["reportedInventoryContainerArtifacts"])
        self.assertNotIn("exact",proof)
        self.assertFalse(ognl_public_diagnostic(dict(identity,PkgName="other"),result,physical,scope)["publicCoordinateObserved"])
        self.assertIsNone(ognl_public_diagnostic(dict(identity,VulnerabilityID="CVE-2026-111111"),result,physical,scope))
        self.assertFalse(ognl_public_diagnostic(identity,result,{},scope)["reportedContainerArtifactObserved"])
        self.assertFalse(ognl_public_diagnostic(dict(identity,InstalledVersion="not-public"),result,physical,scope)["publicCoordinateObserved"])

    def test_jar_two_actual_distinct_inventory_bindings(self):
        _,new,scope,_=sample()
        def one(path,n):
            uid=str(n)
            ident={"PURL":PURL,"UID":uid}
            v={"VulnerabilityID":ALIAS,"Severity":"MEDIUM","DataSource":{"ID":"ghsa"},
               "Status":"fixed","PkgName":FAMILY,"InstalledVersion":V,"FixedVersion":"1.2.4",
               "PkgIdentifier":ident,"PkgPath":path,"PkgID":uid}
            q={"Name":FAMILY,"Version":V,"Identifier":ident,"FilePath":path,"ID":uid}
            g={"target":"Java","class":"lang-pkgs","type":"jar","id":ALIAS,
               "package":FAMILY,"severity":"MEDIUM","installedVersion":V,"fixedVersion":"1.2.4"}
            return v,q,g
        paths=["workspace/build-evidence/repository/"+REL,
               "workspace/build-evidence/repository/"+REL]
        rows=[one(path,i) for i,path in enumerate(paths,1)]
        raw={"Metadata":{"ImageID":STAGE},"Results":[{"Class":"lang-pkgs","Type":"jar",
             "Target":"Java","Vulnerabilities":[r[0] for r in rows],"Packages":[r[1] for r in rows]}]}
        gate={"count":2,"findings":[r[2] for r in rows]}
        review={"reviewableExactDescriptorPairs":[{"artifact":FAMILY,"version":V,
                    "advisory":ADVISORY,"descriptorSha256":HP}]}
        aliases={ADVISORY:{ALIAS}}
        result=trivy_jar_join(raw,gate,new,review,aliases,scope,STAGE)
        self.assertEqual(sum(r["exact"] for r in result),2)
        result=trivy_jar_join(raw,gate,new,review,{ADVISORY:set()},scope,STAGE)
        self.assertEqual(sum(r["exact"] for r in result),0)
        # A different existing artifact or outer application does not prove
        # the finding's actual POM-only coordinate.
        for other in ("workspace/build-evidence/repository/"+PLUGIN_REL,
                      "workspace/campuseats-server/target/campuseats-server.jar"):
            v,q,_=one(other,2)
            raw["Results"][0]["Vulnerabilities"][1]=v
            raw["Results"][0]["Packages"][1]=q
            self.assertEqual(sum(r["exact"] for r in trivy_jar_join(raw,gate,new,review,aliases,scope,STAGE)),1)
        raw["Results"][0]["Packages"][1]=rows[1][1]
        raw["Results"][0]["Vulnerabilities"][1]=rows[0][0]
        result=trivy_jar_join(raw,gate,new,review,aliases,scope,STAGE)
        self.assertEqual(sum(r["exact"] for r in result),1)
        gate["findings"].pop()
        with self.assertRaises(Mismatch):trivy_jar_join(raw,gate,new,review,aliases,scope,STAGE)


if __name__=="__main__":
    unittest.main()
