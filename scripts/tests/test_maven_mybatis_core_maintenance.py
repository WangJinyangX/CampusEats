"""Focused synthetic proof of the one official core maintenance rebind."""
from copy import deepcopy
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"verification"))
from maven_reviewed_gate import mybatis_core_rebind, profile, project_binaries

REV="a"*40
FAMILY="org.mybatis:mybatis"
ROOT=Path(__file__).resolve().parents[1]
APPROVAL=json.loads((ROOT/"verification/maven-reviewed-material-r1.json").read_bytes())["approvedMybatisCoreMaintenance"]


def row(c,kind):
    v=c["version"]
    return {"role":"resolver","path":f"org/mybatis/mybatis/{v}/mybatis-{v}.{kind}",
            "family":FAMILY,"version":v,"sha256":c[kind+"Sha256"]}


def parent(c):
    v=c["parentVersion"]
    return {"role":"resolver","path":f"org/mybatis/mybatis-parent/{v}/mybatis-parent-{v}.pom",
            "family":"org.mybatis:mybatis-parent","version":v,"sha256":c["parentPomSha256"]}


def make(c, old=False,keep_parent53=False):
    digest=c["jarSha256"];path="BOOT-INF/lib/mybatis-"+c["version"]+".jar"
    reactor={"a"*64:{"module":"campuseats-api","version":"1.3.0"},
             "b"*64:{"module":"campuseats-common","version":"1.3.0"}}
    ledger=[row(c,"jar"),row(c,"pom"),parent(c),
            {"role":"resolver","path":"public/example/lib/1/lib-1.pom","family":"public.example:lib",
             "version":"1","sha256":"c"*64}]
    if old and keep_parent53:ledger.append(parent(APPROVAL["newCore"]))
    app=("e" if old else "f")*64
    return {"source":REV,"ledger":ledger,"embedded":[],"archives":{digest:c["archiveIndex"]},
            "pluginGoals":[{"goal":"x:1:compile","plugin":"pkg:maven/public.example/plugin@1","sha256":"d"*64}],
            "testClasspath":[{"sha256":digest}],"reactorModules":reactor,
            "application":{"sha256":app,"index":{"nested":[{"path":path,"sha256":digest,"index":c["archiveIndex"]}]}},
            "packagedInputs":{"ordinary":{digest:[FAMILY,c["version"]]},"metadataOnlyStarters":{},
                              "packagingOnly":{"sha256":"9"*64},"packaged":{path:digest},
                              "applicationSha256":app}}


def sample(keep_parent53=False):
    prior=make(APPROVAL["oldCore"],old=True,keep_parent53=keep_parent53)
    current=make(APPROVAL["newCore"])
    raw={"affected":[{"package":"public.example:lib","version":"1","advisories":{"GHSA-aaaa-bbbb-cccc":"x"}}],
         "coordinatesChecked":len({(r["family"],r["version"]) for r in current["ledger"]}),"advisoryPackagePairs":41}
    spec={"format":"sample"}
    policy={"approvedMybatisCoreMaintenance":APPROVAL,
            "profile":profile(prior,spec,raw,APPROVAL["oldOwnedInputs"]),
            "projectBinaries":project_binaries(prior),
            "queriedCoordinates":len({(r["family"],r["version"]) for r in prior["ledger"]})}
    return current,spec,raw,policy


class ExactCoreMaintenance(unittest.TestCase):
    def test_exact_official_core_and_two_known_parent_shapes(self):
        for retained in (False,True):
            scope,spec,raw,policy=sample(retained)
            result=mybatis_core_rebind(scope,spec,raw,policy,APPROVAL["newOwnedInputs"])
            self.assertEqual(result["historicalParent53AlreadyPresent"],retained)
            self.assertEqual(result["actualCoreJarSha256"],APPROVAL["newCore"]["jarSha256"])
            self.assertEqual(result["actualApplicationSha256"],scope["application"]["sha256"])
            self.assertTrue(result["unchangedReactors"])

    def test_current_old_parent_can_be_physically_retained(self):
        scope,spec,raw,policy=sample()
        scope["ledger"].append(parent(APPROVAL["oldCore"]))
        self.assertIsNotNone(mybatis_core_rebind(scope,spec,raw,policy,APPROVAL["newOwnedInputs"]))

    def test_unrelated_or_ambiguous_inputs_fail(self):
        for change in ("unrelated","extra","wrongjar","oldjar","wrongparent","differentarchive","reactor","wrongsource","differentraw","missingtest","missingcopy"):
            scope,spec,raw,policy=deepcopy(sample())
            project=APPROVAL["newOwnedInputs"]
            if change=="unrelated":scope["ledger"][-1]["sha256"]="9"*64
            elif change=="extra":scope["ledger"].append(dict(scope["ledger"][-1],path="unexpected.pom"))
            elif change=="wrongjar":scope["ledger"][0]["sha256"]="9"*64
            elif change=="oldjar":scope["ledger"].append(row(APPROVAL["oldCore"],"jar"))
            elif change=="wrongparent":scope["ledger"][2]["sha256"]="9"*64
            elif change=="differentarchive":scope["archives"][APPROVAL["newCore"]["jarSha256"]]={"classes":0}
            elif change=="reactor":scope["reactorModules"]["a"*64]["version"]="3"
            elif change=="wrongsource":project="0"*64
            elif change=="differentraw":raw["affected"]=[]
            elif change=="missingtest":scope["testClasspath"]=[]
            elif change=="missingcopy":scope["application"]["index"]["nested"]=[]
            with self.subTest(change=change),self.assertRaises(ValueError):
                mybatis_core_rebind(scope,spec,raw,policy,project)


if __name__=="__main__":
    unittest.main()
