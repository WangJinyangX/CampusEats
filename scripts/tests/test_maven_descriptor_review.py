from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"verification"))
from maven_binary_scope import FAMILIES,sha
from review_maven_descriptors import observations

H=lambda n: f"{n:064x}"
family="commons-io:commons-io"
identifier="GHSA-78wr-2p64-hpwj"
def idx(rows=(),nested=()):return {"classes":len(rows),"classRoots":{},"nested":list(nested),"families":list(rows)}
def record(role,path,fam,ver,n):return {"role":role,"path":path,"family":fam,"version":ver,"sha256":H(n)}
class ActualAdvisoryScope(unittest.TestCase):
    def setUp(self):
        group={"family":family,"prefix":"","classes":["org/apache/commons/io/Read.class"]}
        i=idx([group]); m=idx();self.good=H(2)
        self.raw={"source":"OSV querybatch","ecosystem":"Maven","coordinatesChecked":2,"revision":"5"*40,"bomSha256":H(9),"advisoryPackagePairs":1,"affected":[{"package":family,"version":"1","advisories":{identifier:"date"}}]}
        self.scope={"source":self.raw["revision"],"format":"campuseats-actual-maven-binary-scope-v1","pluginGoals":[{"goal":"test:1:test","plugin":"p","sha256":H(2)}],"embedded":[],
            "sourceReceiptSha256":H(6),"resolverBomSha256":H(9),"ledger":[record("resolver","x/a.pom",family,"1",1),record("resolver","x/b.jar",family,"2",2),record("launcher","lib/z.jar","com.example:tool","1",3)],
            "archives":{H(2):i,H(3):idx()},"reactorModules":{H(7):{"module":"campuseats-api","version":"v","index":m},H(8):{"module":"campuseats-common","version":"v","index":m}},
            "testClasspath":[{"sha256":H(2)}],"surefireSuites":{"sample":{"reportSha256":H(12)}},
            "application":{"sha256":H(4),"bytes":200,"index":idx(nested=[{"path":"lib/b.jar","sha256":H(2),"index":i},{"path":"lib/api.jar","sha256":H(7),"index":m},{"path":"lib/common.jar","sha256":H(8),"index":m}])}}
        packaged={n["path"]:n["sha256"] for n in self.scope["application"]["index"]["nested"]}
        self.scope["packagedInputs"]={"applicationSha256":H(4),"runtimeBomSha256":H(18),"coordinateCount":2,"ordinary":{H(2):["library","2"],H(7):["api","v"]},"metadataOnlyStarters":{},"packagingOnly":{"sha256":H(8)},"packaged":packaged}
        self.spec={"format":"campuseats-maven-descriptor-scope-r1","publishedAdvisories":{identifier:{"queryModified":"date","rawOfficialRecordSha256":H(5),"componentBehavior":"Java reader"}},
            "descriptors":[{"package":family,"version":"1","path":"x/a.pom","sha256":H(1),"advisories":[identifier]}],
            "overlappingNamespaces":[],"observedBinaryFamilies":[{"family":f,"compiled":[{"sha256":H(2),"gav":family+"@2"}] if f==family else []} for f in FAMILIES]}
    def hit(self):return observations(self.raw,self.scope,self.spec)
    def test_records_each_raw_pair_without_promising_release(self):
        got=self.hit();self.assertEqual(got["rawPairs"],1);self.assertEqual(got["reviewableExactDescriptorPairs"][0]["advisory"],identifier)
        self.assertIn("not release",got["evidenceStatus"])
    def test_new_advisory_or_changed_record_remains_blocked(self):
        self.raw["affected"][0]["advisories"][identifier]="tomorrow"
        with self.assertRaisesRegex(ValueError,"upstream"):self.hit()
        self.raw["affected"][0]["advisories"]={"GHSA-new":"date"}
        with self.assertRaisesRegex(ValueError,"upstream"):self.hit()
    def test_changed_pom_or_same_coordinate_actual_jar_not_exempt(self):
        self.scope["ledger"][0]["sha256"]=H(11)
        with self.assertRaisesRegex(ValueError,"exact upstream"):self.hit()
        self.scope["ledger"][0].update(sha256=H(1),path="x/a.jar")
        self.scope["archives"][H(1)]=idx()
        with self.assertRaisesRegex(ValueError,"upstream XML"):self.hit()
    def test_hidden_shaded_or_nested_code_remains_blocked(self):
        self.scope["archives"][H(3)]=idx([{"family":family,"prefix":"shaded/","classes":["org/apache/commons/io/Read.class"]}])
        with self.assertRaisesRegex(ValueError,"relocation"):self.hit()
        self.scope["archives"][H(3)]=idx()
        self.scope["application"]["index"]["nested"].append({"path":"lib/unbound.jar","sha256":H(99),"index":idx()})
        with self.assertRaisesRegex(ValueError,"Runtime package|absent"):self.hit()
    def test_superseded_embedded_runtime_present_is_never_waived(self):
        self.scope["embedded"]=[{"group":"commons-io","name":"commons-io","version":"1"}]
        with self.assertRaisesRegex(ValueError,"shaded"):self.hit()
    def test_coverage_or_project_jar_missing_remains_blocked(self):
        self.scope["application"]["index"]["nested"].pop()
        with self.assertRaisesRegex(ValueError,"Runtime package|first-party"):self.hit()
    def test_foreign_test_jar_or_wrong_scan_denominator_blocks(self):
        self.scope["testClasspath"]=[{"sha256":H(90)}]
        with self.assertRaisesRegex(ValueError,"classpath"):self.hit()
        self.scope["testClasspath"]=[{"sha256":H(2)}]
        self.raw["coordinatesChecked"]=999
        with self.assertRaisesRegex(ValueError,"denominator"):self.hit()
    def test_namespace_overlap_requires_exact_jar_names_and_count(self):
        row={"family":family,"prefix":"metric/","classes":["org/apache/commons/io/Timer.class"]}
        self.scope["archives"][H(3)]=idx([row])
        spec={"family":family,"container":"com.example:tool@1","sha256":H(3),"onlyPrefix":"metric/","classCount":1,"classPathsSha256":sha(b"metric/org/apache/commons/io/Timer.class"),"absentClass":"XmlStreamReader"}
        self.spec["overlappingNamespaces"].append(spec);self.assertEqual(1,self.hit()["rawPairs"])
        row["classes"]=["org/apache/commons/io/XmlStreamReader.class"]
        with self.assertRaisesRegex(ValueError,"namespace overlap"):self.hit()

if __name__=="__main__":unittest.main()
