from pathlib import Path
from tempfile import TemporaryDirectory
import json,sys,unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"verification"))
from maven_prefix_provenance import HOSTS,IDS,capture_local,check,identity,rawdoc,route_identifier,sha
import maven_prefix_provenance as pv
class PrefixProvenance(unittest.TestCase):
 def setUp(self):
    self.tmp=TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
    root=Path(self.tmp.name);self.repo=root/"repo";self.meta=self.repo/".meta";self.meta.mkdir(parents=True)
    self.p=root/"private";self.p.mkdir();self.out=root/"public-provenance.json"
    self.ident=identity("1"*40,123,1);self.origin="https://repo.maven.apache.org/maven2"
    self.one=b"## repository-prefixes/2.0\n/org/example\n"
    self.two=b"## repository-prefixes/2.0\n/com/new\n/org/example\n"
    for alias,body in zip(IDS,(self.one,self.two)):(self.meta/("prefixes-"+alias+".txt")).write_bytes(body)
    (self.meta/"resolver-status.properties").write_text("".join(f"prefixes-{a}.txt.lastUpdated=120\n" for a in IDS))
    capture_local(self.p,self.repo)
    self.rows=[{"path":".meta/prefixes-"+a+".txt","bytes":len(b),"sha256":sha(b),"entries":len(rawdoc(b))} for a,b in zip(IDS,(self.one,self.two))]
    def j(name,obj):(self.p/name).write_text(json.dumps(obj))
    j("start.json",{**self.ident,"ms":100});j("end.json",{**self.ident,"ms":160})
    self.jar=b"observed test jar";(self.p/"campuseats-source-observer.jar").write_bytes(self.jar)
    j("observer-build.json",{k:sha(self.jar) if k!="sourceSha256" else sha(Path(pv.__file__).with_name("PrefixSourceSpy.java").read_bytes()) for k in ("sourceSha256","javaClassSha256","descriptorSha256","jarSha256","mavenCoreSha256","compilerSha256","compilerVersionSha256")})
    for phase,b in (("before",self.one),("after",self.two)):
        samples={}
        for h in HOSTS:
            samples[h]={"source":"https://"+h+"/maven2/.meta/prefixes.txt","sha256":sha(b),"bytes":len(b),"fetchedFromMs":102,"fetchedUntilMs":132,"serverDateMs":110,"lastModifiedMs":101}
            (self.p/(phase+"-"+h+".txt")).write_bytes(b)
        j(phase+".json",{**self.ident,"samples":samples})
    (self.p/"effective-origins.tsv").write_text("campuseats-effective-repository-origins-v2\n"+"".join(f"{t}\t{a}\t{self.origin}\n" for a in IDS for t in ("effective","observed")))
    self.rel="org/example/example/1/example-1.pom";self.art=self.repo/self.rel;self.art.parent.mkdir(parents=True);self.art.write_bytes(b"<project/>")
    self.marker=self.art.parent/"_remote.repositories"
    self.marker.write_text(self.art.name+">"+route_identifier("central",self.origin)+"=\n")
    self.components=[{"hashes":[{"alg":"SHA-256","content":sha(self.art.read_bytes())}],"properties":[{"name":"campuseats:actual-resolved-path","value":self.rel}]}]
 def validate(self):return check(self.p,self.repo,self.rows,self.components,self.ident,self.out)
 def test_both_different_public_snapshots_and_complete_physical_ledger_are_kept(self):
    result=self.validate();self.assertEqual(result["routingDifference"]["otherOnly"],1)
    self.assertEqual(result["actualArtifactCount"],1);self.assertEqual(json.loads(self.out.read_bytes())["verifiedPublicOfficialText"]["central"],self.one.decode())
 def test_source_digest_mismatch_never_publishes_private_or_unknown_data(self):
    (self.p/"before-repo.maven.apache.org.txt").write_bytes(b"private sentinel")
    with self.assertRaises(ValueError):self.validate()
    self.assertFalse(self.out.exists())
 def test_unrecognized_actual_route_or_uncovered_artifact_is_rejected(self):
    self.marker.write_text(self.art.name+">central-unknown=\n")
    with self.assertRaisesRegex(ValueError,"no approved"):self.validate()
    self.marker.write_text(self.art.name+">"+route_identifier("central",self.origin)+"=\n")
    p=self.repo/"com/new/example-1.pom";p.parent.mkdir(parents=True);p.write_bytes(self.art.read_bytes())
    (p.parent/"_remote.repositories").write_text(self.marker.read_text());self.components[0]["properties"][0]["value"]="com/new/example-1.pom"
    with self.assertRaisesRegex(ValueError,"affects an actual"):self.validate()
    self.assertFalse(self.out.exists())
 def test_only_observed_trailing_slash_variants_may_bind_a_physical_marker(self):
    q=self.p/"effective-origins.tsv"
    with q.open("a") as f:f.write("observed\tcentral\t"+self.origin+"/\n")
    self.marker.write_text(self.art.name+">"+route_identifier("central",self.origin+"/")+"=\n")
    proof=self.validate();self.assertEqual(len(proof["aliases"]["central"]["observedSpellings"]),2)
 def test_observed_route_is_not_claimed_as_successful_download(self):
    result=self.validate();self.assertEqual(result["aliases"]["central"]["successfulDownloadOriginSpellings"],0)
    q=self.p/"effective-origins.tsv"
    with q.open("a") as f:f.write("downloaded\tcentral\t"+self.origin+"/\n")
    with self.assertRaisesRegex(ValueError,"unobserved"):self.validate()
 def test_distinct_downloaded_spellings_are_not_artifact_counts(self):
    with (self.p/"effective-origins.tsv").open("a") as f:f.write(("downloaded\tcentral\t"+self.origin+"\n")*2)
    result=self.validate();self.assertEqual(result["aliases"]["central"]["successfulDownloadOriginSpellings"],1)
 def test_unapproved_event_or_foreign_source_never_passes(self):
    q=self.p/"effective-origins.tsv";q.write_text(q.read_text().replace(self.origin,"unapproved"))
    with self.assertRaisesRegex(ValueError,"Unverified"):self.validate()
    self.assertFalse(self.out.exists())
if __name__=="__main__":unittest.main()
