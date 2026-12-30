
import contextlib,io,json,sys,unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"verification"))
import maven_reviewed_gate as g

class Projection(unittest.TestCase):
    def setUp(self):
        self.src="a"*40
        self.ids=["GHSA-1111-2222-"+f"{i:04x}" for i in range(23)]
        self.docs={i:g.canonical({"id":i,"modified":"synthetic"}) for i in self.ids}
        self.spec={"publishedAdvisories":{i:{"rawOfficialRecordSha256":g.sha(b),"modified":"synthetic"} for i,b in self.docs.items()}}
        self.expected={k:"1"*64 for k in g.PUBLIC_PROFILE_FIELDS}
        self.expected["ownedInputs"]="828a9d1e0d28824b985437dbfa263a6a3580c2da902f23ebb0c67cb77b33ba72"
        self.actual={**self.expected,"ownedInputs":"ba46b40a503bb2d3045b17696f47410cd7d7736b0fc5d305e0b2ba62baec2caf"}
        self.raw={"revision":self.src,"advisoryPackagePairs":41,"coordinatesChecked":629}
        self.scope={"source":self.src,"application":{"sha256":"c"*64},"reactorModules":{"a"*64:{"module":"campuseats-api","version":"1.3.0"},"b"*64:{"module":"campuseats-common","version":"1.3.0"}}}
        self.policy={"format":"campuseats-reviewed-maven-material-v1","profile":self.expected,"projectBinaries":g.project_binaries(self.scope),"rawAdvisoryPairs":41,"queriedCoordinates":629,"completeOfficialContents":{i:g.record(json.loads(b)) for i,b in self.docs.items()}}
        self.report={"reviewableExactDescriptorPairs":[{"advisory":self.ids[i%23]} for i in range(41)]}
        self.env={"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Linux","GITHUB_REPOSITORY":"WangJinyangX/CampusEats","GITHUB_JOB":"verify","GITHUB_EVENT_NAME":"pull_request","GITHUB_REF":"refs/pull/26/merge","GITHUB_SHA":self.src,"GITHUB_RUN_ID":"12345","GITHUB_RUN_ATTEMPT":"1"}
    def call(self,**kwargs):
        params=dict(raw=self.raw,scope=self.scope,spec=self.spec,policy=self.policy,project="2"*64,scanner_exit=1,revision=self.src,raw_files=8,report=self.report,upstream=lambda i:self.docs[i],env=self.env)
        params.update(kwargs)
        with patch.object(g,"profile",return_value=self.actual):return g.mismatch_public(**params)
    def test_match_comparison_only_public_counts(self):
        seen=[];d=self.call(upstream=lambda i:(seen.append(i),self.docs[i])[1])
        self.assertFalse(d["originalGatePassed"]);self.assertEqual(set(d["profileMatches"]),set(g.PUBLIC_PROFILE_FIELDS))
        self.assertFalse(d["profileMatches"]["ownedInputs"]);self.assertEqual(sum(d["profileMatches"].values()),11)
        self.assertEqual((d["officialStatus"],d["officialRecordsMatched"],len(seen)),("all_match",23,23))
        self.assertTrue(d["applicationMatches"] and d["reactorsMatch"])
        out=json.dumps(d);self.assertFalse(any(i in out for i in self.ids));self.assertNotIn("2"*64,out)
        self.assertNotIn("synthetic",out);self.assertNotIn("campuseats-api",out)
    def test_unknown_or_different_inputs_do_not_query_official(self):
        def never(_):self.fail("unexpected public request")
        badenv={**self.env,"GITHUB_RUN_ID":"raw/private"}
        self.assertIsNone(self.call(env=badenv,upstream=never))
        self.assertIsNone(self.call(env={**self.env,"GITHUB_REF":"refs/pull/27/merge"},upstream=never))
        self.assertIsNone(self.call(env={**self.env,"GITHUB_SHA":"b"*40},upstream=never))
        self.assertIsNone(self.call(raw_files=True,upstream=never))
        changed=list(self.report["reviewableExactDescriptorPairs"]);changed[0]={"advisory":"not-reviewed"}
        d=self.call(report={"reviewableExactDescriptorPairs":changed},upstream=never)
        self.assertFalse(d["reviewedAdvisoryIdsMatch"]);self.assertIsNone(d["officialRecordsMatched"])
        self.assertEqual(d["officialStatus"],"not_checked");self.assertNotIn("not-reviewed",json.dumps(d))
        self.actual["advisoryPairs"]="3"*64
        self.assertEqual(self.call(upstream=never)["officialStatus"],"not_checked")
    def test_changed_actual_material_or_binary_never_queries_public_records(self):
        def never(_):self.fail("unexpected public request")
        self.actual["artifactLedger"]="3"*64
        self.assertEqual(self.call(upstream=never)["officialStatus"],"not_checked")
        self.actual["artifactLedger"]=self.expected["artifactLedger"]
        changed={**self.scope,"application":{"sha256":"4"*64}}
        d=self.call(scope=changed,upstream=never)
        self.assertFalse(d["applicationMatches"]);self.assertEqual(d["officialStatus"],"not_checked")
    def test_only_exact_reviewed_changed_owned_inputs_pair_can_request(self):
        def never(_):self.fail("unexpected public request")
        old=self.expected["ownedInputs"];new=self.actual["ownedInputs"]
        self.actual["ownedInputs"]=old
        d=self.call(upstream=never)
        self.assertTrue(d["profileMatches"]["ownedInputs"]);self.assertEqual(d["officialStatus"],"not_checked")
        self.actual["ownedInputs"]="9"*64
        d=self.call(upstream=never)
        self.assertFalse(d["profileMatches"]["ownedInputs"]);self.assertEqual(d["officialStatus"],"not_checked")
        self.actual["ownedInputs"]=new
        self.expected["ownedInputs"]="8"*64
        d=self.call(upstream=never)
        self.assertFalse(d["profileMatches"]["ownedInputs"]);self.assertEqual(d["officialStatus"],"not_checked")
        self.expected["ownedInputs"]=old
    def test_official_bad_bytes_or_unavailable_never_pass(self):
        self.assertEqual(self.call(upstream=lambda i:g.canonical({"id":i,"modified":"changed"}))["officialStatus"],"mismatch")
        def unavailable(_):raise OSError("opaque private failure")
        out=self.call(upstream=unavailable)
        self.assertEqual(out["officialStatus"],"unavailable");self.assertNotIn("opaque",json.dumps(out))
        self.assertFalse(out["originalGatePassed"])
    def test_original_hard_failure_unchanged_even_if_projection_raises(self):
        calls=[]
        with patch.object(g,"profile",return_value=self.actual),patch.object(g,"observations",return_value=self.report):
            def no(_):calls.append("seen");raise RuntimeError("diagnostic failed")
            for observer in (None,no):
                with self.assertRaisesRegex(ValueError,"do not inherit previous review") as failure:
                    g.adjudicate(self.raw,self.scope,self.spec,self.policy,"2"*64,1,self.src,8,lambda _:self.fail("unexpected original request"),None,observer)
                self.assertEqual(str(failure.exception),"Physical input or original finding set changed; do not inherit previous review")
                if observer is not None:
                    self.assertTrue(failure.exception.__suppress_context__)
                    self.assertIsNone(failure.exception.__cause__)
        self.assertEqual(calls,["seen"])
    def test_safe_unavailable_and_unrelated_context(self):
        def hidden():raise RuntimeError("PRIVATE-MARKER")
        out=io.StringIO()
        with contextlib.redirect_stdout(out):
            g.emit_mismatch_public(hidden,self.env,self.src)
            g.emit_mismatch_public(lambda:self.fail("wrong host"),
                                   self.env|{"RUNNER_ENVIRONMENT":"self-hosted"},self.src)
        result=json.loads(out.getvalue())
        self.assertFalse(result["projectionAvailable"])
        self.assertFalse(result["originalGatePassed"])
        self.assertNotIn("PRIVATE-MARKER",out.getvalue())
if __name__=="__main__":unittest.main()
