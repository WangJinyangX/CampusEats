import copy
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"verification"))
import maven_reviewed_gate as g

class ReviewedMavenGate(unittest.TestCase):
    def test_raw_batches_cannot_omit_or_invent_a_coordinate_or_page(self):
        with TemporaryDirectory() as td:
            p=Path(td);bom=p/"bom.json"
            bom.write_text(json.dumps({"components":[{"group":"org.example","name":"cli","version":"1"}]}))
            request={"queries":[{"package":{"ecosystem":"Maven","name":"org.example:cli"},"version":"1"}]}
            (p/"request-1.json").write_text(json.dumps(request))
            (p/"response-1.json").write_text(json.dumps({"results":[{"vulns":[{"id":"SYNTHETIC","modified":"date"}],"next_page_token":"second"}]}))
            raw={"coordinatesChecked":1,"bomSha256":g.sha(bom.read_bytes()),"advisoryPackagePairs":1,"affected":[{"package":"org.example:cli","version":"1","advisories":{"SYNTHETIC":"date"}}]}
            with self.assertRaises(FileNotFoundError):g.queries(bom,raw,p)
            (p/"request-2.json").write_text(json.dumps({"queries":[{**request["queries"][0],"page_token":"second"}]}))
            (p/"response-2.json").write_text('{"results":[{}]}')
            self.assertEqual(g.queries(bom,raw,p),2)
            with self.assertRaises(ValueError):g.queries(bom,{**raw,"affected":[]},p)
            for wrong in ({"results":[{"error":"synthetic"}]},{"results":[]},{"results":[{"next_page_token":"second"}]}):
                (p/"response-2.json").write_text(json.dumps(wrong))
                with self.assertRaises(ValueError):g.queries(bom,raw,p)
            (p/"response-2.json").write_text('{"results":[{}]}')
            (p/"request-3.json").write_text("{}")
            with self.assertRaises(ValueError):g.queries(bom,raw,p)

    def test_live_upstream_bytes_revision_and_id_are_all_bound(self):
        ident="GHSA-1111-2222-3333";doc={"id":ident,"modified":"yesterday","list":["first","second"]};b=g.canonical(doc)
        spec={"publishedAdvisories":{ident:{"rawOfficialRecordSha256":g.sha(b),"modified":"yesterday"}}}
        old=g.record(doc);different_wire=json.dumps(dict(reversed(list(doc.items()))),indent=2).encode()
        binding=g.metadata(spec,ident,different_wire,old)
        self.assertNotEqual(binding["receivedRawSha256"],binding["reviewedRawSha256"])
        self.assertEqual(binding["fullContentsSha256"],old)
        for wrong in ({**doc,"modified":"today"},{**doc,"withdrawn":"today"},{**doc,"list":list(reversed(doc["list"]))},
                      {**doc,"unrelated":"changed"},{**doc,"extra":None}):
            with self.assertRaises(ValueError):g.metadata(spec,ident,g.canonical(wrong),old)
        for raw in (b'{"x":"first","x":"last"}', b'{"x":1}', b'{"x":1.2}', b'{"x":NaN}', b'{"x":Infinity}'):
            with self.assertRaises(ValueError):g.official_contents(raw)

    def test_new_binary_unknown_pairs_bad_exit_or_different_revision_cannot_pass(self):
        src="a"*40;aid="GHSA-1111-2222-3333";out=g.canonical({"id":aid,"modified":"old"})
        spec={"publishedAdvisories":{aid:{"rawOfficialRecordSha256":g.sha(out),"modified":"old"}}}
        raw={"revision":src,"advisoryPackagePairs":1,"coordinatesChecked":3}
        scope={"source":src,"application":{"sha256":"c"*64},"reactorModules":{"a"*64:{"module":"campuseats-api","version":"1.3.0"},"b"*64:{"module":"campuseats-common","version":"1.3.0"}}}
        review={"reviewableExactDescriptorPairs":[{"advisory":aid}],"rawPairs":1}
        baseline={"tested":"original"}
        policy={"format":"campuseats-reviewed-maven-material-v1","completeOfficialContents":{aid:g.sha(out)},"projectBinaries":g.project_binaries(scope),"profile":baseline,"rawAdvisoryPairs":1,"queriedCoordinates":3}
        with patch.object(g,"observations",return_value=review),patch.object(g,"profile",return_value=baseline):
            def check(rc=1,rawdoc=raw,scopedoc=scope,rules=policy,batches=1):
                return g.adjudicate(rawdoc,scopedoc,spec,rules,"d"*64,rc,src,batches,lambda _:out)
            good=check();self.assertEqual((good["rawScannerExit"],good["rawPairs"],good["exactNotApplicablePairs"],good["applicableOrUnknownPairs"]),(1,1,1,0))
            saved=[]
            with self.assertRaises(ValueError):
                g.adjudicate(raw,scope,spec,policy,"d"*64,1,src,1,lambda _:g.canonical({"id":aid,"modified":"changed"}),
                             lambda *row:saved.append(row))
            self.assertEqual(saved,[])
            for rc in (0,2,127):
                with self.assertRaises(ValueError):check(rc)
            for value in ({"rawAdvisoryPairs":2},{"queriedCoordinates":4},{"profile":{"tested":"different"}}):
                with self.assertRaises(ValueError):check(rules={**policy,**value})
            with self.assertRaises(ValueError):check(rawdoc={**raw,"revision":"b"*40})
            with self.assertRaises(ValueError):check(scopedoc={**scope,"source":"b"*40})
            with self.assertRaises(ValueError):check(batches=0)
            with self.assertRaises(ValueError):check(scopedoc={**scope,"application":{"sha256":"d"*64}})
            changed=copy.deepcopy(scope);item=changed["reactorModules"].pop("a"*64);changed["reactorModules"]["e"*64]=item
            with self.assertRaises(ValueError):check(scopedoc=changed)
            with self.assertRaises(ValueError):check(scopedoc={**scope,"reactorModules":{}})

    def test_real_workflow_retains_independent_scanners_and_never_overwrites_raw(self):
        root=Path(__file__).resolve().parents[2];s=(root/"scripts/audit-resolved-inputs.ps1").read_text(encoding="utf8")
        self.assertIn("audit_maven_advisories.py $bom",s)
        self.assertIn("audit_maven_advisories.py $toolBom",s)
        self.assertIn("npm audit --prefix $prefix --include=dev --include=optional",s)
        self.assertIn("$rawMavenExit=$LASTEXITCODE",s)
        self.assertIn("--raw-exit $rawMavenExit --revision $Revision",s)
        self.assertIn("if ($gate) { throw",s)
        public=json.loads((root/"scripts/verification/maven-reviewed-material-r1.json").read_bytes())
        self.assertEqual(public["rawAdvisoryPairs"],41);self.assertEqual(public["queriedCoordinates"],629)
        self.assertEqual(len(public["profile"]),12)
        rebind=public["currentOwnedInputRebinding"]
        self.assertEqual(public["reviewedRun"],52614564545)
        latest=public["fixtureLedgerInputRebinding"]
        maintained=public["maintainedDBFixtureRoleRebinding"]
        self.assertEqual(maintained["previousReviewedOwnedInputsSHA256"],latest["currentOwnedInputs"])
        atomic=public["maintainedDBFixtureReceiptAtomicReadRebinding"]
        self.assertEqual(atomic["previousReviewedOwnedInputsSHA256"],maintained["currentOwnedInputsSHA256"])
        mysqlDiagnostic=public["maintainedMysqlFailedHealthDiagnosticRoleRebinding"]
        self.assertEqual(mysqlDiagnostic["previousReviewedOwnedInputsSHA256"],atomic["currentOwnedInputsSHA256"])
        self.assertEqual(public["profile"]["ownedInputs"],mysqlDiagnostic["currentOwnedInputsSHA256"])
        self.assertEqual(set(mysqlDiagnostic["onlyChangedInputPaths"]),{"scripts/test-fixtures/cluster-worker.cjs","scripts/test-fixtures/cluster-worker.test.cjs"})
        self.assertEqual(atomic["onlyChangedInputPath"],"scripts/test-fixtures/cluster-worker.cjs")
        self.assertEqual(maintained["onlyChangedInputPath"],"scripts/test-fixtures/cluster-worker.cjs")
        self.assertEqual(latest["previousOwnedInputs"],rebind["currentOwnedInputs"])
        self.assertEqual((latest["previousActualRawExit"],latest["previousActualFindings"],
                          latest["previousActualInapplicable"],latest["previousActualUnresolved"]),(1,41,41,0))
        self.assertEqual(set(latest["changedSources"]),{
            "scripts/test-fixtures/toxiproxy-maintenance.json",
            "scripts/test-fixtures/toxiproxy-maintained.sum",
            "scripts/test-fixtures/toxiproxy-maintained-history.sum"})
        self.assertEqual(rebind["previousOwnedInputs"],"828a9d1e0d28824b985437dbfa263a6a3580c2da902f23ebb0c67cb77b33ba72")
        self.assertEqual(rebind["currentOwnedInputs"],"ba46b40a503bb2d3045b17696f47410cd7d7736b0fc5d305e0b2ba62baec2caf")
        self.assertEqual((rebind["rawScannerExit"],rebind["rawAdvisoryPairs"],rebind["queriedCoordinates"],rebind["otherProfileFieldsMatched"],rebind["reviewedOfficialRecordsMatched"]),(1,41,629,11,23))
        self.assertTrue(rebind["applicationAndReactorsMatched"])
if __name__=="__main__":unittest.main()
