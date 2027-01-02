"""Pure negative scope fixtures; no Go, Docker, network, or application execution."""
import hashlib
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import go_test_helper_scope as scope


class Scope(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policy=scope.policy_document()

    def evaluate(self,found,**overrides):
        args={"kind":"toxiproxy","found":found,
              "vendor":{(x["coordinate"][0],"v"+x["coordinate"][1]) for x in self.policy["vendorRecords"]},
              "downloads":{},"before":{},"after":{},"owners":set(),
              "normal":{"net/http":["stdlib","1.27.5"]},"race":{"net/http":["stdlib","1.27.5"]},
              "linked":{},"root_lock_sha":None,"freshness":"a"*64,
              "norm_provider":scope.norm_provider_proof(self.policy,found)[0]}
        args.update(overrides)
        return scope.decisions(self.policy,**args)

    def test_current_go_roles_and_original_unknown_retained(self):
        found={(*x["coordinate"],x["id"]):x["providerModified"] for x in self.policy["vendorRecords"]}
        unknown=("stdlib","1.27.5","GO-2026-99999");found[unknown]="new"
        actual=self.evaluate(found);self.assertEqual(len(actual),20);self.assertNotIn(unknown,actual)
        risk=next(k for k in actual if k[2]=="GO-2026-5970")
        self.assertEqual(actual[risk]["decision"],"accepted-unremediated-internal-go-tool-risk")
        self.assertNotIn(risk,self.evaluate(found,freshness=None))
        changed=dict(found);changed[risk]="new";self.assertNotIn(risk,self.evaluate(changed))
        coord=(risk[0],"v"+risk[1]);self.assertNotIn(risk,self.evaluate(found,downloads={coord:{}}))
        absent=next(k for k in actual if k[2]=="GO-2026-6860")
        self.assertNotIn(absent,self.evaluate(found,normal={"vendor/golang.org/x/net/html":["stdlib","1.27.5"]}))

    def test_two_original_norm_rows_same_risk_and_reviewed_index_precision(self):
        review=self.policy["normRisk"]["officialAliasReview"];coord=tuple(review["coordinate"])
        found={(*coord,i):review["officialRecords"][i]["approvedProviderModified"][-1] for i in scope.NORM_IDS}
        self.assertEqual(set(self.evaluate(found)),set(found))
        self.assertTrue(all(x["decision"]=="accepted-unremediated-internal-go-tool-risk" for x in self.evaluate(found).values()))
        self.assertEqual(self.evaluate(found,freshness=None),{})
        self.assertEqual(self.evaluate(found,norm_provider={}),{})
        v=(coord[0],"v"+coord[1]);self.assertEqual(self.evaluate(found,downloads={v:{}}),{})
        self.assertEqual(self.evaluate(found,before={v:{}}),{})
        self.assertEqual(self.evaluate(found,after={v:{}}),{})
        self.assertEqual(scope.provider_time("2026-12-30T20:14:46.12269Z"),scope.provider_time("2026-12-30T20:14:46.122690Z"))
        self.assertNotEqual(scope.provider_time("2026-12-30T20:14:46.122690001Z"),scope.provider_time("2026-12-30T20:14:46.122690Z"))
        newer={k:"2026-12-30T20:25:00.123456Z" for k in found}
        with patch.object(scope,"current_public_norm_detail") as f:
            self.assertEqual(scope.norm_provider_proof(self.policy,found)[0],found);f.assert_not_called()
            self.assertEqual(scope.norm_provider_proof(self.policy,newer)[0],{});f.assert_not_called()
            f.return_value={"rawSHA256":"a"*64,"detailModified":"2026-12-30T20:25:00Z","semanticSHA256":"b"*64}
            valid,evidence=scope.norm_provider_proof(self.policy,newer,allow_live=True)
            self.assertEqual(valid,newer);self.assertEqual(set(evidence),scope.NORM_IDS);self.assertEqual(f.call_count,2)
            self.assertEqual({call.args[1] for call in f.call_args_list},scope.NORM_IDS)
            self.assertEqual(set(self.evaluate(newer,norm_provider=valid)),set(newer))
            f.reset_mock();f.side_effect=[f.return_value,None]
            self.assertEqual(scope.norm_provider_proof(self.policy,newer,allow_live=True)[0],{});self.assertEqual(f.call_count,2)
        wrong={(*coord,"GO-2026-99999"):"2026-12-30T20:25:00Z",(coord[0],"0.38.0","GO-2026-5970"):"2026-12-30T20:25:00Z"}
        with patch.object(scope,"current_public_norm_detail") as f:
            self.assertEqual(scope.norm_provider_proof(self.policy,wrong,allow_live=True)[0],{});f.assert_not_called()

    def test_norm_official_detail_whole_semantics_except_only_modified(self):
        from copy import deepcopy
        i="GO-2026-5970";p=deepcopy(self.policy)
        detail={"id":i,"modified":"2026-12-30T20:25:00.1Z","aliases":["CVE-2026-56852"],"affected":[{"fixture":"official-bound"}]}
        canon=lambda d:json.dumps(d,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
        p["normRisk"]["officialAliasReview"]["officialRecords"][i]["detailCanonicalExceptModifiedSHA256"]=scope.raw_sha(canon({k:v for k,v in detail.items() if k!="modified"}))
        self.assertIsNotNone(scope.fixed_norm_detail(p,canon(detail),i))
        self.assertIsNotNone(scope.fixed_norm_detail(p,canon({**detail,"modified":"2026-12-30T20:26:00.2Z"}),i))
        for row in ({**detail,"affected":[]},{**detail,"aliases":[]},{**detail,"unreviewed":True},{**detail,"withdrawn":"2026-12-30T20:26:00Z"},{**detail,"modified":"invalid"}):
            with self.subTest(row=tuple(row)):
                self.assertIsNone(scope.fixed_norm_detail(p,canon(row),i))
        self.assertIsNone(scope.fixed_norm_detail(p,b'{"id":"GO-2026-5970","id":"GO-2026-5970"}',i))
        self.assertIsNone(scope.fixed_norm_detail(p,canon(detail),"GO-2026-99999"))

    def test_exact_go_affected_packages_and_current_independent_owner(self):
        row=next(r for r in self.policy["vendorRecords"] if r["id"]=="GO-2026-6603")
        n,v=row["coordinate"];key=(n,v,row["id"]);f={key:row["providerModified"]}
        root="golang.org/x/net/http2";hp="vendor/"+root+"/hpack";vendor=["stdlib","1.27.5"]
        self.assertIn(key,self.evaluate(f,normal={hp:vendor},race={hp:vendor}))
        for path in ("vendor/"+root,"vendor/"+root+" [github.com/example/helper.test]",
                     "vendor/"+root+" [unknown]",root):
            self.assertNotIn(key,self.evaluate(f,normal={path:vendor}))
        repaired=(n,"v0.64.0")
        source={"archiveSha256":"a"*64,"goModSha256":"b"*64,"Sum":"h1:archive","GoModSum":"h1:mod"}
        files={"zip":{"sha256":source["archiveSha256"]},"mod":{"sha256":source["goModSha256"],"sum":source["GoModSum"]},
               "ziphash":{"sum":source["Sum"]}}
        current={root:list(repaired)}
        args={"normal":current,"downloads":{repaired:source},"after":{repaired:files}}
        self.assertIn(key,self.evaluate(f,**args))
        for wrong in ({"downloads":{}},{"after":{repaired:{"mod":files["mod"]}}},
                      {"normal":{root:["unknown/module","v0.64.0"]}},
                      {"normal":{"vendor/"+root:list(repaired)}},
                      {"before":{(n,"v"+v):{"mod":{}}}}):
            self.assertNotIn(key,self.evaluate(f,**{**args,**wrong}))
        another=(n,"0.64.0","GO-2026-99999")
        self.assertNotIn(key,self.evaluate({**f,another:"new-actual-warning"},**args))
        nested=next(r for r in self.policy["vendorRecords"] if r["id"]=="GO-2026-5932")
        nk=(*nested["coordinate"],nested["id"]);nf={nk:nested["providerModified"]}
        self.assertNotIn(nk,self.evaluate(nf,normal={"vendor/golang.org/x/crypto/openpgp/armor":vendor}))

    def test_exact_descriptor_only_not_whole_module_waiver(self):
        row=self.policy["toxiproxyDescriptor"];n,v=row["coordinate"];key=(n,v[1:],row["id"])
        f={key:row["providerModified"]};coord=(n,v);after={coord:{"mod":row["physicalMod"]}}
        args={"downloads":{(n,row["actualExpectedSelected"]):{}},"before":after,"after":after}
        self.assertEqual(self.evaluate(f,**args)[key]["decision"],"historical-descriptor-no-source-implementation")
        self.assertNotIn(key,self.evaluate(f,**{**args,"owners":{coord}}))
        zip_material={coord:{"mod":row["physicalMod"],"zip":{}}}
        self.assertNotIn(key,self.evaluate(f,**{**args,"after":zip_material}))
        self.assertNotIn(key,self.evaluate(f,**{**args,"downloads":{coord:{}}}))

    def test_grpc_actual_source_and_link_must_not_be_silently_waived(self):
        row=self.policy["ryukGrpc"];n,v=row["coordinate"];coord=(n,v)
        src=row["downloadedSource"];files={"mod":{"sha256":src["goModSha256"],"sum":src["GoModSum"]},
            "zip":{"sha256":src["archiveSha256"]},"info":{"version":v},"ziphash":{"sum":src["Sum"]}}
        raw={(n,v[1:],x["id"]):x["providerModified"] for x in row["officialRecords"]}
        args={"kind":"ryuk","downloads":{coord:src},"before":{coord:files},"after":{coord:files},
              "linked":{"example.org/other":["v1.2.3","h1:fixture"]},"root_lock_sha":row["sourceLockSHA256"]}
        self.assertEqual(len(self.evaluate(raw,**args)),10)
        for wrong in ({"linked":None},{"linked":{n:[v,src["Sum"]]}},{"owners":{coord}},
                      {"root_lock_sha":"0"*64},{"after":{coord:{**files,"zip":{"sha256":"0"*64}}}},
                      {"race":{n+"/mem":[n,v]}}):
            with self.subTest(wrong=tuple(wrong)):self.assertEqual(self.evaluate(raw,**{**args,**wrong}),{})
        self.assertEqual(self.evaluate({**raw,(n,v[1:],"GO-2026-99999"):"unknown"},**args),{})

    def test_complete_raw_requires_current_exact_roster(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp).resolve();directory=root/"advisories";directory.mkdir();bom=root/"bom.json"
            source="a"*40;coord=("github.com/example/test","v1.2.3")
            def write(path,obj):path.write_bytes(json.dumps(obj,separators=(",",":")).encode())
            write(bom,{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{"component":{"type":"application","name":"B2-Ryuk-upstream-test-inputs","version":source}},
                "components":[{"type":"library","name":coord[0],"version":coord[1],"purl":"pkg:golang/"+coord[0]+"@"+coord[1]}]})
            request={"queries":[{"package":{"ecosystem":"Go","name":coord[0]},"version":"1.2.3"}]}
            advisory={"id":"GO-2026-5970","modified":"2026-12-20T01:02:03.123456Z"};response={"results":[{"vulns":[advisory]}]}
            write(directory/"request-1.json",request);write(directory/"response-1.json",response)
            report={"source":"OSV querybatch","ecosystem":"Go","revision":source,"timeUtc":"2026-12-30T01:02:03+00:00",
              "bomSha256":hashlib.sha256(bom.read_bytes()).hexdigest(),"coordinatesChecked":1,"advisoryPackagePairs":1,
              "affected":[{"package":coord[0],"version":"1.2.3","advisories":{advisory["id"]:advisory["modified"]}}]}
            write(directory/"result.json",report)
            def evaluate(rc=1):return scope.complete_raw("ryuk",bom,directory,{"source":source},{coord},rc)
            self.assertEqual(len(evaluate()[0]),1)
            with self.assertRaises(ValueError):evaluate(0)
            write(directory/"response-1.json",{"results":[{"vulns":[advisory,advisory]}]})
            with self.assertRaises(ValueError):evaluate()
            write(directory/"response-1.json",{"results":[{"vulns":[advisory],"next_page_token":"next"}]})
            with self.assertRaises(ValueError):evaluate()
            write(directory/"response-1.json",response);write(directory/"result.json",{**report,"advisoryPackagePairs":0})
            with self.assertRaises(ValueError):evaluate()

    def test_vendor_manifest_full_inventory_not_only_affected_subset(self):
        a="# github.com/example/tool v1.2.3\n"
        b="# golang.org/x/text v0.37.0\n"
        full=(a+b).encode()
        expected={"github.com/example/tool":"v1.2.3","golang.org/x/text":"v0.37.0"}
        self.assertEqual(scope.vendor_manifest_map(full,expected)[1],expected)
        for wrong in ({"golang.org/x/text":"v0.37.0"},{**expected,"github.com/example/extra":"v1.0.0"},
                      {**expected,"github.com/example/tool":"v1.2.4"}):
            with self.subTest(wrong=wrong),self.assertRaises(ValueError):scope.vendor_manifest_map(full,wrong)
        with self.assertRaises(ValueError):scope.vendor_manifest_map(full+b.encode(),expected)

    def test_original_work_marker_exact_go_json_and_private_failure_phase(self):
        with TemporaryDirectory() as tmp:
            r=Path(tmp).resolve();events=r/"stdout.jsonl";err=r/"stderr"
            expected=str(r/"go-build123")
            marker={"ImportPath":"","Action":"build-output","Output":"WORK="+expected+"\n"}
            ordinary={"Package":"github.com/testcontainers/moby-ryuk","Action":"output","Output":"WORK=unrelated original test text\n"}
            def write(rows):events.write_bytes(("".join(json.dumps(row)+"\n" for row in rows)).encode())
            write([marker,ordinary]);err.write_bytes(b"")
            self.assertEqual(scope.original_work_marker(events,err),expected)
            for rows in ([ordinary],[marker,marker],[{**marker,"ImportPath":"unexpected"}],
                         [{**marker,"Output":marker["Output"]+"other\n"}],[{**marker,"extra":True}]):
                write(rows)
                with self.subTest(rows=len(rows)),self.assertRaises(ValueError):scope.original_work_marker(events,err)
            write([marker]);err.write_text("WORK="+expected+"\n")
            with self.assertRaises(ValueError):scope.original_work_marker(events,err)
            self.assertEqual(scope.unavailable({"goScopePhase":"official-tool-files","secret":"not returned"}),
                             {"goScopeAvailable":False,"goOriginalRawRetained":True,"goScopePhase":"official-tool-files"})
            self.assertEqual(scope.unavailable({"goScopePhase":"private-arbitrary-value"})["goScopePhase"],"unavailable")

    def test_actual_test_binary_parser_cannot_infer_a_missing_link(self):
        with TemporaryDirectory() as tmp:
            r=Path(tmp).resolve();work=r/"go-build123";exe=work/"b001/moby-ryuk.test";exe.parent.mkdir(parents=True)
            exe.write_bytes(b"\x7fELFsynthetic");err=r/"stderr";err.write_bytes(b"")
            events=r/"stdout.jsonl";events.write_bytes((json.dumps({"ImportPath":"","Action":"build-output","Output":"WORK="+str(work)+"\n"})+"\n").encode())
            target=("github.com/testcontainers/moby-ryuk","v0.1.2");dep=("github.com/example/test","v1.2.3")
            h="h1:"+"a"*43+"=";dl={dep:{"Sum":h}}
            raw=(str(exe)+": go1.27.5\n\tpath\t"+target[0]+".test\n\tmod\t"+target[0]+"\t(devel)\n\tdep\t"+dep[0]+"\t"+dep[1]+"\t"+h+"\n\tbuild\tCGO_ENABLED=1\n\tbuild\tGOOS=linux\n\tbuild\tGOARCH=amd64\n\tbuild\t-race=true\n").encode()
            with patch.object(scope.subprocess,"run",return_value=subprocess.CompletedProcess([],0,raw,b"")):
                links,proof=scope.retained_test_links(r,events,err,"fixture-go",{},r,target,dl)
                self.assertEqual(links,{dep[0]:[dep[1],h]});self.assertEqual(proof["linkedModuleCount"],1);self.assertEqual(proof["actualOriginalTestELFSHA256"],hashlib.sha256(exe.read_bytes()).hexdigest())
            with patch.object(scope.subprocess,"run",return_value=subprocess.CompletedProcess([],0,raw.replace(b"-race=true",b"-race=false"),b"")):
                with self.assertRaises(ValueError):scope.retained_test_links(r,events,err,"fixture-go",{},r,target,dl)
            for extra in (b"\tunknown\tvalue\n",b"\tbuild\tunknown=value\n",b"\tbuild\t-race=true\n"):
                with self.subTest(extra=extra),patch.object(scope.subprocess,"run",return_value=subprocess.CompletedProcess([],0,raw+extra,b"")):
                    with self.assertRaises(ValueError):scope.retained_test_links(r,events,err,"fixture-go",{},r,target,dl)
            def changed(*args,**kwargs):
                exe.write_bytes(b"\x7fELFsynthetiC")
                return subprocess.CompletedProcess([],0,raw,b"")
            with patch.object(scope.subprocess,"run",side_effect=changed):
                with self.assertRaises(ValueError):scope.retained_test_links(r,events,err,"fixture-go",{},r,target,dl)


if __name__=="__main__":unittest.main()
