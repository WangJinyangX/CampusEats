import hashlib
import json
from pathlib import Path
import tempfile
from unittest.mock import patch
import unittest

import ryuk_public_advisories as public


class PublicOnly(unittest.TestCase):
    def data(self):
        q={"queries":[{"package":{"ecosystem":"Go","name":"stdlib"},"version":"1.27.5"}]}
        r={"results":[{"vulns":[{"id":"GO-2026-7051","modified":"2026-12-01T03:04:05.123Z"}]}]}
        return q,r
    def check(self,q,r):
        def serial(v):return v if isinstance(v,bytes) else json.dumps(v).encode()
        return public.validated_pair(serial(q),serial(r),{("stdlib","1.27.5")})
    def test_only_typed_public_fields(self):
        q,r=self.data()
        self.assertEqual(self.check(q,r),{("stdlib","1.27.5")})
        self.assertEqual(self.check(q,{"results":[{}]}),{("stdlib","1.27.5")})
        for k,v in [("error","diagnosis"),("next_page_token","cached value"),("other","a local path")]:
            with self.assertRaises(ValueError):self.check(q,{"results":[{k:v}]})
        for k,v in [("modified","not a public timestamp"),("id","internal/private")]:
            q,r=self.data();r["results"][0]["vulns"][0][k]=v
            with self.assertRaises(ValueError):self.check(q,r)
        q,r=self.data();r["results"][0]["vulns"][0]["notes"]="never send this"
        with self.assertRaises(ValueError):self.check(q,r)
    def test_unknown_packages_and_queries_or_duplicate_key_rejected(self):
        q,r=self.data();q["queries"][0]["package"]["name"]="example.invalid/private"
        with self.assertRaises(ValueError):self.check(q,r)
        q,r=self.data();q["queries"][0]["package"]["ecosystem"]="npm"
        with self.assertRaises(ValueError):self.check(q,r)
        q,r=self.data();q["queries"][0]["page_token"]="opaque"
        with self.assertRaises(ValueError):self.check(q,r)
        with self.assertRaises(ValueError):self.check(self.data()[0],b'{"results":[{"error":"never"}],"results":[{}]}')
    def test_explicit_pair_only_never_includes_other_diagnostics(self):
        q,r=self.data(); qb=json.dumps(q).encode(); rb=json.dumps(r).encode()
        with tempfile.TemporaryDirectory() as tmp:
            work=Path(tmp).resolve();d=work/"official-go-advisories";d.mkdir()
            (d/"request-1.json").write_bytes(qb);(d/"response-1.json").write_bytes(rb)
            for f in ["transport-1-1.json","result.json","trace.log"]:(d/f).write_bytes(b"private")
            for f in ["original-upstream.jsonl","upstream.stderr","actual-materials.json","inputs.cdx.json","pre-daemon.json"]:(work/f).write_bytes(b"private")
            def bom(rows):
                data={"bomFormat":"CycloneDX","metadata":{"component":{"type":"application","name":"B2-Ryuk-upstream-test-inputs","version":"a"*40}},
                      "components":[{"type":"library","name":n,"version":v,"purl":"pkg:golang/"+n+"@"+v} for n,v in rows]}
                (work/"inputs.cdx.json").write_text(json.dumps(data),encoding="utf8")
            bom([("stdlib","1.27.5")])
            mats={"selection":[],"before":[{"coord":["stdlib","1.27.5"],"files":{"mod":{"sha256":"f"*64}}}],"after":[{"coord":["stdlib","1.27.5"],"files":{"mod":{"sha256":"f"*64}}}]}
            (work/"actual-materials.json").write_text(json.dumps(mats),"utf8")
            with patch.object(public,"approved_coordinates",return_value=({("stdlib","1.27.5"),("real","1.0")},{("stdlib","1.27.5")},[])):
                self.assertEqual(public.originals(work,"a"*40),{public.PREFIX+"request-1.json":qb,public.PREFIX+"response-1.json":rb})
                bom([("stdlib","1.27.5"),("real","1.0")])
                with self.assertRaises(ValueError):public.originals(work,"a"*40)
                bom([("stdlib","1.27.5")])
                (d/"request-2.json").write_bytes(qb)
                with self.assertRaises(ValueError):public.originals(work,"a"*40)
                (d/"response-2.json").write_bytes(rb)
                with self.assertRaises(ValueError):public.originals(work,"a"*40)
    def test_public_checked_inputs_require_both_pinned_vendor_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            w=Path(tmp).resolve()
            for p in public.VENDOR:
                fp=w/"go"/p;fp.parent.mkdir(parents=True,exist_ok=True);fp.write_bytes(b"# golang.org/x/text v0.37.0\n")
            with self.assertRaises(ValueError):public.approved_coordinates(w)
            expected={k:hashlib.sha256((w/"go"/k).read_bytes()).hexdigest() for k in public.VENDOR}
            with patch.object(public,"VENDOR",expected):
                coords,floor,selected=public.approved_coordinates(w)
            self.assertIn(("stdlib","1.27.5"),coords); self.assertIn(("golang.org/x/text","0.37.0"),coords)
            self.assertNotIn(("internal.invalid/private","1.0"),coords)
            self.assertTrue({("stdlib","1.27.5"),("golang.org/x/text","0.37.0")}<=floor<=coords)
            self.assertEqual(len(selected),47)
    def test_dedicated_format_never_uses_generic_scope_collection_or_discards_a_failure(self):
        import argparse
        import tarfile
        import sealed_build_reports as seal
        data={public.PREFIX+"request-1.json":b"public request",public.PREFIX+"response-1.json":b"public response"}
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve()
            ns=argparse.Namespace(cert=root/"unused.crt",reports=root,out=root/"out",source="a"*40,run="1",attempt="1",state="failure",profile="ryuk-public-osv")
            def inspect_transfer(argv, **_kw):
                with tarfile.open(argv[argv.index("-in")+1],"r:gz") as archive:
                    self.assertEqual(set(archive.getnames()),set(data)|{"manifest.json"})
                    m=json.load(archive.extractfile("manifest.json"))
                    self.assertEqual((m["format"],m["state"]),(public.FORMAT,"failure"))
                    for name,raw in data.items():self.assertEqual(archive.extractfile(name).read(),raw)
                Path(argv[argv.index("-out")+1]).write_bytes(b"synthetic ciphertext placeholder")
            with patch.object(public,"originals",return_value=data),patch.object(seal,"pin"),patch.object(seal,"manifest",side_effect=AssertionError),patch.object(seal.subprocess,"run",side_effect=inspect_transfer):
                seal.seal_payload(ns)
            receipt=json.loads((ns.out/"receipt.json").read_bytes())
            self.assertEqual(set(p.name for p in ns.out.iterdir()),{"originals.cms","receipt.json"})
            self.assertEqual(receipt["files"],2);self.assertEqual(receipt["format"],public.FORMAT)
            self.assertNotIn("public response",(ns.out/"receipt.json").read_text("utf8"))
    def test_profile_requires_dedicated_job_and_unexpected_root_never_sealed(self):
        import argparse
        import sealed_build_reports as seal
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve()
            ns=argparse.Namespace(reports=root/"wrong",out=root/"also-wrong",source="a"*40,run="1",attempt="1",profile="ryuk-public-osv")
            env={"GITHUB_REPOSITORY":"WangJinyangX/CampusEats","RUNNER_ENVIRONMENT":"github-hosted","GITHUB_SHA":ns.source,
                 "GITHUB_RUN_ID":"1","GITHUB_RUN_ATTEMPT":"1","RUNNER_TEMP":str(root),"GITHUB_JOB":"ryuk-upstream"}
            with patch.dict(seal.os.environ,env,clear=True),patch.object(seal,"seal_payload",side_effect=AssertionError):
                with self.assertRaises(ValueError):seal.seal(ns)
    def test_synchronized_bom_and_query_omission_cannot_pass_the_independent_denominator(self):
        with tempfile.TemporaryDirectory() as td:
            w=Path(td).resolve();d=w/"official-go-advisories";d.mkdir()
            q,r=self.data();(d/"request-1.json").write_text(json.dumps(q),"utf8");(d/"response-1.json").write_text(json.dumps(r),"utf8")
            row={"type":"library","name":"stdlib","version":"1.27.5","purl":"pkg:golang/stdlib@1.27.5"}
            (w/"inputs.cdx.json").write_text(json.dumps({"bomFormat":"CycloneDX","metadata":{"component":{"type":"application","name":"B2-Ryuk-upstream-test-inputs","version":"a"*40}},"components":[row]}),"utf8")
            def physical(name,v):return {"coord":[name,v],"files":{"mod":{"sha256":"f"*64}}}
            old=physical("example.invalid/history","v1.0"); core=physical("chosen.invalid/module","v1.0")
            selected=[{"module":"chosen.invalid/module","version":"v1.0"}]
            inventory={"selection":selected,"before":[core],"after":[core,old]}
            (w/"actual-materials.json").write_text(json.dumps(inventory),"utf8")
            floor={("stdlib","1.27.5"),("chosen.invalid/module","1.0"),("vendor.invalid/tool","1.0")}
            allow=floor|{("example.invalid/history","1.0")}
            with patch.object(public,"approved_coordinates",return_value=(allow,floor,selected)),self.assertRaises(ValueError):
                public.originals(w,"a"*40)
            self.assertEqual(public.physical_coordinates(w,allow,floor,selected),allow)
            inventory["after"]=[old];(w/"actual-materials.json").write_text(json.dumps(inventory),"utf8")
            with self.assertRaises(ValueError):public.physical_coordinates(w,allow,floor,selected)
