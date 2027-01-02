import json
import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
import sys
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "verification"))
from public_evidence import check, make, public_bom, public_rows, SERVICES


class PublicReceiptTest(unittest.TestCase):
    def prepare(self,base):
        reports=base/"raw";final=reports/"final";final.mkdir(parents=True);mark="FAKE_PRIVATE_SENTINEL"
        summary=[{"service":s,"imageId":"sha256:"+"b"*64,"status":"passed","details":mark} for s in SERVICES]
        (final/"summary.json").write_text(json.dumps(summary),"utf8")
        (final/"server-runtime-sbom.cdx.json").write_text(json.dumps({"bomFormat":"CycloneDX","components":[{
            "group":"org.example","name":"public-lib","version":"1.2","purl":"pkg:maven/org.example/public-lib@1.2?type=jar",
            "properties":[{"name":"test-input","value":mark}],"licenses":[{"license":{"id":"MIT","text":{"content":mark}}}]}]}),"utf-8")
        (final/"server-os-vulnerabilities.json").write_text(mark,"utf8")
        for n in ("parents","helpers","stages"):
            d=reports/"stages"/n;d.mkdir(parents=True)
            names=list(SERVICES) if n=="stages" else ([s+"-parent-0" for s in SERVICES] if n=="parents" else ["prometheus-rules"]+[f"fixture-{i}" for i in range(4)])
            (d/"summary.json").write_text(json.dumps([{"name":name,"status":"passed","sourceRevision":"a"*40,"run":"1","attempt":"1","privateData":mark} for name in names]),"utf8")
        return reports,mark

    def test_exact_archive_members_and_no_raw_content(self):
        with TemporaryDirectory() as d:
            root=Path(d);reports,mark=self.prepare(root)
            for release,names in [(False,{"evidence.json"}),(True,{"evidence.json","summary.json","server-runtime-sbom.cdx.json"})]:
                target=root/str(release);make(reports,target,"a"*40,1,1,"success",release)
                ap=root/(str(release)+".zip")
                with zipfile.ZipFile(ap,"x") as z:
                    for f in target.iterdir():z.write(f,f.name)
                with zipfile.ZipFile(ap) as z:
                    self.assertEqual(set(z.namelist()),names)
                    for n in z.namelist():self.assertNotIn(mark.encode(),z.read(n))
                (target/"added-raw.log").write_text(mark,"utf8")
                with self.assertRaises(ValueError):check(target,release)

    def exact_helper_status_rows(self):
        return (
            {"status":"passed-with-exact-nondelivery-ryuk-linked-coverage-limitation",
             "identity":{"requested":"testcontainers/ryuk:0.14.0"},
             "linkedCoverageLimitation":"stock-ryuk-linked-inventory-unavailable-in-original-full-scan",
             "linkedCoverageComplete":False,"availableRawGateExit":0},
            {"status":"passed-with-exact-maintained-mysql-reviewed-residuals",
             "identity":{"requested":"campuseats-mysql:v1"},
             "mysqlVendorResidualReview":{"actualAccepted":True,"originalGateExit":1,"unresolvedCount":0,"notRawZero":True}},
        )

    def test_exact_reviewed_helper_statuses_preserve_original_summary(self):
        with TemporaryDirectory() as d:
            root=Path(d);reports,mark=self.prepare(root)
            path=reports/"stages"/"helpers"/"summary.json"
            rows=json.loads(path.read_bytes())
            for row,review in zip(rows[1:],self.exact_helper_status_rows()):
                row.update(review)
            path.write_text(json.dumps(rows),"utf8")
            original=path.read_bytes()
            out=root/"release";make(reports,out,"a"*40,1,1,"success",True)
            self.assertEqual(path.read_bytes(),original)
            public=json.loads((out/"evidence.json").read_bytes())
            self.assertEqual(public["stageOriginalSha256"]["helpers"],hashlib.sha256(original).hexdigest())
            for f in out.iterdir():self.assertNotIn(mark.encode(),f.read_bytes())

    def test_nonexact_reviewed_status_or_other_scope_blocks_release(self):
        ryuk,mysql=self.exact_helper_status_rows()
        cases=[
            ("helpers",{**ryuk,"identity":{"requested":"testcontainers/ryuk:other"}}),
            ("helpers",{**ryuk,"linkedCoverageComplete":True}),
            ("helpers",{**ryuk,"availableRawGateExit":1}),
            ("helpers",{**ryuk,"availableRawGateExit":False}),
            ("helpers",{**ryuk,"linkedCoverageLimitation":"other"}),
            ("helpers",{**mysql,"identity":{"requested":"mysql:8.4"}}),
            ("helpers",{**mysql,"mysqlVendorResidualReview":{**mysql["mysqlVendorResidualReview"],"unresolvedCount":1}}),
            ("helpers",{**mysql,"mysqlVendorResidualReview":{**mysql["mysqlVendorResidualReview"],"actualAccepted":False}}),
            ("helpers",{**mysql,"mysqlVendorResidualReview":{**mysql["mysqlVendorResidualReview"],"originalGateExit":0}}),
            ("helpers",{**mysql,"mysqlVendorResidualReview":{**mysql["mysqlVendorResidualReview"],"notRawZero":False}}),
            ("helpers",{**mysql,"status":"passed-with-anything"}),
            ("helpers",{**mysql,"sourceRevision":"c"*40}),
            ("helpers",{**mysql,"attempt":"2"}),
            ("parents",ryuk),
            ("stages",mysql),
        ]
        for scope,update in cases:
            with self.subTest(scope=scope,update=update),TemporaryDirectory() as d:
                root=Path(d);reports,_=self.prepare(root)
                path=reports/"stages"/scope/"summary.json"
                rows=json.loads(path.read_bytes());rows[1].update(update)
                path.write_text(json.dumps(rows),"utf8")
                before=path.read_bytes()
                with self.assertRaises(ValueError):make(reports,root/"bad","a"*40,1,1,"success",True)
                self.assertEqual(path.read_bytes(),before)

    def test_failed_partial_receipt_never_released(self):
        with TemporaryDirectory() as d:
            root=Path(d);reports,mark=self.prepare(root);(reports/"final"/"summary.json").unlink()
            target=root/"summary";make(reports,target,"c"*40,1,1,"failure",False)
            out=json.loads((target/"evidence.json").read_bytes())
            self.assertEqual(out["state"],"failure");self.assertNotIn("runtime",out)
            with self.assertRaises(ValueError):make(reports,root/"bad","c"*40,1,1,"success",True)

    def test_stage_original_from_another_attempt_blocks_release(self):
        with TemporaryDirectory() as d:
            root=Path(d);reports,_=self.prepare(root)
            with self.assertRaises(ValueError):make(reports,root/"other","a"*40,1,2,"success",True)

    def test_unrecognized_runtime_identity_or_bom_cannot_leak(self):
        with self.assertRaises(ValueError):public_rows([])
        with self.assertRaises(ValueError):public_bom({"bomFormat":"CycloneDX","components":[{"group":"not safe / data", "name":"a","version":"1","purl":"x"}]})

if __name__=="__main__":unittest.main()
