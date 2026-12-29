import json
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
