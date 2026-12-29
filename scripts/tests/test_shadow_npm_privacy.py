from pathlib import Path
import json,os,sys,unittest
from tempfile import TemporaryDirectory
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"verification"))
from shadow_npm_readers import private_run,safe_row,source_id,simple_codes,publish,SCOPES
from sealed_build_reports import manifest
class PrivateShadow(unittest.TestCase):
    def test_both_process_streams_stay_in_private_work_and_strings_not_in_export(self):
        with TemporaryDirectory() as tmp:
            r=Path(tmp);marker="synthetic-do-not-export"
            rc=private_run([sys.executable,"-c","import sys;print('"+marker+"');print('"+marker+"',file=sys.stderr);sys.exit(7)"],r,r/"stdout",r/"stderr",os.environ.copy())
            self.assertEqual(rc,7)
            self.assertIn(marker,(r/"stdout").read_text());self.assertIn(marker,(r/"stderr").read_text())
            codes=simple_codes();codes["originalAudit"]=rc
            self.assertNotIn(marker,json.dumps(safe_row(codes,{})))
            for values in ({"url":marker},{"total":marker},{"total":True},{"critical":-1}):
                with self.assertRaises(ValueError):safe_row(codes,values)
    def test_actual_encryption_input_manifest_never_selects_new_comparison_raw_diagnostics(self):
        with TemporaryDirectory() as t:
            root=Path(t)/"checkout";scan=root/".local/security";(scan/"resolved").mkdir(parents=True)
            private=Path(t)/"private";private.mkdir();marker="synthetic-private-marker"
            (private/"failed-audit.json").write_text(json.dumps({"error":{"summary":marker},"path":marker}),encoding="utf8")
            (private/"npm.stderr").write_text(marker,encoding="utf8")
            ident={"revision":"a"*40,"run":12,"attempt":1}
            rows={scope:safe_row(simple_codes(),{}) for scope in SCOPES}
            publish(root,ident,rows,False)
            packing=manifest(scan,"a"*40,"12","1","failure")
            self.assertEqual(set(packing["files"]),{"resolved/npm-reader-comparison-v1.json"})
            only=(scan/"resolved/npm-reader-comparison-v1.json").read_text()
            self.assertNotIn(marker,only);self.assertNotIn(marker,json.dumps(packing))
            bad=dict(rows);bad["admin"]={**rows["admin"],"raw":marker}
            with self.assertRaises(ValueError):publish(root,ident,bad,False)
    def test_unknown_statuses_and_nonpublic_source_identity_are_rejected(self):
        with self.assertRaises(ValueError):safe_row({**simple_codes(),"diagnostic":"secret"},{})
        with self.assertRaises(ValueError):source_id({"GITHUB_SHA":"secret","GITHUB_RUN_ID":"12","GITHUB_RUN_ATTEMPT":"1"})
        with self.assertRaises(ValueError):safe_row({**simple_codes(),"originalSbom":"stderr"},{})
if __name__=="__main__":unittest.main()
