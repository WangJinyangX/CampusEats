from pathlib import Path
import copy,json,os,sys,unittest
from tempfile import TemporaryDirectory
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"verification"))
from shadow_npm_readers import private_run,safe_row,source_id,simple_codes,publish,public_line,SCOPES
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
    def test_public_line_exact_existing_typed_receipt_positive_and_partial(self):
        with TemporaryDirectory() as t:
            root=Path(t);(root/".local/security/resolved").mkdir(parents=True)
            ident={"revision":"a"*40,"run":12,"attempt":1}
            env={"GITHUB_SHA":ident["revision"],"GITHUB_RUN_ID":"12","GITHUB_RUN_ATTEMPT":"1"}
            steps={scope:safe_row(simple_codes(),{}) for scope in SCOPES}
            steps["fixture"]=safe_row({**simple_codes(),"originalSbom":0,"maintainedSbom":0,"originalAudit":1,
                                                 "maintainedAudit":1,"compareAudit":0,"physicalCoverage":0},
                                      {"components":101,"dependencies":102,"critical":0,"high":1,"moderate":0,"low":0,"info":0,"total":1})
            doc=publish(root,ident,steps,False)
            line=public_line(doc,env)
            self.assertEqual(json.loads(line),doc)
            self.assertEqual(json.loads(line),json.loads((root/".local/security/resolved/npm-reader-comparison-v1.json").read_bytes()))
            self.assertNotIn("scripts/test-fixtures",line)
            self.assertNotIn("frontend/admin",line)
            self.assertEqual(json.loads(line)["scopes"]["admin"]["counts"],{})
            self.assertIsNone(json.loads(line)["scopes"]["admin"]["exit"]["originalAudit"])
            self.assertFalse(json.loads(line)["passed"])

    def test_public_line_rejects_unknown_and_unbound_values_before_any_output(self):
        ident={"revision":"a"*40,"run":12,"attempt":1}
        env={"GITHUB_SHA":ident["revision"],"GITHUB_RUN_ID":"12","GITHUB_RUN_ATTEMPT":"1"}
        rows={scope:safe_row(simple_codes(),{}) for scope in SCOPES}
        doc={"schema":"campuseats-reader-shadow-counts-v1",**ident,"scopes":rows,"passed":False}
        self.assertEqual(json.loads(public_line(doc,env)),doc)
        for change in (
                lambda x:x.update(error="synthetic-secret"),
                lambda x:x.update(schema="unknown"),
                lambda x:x.update(revision="private/path"),
                lambda x:x.update(revision="b"*40),
                lambda x:x.update(run=True),
                lambda x:x.update(attempt=2),
                lambda x:x.update(passed="opaque"),
                lambda x:x["scopes"].update(private="path"),
                lambda x:x["scopes"].pop("fixture"),
                lambda x:x["scopes"]["fixture"].update(raw="secret"),
                lambda x:x["scopes"]["fixture"]["exit"].update(originalAudit="stderr"),
                lambda x:x["scopes"]["fixture"]["exit"].update(originalAudit=256),
                lambda x:x["scopes"]["fixture"]["counts"].update(total="private"),
                lambda x:x["scopes"]["fixture"]["counts"].update(secret=0),
                lambda x:x["scopes"]["fixture"]["counts"].update(total=True),
                lambda x:x["scopes"]["fixture"]["counts"].update(total=1_000_001),
        ):
            bad=copy.deepcopy(doc);change(bad)
            with self.assertRaises(ValueError):public_line(bad,env)
        with self.assertRaises(ValueError):public_line(doc,{**env,"GITHUB_RUN_ID":"13"})

    def test_unknown_statuses_and_nonpublic_source_identity_are_rejected(self):
        with self.assertRaises(ValueError):safe_row({**simple_codes(),"diagnostic":"secret"},{})
        with self.assertRaises(ValueError):source_id({"GITHUB_SHA":"secret","GITHUB_RUN_ID":"12","GITHUB_RUN_ATTEMPT":"1"})
        with self.assertRaises(ValueError):safe_row({**simple_codes(),"originalSbom":"stderr"},{})
if __name__=="__main__":unittest.main()
