import contextlib, copy, hashlib, io, json, pathlib, subprocess, sys, tempfile, unittest
from unittest.mock import patch
ROOT=pathlib.Path(__file__).resolve().parents[1]/"verification"
sys.path.insert(0,str(ROOT))
import stock_public_role as p
SOURCE="a"*40
ENV={"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Linux",
     "GITHUB_REPOSITORY":"WangJinyangX/CampusEats","GITHUB_JOB":"verify","GITHUB_EVENT_NAME":"pull_request",
     "GITHUB_REF":"refs/pull/26/merge","GITHUB_SHA":SOURCE,"GITHUB_RUN_ID":"52716603083","GITHUB_RUN_ATTEMPT":"1",
     "GITHUB_BASE_REF":"master","GITHUB_HEAD_REF":"fixture/ordinary-source"}
EVENT_SCRATCH=None


def ordinary_event(number):
    repo={"full_name":"WangJinyangX/CampusEats"}
    return {"number":number,"repository":repo,
            "pull_request":{"number":number,"base":{"ref":"master","repo":repo,"sha":"b"*40},
                            "head":{"ref":ENV["GITHUB_HEAD_REF"],"repo":repo,"sha":"c"*40}}}


def event_path(directory,number,doc=None):
    path=pathlib.Path(directory).resolve()/f"event-{number}.json"
    path.write_text(json.dumps(ordinary_event(number) if doc is None else doc),encoding="utf8")
    return str(path)


def setUpModule():
    global EVENT_SCRATCH
    EVENT_SCRATCH=tempfile.TemporaryDirectory()
    ENV["GITHUB_EVENT_PATH"]=event_path(EVENT_SCRATCH.name,26)


def tearDownModule():
    ENV.pop("GITHUB_EVENT_PATH",None)
    EVENT_SCRATCH.cleanup()


M=p.fixed_candidates(ROOT/"fixed-linux-stock-public.json")
COORDS=sorted({(v["name"],v["version"]) for v in M["manifests"].values()})
EXPECTED=p.audit_pair_roster(M["pairs"])
# Synthetic packets from the reviewed fixed public tuples. The original two
# official HTTP payloads were independently replayed at source preview; the
# prospective repo fixture never needs a historical raw file or host path.
PAGES={}
for i,start in enumerate(range(0,len(COORDS),80),1):
    chunk=COORDS[start:start+80]
    query=[{"package":{"ecosystem":"npm","name":n},"version":v} for n,v in chunk]
    results=[]
    for c in chunk:
        advisories=[{"id":id,"modified":m} for (*coord,id),m in EXPECTED.items() if tuple(coord)==c]
        results.append({"vulns":advisories} if advisories else {})
    PAGES[i]=({"queries":query},{"results":results})
def fake_bom():
    return {"bomFormat":"CycloneDX","specVersion":"1.5","version":1,
            "metadata":{"component":{"type":"application","name":"campuseats-build-tool-input","version":SOURCE},
                        "properties":[{"name":"campuseats:npm-cli-sha256","value":M["files"]["bin/npm-cli.js"]["sha256"]}]},
            "components":[{"type":"library","name":x["name"],"version":x["version"],"properties":[
                {"name":"campuseats:manifest","value":k},{"name":"campuseats:manifest-sha256","value":x["sha256"]}]}
                for k,x in M["manifests"].items()]}
def result(found,raw):
    rows={}
    for (n,v,i),m in found.items():rows.setdefault((n,v),{})[i]=m
    return json.dumps({"source":"OSV querybatch","ecosystem":"npm","revision":SOURCE,
                      "timeUtc":"2026-12-30T12:21:00.123456+00:00","bomSha256":hashlib.sha256(raw).hexdigest(),
                      "coordinatesChecked":144,"advisoryPackagePairs":len(found),
                      "affected":[{"package":n,"version":v,"advisories":vals} for (n,v),vals in rows.items()]}).encode()
class FixedPublicRole(unittest.TestCase):
    def test_fixed_official_roster_and_synthetic_complete_qr_replay(self):
        found,n=p.scan_pages(COORDS,PAGES)
        self.assertEqual((len(COORDS),len(found),n),(144,40,2))
        self.assertEqual(found,EXPECTED)
    def test_bom_all_manifest_locations_and_content_match(self):
        b=fake_bom(); root=M["files"]["bin/npm-cli.js"]["sha256"]
        self.assertEqual(p.bom_coordinates(b,root,M["manifests"],SOURCE),COORDS)
        for kind in ("missing","changed","bad_source","bad_root","duplicate","extra"):
            a=copy.deepcopy(b)
            if kind=="missing":a["components"].pop()
            if kind=="changed":a["components"][0]["properties"][1]["value"]="f"*64
            if kind=="bad_source":a["metadata"]["component"]["version"]="b"*40
            if kind=="bad_root":a["metadata"]["properties"][0]["value"]="f"*64
            if kind=="duplicate":a["components"].append(a["components"][0])
            if kind=="extra":a["components"][0]["description"]="PRIVATE-MARKER"
            with self.subTest(kind=kind),self.assertRaises(ValueError):p.bom_coordinates(a,root,M["manifests"],SOURCE)
    def test_changed_advisory_v1_not_equal_even_same_counts_and_no_tuple_output(self):
        pages=copy.deepcopy(PAGES)
        item=next(x for _,r in pages.values() for x in r["results"] if x.get("vulns"))
        item["vulns"][0]["modified"]="2026-12-30T00:00:00Z"
        found,n=p.scan_pages(COORDS,pages)
        line=p.projection(p.binding(ENV,SOURCE),1927,144,144,found,5,n,EXPECTED)
        self.assertEqual(line["actualPairs"],40);self.assertFalse(line["allAdvisoryTuplesExact"])
        self.assertFalse(line["riskAccepted"]);self.assertTrue(line["originalAuditGatePreserved"])
        text=json.dumps(line)
        self.assertNotIn("GHSA-",text);self.assertNotIn("postcss",text)
    def test_bad_page_missing_extra_duplicate_order_unknown_row(self):
        for k in ("missing","extra","duplicate","wrong_order","unknown"):
            pages=copy.deepcopy(PAGES)
            if k=="missing":del pages[2]
            if k=="extra":pages[3]=pages[2]
            if k=="duplicate":
                row=next(x for _,r in pages.values() for x in r["results"] if x.get("vulns"));row["vulns"].append(row["vulns"][0])
            if k=="wrong_order":pages[1][0]["queries"].reverse()
            if k=="unknown":pages[1][1]["results"][0]["private"]="DO-NOT-PRINT"
            with self.subTest(k=k), self.assertRaises(ValueError):p.scan_pages(COORDS,pages)
    def test_real_continuation_and_cycle_fail(self):
        c=[("tar","7.5.22")];q={"package":{"ecosystem":"npm","name":"tar"},"version":"7.5.22"}
        a={"id":"GHSA-aaaa-bbbb-cccc","modified":"2026-12-30T00:00:00Z"}
        pages={1:({"queries":[q]},{"results":[{"next_page_token":"ABCD"}]}),
               2:({"queries":[q|{"page_token":"ABCD"}]},{"results":[{"vulns":[a]}]})}
        self.assertEqual(len(p.scan_pages(c,pages)[0]),1)
        pages[2][1]["results"][0]["next_page_token"]="ABCD"
        with self.assertRaises(ValueError):p.scan_pages(c,pages)
    def test_result_revision_and_raw_hash_total_and_pair_exact(self):
        bom=json.dumps(fake_bom()).encode(); raw=result(EXPECTED,bom)
        self.assertEqual(p.result_roster(raw,COORDS,EXPECTED,SOURCE,hashlib.sha256(bom).hexdigest()),5)
        for field,value in (("revision","b"*40),("bomSha256","c"*64),("advisoryPackagePairs",39),("coordinatesChecked",143),("affected",[])):
            d=json.loads(raw);d[field]=value
            with self.subTest(field=field),self.assertRaises(ValueError):p.result_roster(json.dumps(d).encode(),COORDS,EXPECTED,SOURCE,hashlib.sha256(bom).hexdigest())
    def test_ordinary_tree_full_files_hash_and_extra_missing_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            r=pathlib.Path(d).resolve();(r/"bin").mkdir();f=r/"bin"/"cli.js";f.write_bytes(b"expected")
            expected={"bin/cli.js":{"bytes":8,"sha256":hashlib.sha256(b"expected").hexdigest()}}
            self.assertEqual(p.verify_file_tree(r,expected),1)
            f.write_bytes(b"different!")
            with self.assertRaises(ValueError):p.verify_file_tree(r,expected)
            f.write_bytes(b"expected");(r/"extra").write_bytes(b"NEVER READ")
            with self.assertRaises(ValueError):p.verify_file_tree(r,expected)
            (r/"extra").unlink();f.unlink()
            with self.assertRaises(ValueError):p.verify_file_tree(r,expected)
    def test_host_identity_and_unknown_value_rejected(self):
        self.assertEqual(p.binding(ENV,SOURCE)["source"],SOURCE)
        for k,v in (("GITHUB_JOB","scan"),("GITHUB_REF","refs/pull/27/merge"),("GITHUB_SHA","b"*40),
                    ("GITHUB_RUN_ATTEMPT","01"),("RUNNER_ENVIRONMENT","self-hosted")):
            with self.subTest(k=k),self.assertRaises(ValueError):p.binding(ENV|{k:v},SOURCE)
        for bad in (b'{"a":1,"a":2}',b'{"a":NaN}'):
            with self.assertRaises(ValueError):p.strict(bad)
    def test_durable_numeric_same_repo_pull_request_binding(self):
        with tempfile.TemporaryDirectory() as scratch:
            for number in (26,27,123456):
                env=ENV|{"GITHUB_REF":f"refs/pull/{number}/merge","GITHUB_EVENT_PATH":event_path(scratch,number)}
                self.assertEqual(p.binding(env,SOURCE),{"source":SOURCE,"run":52716603083,"attempt":1})
            for label,change in (
                ("wrong-number",lambda d:d.update(number=28)),
                ("wrong-pr-number",lambda d:d["pull_request"].update(number=28)),
                ("string-number",lambda d:d.update(number="27")),
                ("foreign-head",lambda d:d["pull_request"]["head"].update(repo={"full_name":"foreign/CampusEats"})),
                ("foreign-base",lambda d:d["pull_request"]["base"].update(repo={"full_name":"foreign/CampusEats"})),
                ("foreign-event",lambda d:d.update(repository={"full_name":"foreign/CampusEats"})),
                ("wrong-head",lambda d:d["pull_request"]["head"].update(ref="different-source")),
                ("wrong-head-sha",lambda d:d["pull_request"]["head"].update(sha="not-a-commit")),
                ("wrong-base",lambda d:d["pull_request"]["base"].update(ref="other")),
            ):
                doc=ordinary_event(27);change(doc)
                env=ENV|{"GITHUB_REF":"refs/pull/27/merge","GITHUB_EVENT_PATH":event_path(scratch,27,doc)}
                with self.subTest(label=label),self.assertRaises(ValueError):p.binding(env,SOURCE)
            env=ENV|{"GITHUB_REF":"refs/pull/27/merge","GITHUB_EVENT_PATH":event_path(scratch,27)}
            for change in ({"GITHUB_REF":"refs/pull/27/head"},{"GITHUB_REF":"refs/pull/0/merge"},
                           {"GITHUB_REF":"refs/pull/027/merge"},{"GITHUB_REF":"refs/tags/v1.3.0"},
                           {"GITHUB_REF":"refs/pull/9007199254740992/merge"},{"GITHUB_BASE_REF":"other"},
                           {"GITHUB_HEAD_REF":""},{"GITHUB_EVENT_NAME":"pull_request_target"},
                           {"GITHUB_EVENT_PATH":""},{"GITHUB_REPOSITORY":"foreign/CampusEats"}):
                with self.subTest(change=change),self.assertRaises(ValueError):p.binding(env|change,SOURCE)
            with self.assertRaises(ValueError):p.binding(env,"d"*40)

    def test_official_stable_release_tag_event_binding(self):
        with tempfile.TemporaryDirectory() as scratch:
            def pair(tag="v1.3.0"):
                ref="refs/tags/"+tag
                doc={"ref":ref,"created":True,"deleted":False,"forced":False,
                     "before":"0"*40,"after":SOURCE,"repository":{"full_name":ENV["GITHUB_REPOSITORY"]}}
                env=ENV|{"GITHUB_EVENT_NAME":"push","GITHUB_REF":ref,
                         "GITHUB_REF_TYPE":"tag","GITHUB_REF_NAME":tag}
                return env,doc
            for tag in ("v1.3.0","v2.10.3"):
                env,doc=pair(tag)
                env["GITHUB_EVENT_PATH"]=event_path(scratch,27,doc)
                self.assertEqual(p.binding(env,SOURCE),{"source":SOURCE,"run":52716603083,"attempt":1})
            for label,change in (("nonowned",{"repository":{"full_name":"foreign/CampusEats"}}),
                                 ("wrong-ref",{"ref":"refs/tags/v2.0.0"}),
                                 ("wrong-source",{"after":"b"*40}),
                                 ("force",{"forced":True}),("delete",{"deleted":True}),
                                 ("update",{"created":False}),("old-ref",{"before":"c"*40}),
                                 ("truthy-not-bool",{"created":1})):
                env,doc=pair();doc.update(change)
                env["GITHUB_EVENT_PATH"]=event_path(scratch,27,doc)
                with self.subTest(label=label),self.assertRaises(ValueError):p.binding(env,SOURCE)
            for tag in ("v1.3","v1.3.0-rc.1","v1.3.0+build","v1.3.0/other","vnext"):
                env,doc=pair(tag);env["GITHUB_EVENT_PATH"]=event_path(scratch,27,doc)
                with self.subTest(tag=tag),self.assertRaises(ValueError):p.binding(env,SOURCE)
            env,doc=pair();env["GITHUB_EVENT_PATH"]=event_path(scratch,27,doc)
            for change in ({"GITHUB_REF_TYPE":"branch"},{"GITHUB_REF_NAME":"v2.0.0"},
                           {"GITHUB_EVENT_NAME":"workflow_dispatch"},{"GITHUB_SHA":"d"*40}):
                with self.subTest(change=change),self.assertRaises(ValueError):p.binding(env|change,SOURCE)

    def test_exact_lightweight_tag_and_master_ancestry_commands(self):
        # Only the exact native Git call contract on synthetic results.
        # The real hosted tag run checks its own already-fetched refs.
        env={"GITHUB_REF":"refs/tags/v1.3.0","GITHUB_SHA":SOURCE}
        workspace=ROOT.parents[1]
        master="b"*40
        expected=[["git","cat-file","-t",env["GITHUB_REF"]],
                  ["git","rev-parse","--verify",env["GITHUB_REF"]],
                  ["git","rev-parse","--verify","refs/remotes/origin/master^{commit}"],
                  ["git","merge-base","--is-ancestor",SOURCE,master]]
        def completed(args,stdout=b""):
            return subprocess.CompletedProcess(args,0,stdout=stdout)
        replies=[completed(expected[0],b"commit\n"),completed(expected[1],(SOURCE+"\n").encode()),
                 completed(expected[2],(master+"\n").encode()),completed(expected[3])]
        with patch.object(p.subprocess,"run",side_effect=replies) as run:
            self.assertIsNone(p.release_tag_checkout(env,workspace,SOURCE))
            self.assertEqual([call.args[0] for call in run.call_args_list],expected)
            self.assertTrue(all(call.kwargs["cwd"]==workspace and call.kwargs["check"] is True
                                for call in run.call_args_list))
        with patch.object(p.subprocess,"run",return_value=completed(expected[0],b"tag\n")):
            with self.assertRaises(ValueError):p.release_tag_checkout(env,workspace,SOURCE)
        with patch.object(p.subprocess,"run",side_effect=[replies[0],completed(expected[1],(master+"\n").encode())]):
            with self.assertRaises(ValueError):p.release_tag_checkout(env,workspace,SOURCE)
        with patch.object(p.subprocess,"run",side_effect=[*replies[:3],subprocess.CalledProcessError(1,expected[3])]):
            with self.assertRaises(subprocess.CalledProcessError):p.release_tag_checkout(env,workspace,SOURCE)

    def test_pre_post_same_actual_role_receipt_bound(self):
        before={"identity":p.binding(ENV,SOURCE),"materialSHA256":p.PIN,"nodePhysicalMatch":True,
                "stockPhysicalFilesMatched":1927,"npmCliSHA256":"a"*64,"npxCliSHA256":"b"*64}
        p.require_same_receipt(before,before)
        for field,value in (("identity",p.binding(ENV|{"GITHUB_RUN_ATTEMPT":"2"},SOURCE)),
                            ("nodePhysicalMatch",False),("stockPhysicalFilesMatched",1926),("npmCliSHA256","e"*64)):
            with self.subTest(field=field),self.assertRaises(ValueError):p.require_same_receipt(before,before|{field:value})
        with self.assertRaises(ValueError):p.require_same_receipt(before|{"extra":"NEVER OUTPUT"},before|{"extra":"NEVER OUTPUT"})
    def test_safe_cli_unknown_and_no_risk_acceptance(self):
        out=io.StringIO()
        with contextlib.redirect_stdout(out),patch.object(p,"current_git_head",side_effect=AssertionError("must not run git")):
            self.assertEqual(p.main(["post"],ENV|{"GITHUB_SHA":"PRIVATE-MARKER"}),0)
        d=json.loads(out.getvalue())
        self.assertFalse(d["projectionAvailable"]);self.assertFalse(d["riskAccepted"])
        self.assertTrue(d["originalAuditGatePreserved"]);self.assertNotIn("PRIVATE-MARKER",out.getvalue())
    def test_master_exact_scope_and_unrelated_ref_blocked(self):
        master=ENV|{"GITHUB_EVENT_NAME":"push","GITHUB_REF":"refs/heads/master"}
        self.assertEqual(p.binding(master,SOURCE)["source"],SOURCE)
        for other in (master|{"GITHUB_REF":"refs/heads/other"},ENV|{"GITHUB_EVENT_NAME":"pull_request_target"}):
            with self.assertRaises(ValueError):p.binding(other,SOURCE)

    def test_reviewed_risk_all_exact_and_every_change_fails(self):
        policy=p.reviewed_policy(ROOT/"stock-npm11-reviewed-risk-r1.json")
        current=p.current_reviewed_pairs(M)
        self.assertEqual(len(current),42);self.assertEqual(len(EXPECTED),40)
        self.assertEqual({k:v for k,v in current.items() if k not in EXPECTED},p.audit_pair_roster(p.CURRENT_ADDITIONAL_PAIRS))
        self.assertTrue(all(current[k]==v for k,v in EXPECTED.items()))
        report=p.projection(p.binding(ENV,SOURCE),1927,144,144,current,5,2,current)
        report["samePreAndPostPhysicalIdentity"]=True
        role=policy["roleTreeSHA256"];blobs=policy["roleTreeBlobCount"];workflow=policy["verifyWorkflowSHA256"]
        tags=policy["officialFreshness"]["requiredTags"]
        actual=p.reviewed_risk_projection(report,1,policy,role,blobs,workflow,tags)
        self.assertEqual((actual["rawScannerExit"],actual["rawAdvisoryPairs"],actual["acceptedRiskPairs"]),(1,42,42))
        self.assertTrue(actual["riskAccepted"]);self.assertTrue(actual["otherAuditGatesUnchanged"])
        self.assertNotIn("GHSA-",json.dumps(actual))
        for k,v in (("allAdvisoryTuplesExact",False),("samePreAndPostPhysicalIdentity",False),("actualPairs",39),("actualPairs",40),("actualPairs",43),
                    ("nodePhysicalMatch",False),("riskAccepted",True),("stockPhysicalFilesMatched",1926)):
            with self.subTest(k=k),self.assertRaises(ValueError):p.reviewed_risk_projection(report|{k:v},1,policy,role,blobs,workflow,tags)
        # Equal-count changed or substituted exact current advisory tuples still fail.
        for mode in ("changed-modified","substituted-id","missing-new","extra-unknown"):
            changed=dict(current);k=next(iter(p.audit_pair_roster(p.CURRENT_ADDITIONAL_PAIRS)))
            if mode=="changed-modified":changed[k]="2027-01-01T00:00:00Z"
            elif mode=="substituted-id":changed[("glob","13.0.6","GHSA-aaaa-bbbb-cccc")]=changed.pop(k)
            elif mode=="missing-new":changed.pop(k)
            else:changed[("other","1.0.0","GHSA-aaaa-bbbb-cccc")]="2027-01-01T00:00:00Z"
            bad=p.projection(p.binding(ENV,SOURCE),1927,144,144,changed,5,2,current)
            bad["samePreAndPostPhysicalIdentity"]=True
            with self.subTest(mode=mode),self.assertRaises(ValueError):p.reviewed_risk_projection(bad,1,policy,role,blobs,workflow,tags)
        for args in ((2,role,blobs,workflow,tags),(1,"a"*64,blobs,workflow,tags),(1,role,blobs-1,workflow,tags),
                     (1,role,blobs,"b"*64,tags),(1,role,blobs,workflow,tags|{"latest":"12.2.4"})):
            with self.subTest(args=args),self.assertRaises(ValueError):p.reviewed_risk_projection(report,args[0],policy,args[1],args[2],args[3],args[4])

    def test_required_decision_errors_cannot_be_success(self):
        out=io.StringIO()
        with contextlib.redirect_stdout(out),patch.object(p,"current_git_head",side_effect=AssertionError("must not run git")):
            self.assertEqual(p.main(["decide"],ENV),1)
            self.assertEqual(p.main(["decide","2"],ENV),1)
            self.assertEqual(p.main(["decide","1"],ENV|{"GITHUB_SHA":"PRIVATE-MARKER"}),1)
        for line in out.getvalue().splitlines():
            d=json.loads(line);self.assertFalse(d["riskAccepted"]);self.assertFalse(d["projectionAvailable"])
        self.assertNotIn("PRIVATE-MARKER",out.getvalue())

    def test_real_role_tree_and_workflow_pins(self):
        policy=p.reviewed_policy(ROOT/"stock-npm11-reviewed-risk-r1.json")
        repo=ROOT.parents[1]
        head=p.current_git_head(repo)
        self.assertEqual(p.current_role_tree(repo,head),(policy["roleTreeSHA256"],policy["roleTreeBlobCount"]))
        self.assertEqual(p.bounded(repo/".github"/"workflows"/"verify.yml",128*1024,only_hash=True),policy["verifyWorkflowSHA256"])

if __name__=="__main__":unittest.main()
