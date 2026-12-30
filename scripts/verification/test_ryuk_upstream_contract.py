from copy import deepcopy
import json
from pathlib import Path
import unittest

from ryuk_upstream_contract import CONFIG, TARGET, checked_runner, immutable_test_asset, locked_graph, qualified_tests, results
from toxiproxy_provenance import public_mod


class IsolatedUpstreamTest(unittest.TestCase):
    def events(self):
        vals = sorted(qualified_tests())
        events=[{"Action":act,"Test":n,"Package":TARGET} for n in vals for act in ("run","pass")]
        return events+[{"Action":"pass","Package":TARGET}]

    def summary(self, events, code=0):
        return results([json.dumps(e) for e in events],code)

    def test_all_original_and_dynamic_pass(self):
        rows=self.events(); summary=self.summary(rows)
        self.assertEqual(len(qualified_tests()),41)
        self.assertEqual((summary["expected"],summary["started"],summary["passed"]),(41,41,41))
        self.assertTrue(summary["allOriginalTests"])
        for name in ["TestReapContainer","TestReapImage","TestReapNetwork","TestReapVolume",
                     "Test_loadConfig/invalid-RYUK_SHUTDOWN_TIMEOUT","Test_newReaper_Run/image-remove-error"]:
            self.assertIn(name,qualified_tests())

    def test_missing_skip_failure_duplicate_unknown_refused(self):
        rows=self.events()
        self.assertFalse(self.summary(rows[1:])["allOriginalTests"])
        broken=deepcopy(rows);broken[1]["Action"]="skip"
        self.assertFalse(self.summary(broken)["allOriginalTests"])
        self.assertFalse(self.summary(rows,1)["allOriginalTests"])
        for e in (rows[0],{**rows[0],"Test":"invented"},{**rows[0],"Package":"elsewhere"}):
            with self.assertRaises(ValueError):self.summary([*rows,e])

    def test_only_actual_image_gets_pinned(self):
        data=b'testImage        = "alpine:latest"\nfoo := archive.Tar("testdata", compression.None)\n'
        ref="127.0.0.1:54321/campuseats/ryuk-fixture@sha256:"+"a"*64
        result=immutable_test_asset(data,ref)
        self.assertIn(ref.encode(),result);self.assertNotIn(b"alpine:latest",result)
        self.assertIn(b'"testdata"',result)
        for bad in (data*2,data.replace(b"testdata",b"testresources"),data.replace(b"latest",b"edge")):
            with self.assertRaises(ValueError):immutable_test_asset(bad,ref)
        for invalid in ("alpine:latest",ref.replace("127.0.0.1","other"),ref.replace("54321","65536"),ref.replace("54321","81")):
            with self.assertRaises(ValueError):immutable_test_asset(data,invalid)
        self.assertRegex(CONFIG,r"^sha256:[0-9a-f]{64}$")

    def test_runner_identity_is_not_a_desktop_permission(self):
        git="d"*40;root=Path("/bound")
        env=dict(RUNNER_ENVIRONMENT="github-hosted",GITHUB_ACTIONS="true",GITHUB_JOB="ryuk-upstream",
                 GITHUB_REPOSITORY="WangJinyangX/CampusEats",RUNNER_OS="Linux",RUNNER_ARCH="X64",
                 GITHUB_WORKSPACE=str(root),GITHUB_SHA=git,GITHUB_RUN_ID="12",GITHUB_RUN_ATTEMPT="1")
        checked_runner(env,"x86_64",root,git,"unix:///var/run/docker.sock","abcdabcd")
        for k,v in {"RUNNER_ENVIRONMENT":"self-hosted","GITHUB_JOB":"other","DOCKER_HOST":"tcp://other",
                    "DOCKER_CONTEXT":"remote","GITHUB_RUN_ATTEMPT":"0","GITHUB_SHA":"x"*40}.items():
            with self.subTest(key=k),self.assertRaises(ValueError):
                checked_runner({**env,k:v},"x86_64",root,git,"unix:///var/run/docker.sock","abcdabcd")

    def test_selected_source_needs_physical_identity(self):
        spec={"selected":[{"module":"example","version":"v1","zipSha256":"a","goModSha256":"b","sum":"c","goModSum":"d"}]}
        d={("example","v1"):{"archiveSha256":"a","goModSha256":"b","Sum":"c","GoModSum":"d"}}
        locked_graph(d,spec)
        for wrong in ({},{**d,("unknown","v0"):next(iter(d.values()))},{("example","v1"):{**d["example","v1"],"archiveSha256":"e"}}):
            with self.assertRaises(ValueError):locked_graph(wrong,spec)

    def test_foreign_sentinel_absence_owner_and_daemon_fail_closed(self):
        from unittest.mock import patch
        from run_ryuk_upstream import Sentinels
        s=Sentinels(Path("/unused"),"stable-daemon")
        s.ids={"network":"a"*64}
        def fake(*args):
            if args[0]=="info":return "stable-daemon"
            if "inspect" in args:return s.ids["network"]+" wrong-owner"
            raise AssertionError("must not remove foreign engine objects")
        with patch("run_ryuk_upstream.d",side_effect=fake),self.assertRaises(ValueError):s.retire()
        with patch("run_ryuk_upstream.d",return_value="changed-daemon"),self.assertRaises(ValueError):s.validate("network")

    def test_only_exact_alpine_rootfs_is_accepted(self):
        from unittest.mock import Mock, patch
        from ryuk_cold_pull import PulledFixture
        from ryuk_upstream_contract import DIFFID
        f=PulledFixture.__new__(PulledFixture);f.daemon="test-only"; f.pulled_id=None
        f.image=Mock(config_id=CONFIG,diff_ids=[DIFFID]);f.src=Mock(ref="test-ref")
        obj={"id":CONFIG,"os":"linux","arch":"amd64","refs":["test-ref"],"layers":[DIFFID]}
        with patch("ryuk_cold_pull.docker",return_value="test-only"),patch("ryuk_cold_pull.detail",return_value=obj):
            self.assertEqual(f.validate()["layers"],[DIFFID])
        for wrong in ({"layers":["sha256:"+"0"*64]},{"id":"sha256:"+"0"*64},{"refs":["old-ref"]}):
            with patch("ryuk_cold_pull.docker",return_value="test-only"),patch("ryuk_cold_pull.detail",return_value={**obj,**wrong}),self.assertRaises(ValueError):
                f.validate()

    def test_daemon_inventory_requires_every_original_resource_and_only_the_alpine_addition(self):
        from run_ryuk_upstream import private_initial, post_state
        baseline={"containers":set(),"volumes":set(),"networks":{c*64+" "+name for c,name in
                  (("a","bridge"),("b","host"),("c","none"))},"images":{"sha256:"+"9"*64}}
        private_initial(baseline)
        after={**baseline,"images":baseline["images"]|{CONFIG}}
        self.assertTrue(post_state(baseline,after,True,CONFIG)["daemonRetirementMatched"])
        for k,v in {"containers":{"hidden"},"volumes":{"left"},"networks":{"replacement"},
                    "images":{CONFIG,"sha256:"+"0"*64}}.items():
            with self.subTest(k=k):
                self.assertFalse(post_state(baseline,{**after,k:v},True,CONFIG)["daemonRetirementMatched"])
        self.assertFalse(post_state(baseline,baseline,True,CONFIG)["daemonRetirementMatched"])
        self.assertTrue(post_state(baseline,baseline,False,CONFIG)["daemonRetirementMatched"])
        with self.assertRaises(ValueError):private_initial({**baseline,"volumes":{"belongs-to-someone"}})

    def test_broad_downloads_and_package_roles_are_not_interchangeable(self):
        spec=json.loads((Path(__file__).resolve().parents[1]/"test-fixtures/ryuk/source-lock.json").read_bytes())
        def source_row(r):
            return {"archiveSha256":r["zipSha256"], "goModSha256":r["goModSha256"], "Sum":r["sum"],"GoModSum":r["goModSum"]}
        actual={(r["module"],r["version"]):source_row(r) for r in spec["selected"]}
        required=("google.golang.org/grpc","v1.67.0")
        self.assertIn(required,actual)
        locked_graph(actual,spec)
        for extra in (False,True):
            altered=dict(actual)
            if extra: altered[("google.golang.org/unknown","v1.0.0")]=actual[required]
            else: del altered[required]
            with self.assertRaises(ValueError):locked_graph(altered,spec)

    def test_only_the_pinned_additional_public_test_namespace(self):
        self.assertEqual(public_mod("gotest.tools/v3","v3.5.2"),("gotest.tools/v3","v3.5.2"))
        for n,v in (("gotest.tools/v4","v3.5.2"),("gotest.tools/v3","v3.5.3")):
            with self.assertRaises(ValueError):public_mod(n,v)


if __name__=="__main__":unittest.main()
