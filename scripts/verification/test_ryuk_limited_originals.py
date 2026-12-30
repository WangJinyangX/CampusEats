import copy
from io import BytesIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import ryuk_limited_alpine as al
import ryuk_limited_originals as lim


def encoded(v):return json.dumps(v,separators=(",",":")).encode()
def altered(v,**kw):return dict(v,**kw)


class Once(unittest.TestCase):
    def test_exact_single_pull_request_update_attempt(self):
        good={"GITHUB_EVENT_NAME":"pull_request","GITHUB_JOB":"ryuk-upstream","RUNNER_ENVIRONMENT":"github-hosted",
              "RUNNER_OS":"Linux","GITHUB_RUN_ATTEMPT":"1","GITHUB_REPOSITORY":"WangJinyangX/CampusEats","GITHUB_REF":"refs/pull/26/merge"}
        base="b"*40;head="e"*40
        pr={"base":{"sha":base,"ref":"master","repo":{"full_name":good["GITHUB_REPOSITORY"]}},
            "head":{"sha":head,"ref":"feat/outbox-observability","repo":{"full_name":good["GITHUB_REPOSITORY"]}}}
        event={"action":"synchronize","number":26,"before":lim.OLD_HEAD,"after":head,"pull_request":pr}
        lim.one_update(event,good,[base,head])
        for changed in [altered(event,before=head),altered(event,number=27),altered(event,action="reopened"),
                        altered(event,pull_request=altered(pr,head=altered(pr["head"],repo={"full_name":"another/repo"})))]:
            with self.assertRaises(ValueError):lim.one_update(changed,good,[base,head])
        with self.assertRaises(ValueError):lim.one_update(event,altered(good,GITHUB_RUN_ATTEMPT="2"),[base,head])
        with self.assertRaises(ValueError):lim.one_update(event,good,[head,base])

    def test_complete_actual_test_event_vocabulary(self):
        for name in lim.NAMES:
            e={"Time":"2026-12-30T01:02:03.123456789Z","Action":"output","Package":lim.TARGET,"Test":name,
               "Output":"=== RUN   "+name+"\n"}
            lim.test_stream(encoded(e)+b"\n")
            lim.test_stream(encoded(altered(e,Output="    --- PASS: "+name+" (0.01s)\n"))+b"\n")
        x={"Time":"2026-12-30T01:02:03Z","Action":"output","Package":lim.TARGET}
        lim.test_stream(encoded(altered(x,Output="ok  \t"+lim.TARGET+"\t3.000s\n"))+b"\n")

    def test_test_output_not_a_log_conduit(self):
        x={"Time":"2026-12-30T01:02:03Z","Action":"output","Package":lim.TARGET,"Test":"TestReapContainer"}
        for output in ("https://host/user/real-business\n","PAYMENT_REF=private\n","unknown failure\n",
                       "=== RUN   TestReapContainer\nreal-user-data\n","some command with credentials\n"):
            with self.assertRaises(ValueError):lim.test_stream(encoded(altered(x,Output=output))+b"\n")
        good=altered(x,Output="=== RUN   TestReapContainer\n")
        for k,v in (("Extra","sensitive"),("Test","other"),("Package","private.module"),("Elapsed",True)):
            with self.assertRaises((KeyError,ValueError)):lim.test_stream(encoded(altered(good,**{k:v}))+b"\n")
        with self.assertRaises(ValueError):lim.test_stream(b'{"Action":"run","Action":"output"}\n')

    def test_missing_scope_fails_on_success_partial_only_validated_on_failure(self):
        with TemporaryDirectory() as td:
            w=Path(td).resolve();n="original-upstream.jsonl";data=encoded({"Time":"2026-12-30T03:04:05Z","Action":"start","Package":lim.TARGET})+b"\n"
            (w/n).write_bytes(data)
            (w/"upstream.stderr").write_text("private business data","utf8")
            self.assertEqual(lim.contents(w,"a"*40,"failure"),{"resolved/ryuk-run-once/"+n:data})
            with self.assertRaises(ValueError):lim.contents(w,"a"*40,"success")
            (w/n).write_bytes(b'{"unknown":"not permitted"}\n')
            with self.assertRaises(ValueError):lim.contents(w,"a"*40,"failure")

    def test_materials_are_the_actual_physical_cache_not_an_arbitrary_hash(self):
        q=("public.module","v1.0.0");floor={(q[0],"1.0.0")}; record={"mod":{"bytes":10,"sha256":"a"*64,"sum":"h1:"+"a"*43+"="}}
        rows=[{"coord":list(q),"files":record}]; raw={"before":rows,"after":rows,"selection":[]}
        with patch.object(lim,"approved_coordinates",return_value=(floor,floor,[])),patch.object(lim,"physical_coordinates",return_value=floor),patch.object(lim,"module_cache",return_value={q:record}):
            lim.materials(encoded(raw),Path("/unread"))
            for bad in (altered(raw,extra="creds"),altered(raw,before=[{"coord":list(q),"files":{"zip":{"bytes":1}}}]),
                        altered(raw,after=[{"coord":list(q),"files":record,"private":"account"}])):
                with self.assertRaises((KeyError,ValueError)):lim.materials(encoded(bad),Path("/unread"))

    def test_gcc_fields_must_match_real_same_host_even_when_unknown_text_satisfies_syntax(self):
        from types import SimpleNamespace
        from hashlib import sha256
        with TemporaryDirectory() as td:
            path=Path(td)/"gcc";path.write_bytes(b"synthetic-compiler")
            c={"package":"gcc-13-x86-64-linux-gnu: /usr/bin/x86_64-linux-gnu-gcc-13",
               "version":"x86_64-linux-gnu-gcc-13 (Ubuntu 13.3.0-6ubuntu2~24.04) 13.3.0","sha256":sha256(path.read_bytes()).hexdigest()}
            def output(cmd,**kwargs):
                return SimpleNamespace(stdout=c["package"].encode("ascii") if "-S" in cmd else c["version"].encode("ascii")+bytes([10])+b"second line")
            with patch.object(lim.subprocess,"run",side_effect=output):
                lim.bind_compiler(c,path)
                for bad in (altered(c,version=c["version"].replace("13.3.0-6ubuntu2~24.04","private-label")),
                            altered(c,package=c["package"].replace("13","14"))):
                    with self.assertRaises(ValueError):lim.bind_compiler(bad,path)

    def test_one_time_entry_rejects_any_nonactual_job_argument_before_inspecting_the_event(self):
        from types import SimpleNamespace
        import sealed_build_reports as seal
        ns=SimpleNamespace(source="a"*40,run="10",attempt="1",profile="ryuk-run-once")
        env={"GITHUB_REPOSITORY":"WangJinyangX/CampusEats","RUNNER_ENVIRONMENT":"github-hosted",
             "GITHUB_SHA":ns.source,"GITHUB_RUN_ID":ns.run,"GITHUB_RUN_ATTEMPT":ns.attempt}
        for name,v in (("GITHUB_SHA","b"*40),("GITHUB_RUN_ID","11"),("GITHUB_RUN_ATTEMPT","2")):
            with patch.dict(seal.os.environ,altered(env,**{name:v}),clear=True),patch.object(seal,"seal_payload",side_effect=AssertionError):
                with self.assertRaises(ValueError):seal.seal(ns)

    def test_resolver_roles_reject_modified_private_data_before_any_host_io(self):
        for val in ({"normal":{"private.path":["public.module","v1.0.0"]},"race":{},"vendors":[],"compiler":{}},
                    {"normal":{},"race":{},"vendors":[],"compiler":{},"debug":"unknown"}):
            with self.assertRaises(ValueError):lim.roles(encoded(val),Path("/unread"))

    def test_envelope_only_exact_members_public_receipt_never_file_content_or_opaque_logs(self):
        import argparse
        import tarfile
        import sealed_build_reports as seal
        with TemporaryDirectory() as td:
            w=Path(td).resolve();data=encoded({"Time":"2026-12-30T00:01:02Z","Action":"start","Package":lim.TARGET})+bytes([10])
            (w/"original-upstream.jsonl").write_bytes(data);(w/"upstream.stderr").write_bytes(b"DO-NOT-SEND")
            ns=argparse.Namespace(profile="ryuk-run-once",reports=w,out=w/"cipher",source="a"*40,run="23",attempt="1",state="failure",cert=w/"test")
            def inspect(cmd,check):
                original=Path(cmd[cmd.index("-in")+1])
                with tarfile.open(original) as tf:
                    self.assertEqual(set(tf.getnames()),{"manifest.json","resolved/ryuk-run-once/original-upstream.jsonl"})
                    self.assertEqual(tf.extractfile("resolved/ryuk-run-once/original-upstream.jsonl").read(),data)
                    self.assertNotIn(b"DO-NOT-SEND",tf.extractfile("manifest.json").read())
                Path(cmd[cmd.index("-out")+1]).write_bytes(b"test-ciphertext")
            with patch.object(seal,"pin"),patch.object(seal,"manifest",side_effect=AssertionError),patch.object(seal.subprocess,"run",side_effect=inspect):
                seal.seal_payload(ns)
            public=json.loads((ns.out/"receipt.json").read_bytes())
            self.assertEqual(public["format"],"campuseats-ryuk-once-v1");self.assertEqual(public["files"],1)
            self.assertEqual(set(x.name for x in ns.out.iterdir()),{"originals.cms","receipt.json"})
            self.assertNotIn(lim.TARGET,(ns.out/"receipt.json").read_text())


class Alpine(unittest.TestCase):
    def setup_rows(self):
        names=["busybox","alpine-baselayout"]+["public-pkg-"+str(i) for i in range(14)]
        cat={n:{"P":n,"V":"1.0-r0","C":"Q1"+"AA"*13+"A=","L":"MIT","paths":{"bin/"+n}} for n in names}
        u="00000000-0000-4000-8000-000000000000";layer={"DiffID":al.DIFFID,"Size":4096}
        cfg={"architecture":"amd64","config":{"Env":["PATH=/bin"]}}
        meta={"Size":4096,"OS":{"Family":"alpine","Name":al.VER},"ImageID":al.CONFIG,"DiffIDs":[al.DIFFID],"ImageConfig":cfg,"Layers":[layer]}
        def pkg(n):
            pid=n+"@1.0-r0"
            return {"ID":pid,"Name":n,"Version":"1.0-r0","Identifier":{"UID":"a"*16,"PURL":"pkg:apk/alpine/"+pid+"?arch=x86_64&distro="+al.VER},
                    "Arch":"x86_64","Layer":{"DiffID":al.DIFFID},"InstalledFiles":["bin/"+n],"AnalyzedBy":"apk"}
        rs={"Class":"os-pkgs","Target":al.CONFIG+" (alpine "+al.VER+")","Type":"alpine","Packages":[pkg(n) for n in names]}
        doc={"SchemaVersion":2,"Trivy":{"Version":"0.76.0"},"ReportID":u,"CreatedAt":"2026-12-30T06:05:04Z",
             "ArtifactID":"sha256:"+"9"*64,"ArtifactName":al.CONFIG,"ArtifactType":"container_image","Metadata":meta,"Results":[rs]}
        return cfg,cat,doc,meta,rs

    def test_official_package_identity_inventory_and_free_fields(self):
        cfg,cat,doc,meta,rs=self.setup_rows()
        self.assertEqual(len(al.trivy(encoded(doc),cfg,cat)[1]),16)
        for k,v in (("InstalledFiles",["home/real-account/customer.csv"]),("Maintainer","private user"),("Extra","sensitive")):
            row=altered(rs["Packages"][0],**{k:v})
            with self.assertRaises((KeyError,ValueError)):al.trivy(encoded(altered(doc,Results=[altered(rs,Packages=[row]+rs["Packages"][1:])])),cfg,cat)
        with self.assertRaises(ValueError):al.trivy(encoded(altered(doc,Results=[altered(rs,Packages=rs["Packages"][:-1])])),cfg,cat)
        with self.assertRaises(ValueError):al.trivy(encoded(altered(doc,Metadata=altered(meta,ImageConfig={"config":{"Env":["PRIVATE=secret"]}}))),cfg,cat)

    def test_secret_match_or_unknown_body_never_encapsulated(self):
        cfg,cat,doc,meta,rs=self.setup_rows()
        for key,data in (("Secrets",[{"Match":"sensitive"}]),("Vulnerabilities",[{"Description":"private diagnostic"}]),("CustomResources",[{}])):
            with self.assertRaises(ValueError):al.trivy(encoded(altered(doc,Results=[altered(rs,**{key:data})])),cfg,cat)
        with self.assertRaises(ValueError):al.trivy(encoded(altered(doc,Results=[rs,{"Class":"secret","Secrets":[]} ])),cfg,cat)

    def test_cdx_cross_binds_full_package_set_and_rejects_unreviewed_fields(self):
        cfg,cat,doc,m,rs=self.setup_rows();_,ps=al.trivy(encoded(doc),cfg,cat)
        root=next(iter(al.OROOT));uuid="11111111-1111-4111-8111-111111111111"
        comps=[{"type":"operating-system","name":"alpine","version":al.VER,"bom-ref":uuid,"properties":[]}]
        comps.extend({"type":"library","name":n,"version":q["Version"],"bom-ref":q["Identifier"]["PURL"],"purl":q["Identifier"]["PURL"],"properties":[]} for n,q in ps.items())
        c={"$schema":"http://cyclonedx.org/schema/bom-1.7.schema.json","bomFormat":"CycloneDX","specVersion":"1.7","version":1,
           "serialNumber":"urn:uuid:"+uuid,"metadata":{"timestamp":"2026-12-30T01:02:03Z","component":{"type":"container","name":al.CONFIG,"bom-ref":root,"properties":[]},
           "tools":{"components":[{"type":"application","manufacturer":{"name":"Aqua Security Software Ltd."},"group":"aquasecurity","name":"trivy","version":"0.76.0"}]}},
           "components":comps,"dependencies":[{"ref":root,"dependsOn":[uuid]}]}
        al.cdx(encoded(c),m,ps)
        for j in (altered(c,components=comps[:-1]),altered(c,vulnerabilities=[{"description":"free form"}]),
                  altered(c,dependencies=[{"ref":root,"dependsOn":["private-resource"]}]),altered(c,components=[altered(comps[0],annotations=["secret"])]+comps[1:])):
            with self.assertRaises((ValueError,KeyError)):al.cdx(encoded(j),m,ps)
