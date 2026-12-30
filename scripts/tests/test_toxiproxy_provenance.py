import json
from pathlib import Path
import sys
import unittest
import zipfile
import tempfile
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"verification"))
import toxiproxy_provenance as t
from build_toxiproxy import source_proof, source_tree, verified_tool
from audit_maven_advisories import public_coords
import toxiproxy_maintenance as maintenance


class Proxy(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.spec=json.loads(t.SPEC.read_bytes())

    def sample(self,name):
        s=self.spec; b=s["binary"][name]
        return "\n".join([name+": "+s["tool"]["version"],"\tpath\t"+b["package"],"\tmod\t"+"\t".join([s["module"],s["version"],s["sourceSum"]])]
            +["\tdep\t"+"\t".join([dep,*v]) for dep,v in b["linked"].items()]
            +["\tbuild\t"+x for x in ["-compiler=gc","-buildmode=exe","CGO_ENABLED=0","GOOS=linux","GOARCH=amd64","GOAMD64=v1"]])

    def test_both_program_identities(self):
        for n,record in self.spec["binary"].items():
            valid=self.sample(n)
            self.assertEqual(t.linked(valid,self.spec,n)["linked"],record["linked"])
            for bad in (valid.replace("go1.27.5","go1.27.2"), valid.replace("CGO_ENABLED=0","CGO_ENABLED=1"),
                        valid.replace(record["package"],"main"),valid.replace(self.spec["sourceSum"],"(devel)"),
                        valid.replace("github.com/prometheus/common","github.com/other/project"),valid+"\n\t=>\tother@v1"):
                with self.subTest(n=n),self.assertRaises(ValueError):t.linked(bad,self.spec,n)

    def test_maintained_binary_records_explicit_local_root_and_selected_linked_versions(self):
        lock=json.loads(maintenance.PROFILE.read_bytes())
        profile=maintenance.build_profile(self.spec,lock)
        for name in self.spec["binary"]:
            official=self.sample(name)
            maintained=official.replace("\tmod\t"+"\t".join([self.spec["module"],self.spec["version"],self.spec["sourceSum"]]),
                                        "\tmod\t"+self.spec["module"]+"\t(devel)")
            for module,old in self.spec["binary"][name]["linked"].items():
                new=profile["binary"][name]["linked"][module]
                maintained=maintained.replace("\tdep\t"+"\t".join([module,*old]),"\tdep\t"+"\t".join([module,*new]))
            self.assertEqual(t.linked(maintained,profile,name,maintained=True)["actualMain"],[self.spec["module"],"(devel)"])
            with self.assertRaises(ValueError):t.linked(official,profile,name,maintained=True)
            with self.assertRaises(ValueError):t.linked(maintained,self.spec,name)
            with self.assertRaises(ValueError):t.linked(maintained.replace("v0.50.0","v0.48.0"),profile,name,maintained=True)

    def test_maintained_source_graph_cannot_lose_a_zip_or_a_legal_notice(self):
        import hashlib
        with tempfile.TemporaryDirectory() as name:
            d=Path(name);z=d/"input.zip";k=("github.com/test/fixture","v1.0.0")
            data=b"original legal notice"; modsha="1"*64; h1=self.spec["goModSum"]
            with zipfile.ZipFile(z,"w") as archive: archive.writestr(k[0]+"@"+k[1]+"/LICENSE",data)
            lock={"selected":[{"module":k[0],"version":k[1],"zipBytes":z.stat().st_size,"zipSha256":t.sha(z),"sum":h1,
                    "modSha256":modsha,"modSum":h1,"licenseFiles":{"LICENSE":hashlib.sha256(data).hexdigest()}}]}
            actual={k:{"archiveSha256":t.sha(z),"Sum":h1,"goModSha256":modsha,"GoModSum":h1}}
            raw=json.dumps({"Path":k[0],"Version":k[1],"Zip":str(z)})
            out=d/"notices";maintenance.checked_sources(actual,lock,raw,out);self.assertIn(data,out.read_bytes())
            with self.assertRaises(ValueError):maintenance.checked_sources({},lock,raw,d/"missing")
            lock["selected"][0]["licenseFiles"]["LICENSE"]="0"*64
            with self.assertRaises(ValueError):maintenance.checked_sources(actual,lock,raw,d/"altered")

    def test_dynamic_upstream_results_cannot_skip_disappear_or_reuse_a_name(self):
        cases=["Root"]+["Root/case-"+str(i) for i in range(175)]
        events=[{"Action":a,"Package":"pkg","Test":n} for n in cases for a in ("run","pass")]
        final={"Action":"pass","Package":"pkg"}
        def result(xs):return maintenance.original_test_events((json.dumps(x) for x in xs),{"pkg":["Root"]})[-1]
        self.assertTrue(result(events+[final]))
        self.assertFalse(result(events[:-2]+[final]))
        self.assertFalse(result(events[:-1]+[{**events[-1],"Action":"skip"},final]))
        with self.assertRaises(ValueError):result(events+[events[-1],final])

    def test_sources_refuse_changed_materials_and_tools(self):
        with tempfile.TemporaryDirectory() as d:
            work=Path(d);tar=work/"wrong.tar.gz";tar.write_bytes(b"wrong")
            with self.assertRaises(ValueError):verified_tool(tar,work,self.spec)
            with self.assertRaises(ValueError):source_proof(self.spec,{"Path":"x","Version":"x","Sum":"x","GoModSum":"x"})
            # Even if the module sums are exact the official git ref must still match.
            info=work/"info";info.write_text('{"Origin":{"Hash":"wrong"}}')
            fake=b"public-test-source";tar.write_bytes(fake)
            import hashlib
            small=dict(self.spec,sourceArchiveBytes=len(fake),sourceArchiveSha256=hashlib.sha256(fake).hexdigest())
            with self.assertRaises(ValueError):source_proof(small,{"Path":self.spec["module"],"Version":self.spec["version"],
                   "Sum":self.spec["sourceSum"],"GoModSum":self.spec["goModSum"],"Dir":str(work),"Info":str(info),"Zip":str(tar)})

    def test_tools_and_test_packages_in_scope(self):
        s=self.spec
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            for sub,mod in [("src/cmd/vendor","rsc.io/markdown"),("src/vendor","golang.org/x/net")]:
                path=root/sub;path.mkdir(parents=True);(path/"modules.txt").write_text("# "+mod+" v1.2.3\n")
            self.assertEqual(t.tool_modules(root),{("rsc.io/markdown","v1.2.3"),("golang.org/x/net","v1.2.3")})
        items=[{"ImportPath":s["binary"][n]["package"],"Module":{"Main":True,"Path":s["module"]}} for n in s["binary"]]
        stream=lambda rows:"\n".join(json.dumps(r) for r in rows)
        self.assertEqual(len(t.actual_packages(stream(items),{},s)),2)
        for extra in ({"ImportPath":"unexpected"},{"ImportPath":"foo","Module":{"Path":"x","Version":"v1"}},{"ImportPath":"x","Incomplete":True}):
            with self.assertRaises(ValueError):t.actual_packages(stream(items+[extra]),{},s)
        self.assertEqual(public_coords([{"name":"stdlib","version":"1.27.5"},{"name":"golang.org/x/sys","version":"v0.48.0"}],"Go"),[("golang.org/x/sys","0.48.0"),("stdlib","1.27.5")])

    def test_physical_source_after_build_or_tests(self):
        with tempfile.TemporaryDirectory() as name:
            root=Path(name); path=root/"code";path.mkdir()
            file=path/"main.go";file.write_bytes(b"public")
            z=root/"module.zip"
            with zipfile.ZipFile(z,"w") as output:output.writestr("public.git/repo@v1.0.0/main.go",b"public")
            self.assertEqual(len(source_tree(z,path,"public.git/repo","v1.0.0")),64)
            file.write_bytes(b"change")
            with self.assertRaises(ValueError):source_tree(z,path,"public.git/repo","v1.0.0")
            file.write_bytes(b"public");(path/"extra.go").write_bytes(b"new")
            with self.assertRaises(ValueError):source_tree(z,path,"public.git/repo","v1.0.0")
    def test_real_descriptor_only_input_retained_and_bad_archive_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);p=root/"github.com/!shopify/toxiproxy/v2/@v";p.mkdir(parents=True)
            (p/"v2.13.0.mod").write_bytes(b"module spec")
            (p/"v2.13.0.info").write_text('{"Version":"v2.13.0"}')
            obs=t.module_cache(root);self.assertEqual(set(obs),{("github.com/Shopify/toxiproxy/v2","v2.13.0")})
            t.bind_cache(obs,obs,{},self.spec)
            (p/"v2.13.0.zip").write_bytes(b"unexpected")
            with self.assertRaises(ValueError):t.bind_cache(obs,t.module_cache(root),{},self.spec)
            (p/"v2.13.0.mod").write_bytes(b"mutated")
            with self.assertRaises(ValueError):t.bind_cache(obs,t.module_cache(root),{},self.spec)
            (p/"v2.13.0.info").write_text('{"Version":"v2.13.1"}')
            with self.assertRaises(ValueError):t.module_cache(root)
    def test_alt_sum_preserves_every_original_and_only_adds_real_material(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);src=root/"src";src.mkdir()
            some=self.spec["sourceSum"];other=self.spec["goModSum"];pair=("github.com/Shopify/toxiproxy/v2","v2.13.0")
            original=f"{pair[0]} {pair[1]} {some}\n";(src/"go.sum").write_text(original);(src/"go.mod").write_text("module example\n")
            mod=t.resolution_overlay(src,root);active=mod.with_suffix(".sum")
            active.write_text(original+f"{pair[0]} {pair[1]}/go.mod {other}\n")
            cache={pair:{"mod":{"sum":other,"sha256":"a"*64}}}
            self.assertEqual(len(t.overlay_proof(src,mod,cache)["additions"]),1)
            with self.assertRaises(ValueError):t.overlay_proof(src,mod,{})
            active.write_text(f"{pair[0]} {pair[1]} {other}\n")
            with self.assertRaises(ValueError):t.overlay_proof(src,mod,cache)
            active.write_text(original);mod.write_text("module changed\n")
            with self.assertRaises(ValueError):t.overlay_proof(src,mod,cache)
    def test_history_and_effective_ledgers_are_separately_bound(self):
        lock=json.loads(maintenance.PROFILE.read_bytes())
        history=maintenance.HISTORY
        active=maintenance.SPEC.with_name("toxiproxy-maintained.sum")
        self.assertEqual((len(t.sums(history)),len(t.sums(active))),(115,103))
        self.assertEqual((t.sha(history),t.sha(active)),
                         (lock["historicalMaintainedSumSha256"],lock["maintainedSumSha256"]))
        self.assertLessEqual(t.sums(active).items(),t.sums(history).items())
        with tempfile.TemporaryDirectory() as tmp:
            src=Path(tmp);original=src/"go.sum";historical=src/"historical.sum";effective=src/"effective.sum"
            row="github.com/example/dependency v1.2.3";stale="github.com/example/history v1.0.0"
            h1=self.spec["sourceSum"];hmod=self.spec["goModSum"]
            old=f"{stale} {h1}\n"
            current=f"{row} {h1}\n{row}/go.mod {hmod}\n"
            original.write_text(old);historical.write_text(old+current);effective.write_text(current)
            policy={"historicalMaintainedSumSha256":t.sha(historical),"maintainedSumSha256":t.sha(effective),
                    "selected":[{"module":"github.com/example/dependency","version":"v1.2.3","sum":h1,"modSum":hmod}]}
            proof=maintenance.ledger_proof(src,effective,policy,historical)
            self.assertEqual((proof["historicalNonEffectiveRows"],proof["officialNonEffectiveRows"]),(1,1))
            historical.write_text(current)
            with self.assertRaises(ValueError):maintenance.ledger_proof(src,effective,policy,historical)
            with self.assertRaises(ValueError):maintenance.ledger_proof(src,effective,{**policy,"historicalMaintainedSumSha256":t.sha(historical)},historical)
            historical.write_text(old+current)
            effective.write_text(f"{row} {h1}\n")
            with self.assertRaises(ValueError):maintenance.ledger_proof(src,effective,{**policy,"maintainedSumSha256":t.sha(effective)},historical)
            effective.write_text(current+f"{stale}/go.mod {hmod}\n")
            with self.assertRaises(ValueError):maintenance.ledger_proof(src,effective,{**policy,"maintainedSumSha256":t.sha(effective)},historical)

    def test_private_modules_not_uploaded(self):
        for name in ("internal.example/a","../project","github.com/../../user"):
            with self.assertRaises(ValueError): public_coords([{"name":name,"version":"v1.0.0"}],"Go")
if __name__=="__main__":unittest.main()
