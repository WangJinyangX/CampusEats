import copy
from io import BytesIO
import json
from pathlib import Path
import tarfile
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from build_ryuk_alpine_fixture import loader_map, owned, retire, verified_installation_marker, verified_apk_version
from ryuk_alpine_materials import BUNDLE
from ryuk_cold_pull import PulledFixture
from ryuk_fixture_inventory import decode_db,expected_db,snapshot
from ryuk_fixture_oci import ident


def layer(names):
    out=BytesIO()
    with tarfile.open(fileobj=out,mode="w:") as t:
        for name,data in names:
            x=tarfile.TarInfo(name);x.size=len(data);t.addfile(x,BytesIO(data))
    return out.getvalue()


class PhysicalGate(unittest.TestCase):
    def setUp(self):
        self.lock=json.loads((BUNDLE/"alpine-rootfs-lock.json").read_bytes())
        self.config=ident(b"owned")
        self.tag="campuseats-ryuk-final:"+"a"*32
        self.current={"id":self.config,"layers":[ident(b"layer")],"tags":[self.tag],"refs":[]}

    def test_exact_actual_signed_apk_release_version(self):
        correct="apk-tools 3.0.15-r0, compiled for x86_64."
        self.assertTrue(verified_apk_version(correct,self.lock))
        for bad in ("apk-tools 3.0.15, compiled for x86_64.",
                    "apk-tools 3.0.15-r1, compiled for x86_64.",
                    "apk-tools 3.0.16-r0, compiled for x86_64.",
                    "apk-tools 3.0.15-r0, compiled for aarch64.",
                    correct+"\nextra",correct+" ",correct[:-1],True):
            with self.subTest(bad=bad),self.assertRaises(ValueError):verified_apk_version(bad,self.lock)
        for field,value in (("version","3.0.15-r1"),("arch","aarch64")):
            lock=copy.deepcopy(self.lock)
            next(x for x in lock["packages"] if x["package"]=="apk-tools")[field]=value
            with self.assertRaises(ValueError):verified_apk_version(correct,lock)
        lock=copy.deepcopy(self.lock);lock["packages"].append(next(x for x in lock["packages"] if x["package"]=="apk-tools"))
        with self.assertRaises(ValueError):verified_apk_version(correct,lock)

    def test_actual_first_device_marker_private_bounded_exact_and_single(self):
        good=b"#9 0.42 DOT7_APK_DEVICES_VERIFIED_RETIRED_V1"
        reject=b"#9 0.42 DOT7_APK_DEVICES_REJECTED_V1"
        with TemporaryDirectory() as d:
            root=Path(d).resolve()
            stdout=root/"build-private-build.stdout";stderr=root/"build-private-build.stderr"
            stdout.write_bytes(b"");stderr.write_bytes(good)
            self.assertEqual(verified_installation_marker(root),5)
            stdout.write_bytes(good);stderr.write_bytes(b"")
            self.assertEqual(verified_installation_marker(root),5)
            for a,b in ((b"",b""),(good,good),(good,reject),(b"",reject),
                        (b"RUN "+good,b""),(good+b" private path",b"")):
                stdout.write_bytes(a);stderr.write_bytes(b)
                with self.assertRaises(ValueError):verified_installation_marker(root)
            stdout.write_bytes(b"a"*(16*1024**2+1));stderr.write_bytes(good)
            with self.assertRaises(ValueError):verified_installation_marker(root)

    def test_full_installed_db_identifies_signed_packages(self):
        expected=expected_db(self.lock)
        data="\n\n".join("\n".join(k+":"+v for k,v in row.items()) for row in expected.values())
        self.assertEqual(decode_db(data.encode()),expected)
        for bad in (data+"\nP:repeated",data+"\n\n"+data.split("\n\n")[0],data.replace("P:","X:",1)):
            with self.assertRaises(ValueError):decode_db(bad.encode())

    def test_layer_view_honors_whiteouts_never_extracts_to_host(self):
        a=layer([("bin/a",b"old"),("etc/a",b"old"),("etc/b",b"old")])
        b=layer([("bin/.wh.a",b""),("etc/.wh..wh..opq",b""),("etc/c",b"new")])
        tree=snapshot(SimpleNamespace(layers=[a,b]))
        self.assertEqual(set(tree),{"etc/c"});self.assertEqual(tree["etc/c"][-1],b"new")
        for bad in ([("../foo",b"x")],[("same",b"a"),("same",b"b")],[("etc/.wh.a",b"unexpected")],[("etc/.wh.a",b""),("etc/.wh.a",b"")]):
            with self.assertRaises(ValueError):snapshot(SimpleNamespace(layers=[layer(bad)]))

    def test_actual_loader_paths_cover_all_six_physical_elfs(self):
        spec=self.lock["bootstrapDynamic"]
        def line(name,path):return name+" => /"+path+" (0x7f22)"
        rows=["/lib/ld-musl-x86_64.so.1 (0x7f11)"]
        for n,r in spec["regular"].items():
            if r["soname"]:
                alias=next((k for k,v in spec["links"].items() if str(Path(k).parent/v["target"]).replace("\\","/")==n),n)
                rows.append(line(r["soname"][0],alias))
        self.assertEqual(set(loader_map("\n".join(rows),spec)),set(spec["regular"])-{"sbin/apk"})
        for bad in ("\n".join(rows[:-1]),"\n".join(rows+["other => /usr/lib/provider.so (0x7)"]),"\n".join(rows+["bad text"])):
            with self.assertRaises(ValueError):loader_map(bad,spec)

    def test_preexisting_or_other_alias_or_consumer_never_retired(self):
        for bad,base,answer in ((self.current,{self.config},""),({**self.current,"tags":[self.tag,"other"]},set(),""),
                                ({**self.current,"refs":["external"]},set(),""),(self.current,set(),"consumer")):
            with patch("build_ryuk_alpine_fixture.docker",side_effect=lambda *a:"daemon" if a[0]=="info" else answer),self.assertRaises(ValueError):
                owned("daemon",self.tag,bad,base)

    def test_only_known_tag_nonforced_no_prune(self):
        current=copy.deepcopy(self.current)
        calls=[]
        def d(*args):
            calls.append(args)
            if args[0]=="info":return "daemon"
            if args[:2]==("image","ls"):return "" if any(a[:2]==("image","rm") for a in calls) else self.config
            return ""
        with patch("build_ryuk_alpine_fixture.docker",side_effect=d),patch("build_ryuk_alpine_fixture.detail",return_value=current):
            retire("daemon",self.tag,set(),current)
        self.assertEqual([x for x in calls if x[:2]==("image","rm")],[("image","rm","--no-prune",self.tag)])
        with patch("build_ryuk_alpine_fixture.docker",return_value=self.config),patch("build_ryuk_alpine_fixture.detail",return_value=current),self.assertRaises(ValueError):
            retire("daemon",self.tag,set(),None)

    def test_cold_only_if_exact_ref_missing_not_generic_failure(self):
        f=self.fixture()
        with patch("ryuk_cold_pull.daemon_roots",return_value=set()):
            good=SimpleNamespace(returncode=1,stdout="[]",stderr="Error response from daemon: No such image: "+f.src.ref)
            with patch("ryuk_cold_pull.subprocess.run",return_value=good):f.cold_identity()
            with patch("ryuk_cold_pull.subprocess.run",return_value=SimpleNamespace(returncode=1,stdout="",stderr="permission denied")),self.assertRaises(ValueError):
                f.cold_identity()
        for root in (self.config,f.image.manifest,f.image.engine_id):
            with patch("ryuk_cold_pull.daemon_roots",return_value={root}),self.assertRaises(ValueError):f.cold_identity()
        with patch("ryuk_cold_pull.daemon_roots",return_value={ident(b"existing-index")}),patch(
                "ryuk_cold_pull.docker",return_value=json.dumps(f.image.diff_ids)),self.assertRaises(ValueError):f.cold_identity()

    def fixture(self):
        f=PulledFixture.__new__(PulledFixture);f.daemon="daemon";f.prior=set();f.pulled_id=None
        f.image=SimpleNamespace(config_id=self.config,manifest=ident(b"served-leaf"),engine_id=ident(b"unserved-build-index"),
                                diff_ids=[ident(b"layer")])
        f.src=SimpleNamespace(ref="127.0.0.1:56433/campuseats/ryuk-fixture@"+f.image.manifest)
        return f

    def test_signed_served_leaf_not_original_unserved_build_index_or_unrelated_ref(self):
        f=self.fixture();info={"id":f.image.manifest,"layers":f.image.diff_ids,"tags":[],"refs":[f.src.ref]}
        for val,want in [(self.config,True),(f.image.manifest,True),(f.image.engine_id,False),(ident(b"other"),False)]:
            f.pulled_id=None
            with patch.object(f,"same"),patch("ryuk_cold_pull.detail",return_value=dict(info,id=val)):
                if want:self.assertEqual(f.confirmed_pull()["id"],val)
                else:
                    with self.assertRaises(ValueError):f.confirmed_pull()
        for bad in (dict(info,refs=["another"]),dict(info,layers=[ident(b"wrong")])):
            with patch.object(f,"same"),patch("ryuk_cold_pull.detail",return_value=bad),self.assertRaises(ValueError):f.confirmed_pull()

    def test_no_daemon_trust_change_or_unrelated_tag_deletion(self):
        f=self.fixture()
        for cfg,ok in [(["127.0.0.0/8"],True),([],False),(["127.0.0.2/32"],False)]:
            with patch.object(f,"same"),patch("ryuk_cold_pull.docker",return_value=json.dumps(cfg)),patch.object(f,"cold_identity") as cold:
                if ok:f.cold();cold.assert_called_once()
                else:
                    with self.assertRaises(ValueError):f.cold()
                    cold.assert_not_called()
        with patch.object(f,"same"),patch.object(f,"ref_absent",return_value=False),patch.object(f,"confirmed_pull",
                return_value={"id":self.config,"refs":[f.src.ref,"other"],"tags":[]}),patch("ryuk_cold_pull.docker") as d:
            with self.assertRaises(ValueError):f.retire()
            d.assert_not_called()
