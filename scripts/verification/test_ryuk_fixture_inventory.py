import copy
from io import BytesIO
import json
from pathlib import Path
import tarfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock,patch

from build_ryuk_alpine_fixture import loader_map, owned, retire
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
        for bad in ([("../foo",b"x")],[("same",b"a"),("same",b"b")],[("etc/.wh.a",b"unexpected")]):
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
        f=PulledFixture.__new__(PulledFixture);f.daemon="daemon";f.image=SimpleNamespace(config_id=self.config)
        f.src=SimpleNamespace(ref="127.0.0.1:56433/campuseats/ryuk-fixture@"+ident(b"manifest"))
        with patch("ryuk_cold_pull.docker",return_value="daemon"),patch("ryuk_cold_pull.daemon_roots",return_value=set()):
            good=SimpleNamespace(returncode=1,stdout="[]",stderr="Error response from daemon: No such image: "+f.src.ref)
            with patch("ryuk_cold_pull.subprocess.run",return_value=good):f.cold()
            with patch("ryuk_cold_pull.subprocess.run",return_value=SimpleNamespace(returncode=1,stdout="",stderr="permission denied")),self.assertRaises(ValueError):
                f.cold()
        with patch("ryuk_cold_pull.docker",return_value="daemon"),patch("ryuk_cold_pull.daemon_roots",return_value={self.config}),self.assertRaises(ValueError):
            f.cold()
