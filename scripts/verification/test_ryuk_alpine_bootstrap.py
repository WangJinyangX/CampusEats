import copy
from io import BytesIO
import json
import tarfile
import unittest

from ryuk_alpine_bootstrap import FILES, LINKS, bootstrap, elf_identity, graph
from ryuk_alpine_materials import BUNDLE


class DynamicBootstrap(unittest.TestCase):
    def setUp(self):
        self.lock=json.loads((BUNDLE/"alpine-rootfs-lock.json").read_bytes())
        self.spec=self.lock["bootstrapDynamic"]
        self.versions={v["package"]:v["version"] for v in self.lock["packages"]}

    def test_original_provider_closure_exact(self):
        self.assertEqual(len(graph(self.spec)),5)
        self.assertEqual(len(FILES),6)
        self.assertEqual(len(LINKS),2)
        self.assertEqual(set(FILES.values())-set(self.versions),set())
        self.assertNotIn("apk-tools-static",self.versions)

    def test_wrong_loader_source_missing_and_unknown_rejected(self):
        for change in (lambda s:s["regular"]["sbin/apk"].update(interp=["/usr/lib/another-loader"]),
                       lambda s:s["regular"].pop("usr/lib/libssl.so.3"),
                       lambda s:s["regular"]["usr/lib/libapk.so.3.0.0"]["needed"].append("libother.so.1"),
                       lambda s:s["regular"]["usr/lib/libssl.so.3"].update(provider="other"),
                       lambda s:s["links"]["usr/lib/libz.so.1"].update(target="../../other"),
                       lambda s:s["regular"]["usr/lib/libz.so.1.4"].update(soname=["libssl.so.3"]),
                       lambda s:s["regular"]["sbin/apk"].update(needed=[])):
            with self.subTest(change=change):
                spec=copy.deepcopy(self.spec); change(spec)
                with self.assertRaises(ValueError):graph(spec)

    def test_elf_must_be_x86_64_dynamic_executable(self):
        for bad in (b"x"*64,b"\x7fELF\x01\x01\x01"+bytes(64),b"\x7fELF\x02\x01\x01"+bytes(64)):
            with self.assertRaises(ValueError):elf_identity(bad)

    def test_archive_rejects_unknown_links_duplicates_and_wrong_bytes(self):
        for fixture in ("missing","duplicate","foreign-link","wrong-size"):
            first=sorted(set(FILES.values()))[0]
            name=next(k for k,v in FILES.items() if v==first); row=self.spec["regular"][name]
            buf=BytesIO()
            with tarfile.open(fileobj=buf,mode="w:") as tar:
                for _ in range(0 if fixture=="missing" else (2 if fixture=="duplicate" else 1)):
                    m=tarfile.TarInfo(name); m.mode=row["mode"]
                    if fixture=="foreign-link":
                        m.type=tarfile.SYMTYPE;m.linkname="../../external"
                        tar.addfile(m)
                    else:
                        m.size=1;tar.addfile(m,BytesIO(b"x"))
            with self.assertRaises(ValueError):bootstrap(self.spec,{first:buf.getvalue()},self.versions)

    def test_default_sources_and_install_semantics(self):
        text=(BUNDLE/"Alpine.fixture.Dockerfile").read_text(encoding="utf8")
        self.assertIn("FROM scratch AS fixture-materials",text)
        self.assertIn('ADD bootstrap/root.tar /',text)
        self.assertIn('["/lib/ld-musl-x86_64.so.1","--list","/sbin/apk"]',text)
        self.assertIn('["/sbin/apk","--root","/rootfs"',text)
        self.assertIn('"--no-network"',text)
        self.assertNotIn("--no-scripts",text)
        self.assertNotIn("--allow-untrusted",text)
        self.assertNotIn("apk.static",text)
        self.assertEqual(text.count("FROM scratch AS"),2)
