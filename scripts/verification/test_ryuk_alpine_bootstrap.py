import copy
from io import BytesIO
import json
import tarfile
import unittest

from ryuk_alpine_bootstrap import FILES, LINKS, bootstrap, elf_identity, graph, installation_helper, installation_command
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
        guard=installation_command(self.lock["installationHelper"],self.lock["installationDeviceContract"])
        line=next(x for x in text.splitlines() if x.startswith("RUN --network=none --mount=type=bind,"))
        self.assertEqual(line.split(" [",1)[0],"RUN --network=none --mount=type=bind,source=bootstrap/install-busybox,target=/fixture-tools/busybox,readonly")
        self.assertEqual(json.loads("["+line.split(" [",1)[1]),["/fixture-tools/busybox","sh","-ec",guard])
        self.assertIn("/sbin/apk --root /rootfs --arch x86_64 --keys-dir etc/apk/keys --repositories-file /publicrepo/empty --network=no --no-logfile --no-progress --repository /publicrepo add --initdb alpine-baselayout alpine-keys alpine-release apk-tools busybox musl-utils",guard)
        self.assertNotIn("--no-scripts",text)
        self.assertNotIn("--allow-untrusted",text)
        self.assertNotIn("apk.static",text)
        self.assertEqual(text.count("FROM scratch AS"),2)


    def test_install_guard_exact_roster_and_no_persistent_helper(self):
        helper=self.lock["installationHelper"];devices=self.lock["installationDeviceContract"];guard=installation_command(helper,devices)
        self.assertEqual(helper["contextMember"],"bootstrap/install-busybox")
        self.assertEqual(helper["license"],"GPL-2.0-only")
        self.assertEqual(helper["needed"],["libc.musl-x86_64.so.1"])
        self.assertIn('[ -f "$B" ] && [ ! -L "$B" ]',guard)
        self.assertIn("755:0:0:1",guard)
        exact_nodes={"null":"1:3:666:0:0:1","zero":"1:5:666:0:0:1","random":"1:8:666:0:0:1",
                     "urandom":"1:9:666:0:0:1","console":"5:1:600:0:0:1"}
        for name,want in exact_nodes.items():
            dest="/rootfs/dev/"+name
            self.assertIn(f"[ -c {dest} ] && [ ! -L {dest} ]",guard)
            self.assertIn(f"{dest})\" = '{want}'",guard)
            self.assertIn(f"[ ! -e {dest} ] && [ ! -L {dest} ]",guard)
        removal='"$B" rm -- '+' '.join("/rootfs/dev/"+x for x in exact_nodes)
        self.assertEqual(guard.count(' rm '),1)
        self.assertIn(removal,guard)
        self.assertLess(guard.index("/sbin/apk --root"),guard.index(removal))
        self.assertLess(guard.index('[ "$found" = "$want" ] || reject'),guard.index(removal))
        self.assertLess(guard.index(removal),guard.index('[ -z "$left" ] || reject'))
        self.assertTrue(guard.endswith("DOT7_APK_DEVICES_VERIFIED_RETIRED_V1"))
        self.assertIn('find /rootfs/dev -xdev -print',guard)
        self.assertEqual(guard.count('[ "$devtree" = "$devwant" ] || reject'),2)
        self.assertNotIn("mknod",guard);self.assertNotIn("rm -r",guard)
        self.assertNotIn("mount /dev",guard)
        for changed in ("other_path","extra_node","major","minor","mode","uid","gid","source"):
            spec=copy.deepcopy(devices);h=copy.deepcopy(helper)
            if changed=="other_path":h["contextMember"]="other"
            elif changed=="extra_node":spec["nodes"]["foreign"]={"major":1,"minor":3,"mode":438}
            elif changed in ("major","minor","mode"):spec["nodes"]["null"][changed]=0
            elif changed in ("uid","gid"):spec[changed]=1
            else:spec["officialSourceSHA256"]="0"*64
            with self.subTest(changed=changed),self.assertRaises(ValueError):installation_command(h,spec)

    def test_install_helper_rejects_missing_duplicate_link_wrong_size_and_bytes(self):
        spec=self.lock["installationHelper"]
        package=next(v for v in self.lock["packages"] if v["package"]=="busybox")
        self.assertEqual(package["sha256"],spec["sourceAPKSHA256"])
        self.assertEqual(package["license"],spec["license"])
        for fixture in ("missing","duplicate","link","wrong-mode","wrong-size","wrong-hash"):
            out=BytesIO()
            with tarfile.open(fileobj=out,mode="w:") as arc:
                for _ in range(0 if fixture=="missing" else 2 if fixture=="duplicate" else 1):
                    m=tarfile.TarInfo(spec["sourceMember"]);m.mode=0o644 if fixture=="wrong-mode" else spec["mode"]
                    if fixture=="link":
                        m.type=tarfile.SYMTYPE;m.linkname="outside";arc.addfile(m)
                    else:
                        data=b"x"*(spec["bytes"] if fixture=="wrong-hash" else 1)
                        m.size=len(data);arc.addfile(m,BytesIO(data))
            with self.subTest(fixture=fixture),self.assertRaises(ValueError):installation_helper(spec,out.getvalue(),package)
        with self.assertRaises(ValueError):installation_helper(spec,b"",package|{"version":"other"})
