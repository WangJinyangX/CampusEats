import copy
import gzip
from io import BytesIO
import json
from pathlib import Path
import tarfile
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import ryuk_alpine_materials as a


class AlpineMaterials(unittest.TestCase):
    def setUp(self):
        self.lock=json.loads((a.BUNDLE/"alpine-rootfs-lock.json").read_bytes())

    def test_exact_public_distribution_and_normal_dynamic_bootstrap(self):
        a.contract(self.lock)
        self.assertEqual(len(self.lock["packages"]),16)
        self.assertEqual(len(a.RUNTIME),16)
        self.assertNotIn("apk-tools-static", a.RUNTIME)
        self.assertEqual({v["package"] for v in self.lock["packages"] if v["controlArch"]=="noarch"},
                         {"alpine-baselayout","alpine-baselayout-data","alpine-release","busybox-binsh","ca-certificates-bundle"})

    def test_incomplete_duplicate_or_changed_world_is_rejected(self):
        for change in (lambda v:v["packages"].pop(),lambda v:v["packages"].append(v["packages"][0]),
                       lambda v:v["world"].append("apk-tools-static"),lambda v:v["packages"][0].update(controlArch="arm64")):
            v=copy.deepcopy(self.lock); change(v)
            with self.assertRaises(ValueError): a.contract(v)

    def test_real_gzip_sections_exact_and_bounded(self):
        a1=gzip.compress(b"a");a2=gzip.compress(b"b")
        self.assertEqual(a.split_streams(a1+a2,2),[(a1,b"a"),(a2,b"b")])
        for raw,n in ((a1,2),(a1+a2,1),(a1[:-1],1),(a1+a2+b"x",2)):
            with self.assertRaises(ValueError):a.split_streams(raw,n)
        with patch.object(a,"CAP",3):
            with self.assertRaises(ValueError):a.split_streams(gzip.compress(b"oversize"),1)

    def test_signed_index_duplicate_fields_or_names_fail(self):
        self.assertEqual(a.index_rows(b"P:good\nV:1-r0\n"),{"good":{"P":"good","V":"1-r0"}})
        for data in (b"P:good\nV:1\nV:2\n",b"P:x\nV:1\n\nP:x\nV:2",b"bare line\n"):
            with self.assertRaises(ValueError):a.index_rows(data)

    def test_exact_archive_member_only_and_no_link(self):
        def tar(members):
            out=BytesIO()
            with tarfile.open(fileobj=out,mode="w:") as t:
                for name,kind in members:
                    m=tarfile.TarInfo(name);m.type=kind
                    if kind==tarfile.REGTYPE:m.size=1;t.addfile(m,BytesIO(b"x"))
                    else:m.linkname="elsewhere";t.addfile(m)
            return out.getvalue()
        self.assertEqual(a.named(tar([(".PKGINFO",tarfile.REGTYPE)]),".PKGINFO"),b"x")
        for pair in ([(".PKGINFO",tarfile.SYMTYPE)],[(".PKGINFO",tarfile.REGTYPE)]*2,[("other",tarfile.REGTYPE)]):
            with self.assertRaises(ValueError):a.named(tar(pair),".PKGINFO")

    def test_wrong_physical_package_rejected_before_verifier(self):
        row=self.lock["packages"][0]
        with patch.object(a,"signature") as verifier:
            with self.assertRaises(ValueError):a.read_package(b"unknown",row,{},Path("/usr/bin/openssl"),b"dummy")
            verifier.assert_not_called()

    def test_public_key_fingerprint_and_canonical_input(self):
        pk=(a.BUNDLE/"alpine-public-6165ee59.pem").read_bytes()
        self.assertEqual(a.digest(pk),self.lock["trustKey"]["publicKeySha256"])
        with TemporaryDirectory() as td:
            p=Path(td).resolve()/"data"; p.write_bytes(b"abcd")
            self.assertEqual(a.regular(p,4),b"abcd")
            with self.assertRaises(ValueError):a.regular(p,3)
