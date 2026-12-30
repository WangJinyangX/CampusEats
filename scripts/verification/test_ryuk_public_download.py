"""The exact signed input set, including ssl_client, is the only allowed CDN request surface."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch,Mock
from urllib.error import HTTPError

from build_ryuk_alpine_fixture import get_public,public_files
from ryuk_alpine_materials import BUNDLE


class PublicDownloads(unittest.TestCase):
    def test_every_locked_name_reaches_only_the_byte_verifier(self):
        rows=json.loads((BUNDLE/"alpine-rootfs-lock.json").read_bytes())["packages"]
        allowed=public_files()
        self.assertEqual(len(allowed),17)
        for r in rows:
            name=f"{r['package']}-{r['version']}.apk"
            self.assertEqual(allowed[name],(r["bytes"],r["sha256"]))
            response=Mock();response.status=200;response.headers={};response.read.return_value=b"unverified"
            response.geturl.return_value="https://dl-cdn.alpinelinux.org/alpine/v3.25/main/x86_64/"+name
            op=Mock();op.open.return_value.__enter__=Mock(return_value=response);op.open.return_value.__exit__=Mock(return_value=False)
            state={}
            with patch("build_ryuk_alpine_fixture.build_opener",return_value=op),self.assertRaises(ValueError):
                get_public(name,Path("."),*allowed[name],status=state)
            op.open.assert_called_once()
            self.assertEqual(state["phase"],"fetch-"+r["package"]+"-verify-bytes")
        self.assertIn("ssl_client-1.38.0-r13.apk",allowed)

    def test_other_name_path_version_wrong_hash_or_size_never_issues_request(self):
        a=public_files();n="ssl_client-1.38.0-r13.apk";size,digest=a[n]
        with patch("build_ryuk_alpine_fixture.build_opener") as op:
            for name,b,h in [("../"+n,size,digest),(n+"?extra",size,digest),("ssl_other-1.38.0-r13.apk",size,digest),
                             ("ssl_client-1.38.0-r12.apk",size,digest),(n,size,"0"*64),(n,size+1,digest)]:
                with self.assertRaises(ValueError):get_public(name,Path("."),b,h)
            op.assert_not_called()

    def test_failure_stage_never_exposes_error_text_or_private_urls(self):
        n="ssl_client-1.38.0-r13.apk";op=Mock();op.open.side_effect=HTTPError("do-not-publish",404,"private error",{},None)
        state={}
        with patch("build_ryuk_alpine_fixture.build_opener",return_value=op),self.assertRaises(HTTPError):
            get_public(n,Path("."),*public_files()[n],status=state)
        self.assertEqual(state,{"phase":"fetch-ssl_client-http-404"})

    def test_transient_first_failure_requires_actual_second_verified_response(self):
        op=Mock(); retry=HTTPError("not-logged",503,"private",{},None)
        response=Mock();response.status=200;response.headers={};response.read.return_value=b"index-test"
        response.geturl.return_value="https://dl-cdn.alpinelinux.org/alpine/v3.25/main/x86_64/APKINDEX.tar.gz"
        ctx=Mock();ctx.__enter__=Mock(return_value=response);ctx.__exit__=Mock(return_value=False)
        with TemporaryDirectory() as tmp,patch("build_ryuk_alpine_fixture.build_opener",return_value=op):
            target=Path(tmp);op.open.side_effect=[retry,retry]
            with self.assertRaises(HTTPError):get_public("APKINDEX.tar.gz",target,*public_files()["APKINDEX.tar.gz"])
            self.assertEqual(list(target.iterdir()),[])
            op.open.side_effect=[retry,ctx];get_public("APKINDEX.tar.gz",target,*public_files()["APKINDEX.tar.gz"])
            self.assertEqual((target/"APKINDEX.tar.gz").read_bytes(),b"index-test")
