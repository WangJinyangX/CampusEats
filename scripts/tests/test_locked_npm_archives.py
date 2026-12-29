import base64
import hashlib
from io import BytesIO
import json
from pathlib import Path
import sys
import tarfile
from tempfile import TemporaryDirectory
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"node-verified-install"))
from locked_archives import get_archive,hydrate,identity,unpack

class ReviewedArchives(unittest.TestCase):
    def setUp(self):
        self.tmp=TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.p=Path(self.tmp.name)
        self.cache=self.p/"cache";self.cache.mkdir();self.root=self.p/"project";self.root.mkdir()
    def pkg(self,script=None,declared="demo",path="package",version="1.0.0"):
        meta={"name":declared,"version":version,"license":"MIT"}
        if script:meta["scripts"]={"install":script}
        buf=BytesIO()
        with tarfile.open(fileobj=buf,mode="w:gz") as t:
            for name,data in ((path+"/package.json",json.dumps(meta).encode()),(path+"/LICENSE",b"test"),(path+"/index.js",b"module.exports=1")):
                ti=tarfile.TarInfo(name);ti.size=len(data);ti.mode=0o644;t.addfile(ti,BytesIO(data))
        raw=buf.getvalue();h=hashlib.sha512(raw)
        (self.cache/(h.hexdigest()+".tgz")).write_bytes(raw)
        return {"version":version,"resolved":"https://registry.npmjs.org/demo/-/demo-"+version+".tgz","integrity":"sha512-"+base64.b64encode(h.digest()).decode()}
    def test_real_bytes_and_notices_are_retained(self):
        row=self.pkg();a=unpack(self.root,"node_modules/demo",row,self.cache,"tool",True)
        self.assertEqual(a["files"],3);self.assertEqual(a["licenseFiles"],["LICENSE"]);self.assertEqual(a["hooks"],{})
        self.assertEqual((self.root/"node_modules/demo/index.js").read_bytes(),b"module.exports=1")
    def test_layout_hash_remains_canonical_after_reading_archive_in_physical_order(self):
        row=self.pkg()
        actual=unpack(self.root,"node_modules/demo",row,self.cache,"tool",True)
        pkg=self.root/"node_modules/demo"
        canonical=hashlib.sha256()
        for rel in ("LICENSE","index.js","package.json"):
            data=(pkg/rel).read_bytes()
            canonical.update((rel+"\0"+str(len(data))+"\0"+hashlib.sha256(data).hexdigest()+"\n").encode())
        self.assertEqual(actual["treeSha256"],canonical.hexdigest())
    def test_refuse_overwrite_verified_install(self):
        row=self.pkg();unpack(self.root,"node_modules/demo",row,self.cache,"tool",True)
        with self.assertRaisesRegex(ValueError,"fresh"):unpack(self.root,"node_modules/demo",row,self.cache,"tool",True)
    def test_unknown_install_hook_rejected_not_silently_skipped(self):
        row=self.pkg("node setup.js");row["hasInstallScript"]=True
        with self.assertRaisesRegex(ValueError,"hook"):unpack(self.root,"node_modules/demo",row,self.cache,"tool",True)
    def test_wrong_package_or_archive_root_rejected(self):
        row=self.pkg(declared="another")
        with self.assertRaisesRegex(ValueError,"metadata"):unpack(self.root,"node_modules/demo",row,self.cache,"tool",True)
        row=self.pkg(path="unrelated")
        with self.assertRaisesRegex(ValueError,"archive root"):unpack(self.root,"node_modules/demo",row,self.cache,"tool",True)
    def test_wrong_registry_or_digest_rejected(self):
        row=self.pkg();row["resolved"]="https://example.invalid/demo/-/demo-1.0.0.tgz"
        with self.assertRaisesRegex(ValueError,"official"):identity("node_modules/demo",row)
        row=self.pkg();_,_,h=identity("node_modules/demo",row);(self.cache/(h+".tgz")).write_bytes(b"unrelated")
        with self.assertRaisesRegex(ValueError,"Cache bytes"):get_archive(self.cache,h,row["resolved"],True)
    def test_unknown_lock_and_existing_work_are_not_mutated(self):
        (self.root/"package-lock.json").write_text("{}")
        with self.assertRaisesRegex(ValueError,"Unknown release lock"):hydrate(self.root,self.cache,"fixture",["node_modules/demo"],True)
        (self.root/"node_modules").mkdir()
        with self.assertRaisesRegex(ValueError,"fresh"):hydrate(self.root,self.cache,"fixture",["node_modules/demo"],True)
if __name__=="__main__":unittest.main()
