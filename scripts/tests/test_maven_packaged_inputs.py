from pathlib import Path
from io import BytesIO
import json
import sys
from tempfile import TemporaryDirectory
import unittest
from zipfile import ZipFile

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"verification"))
from maven_packaged_inputs import bind_package,sha

def pack(entries):
    buf=BytesIO()
    with ZipFile(buf,"w") as z:
        for name,data in entries:z.writestr(name,data)
    return buf.getvalue()

class PackageConservation(unittest.TestCase):
    def setUp(self):
        self.tmp=TemporaryDirectory(); self.addCleanup(self.tmp.cleanup); self.r=Path(self.tmp.name)
        self.ordinary=pack([("example/Thing.class",b"x")]); self.special=pack([("Tools.class",b"y")])
        self.manifest=b"Manifest-Version: 1.0\nSpring-Boot-Jar-Type: dependencies-starter\n"
        self.starter=pack([("META-INF/MANIFEST.MF",self.manifest),("META-INF/LICENSE",b"x"),("META-INF/NOTICE",b"y")])
        self.extra=pack([("Unexpected.class",b"z")]); self.product=self.r/"app.jar";self.bom=self.r/"bom.json"
        self.loader=pack([("META-INF/jarmode/spring-boot-jarmode-tools.jar",self.special)])
        self.files=[("lib",self.ordinary,"com.example","lib"),("starter",self.starter,"org.springframework.boot","spring-boot-starter-testable"),("tools",self.loader,"org.springframework.boot","spring-boot-loader-tools")]
        self.items={"BOOT-INF/lib/lib-1.jar":self.ordinary,"BOOT-INF/lib/spring-boot-jarmode-tools-1.jar":self.special}
        self.snapshot()
    def snapshot(self,index=None):
        self.rows=[];components=[]
        for p,data,g,n in self.files:
            f=self.r/(p+".jar");f.write_bytes(data)
            self.rows.append(({"sha256":sha(data),"family":g+":"+n,"version":"1","path":p+".jar"},f))
            if p!="tools":components.append({"group":g,"name":n,"version":"1","hashes":[{"alg":"SHA-256","content":sha(data)}]})
        self.bom.write_text(json.dumps({"bomFormat":"CycloneDX","metadata":{"component":{"group":"com.campuseats","name":"campuseats-server","version":"1"}},"components":components}))
        idx=index if index is not None else '\n'.join(f'- "{n}"' for n in self.items)
        self.product.write_bytes(pack(list(self.items.items())+[("BOOT-INF/classpath.idx",idx.encode())]))
    def check(self):return bind_package(self.product,self.bom,self.rows,{"fake-test-membership":{"module":"campuseats-api","version":"1"}})
    def test_real_rows_and_special_loader_only(self):
        res=self.check();self.assertEqual((len(res["ordinary"]),len(res["metadataOnlyStarters"]),len(res["packaged"])),(1,1,2))
        self.assertEqual(res["packagingOnly"]["loaderSha256"],sha(self.loader))
    def test_missing_library_even_when_own_classpath_index_was_also_rewritten(self):
        self.items.pop("BOOT-INF/lib/lib-1.jar"); self.snapshot()
        with self.assertRaisesRegex(ValueError,"Extra, missing"):self.check()
    def test_unrelated_other_build_and_arbitrary_plugin_inner_rejected(self):
        for name in ["BOOT-INF/lib/lib-1.jar","BOOT-INF/lib/spring-boot-jarmode-tools-1.jar","BOOT-INF/lib/alien.jar"]:
            with self.subTest(name=name):
                old=self.items.copy(); self.items[name]=self.extra;self.snapshot()
                with self.assertRaisesRegex(ValueError,"Extra, missing"):self.check()
                self.items=old
    def test_metadata_starter_omission_rejected_if_it_contains_any_code_or_extra_resource(self):
        self.files[1]=("starter",pack([("META-INF/MANIFEST.MF",self.manifest),("A.class",b"z")]),"org.springframework.boot","spring-boot-starter-testable")
        self.snapshot()
        with self.assertRaisesRegex(ValueError,"starter omission"):self.check()
    def test_missing_boot_classpath_index_item_or_unknown_root_nested_path(self):
        self.snapshot(index='- "BOOT-INF/lib/lib-1.jar"')
        with self.assertRaisesRegex(ValueError,"classpath index"):self.check()
        self.items["other/hero.jar"]=self.extra;self.snapshot()
        with self.assertRaisesRegex(ValueError,"library path"):self.check()

if __name__=="__main__":unittest.main()
