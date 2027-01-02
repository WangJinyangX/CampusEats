from io import BytesIO
from pathlib import Path
import hashlib,sys,tarfile,unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"node-verified-install"))
from known_frontend_members import paired,DUPLICATES

class ExactMemberPairs(unittest.TestCase):
    def check(self,rows):
        buf=BytesIO()
        with tarfile.open(fileobj=buf,mode="w") as t:
            for n,b,m in rows:
                i=tarfile.TarInfo(n);i.size=len(b);i.mode=m;t.addfile(i,BytesIO(b))
        buf.seek(0)
        with tarfile.open(fileobj=buf) as t:
            before=t.getmembers();actual,proof=paired(t,before,("dist/index.js",3,hashlib.sha256(b"abc").hexdigest()));return [m.name for m in actual],proof
    def test_both_original_names_remain_in_receipt(self):
        rows=[("package/./dist/index.js",b"abc",0o644),("package/dist/index.js",b"abc",0o644)]
        actual,proof=self.check(rows);self.assertEqual(actual,[rows[1][0]]);self.assertEqual(proof[0]["originalNames"],[x[0] for x in rows])
    def test_wrong_bytes_mode_missing_and_extra_duplicates_rejected(self):
        ok=("package/dist/index.js",b"abc",0o644);alias=("package/./dist/index.js",b"abc",0o644)
        for rows in ([ok],[ok,ok,alias],[ok,(alias[0],b"abd",0o644)],[ok,(alias[0],b"abc",0o755)]):
            with self.assertRaises(ValueError):self.check(rows)
    def test_unknown_artifact_no_normalization(self):
        self.assertIsNone(DUPLICATES.get(("hookable","5.5.3","0"*128)))
        self.assertIsNone(DUPLICATES.get(("@rollup/pluginutils","5.1.0","0"*128)))
        items=["package/./something"];self.assertEqual(paired(None,items,None),(items,[]))
