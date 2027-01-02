import hashlib
import io
from pathlib import Path
import sys
import tarfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "verification"))
from verify_stage_copies import compare, tree


def archive(items):
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w") as output:
        for name, value, mode in items:
            member = tarfile.TarInfo(name)
            member.mode = mode
            if isinstance(value, bytes):
                member.size = len(value)
                output.addfile(member, io.BytesIO(value))
            else:
                member.type, member.linkname = value
                output.addfile(member)
    data.seek(0)
    return data


class CopyEvidence(unittest.TestCase):
    def test_different_source_and_destination_names_but_same_bytes(self):
        src = tree(archive([("app.jar", b"jar", 0o644)]))
        dst = tree(archive([("app-renamed.jar", b"jar", 0o644)]))
        self.assertEqual(src["."][-1], hashlib.sha256(b"jar").hexdigest())
        self.assertEqual(compare(src, dst)["entries"], 1)

    def test_subtree_order_root_mode_and_content(self):
        original = tree(archive([("dist",(tarfile.DIRTYPE,""),0o755),("dist/x",b"x",0o644),("dist/y",b"y",0o755)]))
        dest = tree(archive([("admin",(tarfile.DIRTYPE,""),0o755),("admin/y",b"y",0o755),("admin/x",b"x",0o644)]))
        self.assertEqual(compare(original,dest)["entries"],3)
        for new in (["file",0o755,1,dest["x"][-1]],["file",0o644,1,"0"*64]):
            bad=dict(dest,x=new)
            with self.assertRaises(ValueError): compare(original,bad)
        with self.assertRaises(ValueError):compare(original,dict(dest,unexpected=["file"]))
        self.assertEqual(compare(original,dict(dest,unexpected=["file"]),allow_extra=True)["entries"],3)
        with self.assertRaises(ValueError):compare(original,{".":dest["."]},allow_extra=True)

    def test_duplicate_multi_root_and_escaping_paths(self):
        for items in ([("a",b"1",0o644),("a",b"2",0o644)],
                      [("a/x",b"1",0o644),("b/x",b"2",0o644)],
                      [("/a/x",b"1",0o644)],[("a/../x",b"1",0o644)],
                      [("a/x",(tarfile.FIFOTYPE,""),0o644)]):
            with self.subTest(items=items), self.assertRaises(ValueError): tree(archive(items))

    def test_link_target_identity_and_empty_copy(self):
        x=tree(archive([("d/f",b"data",0o644),("d/s",(tarfile.SYMTYPE,"f"),0o777),("d/h",(tarfile.LNKTYPE,"d/f"),0o644)]))
        y=dict(x,s=["symlink","other"])
        with self.assertRaises(ValueError):compare(x,y)
        self.assertEqual(x["h"],["hardlink","f"])
        for bad in ("other/f","d/../f","/d/f"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                tree(archive([("d/f",b"abc",0o644),("d/h",(tarfile.LNKTYPE,bad),0o644)]))
        with self.assertRaises(ValueError):tree(archive([("empty",(tarfile.DIRTYPE,""),0o755)]))


if __name__ == "__main__": unittest.main()
