import io
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"verification"))
from fixture_identity import EXPECTED,consume


class FixtureEvidence(unittest.TestCase):
    def test_unique_real_container_starts(self):
        refs=sorted(EXPECTED); lines=[f"clock INFO -- Container {ref} is starting: {i:064x}\n" for i,ref in enumerate(refs,1)]
        echo=io.StringIO(); got=consume(lines+lines[:1],lambda ref,cid:{"requested":ref,"id":cid},echo.write)
        self.assertEqual(len(got["instances"]),4);self.assertEqual(got["errors"],[]);self.assertEqual(echo.getvalue(),"".join(lines+lines[:1]))
    def test_partial_and_disappeared_are_not_pass(self):
        ref=next(iter(EXPECTED));fail=lambda *_: (_ for _ in ()).throw(ValueError("already removed"))
        got=consume([f"Container {ref} is starting: {'f'*64}\n","Container x is starting: ?\n"],fail,lambda _:None)
        self.assertEqual(len(got["errors"]),3);self.assertEqual(got["instances"],[])
if __name__=="__main__":unittest.main()
