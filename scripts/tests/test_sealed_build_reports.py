from pathlib import Path
from tempfile import TemporaryDirectory
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"verification"))
import sealed_build_reports as originals


class OriginalEvidenceTest(unittest.TestCase):
    def test_all_scopes_and_exact_request_are_bound(self):
        with TemporaryDirectory() as d:
            root=Path(d)
            for key in originals.COLLECT:
                (root/key).mkdir()
                (root/key/"input.json").write_text('{"synthetic":true}',"utf8")
            m=originals.manifest(root,"a"*40,"1","2","success")
            self.assertEqual(set(m["files"]),{"resolved/input.json","stages/input.json","final/input.json"})
            for name,f in m["files"].items():
                self.assertEqual(f["sha256"],originals.digest(root/name))
                self.assertEqual(f["bytes"],(root/name).stat().st_size)

    def test_partial_failed_run_not_accepted_as_a_success(self):
        with TemporaryDirectory() as d:
            base=Path(d)
            (base/"stages").mkdir()
            (base/"stages"/"early.log").write_text("failed","utf8")
            with self.assertRaises(ValueError):originals.manifest(base,"a"*40,"23","1","success")
            self.assertEqual(originals.manifest(base,"a"*40,"23","1","failure")["state"],"failure")
            bad=base/"stages"/"unrelated.pem";bad.write_text("synthetic unrelated value","utf8")
            with self.assertRaises(ValueError):originals.manifest(base,"a"*40,"23","1","failure")
            for path in ("../../x","/abc","bad/../../other","a\\b"):
                with self.assertRaises(ValueError):originals.safe_name(path)
