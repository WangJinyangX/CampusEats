import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"scripts/node-verified-install"))
import frontend_materialize as install

class FrontendMaterializationTests(unittest.TestCase):
    def test_old_alias_rerouted_to_exact_official_source_without_mutating_input(self):
        row={"version":"4.0.7","resolved":"https://registry.npmmirror.com/picomatch/-/picomatch-4.0.7.tgz"}
        new=install.elided(row,"node_modules/picomatch","client")
        self.assertEqual(new["resolved"],"https://registry.npmjs.org/picomatch/-/picomatch-4.0.7.tgz")
        self.assertIn("npmmirror",row["resolved"])
        with self.assertRaises(ValueError):install.elided(row,"node_modules/picomatch","admin")
        for u in ("http://registry.npmmirror.com/picomatch","https://registry.npmmirror.com/path?extra=1","https://unrelated.invalid/package"):
            with self.assertRaises(ValueError):install.elided({**row,"resolved":u},"node_modules/picomatch","client")

    def test_owned_workspace_only_permits_one_exact_nested_package(self):
        row={"version":"4.0.7","resolved":"https://registry.npmjs.org/picomatch/-/picomatch-4.0.7.tgz"}
        self.assertEqual(install.elided(row,install.LOCAL+"/node_modules/picomatch","client"),row)
        for loc,version in ((install.LOCAL+"/node_modules/other","4.0.7"),(install.LOCAL+"/node_modules/picomatch","5.0.0"),("other/package","4.0.7")):
            with self.assertRaises(ValueError):install.elided({**row,"version":version},loc,"client")

    def test_graph_cannot_be_empty_or_reassigned_to_another_platform(self):
        d=ROOT/"frontend/admin";f=d/"package-lock.json";raw=install.hash_file(f,"sha256")
        p={"scope":"admin","platform":{"os":"linux","cpu":"x64","libc":"glibc"},"lockSha256":install.LOCKS["admin"][0],"rawLockSha256":raw,"physicalPaths":[],"localPaths":[]}
        with self.assertRaisesRegex(ValueError,"Incomplete"):install.checked(d,p)
        with self.assertRaisesRegex(ValueError,"Unsupported ABI"):install.checked(d,{**p,"platform":{"os":"linux","cpu":"x64","libc":"other"}})
        with self.assertRaisesRegex(ValueError,"Changed"):install.checked(d,{**p,"rawLockSha256":"0"*64})

    def test_existing_install_preserved_without_fetching_any_data(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);home=root/"node_modules"; home.mkdir(); keep=home/"keep";keep.write_text("original")
            with patch.object(install,"checked",return_value=("admin",[],{})),patch.object(install,"unpack") as proc:
                with self.assertRaisesRegex(ValueError,"existing installed tree"):install.materialize(root,root/"cache",{})
                proc.assert_not_called()
            self.assertEqual(keep.read_text(),"original")
