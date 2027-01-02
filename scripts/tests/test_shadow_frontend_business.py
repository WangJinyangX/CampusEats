import base64
import contextlib
import hashlib
import io
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"verification"))
import shadow_frontend_business as shadow

class FrontendParity(unittest.TestCase):
    def test_source_is_frontend_only_and_dot_segments_never_normalized(self):
        for s in ("frontend/client/src/page.vue","frontend/client/.env.example","frontend/shared/dish.svg"):
            self.assertTrue(shadow.safe_name(s))
        for s in ("frontend/client/../server","frontend/client/./source","frontend/client/node_modules/a",
                  "/frontend/admin/src/x","frontend/client/.env","frontend/client/.env.dev","frontend/shared/.git/token",
                  "frontend/client/.env.dev/.env.example","frontend/client/temp:x","docs/README.md"):
            self.assertFalse(shadow.safe_name(s),s)

    def test_changed_baseline_manifest_source_and_trailing_bytes_rejected(self):
        with TemporaryDirectory() as t:
            root=Path(t).resolve()
            for name in ("frontend/admin/package.json","frontend/client/src/main.ts"):
                dest=root/name;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(b"original")
                shadow.bind_baseline(root,name,b"original","100644")
                for changed in (b"altered",b"original!"):
                    dest.write_bytes(changed)
                    with self.assertRaises(ValueError):shadow.bind_baseline(root,name,b"original","100644")

    def test_three_built_outputs_cover_every_relative_byte(self):
        with TemporaryDirectory() as t:
            a=Path(t)/"old";b=Path(t)/"new";a.mkdir();b.mkdir()
            with self.assertRaises(ValueError):shadow.compare_outputs(a,b)
            (a/"nested").mkdir();(b/"nested").mkdir()
            for d in a,b:
                (d/"index.html").write_bytes(b"ok");(d/"nested/app.css").write_bytes(b"styles")
            self.assertEqual(shadow.compare_outputs(a,b),2)
            (b/"nested/app.css").write_bytes(b"different")
            with self.assertRaises(ValueError):shadow.compare_outputs(a,b)
            (b/"nested/app.css").write_bytes(b"styles");(b/"extra.bin").write_bytes(b"")
            with self.assertRaises(ValueError):shadow.compare_outputs(a,b)

    def test_cache_only_exact_content_addressed_public_blob(self):
        with TemporaryDirectory() as t:
            home=Path(t);cache=home/"source-cache";dest=home/"own-cas";dest.mkdir()
            data=b"public pinned archive";raw=hashlib.sha512(data).digest();key=raw.hex()
            p=cache/key[:2]/key[2:4]/key[4:];p.parent.mkdir(parents=True);p.write_bytes(data)
            plan=home/"plan";lock=home/"lock"
            plan.write_text(json.dumps({"physicalPaths":["node_modules/demo"]}))
            lock.write_text(json.dumps({"packages":{"node_modules/demo":{"integrity":"sha512-"+base64.b64encode(raw).decode()}}}))
            shadow.local_public_cache(cache,dest,plan,lock)
            self.assertEqual((dest/(key+".tgz")).read_bytes(),data)
            p.write_bytes(b"different")
            with self.assertRaises(ValueError):shadow.local_public_cache(cache,dest,plan,lock)
            lock.write_text(json.dumps({"packages":{"node_modules/demo":{"integrity":"sha512-AAAA"}}}))
            with self.assertRaises(ValueError):shadow.local_public_cache(cache,dest,plan,lock)

    def test_git_export_binds_head_and_rejects_symlink(self):
        with TemporaryDirectory() as t:
            root=Path(t);frozen="a"*40
            with patch.object(shadow,"git",return_value=b"b"*40):
                with self.assertRaises(ValueError):shadow.export_selected(root,root,frozen)
            name=b"frontend/admin/package.json";entry=b"120000 blob "+b"f"*40+b" 2\t"+name+b"\0"
            with patch.object(shadow,"git",side_effect=[frozen.encode(),entry]):
                with self.assertRaises(ValueError):shadow.export_selected(root,root,frozen)

    def test_failure_is_private_and_preserves_existing_build_checks(self):
        root=Path(__file__).resolve().parents[2]
        workflow=(root/".github/workflows/verify.yml").read_text(encoding="utf8")
        self.assertIn("npm ci --prefix frontend/admin && npm run test:toolchain --prefix frontend/admin && npm run build --prefix frontend/admin",workflow)
        self.assertIn("npm ci --prefix frontend/client --include=optional && npm run test:toolchain --prefix frontend/client",workflow)
        self.assertIn("npm audit --prefix frontend/admin --registry=https://registry.npmjs.org --audit-level=info",workflow)
        self.assertIn("./scripts/audit-resolved-inputs.ps1 -Revision",workflow)
        self.assertEqual(workflow.count("python3 -B scripts/verification/shadow_frontend_business.py"),1)
        self.assertIn("github.event.pull_request.number == 26",workflow)
        self.assertIn("steps.original_frontend_client.outcome == 'success'",workflow)
        # Child process writes private streams only; raw stderr never joins an upload.
        with TemporaryDirectory() as t:
            d=Path(t);out=d/"out";err=d/"err";public=io.StringIO()
            with contextlib.redirect_stdout(public),contextlib.redirect_stderr(public):
                rc=shadow.private_run([sys.executable,"-c","import sys;sys.stderr.write('SYNTHETIC_PRIVATE');sys.exit(2)"],d,out,err,{})
            self.assertNotEqual(rc,0);self.assertNotIn("SYNTHETIC_PRIVATE",public.getvalue())
            self.assertIn(b"SYNTHETIC_PRIVATE",err.read_bytes())

if __name__=="__main__":unittest.main()
