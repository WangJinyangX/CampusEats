import gzip
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest


MODULE = Path(__file__).resolve().parents[1] / "verification/stage_archive.py"
SPEC = importlib.util.spec_from_file_location("stage_archive", MODULE)
stage = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(stage)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def tar_bytes(entries):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as archive:
        for name, data in entries:
            member = tarfile.TarInfo(name)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
    return out.getvalue()


def pack(root, files, compress=False, corrupt=False, arch="amd64"):
    layer = tar_bytes(files)
    diff = "sha256:" + sha(layer if not corrupt else b"other")
    conf = json.dumps({"os": "linux", "architecture": arch, "rootfs": {"type": "layers", "diff_ids": [diff]}}).encode()
    manifest = json.dumps([{"Config": "config.json", "Layers": ["layer.tar"]}]).encode()
    dest = root / "candidate.tar"
    dest.write_bytes(tar_bytes([("config.json", conf), ("layer.tar", gzip.compress(layer) if compress else layer), ("manifest.json", manifest)]))
    return dest, "sha256:" + sha(conf)


class StageArchiveTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.recipe = self.root / "Dockerfile"
        self.recipe.write_text("FROM scratch AS rpm\nADD --checksum=sha256:" + sha(b"bytes") + " https://example.invalid/demo.rpm /runtime-rpms/demo.rpm\n", encoding="utf-8")
        self.out = self.root / "output"

    def tearDown(self):
        self.tmp.cleanup()

    def test_bound_rpms_and_platform_in_same_export(self):
        path, config = pack(self.root, [("runtime-rpms/demo.rpm", b"bytes")], compress=True)
        result = stage.export(path, config, self.recipe, self.out)
        self.assertEqual(result["rpm_inputs"], {"demo.rpm": sha(b"bytes")})
        self.assertEqual((self.out / "demo.rpm").read_bytes(), b"bytes")

    def test_changed_input_is_not_a_second_clean_candidate(self):
        path, config = pack(self.root, [("runtime-rpms/demo.rpm", b"changed")])
        with self.assertRaisesRegex(ValueError, "RPM bytes"):
            stage.export(path, config, self.recipe, self.out)

    def test_wrong_layer_or_platform_fails_even_without_scratch_rpms(self):
        for corrupt, arch in [(True, "amd64"), (False, "arm64")]:
            with self.subTest(corrupt=corrupt, arch=arch):
                p, c = pack(self.root, [("harmless", b"bytes")], corrupt=corrupt, arch=arch)
                with self.assertRaises(ValueError):
                    stage.export(p, c)

    def test_extra_or_missing_input_is_not_accepted(self):
        for name in ["unexpected", "runtime-rpms/other.rpm"]:
            with self.subTest(name=name), tempfile.TemporaryDirectory(dir=self.root) as work:
                p, c = pack(Path(work), [(name, b"bytes")])
                with self.assertRaises(ValueError):
                    stage.export(p, c, self.recipe, Path(work) / "items")

    def test_wrong_config_fails(self):
        p, _ = pack(self.root, [])
        with self.assertRaisesRegex(ValueError, "config or platform"):
            stage.export(p, "sha256:" + "0" * 64)
