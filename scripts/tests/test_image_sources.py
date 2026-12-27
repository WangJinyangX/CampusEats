import hashlib
import io
import zipfile
import tarfile
import warnings
import importlib.util
import json
import subprocess
import http.client
import urllib.error
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, MagicMock

SPEC = importlib.util.spec_from_file_location("image_sources", Path(__file__).parents[1] / "collect-image-sources.py")
collector = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(collector)


class SourceCollectionTest(unittest.TestCase):
    def setUp(self):
        # Keep disposable source fixtures under the project's normal ignored workspace.
        root = Path(__file__).parents[2] / ".local"
        root.mkdir(exist_ok=True)
        workspace = tempfile.TemporaryDirectory(prefix="image-sources-test-", dir=root)
        self.addCleanup(workspace.cleanup)
        self.output = Path(workspace.name)

    def test_java_notices_keep_real_text_without_copying_program_members(self):
        original = {
            "META-INF/LICENSE": b"License text\n",
            "META-INF/NOTICE.txt": b"Original notice\r\n",
            "META-INF/COPYING": b"Copying terms\n",
            "META-INF/COPYRIGHT.md": b"Copyright holders\n",
            "META-INF/FastDoubleParser-LICENSE": b"Dependency notice\n",
            "META-INF/swagger-ui-bundle.js.LICENSE.txt": b"Bundled dependencies\n",
            "META-INF/LICENCE": "Licence — author\n".encode("utf-8"),
        }
        non_notices = {
            "org/example/LicenseGuard.class": b"\xca\xfe\xba\xbe",
            "org/example/NOTICE.class": b"\xca\xfe\xba\xbe",
            "org/example/Notice.java": b"public class Notice {}",
            "org/example/SPUserNotice.xsb": b"\x00binary resource",
            "org/example/NOTICE.js": b"const notice = 1;",
            "META-INF/LICENSE.txt.binary": b"\x00binary pretending to be legal text",
            "META-INF/LICENSE.invalid": b"\xff\xfe",
            "META-INF/NOTICE.empty": b"\n",
            "META-INF/LICENSE.del": b"text\x7f",
            "META-INF/NOTICE.c1": "text\u0085".encode("utf-8"),
        }
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as library:
            for name, body in (original | non_notices).items():
                library.writestr(name, body)
        with zipfile.ZipFile(archive) as library:
            collector.collect_java_notices(library, self.output)
            # Source library members themselves are not modified or discarded.
            self.assertEqual({name: library.read(name) for name in library.namelist()}, original | non_notices)
        actual = {path.relative_to(self.output).as_posix(): path.read_bytes()
                  for path in self.output.rglob("*") if path.is_file()}
        self.assertEqual(actual, original)

    def test_java_notice_destinations_are_unique_and_cross_platform(self):
        examples = (
            ("duplicate", ("META-INF/LICENSE", "META-INF/LICENSE"), "Duplicate"),
            ("case", ("META-INF/NOTICE", "META-INF/notice"), "Conflicting"),
            ("directory-case", ("META-INF/LICENSE", "meta-inf/NOTICE"), "Conflicting"),
            ("reserved", ("META-INF/CON/LICENSE",), "Unsafe"),
            ("unavailable", ("META-INF/NOTICE.txt ",), "Unsafe"),
        )
        for label, names, message in examples:
            with self.subTest(label=label):
                archive = io.BytesIO()
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", UserWarning)
                    with zipfile.ZipFile(archive, "w") as library:
                        for name in names:
                            library.writestr(name, b"Legal text")
                with zipfile.ZipFile(archive) as library, self.assertRaisesRegex(ValueError, message):
                    collector.collect_java_notices(library, self.output / label)
        target = self.output / "existing"
        target.mkdir()
        (target / "LICENSE").write_bytes(b"Original protected text")
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as library:
            library.writestr("LICENSE", b"New text")
        with zipfile.ZipFile(archive) as library, self.assertRaises(FileExistsError):
            collector.collect_java_notices(library, target)
        self.assertEqual((target / "LICENSE").read_bytes(), b"Original protected text")

    def test_cos_sdk_legal_materials_bind_exact_reviewed_source_and_keep_both_licenses(self):
        pom = b"fixed POM"
        source_member = b"// Licensed under the Apache License, Version 2.0"
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as z:
            z.writestr("example.java", source_member)
        sources = archive.getvalue()
        root_license = b"MIT License fixture"
        apache = b"Apache License fixture"
        checksum = lambda b: hashlib.sha256(b).hexdigest()
        pinned = (("LICENSE.cos-sdk", "https://example.invalid/root", checksum(root_license)),
                  ("LICENSE-Apache-2.0.txt", "https://example.invalid/apache", checksum(apache)))
        with patch.multiple(collector, COS_SDK_POM_SHA256=checksum(pom),
                            COS_SDK_SOURCES_SHA256=checksum(sources),
                            COS_SDK_SOURCE_MEMBERS={"example.java": checksum(source_member)},
                            COS_SDK_LEGAL=pinned):
            with patch.object(collector, "download", side_effect=[root_license, apache]) as fetch:
                target = self.output / "legal"
                collector.collect_cos_sdk_legal(collector.COS_SDK_VERSION, pom, sources, target)
                self.assertEqual((target / "LICENSE.cos-sdk").read_bytes(), root_license)
                self.assertEqual((target / "LICENSE-Apache-2.0.txt").read_bytes(), apache)
                record = json.loads((target / "source-verification.json").read_text(encoding="utf-8"))
                self.assertEqual(record["sourceArchiveSHA256"], checksum(sources))
                self.assertEqual([x["sha256"] for x in record["materials"]], [checksum(root_license), checksum(apache)])
                self.assertEqual(fetch.call_count, 2)
            with patch.object(collector, "download") as fetch:
                with self.assertRaisesRegex(ValueError, "corresponding source changed"):
                    collector.collect_cos_sdk_legal(collector.COS_SDK_VERSION, pom, b"different", self.output / "bad")
                fetch.assert_not_called()
            with patch.object(collector, "download", return_value=b"changed legal text"):
                with self.assertRaisesRegex(ValueError, "legal text checksum mismatch"):
                    collector.collect_cos_sdk_legal(collector.COS_SDK_VERSION, pom, sources, self.output / "corrupt")

    def test_resolved_build_inputs_cover_all_services(self):
        recipes = collector.build_recipes()
        self.assertEqual(set(recipes), {"server", "web", "mysql", "redis"})
        self.assertEqual(len({item["path"] for item in recipes.values()}), 4)
        for recipe in recipes.values():
            source = collector.ROOT / recipe["path"]
            self.assertEqual(recipe["sha256"], hashlib.sha256(source.read_bytes()).hexdigest())

    def test_build_context_outside_checkout_is_rejected(self):
        services = {name: {"build": {"context": str(collector.ROOT.parent)}} for name in collector.SERVICES}
        with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess(
                [], 0, stdout=json.dumps({"services": services}))):
            with self.assertRaisesRegex(ValueError, "Invalid build context"):
                collector.build_recipes()

    def test_running_images_must_match_release_identity(self):
        revision = "a" * 40
        image = "sha256:" + "b" * 64
        def inspect(args, **kwargs):
            if args[1] == "compose":
                return b"container"
            if args[1] == "inspect":
                return image.encode()
            title = args[-1].split(":")[0]
            labels = {"org.opencontainers.image.title": title,
                      "org.opencontainers.image.source": "https://github.com/WangJinyangX/CampusEats",
                      "org.opencontainers.image.revision": revision}
            if title == "campuseats-redis":
                labels.update(changed)
            return json.dumps([{"Id": actual, "Os": "linux", "Architecture": "amd64", "Config": {"Labels": labels}}])
        actual, changed = image, {}
        with patch.object(subprocess, "check_output", side_effect=inspect):
            self.assertEqual(set(collector.tested_images(revision)), {"mysql", "redis", "server", "web"})
            for label in ("title", "source", "revision"):
                changed = {"org.opencontainers.image." + label: "other"}
                with self.assertRaisesRegex(ValueError, "identity differs for redis"):
                    collector.tested_images(revision)
            actual, changed = "sha256:" + "c" * 64, {}
            with self.assertRaisesRegex(ValueError, "identity differs"):
                collector.tested_images(revision)

    def test_oracle_sources_identify_distinct_binary_packages(self):
        binaries = set()
        for name, version, packages, checksum, advisory in collector.ORACLE_MYSQL_PATCHES:
            self.assertRegex(checksum, r"^[0-9a-f]{64}$")
            self.assertRegex(advisory, r"^ELSA-[0-9]{4}-[0-9]+$")
            self.assertTrue(name and version and packages)
            for package in packages:
                self.assertNotIn(package, binaries)
                binaries.add(package)
        recipe = collector.ROOT / collector.build_recipes()["mysql"]["path"]
        pins = collector.verify_mysql_downloads(recipe.read_text(encoding="utf-8"))
        for _, version, packages, _, _ in collector.ORACLE_MYSQL_PATCHES:
            for package in packages:
                self.assertIn(f"{package}-{version}.x86_64.rpm", pins)

    def test_package_pins_reject_wrong_supplier_and_missing_checksum(self):
        with self.assertRaisesRegex(ValueError, "origin"):
            collector.verify_mysql_downloads("ADD --checksum=sha256:" + "1" * 64 + " https://example.invalid/a /runtime-rpms/a")
        with self.assertRaisesRegex(ValueError, "checksum"):
            collector.verify_mysql_downloads("ADD https://example.invalid/a /runtime-rpms/a")

    def test_mysql_patch_source_binds_installed_packages_and_signed_header(self):
        source = b"fixture source RPM bytes"
        checksum = hashlib.sha256(source).hexdigest()
        patches = (("fixture", "1-2", ("fixture", "fixture-common"), checksum, "ELSA-test"),)
        image = "sha256:" + "a" * 64
        output = self.output / "mysql"
        installed = b"fixture|1-2|fixture-1-2.src.rpm\nfixture-common|1-2|fixture-1-2.src.rpm\n"
        signed = b"    Header V4 RSA/SHA256 Signature, key ID abcdef01: OK\n"
        with patch.object(collector, "ORACLE_MYSQL_PATCHES", patches):
            with patch.object(collector, "download", return_value=source) as fetch:
                with patch.object(collector.subprocess, "check_output",
                                  side_effect=[installed, signed, b"fixture|1-2|1"]) as run:
                    collector.verify_mysql_patch_sources(image, output)
        self.assertEqual((output / "fixture-1-2.src.rpm").read_bytes(), source)
        report = json.loads((output / "inventory.json").read_text(encoding="utf-8"))
        self.assertEqual(report["mysqlImageId"], image)
        self.assertEqual(report["dockerfile"], collector.build_recipes()["mysql"])
        self.assertTrue(report["sources"][0]["signatureVerified"])
        self.assertEqual(report["sources"][0]["sha256"], checksum)
        self.assertEqual(report["sources"][0]["installed"], sorted(installed.decode().splitlines()))
        fetch.assert_called_once_with(collector.ORACLE_SOURCE_BASE + "fixture-1-2.src.rpm")
        for call in run.call_args_list:
            self.assertIn("--pull", call.args[0])
            self.assertIn("never", call.args[0])
            self.assertIn("none", call.args[0])
            self.assertIn(image, call.args[0])

    def test_mysql_patch_source_rejects_unverified_identity(self):
        source = b"fixture source RPM bytes"
        patches = (("fixture", "1-2", ("fixture",), hashlib.sha256(source).hexdigest(), "ELSA-test"),)
        image = "sha256:" + "a" * 64
        installed = b"fixture|1-2|fixture-1-2.src.rpm\n"
        signed = b"    Header V4 RSA/SHA256 Signature, key ID abcdef01: OK\n"
        with patch.object(collector, "ORACLE_MYSQL_PATCHES", patches):
            cases = (
                ("image", "fixture:latest", [installed], source, "image ID"),
                ("installed", image, [b"fixture|1-1|fixture-1-1.src.rpm"], source, "installed RPM"),
                ("corrupt", image, [installed], b"unexpected bytes", "SHA-256 mismatch"),
                ("unsigned", image, [installed, b"Header SHA256 digest: OK"], source, "verified signature"),
                ("header", image, [installed, signed, b"fixture|1-1|1"], source, "header differs"),
            )
            for suffix, reference, responses, payload, expected_error in cases:
                output = self.output / suffix
                with self.subTest(suffix=suffix):
                    with patch.object(collector, "download", return_value=payload) as fetch:
                        with patch.object(collector.subprocess, "check_output", side_effect=responses):
                            with self.assertRaisesRegex(ValueError, expected_error):
                                collector.verify_mysql_patch_sources(reference, output)
                    self.assertFalse((output / "inventory.json").exists())
                    if suffix in ("image", "installed"):
                        fetch.assert_not_called()


    def fetch(self, recipe, source=b"source with original copyright"):
        def boundary(url):
            if "/contents/" in url:
                self.assertIn("ref=" + "a" * 40, url)
                return json.dumps([{"name": "APKBUILD", "type": "file", "download_url": "https://raw.githubusercontent.com/fixture/APKBUILD"}]).encode()
            if url.endswith("APKBUILD"):
                return recipe.encode()
            self.assertTrue(url.endswith("/v3.24/source.tar.gz?download=1"))
            return source
        return boundary

    def test_checksums_bind_actual_source_files(self):
        source = b"source with original copyright"
        digest = hashlib.sha512(source).hexdigest()
        for index, declaration in enumerate((f'sha512sums="{digest}  source.tar.gz"', f'sha512sums="\n{digest}  source.tar.gz\n"')):
            destination = self.output / str(index)
            destination.mkdir()
            with patch.object(collector, "download", side_effect=self.fetch(declaration)):
                result = collector.collect_aport(("fixture", "a" * 40), destination, "v3.24")
            self.assertEqual(result["sourceFiles"], 1)
            self.assertEqual((destination / "alpine" / ("fixture-" + "a" * 40) / "source.tar.gz").read_bytes(), source)

    def test_corrupt_source_is_rejected(self):
        recipe = 'sha512sums="' + "b" * 128 + '  source.tar.gz"'
        with patch.object(collector, "download", side_effect=self.fetch(recipe)):
            with self.assertRaisesRegex(ValueError, "checksum mismatch"):
                collector.collect_aport(("fixture", "a" * 40), self.output, "v3.24")

    def apk_tools_source_identity(self, digest=collector.APK_TOOLS_3015_SOURCE_SHA512):
        return ["apk-tools", "5c47f49251ba1169ace7b87cb772edd667668e90", "v3.24",
                "apk-tools-v3.0.15.tar.gz", digest,
                'pkgver=3.0.15\npkgrel=0\nsource="https://gitlab.alpinelinux.org/alpine/apk-tools/-/archive/v$pkgver/apk-tools-v$pkgver.tar.gz\n']

    def test_fixed_apk_tools_source_and_original_license(self):
        args = self.apk_tools_source_identity()
        material = collector.APK_TOOLS_3015_MATERIAL
        archive = material.read_bytes()
        self.assertEqual(len(archive), 419582)
        self.assertEqual(hashlib.sha256(archive).hexdigest(),
                         "98dc1c6b1dc502e720e8e083e55ec12729e72e218873f0fb1c586b94e6170fa5")
        self.assertEqual(hashlib.sha512(archive).hexdigest(), args[4])
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as source:
            member = source.getmember("apk-tools-v3.0.15/LICENSE")
            self.assertTrue(member.isfile())
            license_text = source.extractfile(member).read()
        self.assertEqual(license_text, (material.parent / "LICENSE").read_bytes())
        self.assertEqual(hashlib.sha256(license_text).hexdigest(),
                         "b3c87315aae4c9f276c37168f2655dd8bd990544d7a0bbfb929664155c7ab257")
        with patch.object(collector, "download") as fetch:
            self.assertEqual(collector.download_aport_source(*args), archive)
            fetch.assert_not_called()

    def test_unrelated_apk_source_keeps_normal_download(self):
        args = self.apk_tools_source_identity()
        for index, value in ((0, "other"), (1, "a" * 40), (2, "v3.23"), (3, "other.tar.gz")):
            changed = args.copy()
            changed[index] = value
            primary = f"https://distfiles.alpinelinux.org/distfiles/{changed[2]}/{changed[3]}?download=1"
            with self.subTest(index=index), patch.object(collector, "download", return_value=b"ordinary") as fetch:
                self.assertEqual(collector.download_aport_source(*changed), b"ordinary")
                fetch.assert_called_once_with(primary)
            for code in (404, 418, 429):
                error = urllib.error.HTTPError(primary, code, "fixture", {}, None)
                with patch.object(collector, "download", side_effect=error) as fetch:
                    with self.assertRaises(urllib.error.HTTPError):
                        collector.download_aport_source(*changed)
                    fetch.assert_called_once_with(primary)

    def test_fixed_apk_source_recipe_drift_fails_without_network(self):
        args = self.apk_tools_source_identity()
        for index, value in ((4, "b" * 128), (5, args[5].replace("3.0.15", "3.0.16")),
                             (5, args[5].replace("pkgrel=0", "pkgrel=1")),
                             (5, args[5].replace("gitlab.alpinelinux.org", "example.invalid"))):
            changed = args.copy()
            changed[index] = value
            with self.subTest(index=index, value=value), patch.object(collector, "download") as fetch:
                with self.assertRaisesRegex(ValueError, "recipe identity differs"):
                    collector.download_aport_source(*changed)
                fetch.assert_not_called()

    def test_fixed_apk_source_missing_or_wrong_bytes_fails_without_network(self):
        args = self.apk_tools_source_identity()
        missing = self.output / "missing.tar.gz"
        wrong = self.output / "wrong.tar.gz"
        wrong.write_bytes(b"different synthetic source")
        for path, message in ((missing, "missing"), (wrong, "checksum mismatch")):
            with patch.object(collector, "APK_TOOLS_3015_MATERIAL", path), patch.object(collector, "download") as fetch:
                with self.assertRaisesRegex(ValueError, message):
                    collector.download_aport_source(*args)
                fetch.assert_not_called()

    def test_collector_fixed_source_and_original_patch_preserve_checksum_gate(self):
        source = b"synthetic corresponding source with original copyright"
        digest = hashlib.sha512(source).hexdigest()
        patch_payload = b"synthetic patch with original copyright"
        patch_digest = hashlib.sha512(patch_payload).hexdigest()
        origin, commit, branch, name, _, recipe = self.apk_tools_source_identity(digest)
        recipe += f'"\nsha512sums="\n{digest}  {name}\n{patch_digest}  fixture.patch\n"\n'
        members = json.dumps([{"name":"APKBUILD", "type":"file", "download_url":"https://raw.githubusercontent.com/fixture/APKBUILD"},
                              {"name":"fixture.patch", "type":"file", "download_url":"https://raw.githubusercontent.com/fixture/fixture.patch"}]).encode()
        for label, archive, patch_bytes in (("matching", source, patch_payload),
                                            ("source-corrupt", b"different source", patch_payload),
                                            ("patch-corrupt", source, b"different patch")):
            output = self.output / label
            output.mkdir()
            material = output / "fixed-source.tar.gz"
            material.write_bytes(archive)
            with patch.object(collector, "APK_TOOLS_3015_SOURCE_SHA512", digest), \
                 patch.object(collector, "APK_TOOLS_3015_MATERIAL", material), \
                 patch.object(collector, "download", side_effect=[members, recipe.encode(), patch_bytes]) as fetch:
                if label == "matching":
                    self.assertEqual(collector.collect_aport((origin, commit), output, branch)["sourceFiles"], 2)
                    self.assertEqual((output / "alpine" / f"{origin}-{commit}" / name).read_bytes(), source)
                else:
                    with self.assertRaisesRegex(ValueError, "checksum mismatch"):
                        collector.collect_aport((origin, commit), output, branch)
                self.assertEqual(fetch.call_count, 3)

    def test_metadata_only_recipe_has_no_distfiles(self):
        with patch.object(collector, "download", side_effect=self.fetch('pkgname=fixture\npackage() { :; }')):
            result = collector.collect_aport(("fixture", "a" * 40), self.output, "v3.24")
        self.assertEqual(result["sourceFiles"], 0)

    def test_unverified_source_declaration_is_rejected(self):
        with patch.object(collector, "download", side_effect=self.fetch('source="https://example.com/source.tar.gz"')):
            with self.assertRaisesRegex(ValueError, "checksum declaration"):
                collector.collect_aport(("fixture", "a" * 40), self.output, "v3.24")

    def test_missing_source_identity_is_rejected_before_network(self):
        with patch.object(collector, "download") as fetch:
            with self.assertRaisesRegex(ValueError, "source identity"):
                collector.collect_aport(("fixture", "main"), self.output, "v3.24")
            fetch.assert_not_called()

    def test_metadata_token_is_scoped_and_not_forwarded_on_redirects(self):
        response = MagicMock()
        response.__enter__.return_value = response
        response.status = 200
        response.headers = {}
        response.read.return_value = b"{}"
        urls = (
            "https://api.github.com/repos/alpinelinux/aports/contents/main/example",
            "https://api.github.com/repos/adoptium/temurin21-binaries/releases/tags/example",
            "https://raw.githubusercontent.com/alpinelinux/aports/main/example",
        )
        with patch.dict(collector.os.environ, {"CAMPUS_SOURCE_GITHUB_TOKEN": "test-token"}):
            with patch.object(collector.urllib.request, "urlopen", return_value=response) as request:
                for url in urls:
                    self.assertEqual(collector.download(url), b"{}")
        for call in request.call_args_list[:2]:
            self.assertEqual(call.args[0].get_header("Authorization"), "Bearer test-token")
            self.assertNotIn("Authorization", call.args[0].headers)
        self.assertFalse(request.call_args_list[2].args[0].has_header("Authorization"))

    def test_interrupted_transfer_resumes_only_its_verified_range(self):
        first = MagicMock()
        first.__enter__.return_value = first
        first.status = 200
        first.headers = {"Content-Length": "6", "ETag": '"source-version"'}
        first.read.side_effect = http.client.IncompleteRead(b"abc", 3)
        second = MagicMock()
        second.__enter__.return_value = second
        second.status = 206
        second.headers = {"Content-Range": "bytes 3-5/6"}
        second.read.return_value = b"def"
        with patch.object(collector.urllib.request, "urlopen", side_effect=[first, second]) as request, patch.object(collector.time, "sleep"):
            self.assertEqual(collector.download("https://example.com/source"), b"abcdef")
        self.assertEqual(request.call_args_list[1].args[0].get_header("Range"), "bytes=3-")
        self.assertEqual(request.call_args_list[1].args[0].get_header("If-range"), '"source-version"')

    def test_missing_optional_archive_keeps_http_status_without_retry(self):
        error = urllib.error.HTTPError("https://example.com/source", 404, "Not found", {}, None)
        with patch.object(collector.urllib.request, "urlopen", side_effect=error) as request:
            with self.assertRaises(urllib.error.HTTPError) as caught:
                collector.download("https://example.com/source")
        self.assertEqual(caught.exception.code, 404)
        self.assertEqual(request.call_count, 1)

    def test_transient_failure_stops_after_three_attempts(self):
        error = urllib.error.HTTPError("https://example.com/source", 503, "Unavailable", {}, None)
        with patch.object(collector.urllib.request, "urlopen", side_effect=error) as request, patch.object(collector.time, "sleep") as sleep:
            with self.assertRaisesRegex(RuntimeError, "failed after bounded attempts") as caught:
                collector.download("https://example.com/source")
        self.assertIs(caught.exception.__cause__, error)
        self.assertEqual(request.call_count, 3)
        self.assertEqual(sleep.call_count, 2)


if __name__ == "__main__":
    unittest.main()
