from pathlib import Path
import json
import base64
import sys
import tempfile
import unittest
from xml.etree.ElementTree import Element, SubElement, ElementTree

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "verification"))
import check_fixture_pilot as pilot
from npm_launcher_inventory import inventory
from audit_maven_advisories import public_coords
from fixture_install_coverage import coverage


class Receipts(unittest.TestCase):
    def test_missing_case_and_skip_are_not_passes(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "report.xml"
            root = Element("testsuite", name=pilot.CLUSTER, tests="8", errors="0", failures="0", skipped="0")
            for n in sorted(pilot.CASES):
                SubElement(root, "testcase", name=n)
            ElementTree(root).write(p)
            self.assertEqual(len(pilot.verify([p], {pilot.CLUSTER:8})["caseNames"]), 8)
            with self.assertRaises(ValueError):
                pilot.verify([p], {"a.dropped.Test":1, pilot.CLUSTER:8})
            root[-1].set("name", "different")
            ElementTree(root).write(p)
            with self.assertRaises(ValueError):
                pilot.verify([p], {pilot.CLUSTER:8})
            root[-1].set("name", sorted(pilot.CASES)[-1])
            SubElement(root[-1], "skipped")
            ElementTree(root).write(p)
            with self.assertRaises(ValueError):
                pilot.verify([p], {pilot.CLUSTER:8})

    def test_real_scopes_and_nested_versions_are_not_deduplicated_by_name(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            for path, name, version in [(".", "npm", "11.1.0"),
                                       ("node_modules/@npmcli/run", "@npmcli/run", "1.3.0"),
                                       ("node_modules/@npmcli/run/node_modules/x", "x", "1.1.0"),
                                       ("node_modules/x", "x", "2.0.0")]:
                p = root / path
                p.mkdir(parents=True, exist_ok=True)
                (p/"package.json").write_text(json.dumps({"name":name, "version":version}))
            rows = inventory(root, "11.1.0")
            self.assertEqual(len(rows), 4)
            self.assertEqual(dict(rows[0]["properties"][0])["value"], "package.json")
            self.assertEqual(len(public_coords(rows, "npm")), 4)
            with self.assertRaises(ValueError):
                inventory(root, "12.0.0")

    def test_physical_lock_and_sbom_are_all_required(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            n = root / "node_modules/example"
            n.mkdir(parents=True)
            (n/"package.json").write_text(json.dumps({"name": "example", "version": "1.1.0"}))
            pin = {"version":"1.1.0","resolved":"https://registry.npmjs.org/example/-/example-1.1.0.tgz",
                   "integrity":"sha512-"+base64.b64encode(b"x"*64).decode()}
            def write(pkgs):
                (root/"package-lock.json").write_text(json.dumps({"lockfileVersion":3, "packages":{"":{}, **pkgs}}))
            raw = json.dumps({"bomFormat":"CycloneDX", "components":[{"name":"example","version":"1.1.0","purl":"pkg:npm/example@1.1.0"}]}).encode()
            write({"node_modules/example":pin})
            self.assertEqual(coverage(root,raw)["uniqueSbomCoordinates"],1)
            for changed in (raw.replace(b"1.1.0",b"1.1.1"), b'{"bomFormat":"CycloneDX","components":[]}'):
                with self.assertRaises(ValueError):
                    coverage(root,changed)
            write({"node_modules/example":pin,"node_modules/other":dict(pin, optional=True)})
            with self.assertRaises(ValueError):
                coverage(root,raw)

    def test_optional_native_parent_requires_both_transitive_children_when_present(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            rawpins = {}
            components = []
            for name in ("ssh2", "cpu-features", "buildcheck", "nan"):
                pin = {"version":"1.0.0","resolved":f"https://registry.npmjs.org/{name}/-/{name}-1.0.0.tgz",
                       "integrity":"sha512-"+base64.b64encode(b"x"*64).decode(), "optional":name!="ssh2"}
                if name == "ssh2":
                    pin["optionalDependencies"] = {"cpu-features":"1.0.0","nan":"1.0.0"}
                elif name == "cpu-features":
                    pin["dependencies"] = {"buildcheck":"1.0.0","nan":"1.0.0"}
                rawpins["node_modules/"+name] = pin
                if name != "nan":
                    package = root / "node_modules" / name
                    package.mkdir(parents=True)
                    (package/"package.json").write_text(json.dumps({"name":name,"version":"1.0.0"}))
                    components.append({"name":name,"version":"1.0.0","purl":"pkg:npm/"+name+"@1.0.0"})
            (root/"package-lock.json").write_text(json.dumps({"lockfileVersion":3, "packages":{"":{},**rawpins}}))
            with self.assertRaisesRegex(ValueError,"optional native subtree"):
                coverage(root,json.dumps({"bomFormat":"CycloneDX","components":components}).encode())

    def test_local_and_malformed_names_never_become_public_queries(self):
        for eco, components in [
            ("npm", [{"name":"campuseats-fixture-adapter-assessment","version":"0.0.0"}]),
            ("npm", [{"name":"../../private","version":"1.0.0"}]),
            ("Maven", [{"group":"com.campuseats","name":"private","version":"1.0.0"}])]:
            with self.assertRaises(ValueError):
                public_coords(components, eco)


if __name__ == "__main__":
    unittest.main()
