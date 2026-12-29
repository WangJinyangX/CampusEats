from pathlib import Path
import json
import sys
import tempfile
import unittest
from xml.etree.ElementTree import Element, SubElement, ElementTree

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "verification"))
import check_fixture_pilot as pilot
from npm_launcher_inventory import inventory
from audit_maven_advisories import public_coords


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

    def test_local_and_malformed_names_never_become_public_queries(self):
        for eco, components in [
            ("npm", [{"name":"campuseats-fixture-adapter-assessment","version":"0.0.0"}]),
            ("npm", [{"name":"../../private","version":"1.0.0"}]),
            ("Maven", [{"group":"com.campuseats","name":"private","version":"1.0.0"}])]:
            with self.assertRaises(ValueError):
                public_coords(components, eco)


if __name__ == "__main__":
    unittest.main()
