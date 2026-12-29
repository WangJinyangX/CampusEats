import importlib.util
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

SPEC = importlib.util.spec_from_file_location(
    "campus_maven_inventory", Path(__file__).resolve().parents[1] / "verification" / "maven_build_inventory.py"
)
inventory = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(inventory)


class ResolvedInputs(unittest.TestCase):
    def test_scopes_duplicates_omitted_conflict_and_plugin_closure(self):
        with TemporaryDirectory() as directory:
            tree, plugins = Path(directory) / "tree", Path(directory) / "plugins"
            tree.write_text(
                "[INFO] +- org.example:runtime:jar:2.0:runtime\n"
                "[INFO] |  +- org.example:fixture:jar:linux:2.0:test\n"
                "[INFO] |  \\- (org.example:runtime:jar:1.0:runtime - omitted for conflict with 2.0)\n"
                "[INFO] \\- com.campuseats:campuseats-api:jar:1.3.0:compile\n[INFO] BUILD SUCCESS\n", "utf-8"
            )
            plugins.write_text(
                "[INFO]    org.example:generator:maven-plugin:3.1\n"
                "[INFO]       org.example:runtime:jar:2.0\n"
                "[INFO]       org.example:runtime:jar:2.0\n[INFO] BUILD SUCCESS\n", "utf-8"
            )
            result = inventory.bom(tree, plugins, "a"*40)
            by_id = {v["purl"]:v for v in result["components"]}
            self.assertEqual(list(sorted(by_id)), [
                "pkg:maven/org.example/fixture@2.0?classifier=linux",
                "pkg:maven/org.example/generator@3.1?type=maven-plugin",
                "pkg:maven/org.example/runtime@2.0",
            ])
            self.assertEqual(by_id["pkg:maven/org.example/runtime@2.0"]["properties"][0]["value"],
                             "configured-plugin-or-transitive,runtime")
            self.assertEqual(by_id["pkg:maven/org.example/fixture@2.0?classifier=linux"]["properties"][0]["value"], "test")

    def test_no_coordinates_or_failed_resolution_is_not_clean(self):
        with TemporaryDirectory() as directory:
            p=Path(directory)/"log"
            for content in ("[INFO] BUILD SUCCESS\n", "[INFO] org.example:foo:jar:1.2\n[INFO] BUILD FAILURE\n"):
                p.write_text(content,"utf-8")
                with self.assertRaises(ValueError):
                    inventory.parse(p,"plugin-resolution")
