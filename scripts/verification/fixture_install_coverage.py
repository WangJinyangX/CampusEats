"""Reconcile npm's actual test adapter tree with the lock and the raw SBOM, not other platforms."""
import argparse
import base64
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
from urllib.parse import unquote


def digest(body):
    return hashlib.sha256(body).hexdigest()


def coverage(root, sbom):
    raw = (root / "package-lock.json").read_bytes()
    data = json.loads(raw)
    if data.get("lockfileVersion") != 3:
        raise ValueError("Unknown fixture lock")
    locked = data["packages"]
    # These are optional native helpers below ssh2, not the local Docker transport.
    optional_keys = {f"node_modules/{s}" for s in ("cpu-features", "buildcheck", "nan")}
    installed = {}
    def walk(tree):
        if tree.is_symlink():
            raise ValueError("Unexpected linked installation")
        for package in sorted(tree.iterdir()):
            if package.name == ".bin" or (package.name == ".package-lock.json" and package.is_file()):
                continue
            if package.is_symlink() or not package.is_dir():
                raise ValueError("Unknown installed package path")
            if package.name.startswith("@"):
                walk(package)
                continue
            key = package.relative_to(root).as_posix()
            lock = locked.get(key)
            if not lock:
                raise ValueError("Installed package is absent from the lock")
            source = package / "package.json"
            if source.is_symlink():
                raise ValueError("Linked package metadata")
            body = source.read_bytes()
            manifest = json.loads(body)
            name = key.rsplit("node_modules/", 1)[-1]
            version = manifest["version"]
            sri = lock.get("integrity", "")
            if (manifest["name"] != name or lock["version"] != version
                    or not lock.get("resolved", "").startswith("https://registry.npmjs.org/")
                    or not sri.startswith("sha512-")
                    or len(base64.b64decode(sri[7:], validate=True)) != 64):
                raise ValueError("Installed fixture input does not match its official locked identity")
            installed[key] = {"name": name, "version": version, "manifestSha256": digest(body), "lockedIntegrity": sri}
            nested = package / "node_modules"
            if nested.exists():
                walk(nested)
    walk(root / "node_modules")
    missing = set(locked) - set(installed) - {""}
    if not installed or not missing <= optional_keys or any(not locked[k].get("optional") for k in missing):
        raise ValueError("Missing required fixture input or a newly unaccounted optional input")
    if missing:
        ssh_extras = set(locked["node_modules/ssh2"].get("optionalDependencies", {}))
        native = set(locked["node_modules/cpu-features"].get("dependencies", {}))
        if (not {"nan", "cpu-features"} <= ssh_extras or not {"nan", "buildcheck"} <= native
                or ({"node_modules/buildcheck", "node_modules/nan"}.intersection(missing)
                    and "node_modules/cpu-features" not in missing)):
            raise ValueError("Unproven optional native subtree")
    parsed = json.loads(sbom)
    if parsed.get("bomFormat") != "CycloneDX":
        raise ValueError("Missing original npm SBOM")
    physical = Counter((v["name"], v["version"]) for v in installed.values())
    declared = set()
    for row in parsed["components"]:
        m = re.fullmatch(r"pkg:npm/(.+)@([^?#]+)", row.get("purl", ""))
        if not m or (unquote(m[1]), unquote(m[2])) != (row.get("name"), row.get("version")):
            raise ValueError("Unmapped npm SBOM coordinate")
        declared.add((row["name"], row["version"]))
    if set(physical) != declared:
        raise ValueError("Physical package and SBOM coordinates differ")
    return {"lockSha256": digest(raw), "sbomSha256": digest(sbom), "locations": installed,
            "absentOptionalInputs": {k: locked[k]["version"] for k in sorted(missing)},
            "uniqueSbomCoordinates": len(declared)}


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("root", type=Path)
    p.add_argument("sbom", type=Path)
    p.add_argument("output", type=Path)
    a = p.parse_args()
    result = coverage(a.root, a.sbom.read_bytes())
    with a.output.open("x", encoding="utf-8") as f:
        json.dump(result, f, sort_keys=True)
    print(f"{len(result['locations'])} physical adapter packages mapped to the original lock and SBOM; "
          f"{len(result['absentOptionalInputs'])} explicitly absent optional native inputs.")
