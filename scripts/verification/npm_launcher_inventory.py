"""Inventory the npm executable actually used by CI, including its nested distribution packages."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess


def inventory(root, expected):
    components, seen = [], set()

    def visit(package):
        p = package / "package.json"
        if p.is_symlink() or package.is_symlink() or not package.resolve().is_relative_to(root.resolve()):
            raise ValueError("Do not silently follow external launcher dependencies")
        raw = p.read_bytes()
        info = json.loads(raw)
        name, version = info["name"], info["version"]
        if (not re.fullmatch(r"(?:@[a-z0-9_.-]+/)?[a-z0-9_.-]+", name)
                or not re.fullmatch(r"[0-9][0-9A-Za-z_.+-]*", version)):
            raise ValueError("Unrecognized public npm coordinate")
        components.append({"type": "library", "name": name, "version": version,
                           "properties": [{"name": "campuseats:manifest", "value": p.relative_to(root).as_posix()},
                                          {"name": "campuseats:manifest-sha256", "value": hashlib.sha256(raw).hexdigest()}]})
        if package == root and (name, version) != ("npm", expected):
            raise ValueError("Launcher did not match its executed version")
        if p in seen:
            raise ValueError("Repeated physical npm package")
        seen.add(p)
        nm = package / "node_modules"
        if nm.is_symlink():
            raise ValueError("Symlinked nested distribution")
        if not nm.is_dir():
            return
        for entry in sorted(nm.iterdir()):
            if entry.name == ".bin" or (entry.is_file() and entry.name == ".package-lock.json"):
                continue
            if entry.name.startswith("@"):
                if entry.is_symlink() or not entry.is_dir():
                    raise ValueError("Unexpected scope in launcher")
                for inner in sorted(entry.iterdir()):
                    visit(inner)
            else:
                visit(entry)

    visit(root)
    if len(components) < 2:
        raise ValueError("Incomplete npm tool distribution")
    return components


def main():
    p = argparse.ArgumentParser()
    p.add_argument("entry", type=Path)
    p.add_argument("out", type=Path)
    p.add_argument("revision")
    a = p.parse_args()
    entry = a.entry.resolve(strict=True)
    if entry.name != "npm-cli.js" or entry.parent.name != "bin" or not re.fullmatch(r"[0-9a-f]{40}", a.revision):
        raise ValueError("Unbound npm launcher")
    version = subprocess.check_output(["node", str(entry), "--version"], text=True, timeout=20).strip()
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
           "metadata": {"component": {"type": "application", "name": "campuseats-build-tool-input",
                                      "version": a.revision},
                        "properties": [{"name": "campuseats:npm-cli-sha256", "value": hashlib.sha256(entry.read_bytes()).hexdigest()}]},
           "components": inventory(entry.parent.parent, version)}
    with a.out.open("x", encoding="utf-8") as out:
        json.dump(doc, out, sort_keys=True)
    print(f"npm {version}: {len(doc['components'])} physical launcher packages.")


if __name__ == "__main__":
    main()
