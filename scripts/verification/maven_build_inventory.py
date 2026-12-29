"""Turn Maven's actual resolution into an auditable, versioned input inventory.

Run against reactor dependency:tree (all scopes) and dependency:resolve-plugins
(including transitives). The latter also covers configured plugins not executed
in a particular lifecycle; presence in the inventory is not evidence of execution.
"""
import argparse
import json
from pathlib import Path
import re
from urllib.parse import quote


SCOPES = {"compile", "runtime", "provided", "test", "system", "import"}
COORD = re.compile(r"^[\w.\-]+$")
VERSION = re.compile(r"^[A-Za-z0-9_.+\-]+$")


def parse(path, kind):
    found = {}
    text = path.read_text(encoding="utf-8-sig", errors="replace")
    if not re.search(r"^\[INFO\] BUILD SUCCESS\s*$", text, re.MULTILINE):
        raise ValueError(f"{kind} output is not a successful Maven resolution")
    for row in text.splitlines():
        m = re.match(r"^\[INFO\] +(?:[| +-]*[+\\]- +)?([\w.\-]+:[^ )]+)", row)
        if not m or "omitted for " in row:
            continue
        parts = m[1].split(":")
        if kind == "application" and (len(parts) not in (5, 6) or parts[-1] not in SCOPES):
            continue
        if kind == "plugin-resolution" and len(parts) not in (4, 5):
            continue
        group, artifact, packaging = parts[:3]
        classification = parts[3] if len(parts) == (6 if kind == "application" else 5) else None
        version = parts[-2] if kind == "application" else parts[-1]
        if not all(COORD.fullmatch(x) for x in (group, artifact, packaging)) or not VERSION.fullmatch(version):
            raise ValueError("Unknown Maven coordinates; do not silently drop an actual dependency")
        if group == "com.campuseats":
            continue  # These are first-party reactor sources, audited in the source/code gate.
        scope = parts[-1] if kind == "application" else "configured-plugin-or-transitive"
        key = (group, artifact, packaging, classification or "", version)
        found.setdefault(key, set()).add(scope)
    if not found:
        raise ValueError(f"{kind} resolution contains no external components")
    return found


def bom(tree, plugins, sha):
    if not re.fullmatch(r"[a-f0-9]{40}", sha):
        raise ValueError("Invalid source revision")
    from_tree = parse(tree, "application")
    from_plugins = parse(plugins, "plugin-resolution")
    rows = []
    for key in sorted(set(from_tree) | set(from_plugins)):
        g, a, pkg, classifier, v = key
        qualifiers = ([] if not classifier else ["classifier=" + quote(classifier, safe="")]) + ([] if pkg == "jar" else ["type=" + quote(pkg, safe="")])
        purl = f"pkg:maven/{quote(g, safe='')}/{quote(a, safe='')}@{quote(v, safe='')}" + ("?" + "&".join(qualifiers) if qualifiers else "")
        rows.append({"type": "library", "group": g, "name": a, "version": v, "bom-ref": purl, "purl": purl,
                     "properties": [{"name": "campuseats:resolution-scopes", "value": ",".join(sorted(from_tree.get(key, set()) | from_plugins.get(key, set())))}]})
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"component": {"type": "application", "name": "campuseats-build-dependencies", "version": sha}},
            "components": rows}


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    for name in ("tree", "plugins", "output"):
        p.add_argument("--" + name, required=True, type=Path)
    p.add_argument("--sha", required=True)
    args = p.parse_args()
    data = bom(args.tree, args.plugins, args.sha)
    with args.output.open("x", encoding="utf-8") as out:
        json.dump(data, out, ensure_ascii=False, separators=(",", ":"))
    print(f"versioned Maven package identities: {len(data['components'])}")
