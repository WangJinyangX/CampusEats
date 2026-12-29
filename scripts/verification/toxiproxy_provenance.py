"""Verify the fixed public Go inputs that build CampusEats' disposable test proxy."""
import hashlib
import json
from pathlib import Path
import re

SPEC = Path(__file__).resolve().parents[1] / "test-fixtures/toxiproxy-source.json"
REF = "campuseats-fixture/toxiproxy:2.13.0-go1.27.5"
CHECK_SUM = re.compile(r"h1:[A-Za-z0-9+/]{43}=")


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def many(body):
    decoder = json.JSONDecoder()
    while body.strip():
        obj, end = decoder.raw_decode(body.lstrip())
        yield obj
        body = body.lstrip()[end:]


def public_mod(name, version):
    # This only operates on the exact official archive and its authenticated module dependencies.
    if not re.fullmatch(r"(?:github\.com|golang\.org|google\.golang\.org|gopkg\.in|go\.uber\.org|go\.yaml\.in|go\.opentelemetry\.io|rsc\.io)/[A-Za-z0-9_.\-/]+", name):
        raise ValueError("Unreviewed public dependency namespace")
    if ".." in name or not re.fullmatch(r"v[0-9][A-Za-z0-9.+\-]*", version):
        raise ValueError("Invalid public module identity")
    return name, version


def linked(body, spec, name):
    rows = [line.strip().split("\t") for line in body.splitlines()]
    binary = spec["binary"][name]
    if not rows or not rows[0][0].endswith(": " + spec["tool"]["version"]):
        raise ValueError("Wrong toolchain in the actual program")
    rows = rows[1:]
    if [r for r in rows if r[0] == "path"] != [["path", binary["package"]]]:
        raise ValueError("Unrelated executable")
    if [r for r in rows if r[0] == "mod"] != [["mod", spec["module"], spec["version"], spec["sourceSum"]]]:
        raise ValueError("Executable was not installed from the pinned versioned upstream module")
    deps = {}
    for r in rows:
        if r[0] == "dep":
            if len(r) != 4 or r[1] in deps or not CHECK_SUM.fullmatch(r[3]):
                raise ValueError("Missing or duplicate real module evidence")
            public_mod(r[1], r[2])
            deps[r[1]] = r[2:]
        elif r[0] == "=>":
            raise ValueError("Unexpected replacement")
    if deps != binary["linked"]:
        raise ValueError("The actual executable dependency graph differs from the official program")
    settings = {r[1].partition("=")[0]:r[1].partition("=")[2] for r in rows if r[0] == "build" and len(r)==2}
    if not all(settings.get(k)==v for k,v in {"CGO_ENABLED":"0","GOOS":"linux","GOARCH":"amd64","GOAMD64":"v1","-compiler":"gc","-buildmode":"exe"}.items()):
        raise ValueError("Wrong executable target")
    return {"package":binary["package"],"compiler":spec["tool"]["version"],"sourceSum":spec["sourceSum"],"linked":deps,"build":settings}


def verified_downloads(stream, main):
    rows={}
    for row in many(stream):
        name, ver=public_mod(row["Path"],row["Version"])
        if row.get("Replace") or row.get("Error") or (name,ver) in rows:
            raise ValueError("Unreviewed or duplicate module")
        if not all(CHECK_SUM.fullmatch(row.get(k,"")) for k in ("Sum","GoModSum")):
            raise ValueError("Missing authenticated module sums")
        rows[name,ver]={k:row[k] for k in ("Sum","GoModSum")}
        rows[name,ver]["archiveSha256"]=sha(Path(row["Zip"]))
        rows[name,ver]["goModSha256"]=sha(Path(row["GoMod"]))
    if not rows: raise ValueError("Missing downloaded module inventory")
    if (main["module"],main["version"]) in rows:
        raise ValueError("Caller must bind the verified root module separately")
    return rows


def tool_modules(root):
    rows=set()
    for path in (root/"src/vendor/modules.txt",root/"src/cmd/vendor/modules.txt"):
        text=path.read_text("utf-8")
        group=set()
        for line in text.splitlines():
            if line.startswith("# "):
                fields=line.split()
                if len(fields)!=3:
                    raise ValueError("Unreviewed Go tool vendor record")
                group.add(public_mod(fields[1],fields[2]))
        if not group: raise ValueError("Missing compiler/standard-library vendor records")
        rows.update(group)
    return rows


def actual_packages(stream, downloads, spec):
    rows={}
    for p in many(stream):
        if p.get("Error") or p.get("DepsErrors") or p.get("Incomplete"):raise ValueError("Incomplete package resolution")
        pkg=p["ImportPath"]
        if pkg in rows: raise ValueError("Duplicate package record")
        mod=p.get("Module")
        if mod:
            if mod.get("Replace"):raise ValueError("Replaced test or compile input")
            if mod.get("Main") and mod.get("Path")==spec["module"]: ident=[spec["module"],spec["version"]]
            else:
                key=(mod["Path"],mod["Version"])
                if key not in downloads:raise ValueError("Actual package has no authenticated module")
                ident=list(key)
        elif p.get("Standard"):ident=["stdlib",spec["tool"]["version"][2:]]
        elif p.get("ForTest") or pkg.endswith(".test"):ident=["generated-test",spec["module"]]
        else:raise ValueError("Missing real package provenance")
        rows[pkg]=ident
    if not rows or not all(meta["package"] in rows for meta in spec["binary"].values()):
        raise ValueError("Both programs must appear in the real package graph")
    return rows
