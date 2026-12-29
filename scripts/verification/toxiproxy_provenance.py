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
    pos=0
    while pos<len(body):
        while pos<len(body) and body[pos].isspace():pos+=1
        if pos==len(body):break
        obj,pos=decoder.raw_decode(body,pos)
        yield obj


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


def module_cache(root):
    """Observe the actual fresh module fetch cache. Never silently omit descriptor-only versions."""
    result={}
    for path in root.rglob("*"):
        if path.is_symlink():raise ValueError("Link in public module cache")
        if path.is_dir():continue
        rel=path.relative_to(root).as_posix()
        if rel.startswith("sumdb/"):continue  # authenticated public SumDB checkpoint/tiles, not application modules
        if "/@v/" not in rel:raise ValueError("Unrecognized resolver cache record")
        encoded, fname=rel.rsplit("/@v/",1)
        if fname=="list" or fname.endswith(".lock"):continue  # Go serialisation/index housekeeping only
        version,sep,ext=fname.rpartition(".")
        if ext not in {"zip","ziphash","mod","info"} or not sep:raise ValueError("Unreviewed resolver input")
        def decode(value):
            decoded=re.sub(r"!([a-z])",lambda m:m[1].upper(),value)
            if "!" in decoded or re.sub(r"[A-Z]",lambda m:"!"+m[0].lower(),decoded)!=value:raise ValueError("Noncanonical Go path")
            return decoded
        key=public_mod(decode(encoded),decode(version))
        record=result.setdefault(key,{})
        if ext in record:raise ValueError("Repeated actual input")
        record[ext]={"bytes":path.stat().st_size,"sha256":sha(path)}
        if ext=="info" and json.loads(path.read_bytes()).get("Version")!=key[1]:raise ValueError("Metadata/file version mismatch")
        if ext=="ziphash":
            content=path.read_text().strip()
            if not CHECK_SUM.fullmatch(content):raise ValueError("Invalid actual Go checksum record")
            record[ext]["sum"]=content
    if not result:raise ValueError("No real Go module cache material")
    return result


def bind_cache(before,after,downloads,spec):
    for coord,types in before.items():
        for name,record in types.items():
            if after.get(coord,{}).get(name)!=record:raise ValueError("Existing verified material changed")
    for coord,files in after.items():
        if "zip" not in files:continue # still recorded & audited as actual descriptor inputs
        if not {"mod","ziphash"}<=set(files):raise ValueError("Cannot bind actual source module")
        wanted=downloads.get(coord)
        if coord==(spec["module"],spec["version"]):
            if files["zip"]["sha256"]!=spec["sourceArchiveSha256"] or files["ziphash"]["sum"]!=spec["sourceSum"]:raise ValueError("Changed upstream")
        elif not wanted or files["zip"]["sha256"]!=wanted["archiveSha256"] or files["mod"]["sha256"]!=wanted["goModSha256"] or files["ziphash"]["sum"]!=wanted["Sum"]:
            raise ValueError("Observed extra compiler/test archive not authenticated in the actual graph")
    if not set(downloads)<=set(after):raise ValueError("Actual download artifacts missing")
