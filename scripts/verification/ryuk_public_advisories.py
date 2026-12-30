"""Allow only the original, typed, public OSV query/response pairs from one Ryuk preflight.

Never transfer the source tree, tool output, local paths, headings, pagination cursors, or failures.
The two pinned modules.txt identities belong to the already verified official Go 1.27.5 archive.
"""
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import stat

BASE=Path(__file__).resolve().parents[2]
FORMAT="campuseats-ryuk-public-osv-v1"
PREFIX="resolved/ryuk-public-osv/"
VENDOR={"src/vendor/modules.txt":"94e8a66588033bd30b6547250898f776102314a08b2f6adbc05dc9caa0d0e65e",
        "src/cmd/vendor/modules.txt":"24e177a9f6bd5a310e19d09fe1d5cee5f8fee24779f93e97d8db33bfbf72b228"}
MAX_FILE=512*1024
MAX_TOTAL=2*1024*1024


def read_fixed(root, path, limit):
    if path.resolve(strict=True)!=root.resolve(strict=True)/path.relative_to(root):raise ValueError("Unexpected evidence path")
    with path.open("rb") as f:
        fd=os.fstat(f.fileno()); named=path.lstat()
        if not stat.S_ISREG(fd.st_mode) or not os.path.samestat(fd,named) or not 0<fd.st_size<=limit:
            raise ValueError("Evidence must be a bounded regular file")
        raw=f.read(limit+1)
        if len(raw)!=fd.st_size:raise ValueError("Evidence changed")
        return raw


def strict(raw):
    def pairs(xs):
        out=dict(xs)
        if len(xs)!=len(out):raise ValueError("Duplicate JSON member")
        return out
    def invalid(_):raise ValueError("Unexpected JSON number")
    return json.loads(raw.decode("utf8"),object_pairs_hook=pairs,parse_constant=invalid)


def approved_coordinates(work):
    spec=json.loads((BASE/"scripts/test-fixtures/ryuk/source-lock.json").read_bytes())
    lock=(BASE/"scripts/test-fixtures/ryuk/maintained.sum").read_bytes()
    if hashlib.sha256(lock).hexdigest()!=spec["prepared"]["go.sum"]:raise ValueError("Reviewed Go checksum ledger changed")
    mandatory={(r["module"],r["version"]) for r in spec["selected"]}|{(spec["module"],spec["version"]),("stdlib","1.27.5")}
    historical=set()
    for line in lock.decode("ascii").splitlines():
        mod,ver,_=line.split();historical.add((mod,ver.removesuffix("/go.mod")))
    for path,sha in VENDOR.items():
        raw=read_fixed(work,work/"go"/path,192*1024)
        if hashlib.sha256(raw).hexdigest()!=sha:raise ValueError("Official compiler manifest differs")
        for line in raw.decode("ascii").splitlines():
            if line.startswith("# "):
                _,mod,ver=line.split();mandatory.add((mod,ver))
    def normalized(coords):return {(name,v.removeprefix("v")) for name,v in coords}
    return normalized(mandatory|historical), normalized(mandatory), spec["selected"]


def validated_pair(query_raw, reply_raw, approved):
    query=strict(query_raw);reply=strict(reply_raw)
    if not isinstance(query,dict) or set(query)!={"queries"} or not isinstance(query["queries"],list) or not 1<=len(query["queries"])<=80:
        raise ValueError("Unexpected public query")
    if not isinstance(reply,dict) or set(reply)!={"results"} or not isinstance(reply["results"],list) or len(reply["results"])!=len(query["queries"]):
        raise ValueError("Unexpected public reply")
    seen=set()
    for q,r in zip(query["queries"],reply["results"]):
        if not isinstance(q,dict) or set(q)!={"package","version"} or not isinstance(q["package"],dict) or set(q["package"])!={"ecosystem","name"}:
            raise ValueError("Unexpected query member or pagination")
        if q["package"]["ecosystem"]!="Go":raise ValueError("Unexpected ecosystem")
        coord=(q["package"]["name"],q["version"])
        if coord not in approved or coord in seen:raise ValueError("Unreviewed or repeated input coordinate")
        seen.add(coord)
        if not isinstance(r,dict) or set(r)-{"vulns"} or not isinstance(r.get("vulns",[]),list) or len(r.get("vulns",[]))>500:
            raise ValueError("Unexpected provider result")
        ids=set()
        for row in r.get("vulns",[]):
            if not isinstance(row,dict) or set(row)!={"id","modified"}:raise ValueError("Unexpected advisory field")
            rid,when=row["id"],row["modified"]
            if not isinstance(rid,str) or not re.fullmatch(r"(?:(?:GO|CVE)-[0-9]{4}-[0-9]{4,8}|GHSA-[23456789cfghjmpqrvwx]{4}(?:-[23456789cfghjmpqrvwx]{4}){2})",rid) or rid in ids:
                raise ValueError("Unrecognized advisory identity")
            if not isinstance(when,str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z",when):
                raise ValueError("Unrecognized public update time")
            datetime.fromisoformat(when.replace("Z","+00:00"));ids.add(rid)
    # Preserve actual response ordering/bytes; do not normalize or emit a different report.
    return seen


def physical_coordinates(work, approved, mandatory, selected):
    # Compare the actual resolver/material receipt in place. No member or hash from this private file is exported.
    material=strict(read_fixed(work,work/"actual-materials.json",4*1024*1024))
    if not isinstance(material,dict) or set(material)!={"before","after","selection"} or material["selection"]!=selected:
        raise ValueError("Actual module selection differs from the fixed source")
    def cache(rows):
        if not isinstance(rows,list):raise ValueError("Unexpected cache inventory")
        result=set()
        for row in rows:
            if (not isinstance(row,dict) or set(row)!={"coord","files"} or not isinstance(row["coord"],list)
                    or len(row["coord"])!=2 or not all(isinstance(x,str) for x in row["coord"])
                    or not isinstance(row["files"],dict) or not row["files"]):
                raise ValueError("Missing an actual physical module record")
            mod,version=row["coord"];coord=(mod,version.removeprefix("v"))
            if coord not in approved or coord in result:raise ValueError("Unknown or repeated actual material")
            result.add(coord)
        return result
    before=cache(material["before"]);after=cache(material["after"])
    if not before or not before<=after or not {(i["module"],i["version"].removeprefix("v")) for i in selected}<=after:
        raise ValueError("The physical dependency inventory is incomplete")
    return mandatory|after


def actual_coordinates(work, source, approved):
    # Read only the local provenance needed to verify query completeness. Never add this private file to the envelope.
    bom=strict(read_fixed(work,work/"inputs.cdx.json",MAX_FILE))
    if (bom.get("bomFormat")!="CycloneDX" or bom.get("metadata",{}).get("component")!=
            {"type":"application","name":"B2-Ryuk-upstream-test-inputs","version":source}):
        raise ValueError("Wrong actual-input identity")
    rows=bom.get("components",[]); ordered=[]
    for row in rows:
        if not isinstance(row,dict) or set(row)!={"type","name","version","purl"} or row["type"]!="library":
            raise ValueError("Unexpected actual input")
        name,version=row["name"],row["version"]
        if row["purl"]!="pkg:golang/"+name+"@"+version:raise ValueError("Wrong actual input identity")
        ordered.append((name,version.removeprefix("v")))
    observed=set(ordered)
    if not observed or len(observed)!=len(ordered) or not observed<=approved:raise ValueError("Unreviewed actual coordinate")
    return observed


def originals(work,source):
    if work.is_symlink() or work.resolve(strict=True)!=work:raise ValueError("Private runner source must be canonical")
    directory=work/"official-go-advisories"
    if directory.resolve(strict=True)!=directory or not directory.is_dir():raise ValueError("Expected original provider directory")
    allow,mandatory,selected=approved_coordinates(work)
    actual=actual_coordinates(work,source,allow)
    if actual!=physical_coordinates(work,allow,mandatory,selected):
        raise ValueError("Public input set does not cover the fixed floor and all actual resolver materials")
    result={};total=0;seen=set()
    # Only complete numbered pairs. Exclude transport logs, result/summary, test outputs and all other raw types.
    names={p.name for p in directory.iterdir() if re.fullmatch(r"(?:request|response)-[0-9]+\.json",p.name)}
    if len(names) not in (2,4,6,8):raise ValueError("No bounded, complete public pairs")
    expected={f"{kind}-{i}.json" for i in range(1,len(names)//2+1) for kind in ("request","response")}
    if names!=expected:raise ValueError("Missing or non-contiguous original")
    for i in range(1,len(names)//2+1):
        q=f"request-{i}.json";r=f"response-{i}.json"
        qb=read_fixed(work,directory/q,MAX_FILE); rb=read_fixed(work,directory/r,MAX_FILE)
        coords=validated_pair(qb,rb,allow)
        if coords&seen:raise ValueError("Repeated public coordinate across pages")
        seen|=coords;total+=len(qb)+len(rb)
        if total>MAX_TOTAL:raise ValueError("Public material exceeds reviewed bounds")
        result[PREFIX+q]=qb;result[PREFIX+r]=rb
    if seen!=actual:raise ValueError("Incomplete original queries for these actual inputs")
    return result
