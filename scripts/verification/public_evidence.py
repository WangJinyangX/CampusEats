"""Project only reviewed metadata into public output; raw reports remain in sealed evidence."""
import argparse
import hashlib
import json
from pathlib import Path
import re

SERVICES=("mysql","redis","server","web")
REV=re.compile(r"[a-f0-9]{40}")
HEX=re.compile(r"sha256:[a-f0-9]{64}")
VERSION=re.compile(r"[\w.+-]{1,100}")
PACKAGE=re.compile(r"[\w.-]+")

def digest(f):
    with f.open("rb") as s:return hashlib.file_digest(s,"sha256").hexdigest()
def read(p):
    if p.is_symlink() or not p.is_file():raise ValueError("Original is not a regular file")
    return json.loads(p.read_bytes())

def public_rows(rows):
    if not isinstance(rows,list) or sorted(x.get("service","") for x in rows)!=sorted(SERVICES):raise ValueError("Incomplete runtime set")
    out=[]
    for row in rows:
        if not HEX.fullmatch(row.get("imageId","")) or row.get("status") not in ("passed","failed"):
            raise ValueError("Runtime image identity/state unknown")
        # No raw errors, logs, filenames, registry credentials, URL, usernames, or titles.
        out.append({"service":row["service"],"imageId":row["imageId"],"status":row["status"]})
    return sorted(out,key=lambda r:r["service"])

def public_bom(raw):
    if raw.get("bomFormat")!="CycloneDX" or not raw.get("components"):raise ValueError("Runtime BOM incomplete")
    out=[]
    for c in raw["components"]:
        group,name,version=(c.get(x,"") for x in ("group","name","version"))
        if not all(PACKAGE.fullmatch(s) for s in (group,name)) or not VERSION.fullmatch(version):raise ValueError("Unreviewed package identity")
        purl=f"pkg:maven/{group}/{name}@{version}"
        if c.get("purl","").split("?")[0]!=purl:raise ValueError("Unexpected actual runtime component type")
        descriptor={"type":"library","group":group,"name":name,"version":version,"purl":purl}
        licenses=[]
        for item in c.get("licenses",[]):
            v=item.get("license",{}).get("id")
            if v and re.fullmatch(r"[A-Za-z0-9.+-]{1,100}",v):licenses.append({"license":{"id":v}})
        if licenses:descriptor["licenses"]=licenses
        out.append(descriptor)
    return {"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":out}

def write_new(path,value):
    with path.open("x",encoding="utf-8") as f:json.dump(value,f,sort_keys=True,separators=(",",":"));f.write("\n")

def stage_row_passed(scope,row):
    """Mirror the original scan-build-inputs exact helper completion predicates."""
    if row.get("status")=="passed":return True
    if scope!="helpers":return False
    identity=row.get("identity")
    if not isinstance(identity,dict):return False
    if row.get("status")=="passed-with-exact-nondelivery-ryuk-linked-coverage-limitation":
        return (identity.get("requested")=="testcontainers/ryuk:0.14.0"
                and row.get("linkedCoverageLimitation")=="stock-ryuk-linked-inventory-unavailable-in-original-full-scan"
                and row.get("linkedCoverageComplete") is False
                and type(row.get("availableRawGateExit")) is int and row["availableRawGateExit"]==0)
    if row.get("status")=="passed-with-exact-maintained-mysql-reviewed-residuals":
        review=row.get("mysqlVendorResidualReview")
        return (identity.get("requested")=="campuseats-mysql:v1"
                and isinstance(review,dict) and review.get("actualAccepted") is True
                and type(review.get("originalGateExit")) is int and review["originalGateExit"]==1
                and type(review.get("unresolvedCount")) is int and review["unresolvedCount"]==0
                and review.get("notRawZero") is True)
    return False


def stage_evidence(stages,source,run,attempt):
    result={}
    for scope in ("parents","stages","helpers"):
        path=stages/scope/"summary.json"; rows=read(path)
        if not isinstance(rows,list) or not rows:raise ValueError("Empty stage result")
        if not all(row.get("sourceRevision")==source and stage_row_passed(scope,row) and str(row.get("run"))==str(run) and str(row.get("attempt"))==str(attempt) for row in rows):
            raise ValueError("A stage did not pass in this exact run")
        names={r.get("name") for r in rows}
        if len(names)!=len(rows):raise ValueError("Duplicate or missing stage identity")
        if scope=="stages" and names!=set(SERVICES):raise ValueError("Incomplete candidate stage set")
        if scope=="parents" and not all(any(n and re.fullmatch(re.escape(s)+r"-parent-\d+",n) for n in names) for s in SERVICES):
            raise ValueError("A base-recipe scope is missing")
        if scope=="helpers" and ("prometheus-rules" not in names or len(names)<5):
            raise ValueError("Incomplete actually executed helpers")
        result[scope]=digest(path)
    return result

def make(reports,out,source,run,attempt,state,release):
    if not REV.fullmatch(source) or not all(re.fullmatch("[1-9][0-9]*",str(x)) for x in (run,attempt)) or state not in ("success","failure","skipped","cancelled"):
        raise ValueError("Unsupported run identity/state")
    out.mkdir(exist_ok=False)
    rec={"format":"campuseats-public-evidence-v1","source":source,"run":str(run),"attempt":str(attempt),"state":state}
    final=reports/"final"; summary_file=final/"summary.json"; bom_file=final/"server-runtime-sbom.cdx.json"
    if summary_file.exists():
        try: rows=public_rows(read(summary_file))
        except ValueError:
            if release:raise
            rows=None
        if rows is not None:rec.update(runtime=rows,originalSummarySha256=digest(summary_file))
    if release:
        if state!="success" or not rec.get("runtime") or not all(x["status"]=="passed" for x in rec["runtime"]):
            raise ValueError("Public release qualification is incomplete")
        stage_hashes=stage_evidence(reports/"stages",source,run,attempt)
        write_new(out/"summary.json",rows);write_new(out/"server-runtime-sbom.cdx.json",public_bom(read(bom_file)))
        rec.update(originalRuntimeBomSha256=digest(bom_file),stageOriginalSha256=stage_hashes)
    write_new(out/"evidence.json",rec)
    check(out,release)

def check(root,release):
    expect={"evidence.json","summary.json","server-runtime-sbom.cdx.json"} if release else {"evidence.json"}
    entries=list(root.iterdir())
    if {p.name for p in entries}!=expect or any(p.is_symlink() or not p.is_file() for p in entries):raise ValueError("Unexpected public artifact member")

def main():
    p=argparse.ArgumentParser();p.add_argument("reports",type=Path);p.add_argument("out",type=Path);p.add_argument("--source",required=True);p.add_argument("--run",required=True);p.add_argument("--attempt",required=True);p.add_argument("--state",required=True);p.add_argument("--release",action="store_true")
    a=p.parse_args();make(a.reports,a.out,a.source,a.run,a.attempt,a.state,a.release)
if __name__=="__main__":main()
