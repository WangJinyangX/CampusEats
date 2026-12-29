"""Make a physical, source-bound SBOM for the bootstrapped build helper, not a global npm tree."""
import argparse
import hashlib
import json
from pathlib import Path
import re
from urllib.parse import quote
from locked_archives import PIN,hash_file,exact_lock

def manifest(root,receipt,source):
    if not re.fullmatch("[a-f0-9]{40}",source) or receipt["mode"]!="tool" or receipt["lockSha256"]!=PIN["tool"]:
        raise ValueError("Unbound source or tool")
    lock=root/"package-lock.json"
    if exact_lock(lock,"tool")!=receipt.get("rawLockSha256"):raise ValueError("Changed physical helper lock")
    rows=json.loads(lock.read_bytes())["packages"];pks=receipt["packages"]
    if set(pks)!=set(rows)-{""}:raise ValueError("Incomplete helper graph")
    observed=set()
    for f in (root/"node_modules").rglob("package.json"):
        rel=f.parent.relative_to(root).as_posix()
        if re.fullmatch(r"(?:node_modules/(?:@[^/]+/)?[^/]+/)*node_modules/(?:@[^/]+/)?[^/]+",rel):observed.add(rel)
    if observed!=set(pks):raise ValueError("Extra or missing physically installed helper")
    out=[]
    for p,x in sorted(pks.items()):
        home=root/p; meta=json.loads((home/"package.json").read_bytes())
        if home.is_symlink() or not home.resolve().is_relative_to(root.resolve()):raise ValueError("External owner")
        if (meta.get("name"),meta.get("version"))!=(x["name"],x["version"]):raise ValueError("Changed package metadata")
        # Bind the actually executed JS and other package files again before use (after extraction).
        files={f.relative_to(home).as_posix():f for f in home.rglob("*") if f.is_file() and not f.relative_to(home).parts[0]=="node_modules"}
        h=hashlib.sha256()
        for rel,f in sorted(files.items()):
            if f.is_symlink():raise ValueError("Unexpected linked helper file")
            h.update((rel+"\0"+str(f.stat().st_size)+"\0"+hash_file(f,"sha256")+"\n").encode())
        if len(files)!=x["files"] or h.hexdigest()!=x["treeSha256"]:raise ValueError("Helper file bytes changed after materialization")
        nm=x["name"];out.append({"type":"library","name":nm,"version":x["version"],
            "purl":"pkg:npm/"+quote(nm,safe="/")+"@"+quote(x["version"],safe=""),"bom-ref":"urn:campuseats:npm-install:"+p,
            "hashes":[{"alg":"SHA-512","content":x["archiveSha512"]}],
            "properties":[{"name":"campuseats:physical-path","value":p},{"name":"campuseats:physical-tree-sha256","value":x["treeSha256"]}]})
    return {"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{"component":{"type":"application","name":"campuseats-verified-package-tool","version":source}},"components":out}

def main():
    p=argparse.ArgumentParser()
    for k in ("root","receipt","out"):p.add_argument("--"+k,type=Path,required=True)
    p.add_argument("--sha",required=True);a=p.parse_args();doc=manifest(a.root,json.loads(a.receipt.read_bytes()),a.sha)
    with a.out.open("x",encoding="utf8") as f:json.dump(doc,f,sort_keys=True,separators=(",",":"))
    print("Rehashed",len(doc["components"]),"physical package paths for the audited installer before invocation.")
if __name__=="__main__":main()
