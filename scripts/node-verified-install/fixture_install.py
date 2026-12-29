"""Materialize the checked fixture graph and hand unchanged hooks to the upstream executor."""
import argparse
import json
from pathlib import Path
from locked_archives import hydrate
def main():
    p=argparse.ArgumentParser()
    for name in ("root","cache","plan","out"):p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--offline",action="store_true"); a=p.parse_args()
    plan=json.loads(a.plan.read_bytes())
    if plan.get("rootKind")!="campuseats-fixture" or a.out.exists():raise ValueError("Unbound plan or preexisting result")
    evidence=hydrate(a.root,a.cache,"fixture",plan["physicalPaths"],a.offline)
    if plan["lockSha256"]!=evidence["lockSha256"]:raise ValueError("Plan for a different fixture lock")
    with a.out.open("x",encoding="utf8") as f:json.dump(evidence,f,sort_keys=True,separators=(",",":"))
    print("Verified official bytes for",len(evidence["packages"]),"fixture paths before executing any hook.")
if __name__=="__main__":main()
