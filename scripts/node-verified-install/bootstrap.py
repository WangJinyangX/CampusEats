"""Bootstrap the fixed build helper, without invoking a preinstalled package manager."""
import argparse
import json
from pathlib import Path
import shutil
from locked_archives import hydrate

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--work",type=Path,required=True)
    parser.add_argument("--cache",type=Path,required=True)
    parser.add_argument("--receipt",type=Path,required=True)
    parser.add_argument("--offline",action="store_true");cfg=parser.parse_args()
    source=Path(__file__).resolve().parent
    if cfg.work.exists() or cfg.receipt.exists():raise ValueError("Provide a new dedicated work directory and receipt")
    cfg.work.mkdir(parents=True)
    for name in ("package-lock.json","package.json"):shutil.copyfile(source/name,cfg.work/name)
    rows=json.loads((source/"package-lock.json").read_bytes())["packages"]
    proof=hydrate(cfg.work,cfg.cache,"tool",sorted(set(rows)-{""}),cfg.offline)
    with cfg.receipt.open("x",encoding="utf8") as f:json.dump(proof,f,sort_keys=True,separators=(",",":"))
    packages=proof["packages"]
    print("Verified build helper",len(packages),"paths,",len({p["archiveSha512"] for p in packages.values()}),"fixed official tarballs,",sum(p["files"] for p in packages.values()),"original files; no lifecycle executed.")
if __name__=="__main__":main()
