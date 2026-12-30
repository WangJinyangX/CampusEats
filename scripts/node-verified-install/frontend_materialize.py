"""Authenticated official package files only; no lifecycle or resolution is implemented here."""
import argparse
import hashlib
import json
import os
from pathlib import Path
from urllib.parse import urlsplit
from locked_archives import unpack, hash_file

LOCKS={
    "admin":("975d56bd5bf90803229d6d5e99a1f64b42cce5a965ab1b0239bc6bca93b6bfde","543ff51c458c18b7612b1943272807b83c4a70e029ec22faa904db2e7ef240ec"),
    "client":("8283bfb2d8f359c22d2c01d06aec6d14c81c8e42f131581ca49ccdd673a01028","01cbe9c3c43e2721db1bbad989cbb5ceec754343894ea37fb8deb52d457ee319")}
# Produced by the fixed official Arborist graph; pin physical locations, not just totals.
PLANS={
    "admin":{"win32":"35543e568a9c0c7b8239a240201d85e34564390d10346431f4e49e70040f19fc",
             "glibc":"504de6a4a832e9aedcdbabe41d2409b7f6b0ef3a551959db0d7579045a6ad0ef",
             "musl":"4d81fb4d504b7325805851f47e2d69d6d59643c00692f23db4a49486c6549abb"},
    "client":{"win32":"7058470051cc109f829476eea913340e4e0c63b05a25afe61ad10fdd4ffff0d7",
              "glibc":"0d14f25308a396007dc3de0ef65f9354141893ae925cecde0f7d2aea9bb64411",
              "musl":"5d409fe237058b7b4accb79aa08f696e871c3506b49d00f063e56d793a0fdff8"}}
LOCAL="tooling/fast-glob-compat"
LOCAL_FILES={"index.cjs":"4fd01835a1acebd13e1ef973f731abec7dc7c13aa687f57a79645bac65efc209",
             "package.json":"9dd73dff1f598a8ec2d4c6d067c5fd10fcf76c008aea7b24d45a289096f69c4b",
             "watch.cjs":"7581acdda791f813b8c3f4021b210b10c99f7f9fdd75bd3cf50eabf367cd887a"}
sha=lambda data:hashlib.sha256(data).hexdigest()

def checked(root,plan):
    group=plan["scope"];platform=plan["platform"]
    if group not in LOCKS or platform.get("cpu")!="x64":raise ValueError("Unsupported frontend")
    if platform.get("os")=="linux":key=platform.get("libc")
    elif platform.get("os")=="win32" and "libc" not in platform:key="win32"
    else:raise ValueError("Unsupported OS")
    if key not in PLANS[group]:raise ValueError("Unsupported ABI")
    raw=(root/"package-lock.json").read_bytes()
    if sha(raw) not in LOCKS[group] or sha(raw.replace(b"\r\n",b"\n"))!=LOCKS[group][0] or (
       plan["lockSha256"]!=LOCKS[group][0] or plan["rawLockSha256"]!=sha(raw)):
        raise ValueError("Changed source frontend lock")
    paths=plan["physicalPaths"]
    if paths!=sorted(set(paths)) or sha("\n".join(paths).encode())!=PLANS[group][key]:
        raise ValueError("Incomplete or wrong platform graph")
    rows=json.loads(raw)["packages"]
    owned=plan.get("source")
    if group=="client":
        if (plan["localPaths"]!=["node_modules/fast-glob"] or not owned or owned["link"]!="node_modules/fast-glob"
                or owned["target"]!=LOCAL or set(owned["files"])!=set(LOCAL_FILES)
                or rows[owned["link"]].get("resolved")!=LOCAL or rows[owned["link"]].get("link") is not True):
            raise ValueError("Unbound project's first-party link")
        local=root/LOCAL
        if not local.is_dir() or local.resolve()!=local or {x.name for x in local.iterdir()}!=set(LOCAL_FILES):
            raise ValueError("Expected a clean original tracked link target")
        for name,h in LOCAL_FILES.items():
            f=local/name;data=f.read_bytes();lf=data.replace(b"\r\n",b"\n")
            if not f.is_file() or f.is_symlink() or sha(data)!=owned["files"][name] or sha(lf)!=h or data not in (lf,lf.replace(b"\n",b"\r\n")):
                raise ValueError("First-party source member changed")
    elif owned or plan["localPaths"]:raise ValueError("Unexpected admin link")
    return group,paths,rows

def elided(raw,loc,group):
    # Migrate only 32 old lock aliases to the original public npm namespace.
    # The original full lock hash is pinned by checked(); do not accept a different URI.
    row=dict(raw)
    u=urlsplit(row["resolved"])
    if group=="client" and u.netloc=="registry.npmmirror.com":
        if u.scheme!="https" or u.query or u.fragment:raise ValueError("Unbound legacy reference")
        row["resolved"]="https://registry.npmjs.org"+u.path
    if not row["resolved"].startswith("https://registry.npmjs.org/"):raise ValueError("Not a public npm input")
    if group=="client" and loc.startswith(LOCAL+"/node_modules/"):
        if loc!=LOCAL+"/node_modules/picomatch" or row["version"]!="4.0.7":raise ValueError("Unknown workspace-owned dependency")
    elif not loc.startswith("node_modules/"):raise ValueError("Unexpected physical path")
    return row

def materialize(root,cache,plan,offline=False):
    root=root.resolve(strict=True);cache=cache.resolve();group,paths,rows=checked(root,plan)
    if os.path.lexists(root/"node_modules"):raise ValueError("Refuse to change an existing installed tree")
    cache.mkdir(parents=True,exist_ok=True)
    verified={}
    for loc in sorted(paths,key=lambda k:(k.count("/"),k)):
        row=elided(rows[loc],loc,group)
        nested=loc.startswith(LOCAL+"/node_modules/")
        package_root=(root/LOCAL) if nested else root
        relative=loc.removeprefix(LOCAL+"/") if nested else loc
        verified[loc]=unpack(package_root,relative,row,cache,group,offline)
    if group=="client":
        link=root/"node_modules/fast-glob";target=root/LOCAL
        link.symlink_to(os.path.relpath(target,link.parent),target_is_directory=True)
        if link.resolve(strict=True)!=target:raise ValueError("Workspace link does not resolve to the original source")
    if hash_file(root/"package-lock.json","sha256")!=plan["rawLockSha256"]:raise ValueError("Lock changed during materialization")
    return {"scope":group,"mode":"pre-lifecycle","platform":plan["platform"],"lockSha256":plan["lockSha256"],
            "rawLockSha256":plan["rawLockSha256"],"firstParty":plan["source"],"packages":verified}

def main():
    p=argparse.ArgumentParser()
    for name in ("root","cache","plan","receipt"):p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--offline",action="store_true");a=p.parse_args()
    if a.receipt.exists():raise ValueError("Preserve existing evidence")
    result=materialize(a.root,a.cache,json.loads(a.plan.read_bytes()),a.offline)
    with a.receipt.open("x",encoding="utf8") as f:json.dump(result,f,sort_keys=True,separators=(",",":"))
    print("Verified official frontend bytes:",len(result["packages"]),"physical paths; no hooks run.")
if __name__=="__main__":main()
