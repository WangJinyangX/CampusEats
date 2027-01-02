"""Bind the Maven launcher libraries, separately from the packages its build resolves."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import shutil
from urllib.parse import quote
from zipfile import ZipFile

SPEC = Path(__file__).with_name("maven-toolchain-3.10.3.json")


def sha(path, name="sha256"):
    with path.open("rb") as f:
        return hashlib.file_digest(f, name).hexdigest()


def unpack(archive, dest, spec):
    if archive.is_symlink() or archive.stat().st_size != spec["bytes"] or sha(archive) != spec["sha256"] or sha(archive, "sha512") != spec["sha512"]:
        raise ValueError("Unexpected official Maven archive")
    dest.mkdir(exist_ok=False)
    with ZipFile(archive) as z:
        for entry in z.infolist():
            path = PurePosixPath(entry.filename)
            if path.is_absolute() or ".." in path.parts or not path.parts or path.parts[0] != "apache-maven-"+spec["version"] or "\\" in entry.filename or (entry.external_attr >> 16) & 0o170000 == 0o120000:
                raise ValueError("Unexpected Maven archive member")
            target = dest.joinpath(*path.parts)
            if entry.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with z.open(entry) as src, target.open("xb") as out:
                shutil.copyfileobj(src,out)
            if path.parts[-2:] == ("bin","mvn"):
                target.chmod(0o755)
    return dest / ("apache-maven-"+spec["version"])


def entries(home, spec, revision):
    if not re.fullmatch(r"[0-9a-f]{40}",revision) or home.is_symlink():
        raise ValueError("Missing source identity or a nonphysical Maven home")
    files={}
    for d in ("boot","lib"):
        for file in (home/d).rglob("*"):
            if file.is_symlink(): raise ValueError("Linked toolchain input")
            if file.is_file() and file.suffix == ".jar":
                files[file.relative_to(home).as_posix()] = sha(file)
    rows=spec["jars"]
    known={row["path"]:row["sha256"] for row in rows}
    if not rows or len(rows)!=len(known) or files!=known:
        raise ValueError("Maven boot/lib inputs differ from the official reviewed artifact")
    components=[]
    for row in rows:
        group,artifact=row["package"].split(":")
        version=row["version"]
        purl="pkg:maven/"+quote(group,safe="")+"/"+quote(artifact,safe="")+"@"+quote(version,safe="")
        components.append({"type":"library","group":group,"name":artifact,"version":version,
            "purl":purl,"bom-ref":"urn:campuseats:maven-dist:"+row["sha256"],
            "hashes":[{"alg":"SHA-256","content":row["sha256"]}],
            "properties":[{"name":"campuseats:distribution-path","value":row["path"]}]})
    return {"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
            "metadata":{"component":{"type":"application","name":"campuseats-actual-maven-toolchain","version":revision}},
            "components":components}


def check_version(raw,spec,actual_home=None):
    lines=raw.splitlines()
    if not any(re.fullmatch(r"Apache Maven "+re.escape(spec["version"])+r" \([a-f0-9]{40}\)",x) for x in lines):
        raise ValueError("Actual Maven version does not match the pinned distribution")
    homes={s[len("Maven home: "):] for s in lines if s.startswith("Maven home: ")}
    if len(homes)!=1: raise ValueError("Missing or inconsistent Maven lifecycle home")
    if actual_home and Path(next(iter(homes))).resolve()!=actual_home.resolve():
        raise ValueError("Maven lifecycle ran with another distribution home")
    return homes.pop()


def main():
    p=argparse.ArgumentParser();sub=p.add_subparsers(dest="command",required=True)
    i=sub.add_parser("unpack");i.add_argument("archive",type=Path);i.add_argument("dest",type=Path)
    a=sub.add_parser("inventory");a.add_argument("--home",type=Path,required=True);a.add_argument("--log",type=Path,required=True)
    a.add_argument("--stage-home",help="Original immutable builder home when inspecting copied bytes")
    a.add_argument("--sha",required=True);a.add_argument("--out",type=Path,required=True)
    args=p.parse_args();spec=json.loads(SPEC.read_bytes())
    if args.command=="unpack":
        print(unpack(args.archive,args.dest,spec));return
    original=check_version(args.log.read_text(encoding="utf8"),spec,None if args.stage_home else args.home)
    if args.stage_home and original!=args.stage_home:
        raise ValueError("Stage evidence was collected from a different directory")
    data=entries(args.home,spec,args.sha)
    with args.out.open("x",encoding="utf8") as f:json.dump(data,f,sort_keys=True,separators=(",",":"))
    print(f"{len(data['components'])} original Maven boot and lib JARs verified.")


if __name__ == "__main__":
    main()
