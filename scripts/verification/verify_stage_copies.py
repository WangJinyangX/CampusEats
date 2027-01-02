"""Verify COPY bytes from the same Bake-exported stage into the actual final image.

Only runs in ephemeral hosted CI. Inspect stopped, networkless containers and remove
only their exact IDs/anonymous volumes. No path from an archive is extracted to disk.
"""
import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import tarfile

from stage_archive import read_member


EDGES = {
    "server": [
        ("/workspace/campuseats-server/target/campuseats-server.jar", "/app/app.jar"),
        ("/workspace/campuseats-server/target/bom.json", "/app/sbom.cdx.json"),
        ("/workspace/campuseats-server/target/runtime-manifest.sha256", "/app/runtime-manifest.sha256"),
    ],
    "web": [
        ("/workspace/frontend/admin/dist", "/usr/share/nginx/html/admin"),
        ("/workspace/frontend/client/dist/build/h5", "/usr/share/nginx/html/app"),
        ("/workspace/frontend/shared/dish.svg", "/usr/share/nginx/html/demo-images/dish.svg"),
    ],
    "redis": [("/usr/local/bin", "/usr/local/bin")],
}
NAME = re.compile(r"[0-9a-f]{64}")


def tree(stream):
    result, root = {}, None
    with tarfile.open(fileobj=stream,mode="r|*") as archive:
        for item in archive:
            path = PurePosixPath(item.name)
            if path.is_absolute() or not path.parts or ".." in path.parts:
                raise ValueError("Invalid copy entry")
            if root is None: root=path.parts[0]
            if root!=path.parts[0]: raise ValueError("Ambiguous copy root")
            relative="/".join(path.parts[1:]) or "."
            if relative in result: raise ValueError("Duplicate copy path")
            if item.isfile():
                with archive.extractfile(item) as f: digest=hashlib.file_digest(f,"sha256").hexdigest()
                value=["file",item.mode & 0o7777,item.size,digest]
            elif item.isdir(): value=["directory"]
            elif item.issym(): value=["symlink",item.linkname]
            elif item.islnk():
                link=PurePosixPath(item.linkname)
                if link.is_absolute() or ".." in link.parts or not link.parts or link.parts[0]!=root:
                    raise ValueError("Unverifiable copied hard link")
                value=["hardlink","/".join(link.parts[1:])]
            else: raise ValueError("Unexpected COPY entry type")
            result[relative]=value
    if not any(x[0]=="file" for x in result.values()): raise ValueError("Source copy is empty")
    return result


def run(*args):
    return subprocess.check_output(["docker",*args],text=True).strip()


def files(cid,path):
    with subprocess.Popen(["docker","cp",cid+":"+path,"-"],stdout=subprocess.PIPE) as proc:
        try: value=tree(proc.stdout)
        finally: proc.stdout.close()
        if proc.wait()!=0: raise RuntimeError("Could not read exact stopped container")
    return value


def compare(source,destination,allow_extra=False):
    if any(v!=destination.get(k) for k,v in source.items()) or (not allow_extra and set(source)!=set(destination)):
        raise ValueError("Actual stage and final image COPY content differ")
    return {"entries":len(source),"sha256":hashlib.sha256(json.dumps(source,sort_keys=True,separators=(",",":")).encode()).hexdigest()}


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("service",choices=EDGES)
    parser.add_argument("archive",type=Path)
    parser.add_argument("stage")
    parser.add_argument("final")
    parser.add_argument("reports",type=Path)
    args=parser.parse_args()
    if os.environ.get("RUNNER_ENVIRONMENT")!="github-hosted" or os.environ.get("GITHUB_REPOSITORY")!="WangJinyangX/CampusEats":
        raise ValueError("Run only in the repository's ephemeral CI")
    for digest in (args.stage,args.final):
        if not re.fullmatch(r"sha256:[0-9a-f]{64}",digest): raise ValueError("Missing exact build config")
    tag="campuseats-stage-"+args.service+":candidate"
    with tarfile.open(args.archive,"r") as archive:
        docs=json.loads(read_member(archive,"manifest.json"))
        if len(docs)!=1 or docs[0].get("RepoTags") != [tag]: raise ValueError("Unexpected exported stage alias")
        if "sha256:"+hashlib.sha256(read_member(archive,docs[0]["Config"])).hexdigest()!=args.stage: raise ValueError("Stage SHA mismatch")
    listed=run("image","ls","--filter","reference="+tag,"--format","{{.Repository}}:{{.Tag}}")
    if listed and run("image","inspect","--format","{{.Id}}",tag)!=args.stage: raise ValueError("Conflicting stage alias")
    if not listed: run("load","-i",str(args.archive))
    if run("image","inspect","--format","{{.Id}}",tag)!=args.stage: raise ValueError("Stage alias does not match")
    with ExitStack() as cleanup:
        ids=[]
        for image in (args.stage,args.final):
            cid=run("create","--network","none","--read-only","--label","campuseats.purpose=verify-build-copy","--entrypoint","/bin/true",image)
            if not NAME.fullmatch(cid): raise ValueError("No inspection container identity")
            cleanup.callback(run,"rm","-v",cid)
            ids.append(cid)
        rows=[]
        for src,dst in EDGES[args.service]:
            source=files(ids[0],src); destination=files(ids[1],dst)
            rec=compare(source,destination,args.service=="redis")
            if args.service=="server" and dst=="/app/app.jar":
                # Reuse the bytes already hashed by the original copy comparison.
                # No further Docker operation or archive read is needed.
                value=source.get(".")
                if (len(source)!=1 or not value or value[0]!="file"
                        or value!=destination.get(".")):
                    raise ValueError("Expected an exact ordinary application JAR copy")
                rec.update(fileSha256=value[3],fileBytes=value[2])
            rows.append(dict(source=src,destination=dst,**rec))
        evidence = {"server": ("package.log","maven-version.txt"), "web": ("admin-installed.cdx.json","client-installed.cdx.json","node-version.txt","npm-version.txt")}
        if args.service in evidence:
            for name in evidence[args.service]:
                dest=args.reports/("baked-"+args.service+"-"+name)
                if dest.exists(): raise ValueError("Existing original build evidence")
                run("cp",ids[0]+":/workspace/build-evidence/"+name,str(dest))
        if args.service=="server":
            # Package cache is scratch, not a public report. Copy only the dedicated
            # repository that was created empty in the immutable real packaging layer.
            repo=args.archive.parent/"baked-server-resolver"
            if repo.exists():raise ValueError("Existing Maven repository would contaminate the original")
            run("cp",ids[0]+":/workspace/build-evidence/repository",str(repo))
            launcher=args.archive.parent/"baked-server-maven"
            launcher.mkdir(exist_ok=False)
            for subdir in ("boot","lib"):
                run("cp",ids[0]+":/usr/share/maven/"+subdir,str(launcher/subdir))
    with (args.reports/(args.service+"-copy-identity.json")).open("x",encoding="utf-8") as out:
        json.dump({"stage":args.stage,"final":args.final,"copies":rows},out,indent=2)


if __name__=="__main__":main()
