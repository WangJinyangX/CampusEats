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


H5_PROOF_REASONS=(
    "receipt-missing-or-invalid", "graph-schema-or-mode", "current-input-hashes-differ",
    "owner-modules-observed", "unqualified-owner-module", "owner-module-source-differs", "direct-owner-marker-observed", "unbound-javascript-observed",
    "module-record-count-invalid", "missing-real-chunks", "chunk-membership-or-metadata",
    "chunk-copy-bytes-differ", "delivered-javascript-coverage-differs", "license-copy-or-metadata",
    "old-license-coordinate-observed", "receipt-copy-failed", "receipt-destination-exists",
)


def safe_public_owner_file(name):
    return (isinstance(name,str) and len(name)<=512
            and bool(re.fullmatch(r"[A-Za-z0-9@._+\-]+(?:/[A-Za-z0-9@._+\-]+)*\.(?:js|mjs|cjs|ts|json)",name))
            and all(part not in (".","..") for part in name.split("/")))


# Exact separately locked public runtime file observed in this H5 graph.
# A3 verified the official 3.4.21 tar SHA512 against the current lock.
VUE_SHARED_FILE="node_modules/@vue/shared/dist/shared.esm-bundler.js"
VUE_SHARED_MANIFEST="node_modules/@vue/shared/package.json"
VUE_SHARED_PROOF={"name":"@vue/shared","version":"3.4.21","manifestBytes":1082,
                  "manifestSha256":"85a8b32bb4a95752a7f958c7668bd69d656823f6401b76cbbb5921b4144c264c"}
VUE_SHARED_SOURCE_BYTES=20762
VUE_SHARED_SOURCE_SHA="84052e948a75e01a987b726c7fafa042e0911348c22168252644bf9146f9cef9"


def qualified_public_owner_file(name):
    return (safe_public_owner_file(name) and not name.startswith(("lib/dom2/","lib/vapor/"))
            and (name==VUE_SHARED_FILE or not re.search(r"(?:^|/)(?:node_modules|vendor|bundled|bundle)(?:/|$)|\.min\.",name)))


def public_owner_records(graph):
    records=graph.get("ownerModuleRecords")
    if not isinstance(records,list):return []
    out=[]
    for r in records[:8]:
        if not isinstance(r,dict):continue
        name=r.get("publicFile")
        allowed_kinds=("other-public-owner-module","unqualified")
        allowed_reasons=("unknown-public-module-id","old-vulnerable-subtree","possible-embedded-bundle",
                         "missing-source-or-transformed-evidence","old-coordinate-or-subtree-reference",
                         "exact-file-and-transformed-module-bound","public-module-source-unavailable","exact-vue-shared-package-or-bytes-differ")
        row={"publicFile":name if safe_public_owner_file(name) else None,
             "kind":r.get("kind") if r.get("kind") in allowed_kinds else "unqualified",
             "reason":r.get("reason") if r.get("reason") in allowed_reasons else "unknown-public-module-id"}
        for k in ("sourceBytes","transformedBytes","originalLength","renderedLength","oldMarkerCount"):
            v=r.get(k);row[k]=v if type(v) is int and 0<=v<=10000000 else None
        for k in ("sourceSha256","transformedSha256"):
            v=r.get(k);row[k]=v if isinstance(v,str) and re.fullmatch(r"[a-f0-9]{64}",v) else None
        if name==VUE_SHARED_FILE and r.get("nestedPublicPackage")==VUE_SHARED_PROOF:
            row["nestedPublicPackage"]=VUE_SHARED_PROOF
        out.append(row)
    return out


def verify_public_owner_records(graph,owner_file):
    count=graph.get("ownerModules"); records=graph.get("ownerModuleRecords")
    # Require every actual shared-owner module's source and transformed identity;
    # no wildcard for an unknown module or possible embedded old subtree.
    # The existing bounded graph and exact total module count bound this proof.
    if (type(count) is not int or type(graph.get("moduleRecords")) is not int
        or not 0<=count<=graph["moduleRecords"] or not isinstance(records,list) or len(records)!=count):
        raise ValueError("unqualified-owner-module")
    proofs=[]
    for r in records:
        if not isinstance(r,dict):raise ValueError("unqualified-owner-module")
        name=r.get("publicFile")
        if (not qualified_public_owner_file(name) or r.get("kind")!="other-public-owner-module"
            or r.get("reason")!="exact-file-and-transformed-module-bound"
            or type(r.get("oldMarkerCount")) is not int or r["oldMarkerCount"]!=0
            or not all(type(r.get(k)) is int and 0<r[k]<=256*1024 for k in ("sourceBytes","transformedBytes"))
            or not all(type(r.get(k)) is int and r[k]>=0 for k in ("originalLength","renderedLength"))
            or not all(isinstance(r.get(k),str) and re.fullmatch(r"[a-f0-9]{64}",r[k]) for k in ("sourceSha256","transformedSha256"))):
            raise ValueError("unqualified-owner-module")
        # Same already opened, exact build-stage inspection container. Read only
        # the validated public relative file; no package traversal or new image.
        actual=owner_file(name); value=actual.get(".")
        if (len(actual)!=1 or not value or value[0]!="file"
            or value[2]!=r["sourceBytes"] or value[3]!=r["sourceSha256"]):
            raise ValueError("owner-module-source-differs")
        proof={k:r[k] for k in ("publicFile","sourceBytes","sourceSha256","transformedBytes","transformedSha256",
                                "originalLength","renderedLength","oldMarkerCount")}
        if name==VUE_SHARED_FILE:
            if (r.get("nestedPublicPackage")!=VUE_SHARED_PROOF or r["sourceBytes"]!=VUE_SHARED_SOURCE_BYTES
                or r["sourceSha256"]!=VUE_SHARED_SOURCE_SHA):raise ValueError("unqualified-owner-module")
            manifest=owner_file(VUE_SHARED_MANIFEST); m=manifest.get(".")
            if (len(manifest)!=1 or not m or m[0]!="file"
                or m[2]!=VUE_SHARED_PROOF["manifestBytes"] or m[3]!=VUE_SHARED_PROOF["manifestSha256"]):
                raise ValueError("owner-module-source-differs")
            proof["nestedPublicPackage"]=VUE_SHARED_PROOF
        elif r.get("nestedPublicPackage") is not None:
            raise ValueError("unqualified-owner-module")
        proofs.append(proof)
    return proofs


def emit_h5_proof_status(reason, accepted=False, graph=None):
    # Fixed category and typed counts only: no paths, module IDs, source,
    # untrusted exception text or arbitrary metadata from this receipt.
    if reason not in H5_PROOF_REASONS and reason not in ("observed-current-graph","exact-h5-copy-proof"):
        reason="receipt-missing-or-invalid"
    graph=graph if isinstance(graph,dict) else {}
    result={"schema":"campuseats-h5-bundle-proof-diagnostic-v1","actualAccepted":accepted,"reasonCode":reason}
    for field in ("moduleRecords","ownerModules","directOwnerMarkers","unboundJavaScript"):
        n=graph.get(field)
        result[field]=n if type(n) is int and 0<=n<=10000000 else None
    chunks=graph.get("chunks")
    result["chunkCount"]=len(chunks) if isinstance(chunks,list) and len(chunks)<=100000 else None
    license=graph.get("license")
    result["licensePresent"]=isinstance(license,dict)
    if isinstance(license,dict):
        n=license.get("oldCoordinateVersionMentions")
        result["oldLicenseMentions"]=n if type(n) is int and 0<=n<=10000000 else None
    result["publicOwnerModules"]=public_owner_records(graph)
    print(json.dumps(result,sort_keys=True,separators=(",",":")))


def verify_h5_bundle_origin(receipt, source, destination, owner_file):
    # Existing same-run COPY has already hashed the actual stage and final
    # trees. Reuse those byte identities; only the small Vite receipt is new.
    if receipt.is_symlink() or not receipt.is_file() or not 0 < receipt.stat().st_size <= 2*1024*1024:
        raise ValueError("receipt-missing-or-invalid")
    raw=receipt.read_bytes(); graph=json.loads(raw)
    emit_h5_proof_status("observed-current-graph",graph=graph)
    if (not isinstance(graph,dict) or graph.get("schema")!="campuseats-h5-bundle-origin-v1" or graph.get("actualH5Output") is not True
        or graph.get("actualAppXEnvironment") is not False or graph.get("notUniversalAbsenceOfCompilerInfluence") is not True):
        raise ValueError("graph-schema-or-mode")
    if (graph.get("manifestSha256")!="da05418045eb60e4bafabac68c9ed01e666888a5723a63b82f647deae7830bd3"
        or graph.get("packageSha256")!="288bf5c294329dbd096910ee9ca70b5c778cb1af1cfac9d2717ffb30530d4efb"):
        raise ValueError("current-input-hashes-differ")
    for field,reason in (("directOwnerMarkers","direct-owner-marker-observed"),("unboundJavaScript","unbound-javascript-observed")):
        if type(graph.get(field)) is not int or graph[field]!=0: raise ValueError(reason)
    if type(graph.get("moduleRecords")) is not int or graph["moduleRecords"]<=0: raise ValueError("module-record-count-invalid")
    owner_proofs=verify_public_owner_records(graph,owner_file)
    chunks=graph.get("chunks")
    if not isinstance(chunks,list) or not chunks: raise ValueError("missing-real-chunks")
    expected={name for name in source if re.search(r"\.(?:mjs|cjs|js)$",name,re.I)}
    seen=set()
    for row in chunks:
        if not isinstance(row,dict):raise ValueError("chunk-membership-or-metadata")
        name=row.get("file")
        if not isinstance(name,str) or name in seen or name not in expected: raise ValueError("chunk-membership-or-metadata")
        value=source.get(name)
        if (not value or value[0]!="file" or value!=destination.get(name) or type(row.get("bytes")) is not int
            or row["bytes"]!=value[2] or row.get("sha256")!=value[3]):raise ValueError("chunk-copy-bytes-differ")
        if type(row.get("modules")) is not int or row["modules"]<0:raise ValueError("chunk-membership-or-metadata")
        seen.add(name)
    if seen!=expected or sum(row["modules"] for row in chunks)!=graph["moduleRecords"]:
        raise ValueError("delivered-javascript-coverage-differs")
    license=graph.get("license") or {}; name="THIRD_PARTY_LICENSES.md"; value=source.get(name)
    if (not isinstance(license,dict) or license.get("file")!=name or not value or value[0]!="file" or value!=destination.get(name)
        or type(license.get("bytes")) is not int or license["bytes"]!=value[2] or license["bytes"]<=0
        or license.get("sha256")!=value[3] or type(license.get("oldCoordinateVersionMentions")) is not int):
        raise ValueError("license-copy-or-metadata")
    if license["oldCoordinateVersionMentions"]!=0:raise ValueError("old-license-coordinate-observed")
    emit_h5_proof_status("exact-h5-copy-proof",True,graph)
    return {"schema":"campuseats-actual-h5-bundle-copy-origin-v1","actualAccepted":True,
            "receiptSha256":hashlib.sha256(raw).hexdigest(),"actualAllDeliveredJavaScriptCovered":True,
            "actualChunkCount":len(chunks),"actualModuleRecords":graph["moduleRecords"],"actualOwnerModules":graph["ownerModules"],
            "actualQualifiedOtherOwnerModules":len(owner_proofs),"actualUnqualifiedOwnerModules":0,"actualOldSubtreeModules":0,
            "actualOwnerModuleProofs":owner_proofs,
            "actualDirectOwnerMarkers":0,"actualUnboundJavaScript":0,"actualLicenseSha256":value[3],
            "actualLicenseBytes":value[2],"notUniversalAbsenceOfCompilerInfluence":True}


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
            if args.service=="web" and dst=="/usr/share/nginx/html/app":
                proof_path=args.reports/"baked-web-h5-bundle-origin.json"
                try:
                    if proof_path.exists(): raise ValueError("receipt-destination-exists")
                    run("cp",ids[0]+":/workspace/build-evidence/h5-bundle-origin.json",str(proof_path))
                    proof=verify_h5_bundle_origin(proof_path,source,destination,
                        lambda name: files(ids[0],"/workspace/frontend/client/node_modules/@dcloudio/uni-cli-shared/"+name))
                    rec["h5BundleRoleProof"]={**proof,"stage":args.stage,"final":args.final}
                except (ValueError,OSError,subprocess.SubprocessError,KeyError,TypeError) as e:
                    # Keep original COPY success; the exact DCloud scope will
                    # stay unresolved absent the separate actual output proof.
                    reason="receipt-copy-failed" if isinstance(e,subprocess.SubprocessError) else str(e) if isinstance(e,ValueError) and str(e) in H5_PROOF_REASONS else "receipt-missing-or-invalid"
                    emit_h5_proof_status(reason)
                    rec["h5BundleRoleProof"]={"schema":"campuseats-actual-h5-bundle-copy-origin-v1","actualAccepted":False,"reasonCode":reason}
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
