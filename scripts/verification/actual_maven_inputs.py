"""Inventory what a successful Maven lifecycle actually resolved in its dedicated repository.

The build owns a previously empty directory; never point this at a developer's shared cache.
Hash every artifact, including POM/BOM-only and classifier dependencies. Bind executed
Maven goal prefixes to their actual plugin JAR descriptors. Do not resolve extra plugins.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import xml.etree.ElementTree as ET
from urllib.parse import quote
from zipfile import ZipFile

VERSION=re.compile(r"[A-Za-z0-9_.+-]+")
NAME=re.compile(r"[A-Za-z0-9_.-]+")
GOAL=re.compile(r"^\[INFO\] --- ([\w.-]+):([\w.+-]+):([\w.-]+) \(")
ALL=re.compile(r"^[0-9a-f]{40}$")


def central_prefixes(path):
    """Maven Resolver 3.10 host metadata, never a Java package or a generic .meta exemption."""
    if path.stat().st_size > 16 * 1024 * 1024:
        raise ValueError("Oversized Central prefix metadata")
    raw = path.read_bytes()
    rows = raw.decode("ascii").splitlines()
    if len(rows) < 2 or rows[0] != "## repository-prefixes/2.0":
        raise ValueError("Invalid Central prefix metadata header")
    for row in rows[1:]:
        if not re.fullmatch(r"/[A-Za-z0-9_.+@/-]+", row) or any(s in ("", ".", "..") for s in row.split("/")[1:]):
            raise ValueError("Invalid Maven Central repository prefix")
    return {"path": ".meta/prefixes-central.txt", "entries": len(rows)-1,
            "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def collect(root, log, sha):
    if not ALL.fullmatch(sha) or root.is_symlink() or not root.is_dir():
        raise ValueError("Missing immutable build or repository identity")
    data=log.read_bytes()
    lines=data.decode("utf-8",errors="strict").splitlines()
    ok=any(x.strip()=="[INFO] BUILD SUCCESS" for x in lines)
    if not ok or "[INFO] BUILD FAILURE" in lines: raise ValueError("Unsuccessful Maven lifecycle")
    used={m.group(1,2,3) for line in lines if (m:=GOAL.match(line))}
    if not used: raise ValueError("Maven execution headers absent; cannot prove plugin use")
    components=[];descriptors={};aux=[];prefixes=[]
    for path in sorted(root.rglob("*")):
        if path.is_symlink():raise ValueError("Unexpected symlink in dedicated repository")
        if not path.is_file(): continue
        rel=path.relative_to(root);name=rel.name
        if rel.as_posix() == ".meta/prefixes-central.txt":
            prefixes.append(central_prefixes(path))
            aux.append(rel.as_posix())
            continue
        if name.startswith("maven-metadata") or name.startswith("_remote.") or name in ("resolver-status.properties","_maven.repositories") or name.endswith((".sha1",".sha256",".sha512",".md5",".lastUpdated",".asc")):
            aux.append(str(rel.as_posix()))
            continue
        if len(rel.parts)<4:raise ValueError("Unrecognized resolver file: "+str(rel))
        g=".".join(rel.parts[:-3]);a,v=rel.parts[-3:-1]
        entry=name.removeprefix(a+"-"+v)
        if (entry==name or not NAME.fullmatch(g) or not NAME.fullmatch(a) or not VERSION.fullmatch(v)
                or not re.fullmatch(r"(?:-[\w.-]+)?\.[\w]+",entry)):
            raise ValueError("Cannot attribute actual Maven artifact: "+str(rel))
        typ=entry.rsplit(".",1)[1];classifier=entry.rsplit(".",1)[0].lstrip("-")
        with path.open("rb") as f: digest=hashlib.file_digest(f,"sha256").hexdigest()
        qual=(["classifier="+quote(classifier,safe="")] if classifier else [])+(["type="+typ] if typ!="jar" else [])
        purl="pkg:maven/"+quote(g,safe="")+"/"+quote(a,safe="")+"@"+quote(v,safe="")+("?"+"&".join(qual) if qual else "")
        if g=="com.campuseats":raise ValueError("Unexpected first-party artifact resolved outside the reactor")
        components.append({"type":"library","group":g,"name":a,"version":v,"purl":purl,"bom-ref":purl,
                           "hashes":[{"alg":"SHA-256","content":digest}],
                           "properties":[{"name":"campuseats:actual-resolved-path","value":rel.as_posix()}]})
        if typ=="jar" and not classifier:
            with ZipFile(path) as z:
                key="META-INF/maven/plugin.xml"
                if key in z.namelist():
                    ent=z.getinfo(key)
                    if ent.file_size>8*1024*1024:raise ValueError("Oversized Maven descriptor")
                    plugin=ET.fromstring(z.read(ent));prefix=plugin.findtext("goalPrefix")
                    pg=plugin.findtext("groupId");pa=plugin.findtext("artifactId");pv=plugin.findtext("version")
                    if (g,a,v)==(pg,pa,pv) and prefix:
                        ref=(prefix,v)
                        if ref in descriptors:raise ValueError("Ambiguous Maven goal")
                        descriptors[ref]=purl
    if not components:raise ValueError("Empty actual Maven repository")
    goals=[]
    for prefix,v,goal in sorted(used):
        if (prefix,v) not in descriptors:raise ValueError(f"Executed {prefix}:{v}:{goal} missing from the actual isolated JAR inventory")
        goals.append({"goal":f"{prefix}:{v}:{goal}","plugin":descriptors[prefix,v]})
    return {"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
            "metadata":{"component":{"type":"application","name":"campuseats-actual-build-inputs","version":sha}},
            "components":components}, {"source":sha,"successfulBuildLogSha256":hashlib.sha256(data).hexdigest(),
                                      "executedGoals":goals,"actualArtifacts":len(components),"resolverAuxiliaryFiles":aux,"centralPrefixMetadata":prefixes}


def main():
    p=argparse.ArgumentParser()
    for a in ("repo","log","bom","receipt"):p.add_argument("--"+a,type=Path,required=True)
    p.add_argument("--sha",required=True)
    args=p.parse_args();bom,info=collect(args.repo,args.log,args.sha)
    for f,doc in ((args.bom,bom),(args.receipt,info)):
        with f.open("x",encoding="utf8") as handle:json.dump(doc,handle,sort_keys=True,separators=(",",":"))
    print(f"Actual build: {len(bom['components'])} versioned artifact files; {len(info['executedGoals'])} executed plugin goals.")


if __name__=="__main__":main()
