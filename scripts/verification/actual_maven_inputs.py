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
import struct
import xml.etree.ElementTree as ET
from urllib.parse import quote
from zipfile import ZipFile

VERSION=re.compile(r"[A-Za-z0-9_.+-]+")
NAME=re.compile(r"[A-Za-z0-9_.-]+")
GOAL=re.compile(r"^\[INFO\] --- ([\w.-]+):([\w.+-]+):([\w.-]+) \(")
ALL=re.compile(r"^[0-9a-f]{40}$")


JACKSON_MARKERS = {
    "com/fasterxml/jackson/core/json/PackageVersion.class": ("com.fasterxml.jackson.core", "jackson-core"),
    "com/fasterxml/jackson/databind/cfg/PackageVersion.class": ("com.fasterxml.jackson.core", "jackson-databind"),
}


def class_utf8_constants(data):
    """Read the typed class-file constant pool, never infer a version from unrelated bytes."""
    if len(data) < 10 or data[:4] != bytes.fromhex("cafebabe"):
        raise ValueError("Invalid JVM version marker")
    count = struct.unpack_from(">H", data, 8)[0]
    widths = {3:4, 4:4, 5:8, 6:8, 7:2, 8:2, 9:4, 10:4, 11:4, 12:4, 15:3, 16:2, 17:4, 18:4, 19:2, 20:2}
    i, off, strings = 1, 10, set()
    while i < count:
        if off >= len(data):
            raise ValueError("Truncated JVM constant pool")
        tag = data[off]
        off += 1
        if tag == 1:
            if off+2 > len(data): raise ValueError("Truncated JVM UTF8 size")
            size = struct.unpack_from(">H", data, off)[0]; off += 2
            strings.add(data[off:off+size])
        elif tag in widths:
            size = widths[tag]
            if tag in (5, 6): i += 1
        else:
            raise ValueError("Unrecognized JVM constant type")
        off += size
        if off > len(data): raise ValueError("Truncated JVM constant")
        i += 1
    return strings


def embedded_jackson(z, outer_purl, outer_hash):
    """Track upstream PackageVersion identities even when shading removed Maven descriptors."""
    embedded=[]
    for member in z.infolist():
        for suffix,(group,artifact) in JACKSON_MARKERS.items():
            if not(member.filename==suffix or member.filename.endswith("/"+suffix)): continue
            if member.file_size>65536: raise ValueError("Oversize Jackson version marker")
            raw=z.read(member);strings=class_utf8_constants(raw)
            versions={b.decode("ascii") for b in strings if re.fullmatch(rb"[0-9]+(?:\.[0-9]+){2,3}(?:[-.][A-Za-z][A-Za-z0-9.-]*)?",b)}
            prefix = member.filename[:-len(suffix)].replace("/", ".")
            groups = {group.encode(), (prefix+group).encode()}
            if len(versions)!=1 or not groups.intersection(strings) or artifact.encode() not in strings:
                raise ValueError("Cannot establish embedded Jackson identity from the actual JVM version marker")
            version=versions.pop()
            purl="pkg:maven/"+group+"/"+artifact+"@"+version
            if outer_purl==purl: continue
            marker_sha=hashlib.sha256(raw).hexdigest()
            embedded.append({"type":"library","group":group,"name":artifact,"version":version,"purl":purl,
                 "bom-ref":"urn:campuseats:embedded:"+outer_hash+":"+marker_sha,
                 "properties":[{"name":"campuseats:containing-package","value":outer_purl},
                               {"name":"campuseats:containing-jar-sha256","value":outer_hash},
                               {"name":"campuseats:version-marker-entry","value":member.filename},
                               {"name":"campuseats:version-marker-sha256","value":marker_sha}]})
    return embedded


CENTRAL_PREFIX_NAMES = frozenset(("prefixes-central.txt", "prefixes-maven-central.txt"))
CENTRAL_NOTICE = re.compile(r"^\[INFO\] Loaded (\d+) auto-discovered prefixes for remote repository (central|maven-central) \(prefixes-(central|maven-central)\.txt\)$")


def central_prefixes(path):
    """Maven Resolver 3.10 host metadata, never a Java package or a generic .meta exemption."""
    if path.name not in CENTRAL_PREFIX_NAMES: raise ValueError("Unrecognized Central repository alias")
    if path.stat().st_size > 16 * 1024 * 1024:
        raise ValueError("Oversized Central prefix metadata")
    raw = path.read_bytes()
    rows = raw.decode("ascii").splitlines()
    if len(rows) < 2 or rows[0] != "## repository-prefixes/2.0":
        raise ValueError("Invalid Central prefix metadata header")
    for row in rows[1:]:
        if not re.fullmatch(r"/[A-Za-z0-9_.+@/-]+", row) or any(s in ("", ".", "..") for s in row.split("/")[1:]):
            raise ValueError("Invalid Maven Central repository prefix")
    return {"path": ".meta/"+path.name, "entries": len(rows)-1,
            "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def collect(root, log, sha, prefix_evidence=None):
    if not ALL.fullmatch(sha) or root.is_symlink() or not root.is_dir():
        raise ValueError("Missing immutable build or repository identity")
    data=log.read_bytes()
    lines=data.decode("utf-8",errors="strict").splitlines()
    ok=any(x.strip()=="[INFO] BUILD SUCCESS" for x in lines)
    if not ok or "[INFO] BUILD FAILURE" in lines: raise ValueError("Unsuccessful Maven lifecycle")
    used={m.group(1,2,3) for line in lines if (m:=GOAL.match(line))}
    if not used: raise ValueError("Maven execution headers absent; cannot prove plugin use")
    notices={}
    for line in lines:
        m=CENTRAL_NOTICE.fullmatch(line.strip())
        if m and m[2]==m[3]:
            name="prefixes-"+m[2]+".txt"
            if name in notices and notices[name]!=int(m[1]): raise ValueError("Ambiguous Maven Central prefix count")
            notices[name]=int(m[1])
    components=[];embedded=[];descriptors={};aux=[];prefixes=[]
    for path in sorted(root.rglob("*")):
        if path.is_symlink():raise ValueError("Unexpected symlink in dedicated repository")
        if not path.is_file(): continue
        rel=path.relative_to(root);name=rel.name
        if rel.parent.as_posix()==".meta" and name in CENTRAL_PREFIX_NAMES:
            observed=central_prefixes(path)
            if observed["entries"] != notices.get(name): raise ValueError("Unbound Maven Central prefix metadata")
            prefixes.append(observed)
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
        if typ=="jar":
            with ZipFile(path) as z:
                embedded.extend(embedded_jackson(z,purl,digest))
                key="META-INF/maven/plugin.xml"
                if not classifier and key in z.namelist():
                    ent=z.getinfo(key)
                    if ent.file_size>8*1024*1024:raise ValueError("Oversized Maven descriptor")
                    plugin=ET.fromstring(z.read(ent));prefix=plugin.findtext("goalPrefix")
                    pg=plugin.findtext("groupId");pa=plugin.findtext("artifactId");pv=plugin.findtext("version")
                    if (g,a,v)==(pg,pa,pv) and prefix:
                        ref=(prefix,v)
                        if ref in descriptors:raise ValueError("Ambiguous Maven goal")
                        descriptors[ref]=purl
    if set(notices)!={Path(x["path"]).name for x in prefixes}: raise ValueError("Missing logged Maven Central prefix metadata")
    corroboration=None
    if prefix_evidence is not None:
        from maven_prefix_provenance import check
        private,who,out=prefix_evidence
        if who["source"]!=sha:raise ValueError("Wrong source revision for prefix observation")
        corroboration=check(private,root,prefixes,components,who,out)
    elif len({x["sha256"] for x in prefixes})>1:raise ValueError("Maven Central aliases returned different content without independent provenance")
    if not components:raise ValueError("Empty actual Maven repository")
    goals=[]
    for prefix,v,goal in sorted(used):
        if (prefix,v) not in descriptors:raise ValueError(f"Executed {prefix}:{v}:{goal} missing from the actual isolated JAR inventory")
        goals.append({"goal":f"{prefix}:{v}:{goal}","plugin":descriptors[prefix,v]})
    return {"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
            "metadata":{"component":{"type":"application","name":"campuseats-actual-build-inputs","version":sha}},
            "components":components+embedded}, {"source":sha,"successfulBuildLogSha256":hashlib.sha256(data).hexdigest(),
                                      "executedGoals":goals,"actualArtifacts":len(components),"embeddedComponents":len(embedded),"resolverAuxiliaryFiles":aux,"centralPrefixMetadata":prefixes,"centralSourceProof":corroboration}


def main():
    p=argparse.ArgumentParser()
    for a in ("repo","log","bom","receipt"):p.add_argument("--"+a,type=Path,required=True)
    p.add_argument("--sha",required=True)
    p.add_argument("--prefix-private",type=Path);p.add_argument("--prefix-public-output",type=Path)
    p.add_argument("--run");p.add_argument("--attempt")
    args=p.parse_args();prefix=None
    if any(v is not None for v in (args.prefix_private,args.prefix_public_output,args.run,args.attempt)):
        from maven_prefix_provenance import identity
        if not all((args.prefix_private,args.prefix_public_output,args.run,args.attempt)):raise ValueError("Incomplete prefix provenance")
        prefix=(args.prefix_private,identity(args.sha,args.run,args.attempt),args.prefix_public_output)
    bom,info=collect(args.repo,args.log,args.sha,prefix)
    for f,doc in ((args.bom,bom),(args.receipt,info)):
        with f.open("x",encoding="utf8") as handle:json.dump(doc,handle,sort_keys=True,separators=(",",":"))
    print(f"Actual build: {info['actualArtifacts']} artifact files; {info['embeddedComponents']} independently identified embedded components; {len(info['executedGoals'])} executed plugin goals.")


if __name__=="__main__":main()
