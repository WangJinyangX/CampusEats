"""Verify the exact runtime SBOM -> Spring Boot classpath and explicit packaging-only input."""
from collections import defaultdict
import hashlib
import json
import re
from zipfile import ZipFile

def sha(b):return hashlib.sha256(b).hexdigest()

def bind_package(product, runtime_bom, resolver, modules):
    # Input tuples are from the same successful lifecycle. Neither a Maven launcher's
    # own boot/lib nor an arbitrary plugin member is an allowed application input.
    raw=runtime_bom.read_bytes();bom=json.loads(raw)
    app=bom["metadata"]["component"]
    if bom["bomFormat"]!="CycloneDX" or app["group"]!="com.campuseats" or app["name"]!="campuseats-server":raise ValueError("Unknown application runtime BOM")
    if not modules or {m["version"] for m in modules.values()}!={app.get("version")}:raise ValueError("Application runtime BOM version differs from this reactor")
    byhash=defaultdict(list)
    for row,file in resolver:
        if row["path"].endswith(".jar"):byhash[row["sha256"]].append((row,file))
    required={};omitted={};rows=set();ids=set()
    for c in bom["components"]:
        coord=(c["group"]+":"+c["name"],c["version"])
        hits=[v["content"] for v in c["hashes"] if v["alg"]=="SHA-256"]
        if len(hits)!=1 or not re.fullmatch(r"[0-9a-f]{64}",hits[0]):raise ValueError("Absent runtime hash")
        h=hits[0]
        if coord in rows or h in ids:raise ValueError("Ambiguous runtime GAV or physical artifact")
        rows.add(coord);ids.add(h)
        if c["group"]=="com.campuseats":
            if h not in modules or modules[h]["module"]!=c["name"] or modules[h]["version"]!=c["version"]:raise ValueError("Unbound first-party runtime GAV")
            required[h]=coord;continue
        found=[(row,f) for row,f in byhash[h] if (row["family"],row["version"])==coord]
        if len(found)!=1:raise ValueError("Runtime GAV is absent or ambiguous in actual resolver")
        row,f=found[0]
        with ZipFile(f) as z:
            meta=z.read("META-INF/MANIFEST.MF").decode("utf8").splitlines() if "META-INF/MANIFEST.MF" in z.namelist() else []
            if "Spring-Boot-Jar-Type: dependencies-starter" in meta:
                names={n for n in z.namelist() if not n.endswith("/")}
                if (c["group"]!="org.springframework.boot"
                    or not c["name"].startswith("spring-boot-starter") or names!={"META-INF/MANIFEST.MF","META-INF/LICENSE","META-INF/NOTICE"}):
                    raise ValueError("Unrecognized runtime starter omission")
                omitted[h]=coord;continue
        required[h]=coord
    known=[(row,file) for records in byhash.values() for row,file in records if row["family"]=="org.springframework.boot:spring-boot-loader-tools"]
    if len(known)!=1:raise ValueError("Absent or ambiguous Spring Boot repackager")
    row,loader=known[0];special_path="META-INF/jarmode/spring-boot-jarmode-tools.jar"
    with ZipFile(loader) as z: add=sha(z.read(special_path))
    expected_name="BOOT-INF/lib/spring-boot-jarmode-tools-"+row["version"]+".jar"
    if add in required or add in omitted:raise ValueError("Packaging-only library collision")
    with ZipFile(product) as z:
        entries=[n for n in z.namelist() if n.endswith(".jar")]
        if not entries or any(not re.fullmatch(r"BOOT-INF/lib/[A-Za-z0-9._+-]+[.]jar",n) for n in entries):raise ValueError("Unknown packaged library path")
        physical={n:sha(z.read(n)) for n in entries}
        lines=z.read("BOOT-INF/classpath.idx").decode("utf8").splitlines()
        if len(set(entries))!=len(entries) or len(lines)!=len(entries) or set(lines)!={f'- "{n}"' for n in entries}:raise ValueError("Packaged classpath index does not match file membership")
        if len(set(physical.values()))!=len(physical) or physical.get(expected_name)!=add or set(physical.values())!=set(required)|{add}:
            raise ValueError("Extra, missing or different actually packaged runtime library")
    return {"runtimeBomSha256":sha(raw),"applicationSha256":sha(product.read_bytes()),"coordinateCount":len(rows),
            "bootClasspathIndexSha256":sha("\n".join(lines).encode()),"ordinary":{h:list(c) for h,c in sorted(required.items())},
            "metadataOnlyStarters":{h:list(c) for h,c in sorted(omitted.items())},
            "packagingOnly":{"path":expected_name,"sha256":add,"loaderCoordinate":row["family"]+"@"+row["version"],"loaderSha256":row["sha256"],"member":special_path},
            "packaged":physical}
