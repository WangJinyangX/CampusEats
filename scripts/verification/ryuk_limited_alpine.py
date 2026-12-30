"""Validate only the fixed official Alpine 3.25.1 linux/amd64 reports before private retention."""
import base64
import gzip
import hashlib
from io import BytesIO
import json
from pathlib import Path
import re
import tarfile

from ryuk_limited_originals import TIMESTAMP, check
from ryuk_public_advisories import read_fixed, strict
from ryuk_upstream_contract import IMAGE, CONFIG, DIFFID

VER="3.25.1"
MANIFEST=IMAGE.partition("@")[2]
INDEX="sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e"
LAYER="sha256:da0a1c98e295b19bf90c5840431e659b00b7b814a34fb0f154b38040131cf2a1"
APK_DB="0e959f0e142ecd74f7158e39adf102fa5f4c5ce4142889b8908f235c35928b8c"
UUID=re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[47][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
REFS={prefix+"alpine@"+sha for prefix in ("","library/","docker.io/library/","index.docker.io/library/")
      for sha in (MANIFEST,INDEX)}|{CONFIG}
OROOT={"pkg:oci/alpine@"+sha+"?arch=amd64&repository_url=index.docker.io%2Flibrary%2Falpine" for sha in (MANIFEST,INDEX)}


def schema(x,required,optional=()):
    check(type(x) is dict and set(required)<=set(x)<=set(required)|set(optional))


def official_data(private):
    raw=read_fixed(private,private/"alpine-public-reference.tar",32*1024**2)
    with tarfile.open(fileobj=BytesIO(raw),mode="r:") as t:
        def member(name,limit):
            matches=[m for m in t.getmembers() if m.name.removeprefix("./")==name]
            check(len(matches)==1 and matches[0].isfile() and 0<matches[0].size<=limit)
            return t.extractfile(matches[0]).read()
        manifests=strict(member("manifest.json",65536))
        check(len(manifests)==1 and len(manifests[0]["Layers"])==1)
        name=manifests[0]["Config"];check(re.fullmatch(r"(?:blobs/sha256/)?[0-9a-f]{64}(?:\.json)?",name))
        cfg=member(name,4096);check("sha256:"+hashlib.sha256(cfg).hexdigest()==CONFIG)
        lname=manifests[0]["Layers"][0];check(re.fullmatch(r"(?:blobs/sha256/[0-9a-f]{64}|[0-9a-f]{64}/layer\.tar)",lname))
        layer=member(lname,12*1024**2)
        if layer.startswith(b"\x1f\x8b"):
            # Docker may recompress a local layer; its complete official uncompressed digest below is authoritative.
            with gzip.open(BytesIO(layer)) as f:layer=f.read(12*1024**2+1)
        check("sha256:"+hashlib.sha256(layer).hexdigest()==DIFFID)
    with tarfile.open(fileobj=BytesIO(layer),mode="r:") as z:
        rows=[m for m in z.getmembers() if m.name.removeprefix("./")=="lib/apk/db/installed"]
        check(len(rows)==1 and rows[0].isfile() and rows[0].size==15162)
        apk=z.extractfile(rows[0]).read()
    check(hashlib.sha256(apk).hexdigest()==APK_DB)
    return strict(cfg),catalog(apk)


def catalog(raw):
    packages={}
    for block in raw.decode("utf8").strip().split("\n\n"):
        data={};paths=set();directory=""
        for line in block.splitlines():
            k,v=line.split(":",1)
            if k=="F":directory=v
            elif k=="R":paths.add((directory+"/"+v).lstrip("/"))
            elif k in {"P","V","o","C","L","m","A"}:data[k]=v
        data["paths"]=paths;packages[data["P"]]=data
    check(len(packages)==16)
    return packages


def ids(cat):
    return {n+"@"+v["V"] for n,v in cat.items()}


def uid(v):return type(v) is str and re.fullmatch("[0-9a-f]{16}",v)


def license_words(p):
    # APK license identifiers/expressions, exactly from the verified public installed bytes.
    return {p["L"]}|set(re.findall(r"[A-Za-z0-9.+-]+",p["L"]))-{"AND","OR","WITH"}


def pkg_report(q,cat):
    schema(q,("ID","Name","Version","Identifier","Arch","Layer"),("SrcName","SrcVersion","Licenses","Maintainer","DependsOn","Digest","InstalledFiles","AnalyzedBy"))
    n=q["Name"];p=cat[n];v=p["V"];pid=n+"@"+v
    check(q["ID"]==pid and q["Version"]==v and q["Arch"]=="x86_64" and q["Layer"]=={"DiffID":DIFFID})
    ident=q["Identifier"];schema(ident,("PURL","UID"))
    check(ident["PURL"]=="pkg:apk/alpine/"+pid+"?arch=x86_64&distro="+VER and uid(ident["UID"]))
    for key,vv in (("SrcName",p.get("o",n)),("SrcVersion",v),("Maintainer",p.get("m","")),("AnalyzedBy","apk")):
        if key in q:check(q[key]==vv)
    if "Licenses" in q:check(type(q["Licenses"]) is list and set(q["Licenses"])<=license_words(p))
    if "DependsOn" in q:check(type(q["DependsOn"]) is list and set(q["DependsOn"])<=ids(cat))
    if "Digest" in q:check(q["Digest"]=="sha1:"+base64.b64decode(p["C"][2:],validate=True).hex())
    if "InstalledFiles" in q:check(type(q["InstalledFiles"]) is list and set(q["InstalledFiles"])<=p["paths"])


def trivy(raw,cfg,cat):
    d=strict(raw)
    schema(d,("SchemaVersion","Trivy","ReportID","CreatedAt","ArtifactID","ArtifactName","ArtifactType","Metadata","Results"))
    check(d["SchemaVersion"]==2 and d["Trivy"]=={"Version":"0.76.0"} and UUID.fullmatch(d["ReportID"]) and TIMESTAMP.fullmatch(d["CreatedAt"]) and
          re.fullmatch(r"sha256:[0-9a-f]{64}",d["ArtifactID"]) and d["ArtifactName"]==CONFIG and d["ArtifactType"]=="container_image")
    m=d["Metadata"];schema(m,("Size","OS","ImageID","DiffIDs","ImageConfig","Layers"),("Reference","RepoTags","RepoDigests"))
    check(type(m["Size"]) is int and 0<m["Size"]<=16*1024**2 and m["OS"]=={"Family":"alpine","Name":VER} and m["ImageID"]==CONFIG and
          m["DiffIDs"]==[DIFFID] and m["ImageConfig"]==cfg and m.get("Reference",CONFIG) in REFS and
          set(m.get("RepoTags",[]))<=REFS and set(m.get("RepoDigests",[]))<=REFS)
    check(len(m["Layers"])==1);layer=m["Layers"][0];schema(layer,("DiffID","Size"),("Digest",))
    check(layer["DiffID"]==DIFFID and layer.get("Digest",LAYER)==LAYER and type(layer["Size"]) is int and 0<layer["Size"]<=12*1024**2)
    os_rows=[]; by_id={}
    for r in d["Results"]:
        # Never forward secret.Matches, license source text, vulnerabilities with unaudited free text, or other classes.
        if r.get("Class")=="os-pkgs":
            schema(r,("Class","Target","Type","Packages"),("Vulnerabilities",))
            check(r["Target"]==CONFIG+" (alpine "+VER+")" and r["Type"]=="alpine" and r.get("Vulnerabilities",[])==[])
            os_rows.append(r)
            for q in r["Packages"]:
                pkg_report(q,cat);check(q["Name"] not in by_id);by_id[q["Name"]]=q
        elif r.get("Class")=="license":
            schema(r,("Class","Target","Licenses"));check(r["Target"]=="OS Packages")
            for q in r["Licenses"]:
                schema(q,("Category","Severity","Name","PkgName","FilePath","Link","Text","Confidence"))
                check(q["Category"] in ("forbidden","restricted","reciprocal","notice","permissive","unencumbered","unknown") and
                      q["Severity"] in ("UNKNOWN","LOW","MEDIUM","HIGH","CRITICAL") and q["Confidence"]==1 and
                      q["Link"]==q["Text"]==q["FilePath"]=="" and q["Name"] in license_words(cat[q["PkgName"]]))
        else:raise ValueError("Unreviewed scan result")
    check(len(os_rows)==1 and set(by_id)==set(cat))
    return m,by_id


def props(seq,expected):
    for item in seq:
        schema(item,("name","value"))
        check(item["name"].startswith("aquasecurity:trivy:") and item["value"] in expected[item["name"].split(":")[-1]])


def cdx(raw,metadata,packages):
    d=strict(raw)
    schema(d,("$schema","bomFormat","specVersion","version","serialNumber","metadata","components","dependencies"),("vulnerabilities",))
    check(d["specVersion"]=="1.7" and d["$schema"] in {"http://cyclonedx.org/schema/bom-"+d["specVersion"]+".schema.json",
            "https://cyclonedx.org/schema/bom-"+d["specVersion"]+".schema.json"} and d["bomFormat"]=="CycloneDX" and d["version"]==1 and
          d["serialNumber"].startswith("urn:uuid:") and UUID.fullmatch(d["serialNumber"][9:]) and d.get("vulnerabilities",[])==[])
    mt=d["metadata"];schema(mt,("timestamp","tools","component"));check(TIMESTAMP.fullmatch(mt["timestamp"]))
    check(mt["tools"]=={"components":[{"type":"application","manufacturer":{"name":"Aqua Security Software Ltd."},"group":"aquasecurity","name":"trivy","version":"0.76.0"}]})
    r=mt["component"];schema(r,("bom-ref","type","name","properties"),("purl",))
    check(r["type"]=="container" and r["name"]==CONFIG and (r["bom-ref"] in OROOT or UUID.fullmatch(r["bom-ref"])) and ("purl" not in r or r["purl"]==r["bom-ref"] in OROOT))
    props(r["properties"],{"DiffID":{DIFFID},"ImageID":{CONFIG},"Reference":REFS,"RepoDigest":REFS,"RepoTag":REFS,"SchemaVersion":{"2"},"Size":{str(metadata["Size"])}})
    seen={r["bom-ref"]};pkgs=set();os_count=0
    for c in d["components"]:
        kind=c["type"];ref=c["bom-ref"];check(ref not in seen);seen.add(ref)
        if kind=="operating-system":
            schema(c,("type","name","version","bom-ref","properties"))
            check(UUID.fullmatch(ref) and c["name"]=="alpine" and c["version"]==VER);os_count+=1
            props(c["properties"],{"Class":{"os-pkgs"},"Type":{"alpine"}})
        elif kind=="library":
            schema(c,("type","name","version","bom-ref","purl","properties"),("licenses","hashes","supplier"))
            q=packages[c["name"]];check(ref==c["purl"]==q["Identifier"]["PURL"] and c["version"]==q["Version"] and c["name"] not in pkgs);pkgs.add(c["name"])
            props(c["properties"],{"PkgID":{q["ID"]},"PkgType":{"alpine"},"LayerDiffID":{DIFFID},"SrcName":{q.get("SrcName")},"SrcVersion":{q.get("SrcVersion")}})
            if "supplier" in c:check(c["supplier"]=={"name":q["Maintainer"]})
            for h in c.get("hashes",[]):check(h=={"alg":"SHA-1","content":q["Digest"].split(":")[1]})
            for lic in c.get("licenses",[]):
                check(any(lic==candidate for l in q.get("Licenses",[]) for candidate in ({"license":{"id":l}},{"license":{"name":l}},{"expression":l})))
        else:raise ValueError("Unreviewed SBOM component")
    check(os_count==1 and pkgs==set(packages))
    refs=set()
    for item in d["dependencies"]:
        schema(item,("ref",),("dependsOn",));check(item["ref"] in seen and item["ref"] not in refs and set(item.get("dependsOn",[]))<=seen)
        refs.add(item["ref"])
