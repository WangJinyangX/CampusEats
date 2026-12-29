"""Hydrate reviewed, immutable registry bytes for the CampusEats build only.

No resolution, install script execution, global npm changes or unrestricted extraction.
The maintained Arborist/RunScript layer handles platform selection and original hooks.
"""
import base64
import hashlib
import json
import os
from pathlib import Path,PurePosixPath
import re
import tarfile
from tempfile import TemporaryDirectory
from urllib.request import HTTPRedirectHandler,Request,build_opener
from urllib.parse import urlsplit
from known_frontend_members import DUPLICATES,paired

NAME=re.compile(r"(?:@[a-z0-9._~-]+/)?[a-z0-9._~-]+")
VERSION=re.compile(r"[A-Za-z0-9.+_-]+")
NONSTANDARD={("@types/node","18.19.130"):"node v18.19",("buildcheck","0.0.7"):"mscdex-buildcheck-5715ca3",
             ("cpu-features","0.0.10"):"mscdex-cpu-features-c6f574c",("ssh2","1.17.0"):"mscdex-ssh2-5c506eb"}
FIXTURE_HOOKS={("protobufjs","7.6.6"):{"postinstall":"node scripts/postinstall"},
               ("cpu-features","0.0.10"):{"install":"node buildcheck.js > buildcheck.gypi && node-gyp rebuild"},
               ("ssh2","1.17.0"):{"install":"node install.js"}}
CLIENT_HOOKS={
    ("core-js","3.50.0"):{"postinstall":"node -e \"try{require('./postinstall')}catch(e){}\""},
    ("core-js-pure","3.50.0"):{"postinstall":"node -e \"try{require('./postinstall')}catch(e){}\""},
    ("esbuild","0.28.2"):{"postinstall":"node install.js"},
}
PIN={"tool":"3513531b435d808ab09a2f9bd125535405b0fbfa2debdb10ec48205f9ec9e1d7",
     "fixture":"39123e90433ac2fe11696067d9c97c8897500d05700d764905e4b28c45a43b18"}
RAW_CRLF={"tool":"1c8447e39fad7a89c86b7c7ef50c54dca3912063da26cb582ef717d3462cf538","fixture":"cd84c3a4426095aa8415e2c1fe1fb1fc3d4300de621032e801d6d82b0402cce5"}
def exact_lock(p,mode):
    data=p.read_bytes(); raw=hashlib.sha256(data).hexdigest()
    if (raw not in (PIN[mode],RAW_CRLF[mode]) or
        hashlib.sha256(data.replace(bytes([13,10]),bytes([10]))).hexdigest()!=PIN[mode]):
        raise ValueError("Unknown release lock; review its actual original inputs")
    return raw

def hash_file(p,alg):
    with p.open("rb") as stream:return hashlib.file_digest(stream,alg).hexdigest()

class ExactOrigin(HTTPRedirectHandler):
    def redirect_request(self,*_):raise ValueError("Unexpected public package redirect")

def identity(loc,row):
    parts=loc.removeprefix("node_modules/").split("/node_modules/")
    if not loc.startswith("node_modules/") or any(not NAME.fullmatch(k) or any(seg in (".","..") for seg in k.split("/")) for k in parts):
        raise ValueError("Invalid physical package path")
    name=row.get("name",parts[-1]);ver=row["version"]
    if not NAME.fullmatch(name) or not VERSION.fullmatch(ver):raise ValueError("Invalid locked GAV")
    u=urlsplit(row["resolved"]);file=name.split("/")[-1]+"-"+ver+".tgz"
    if (u.scheme,u.netloc,u.path,u.query,u.fragment)!=("https","registry.npmjs.org","/"+name+"/-/"+file,"",""):raise ValueError("Not the official exact HTTPS package URL")
    sri=row["integrity"]
    if not sri.startswith("sha512-"):raise ValueError("Full registry SHA512 required")
    decoded=base64.b64decode(sri[7:],validate=True)
    if len(decoded)!=64 or base64.b64encode(decoded).decode()!=sri[7:]:raise ValueError("Noncanonical SHA512")
    return name,ver,decoded.hex()

def get_archive(cache,hexsha,url,offline):
    p=cache/(hexsha+".tgz")
    if p.is_symlink():raise ValueError("Linked package cache entry")
    if not p.exists():
        if offline:raise ValueError("Expected verified local package not cached")
        with TemporaryDirectory(dir=cache) as tmp:
            part=Path(tmp)/"download"
            with build_opener(ExactOrigin()).open(Request(url,headers={"User-Agent":"CampusEats-locked-release-inputs/1"}),timeout=45) as res,part.open("xb") as f:
                if res.status!=200 or res.geturl()!=url:raise ValueError("Unbound package origin")
                total=0
                while data:=res.read(1024*1024):
                    total+=len(data)
                    if total>160*1024**2:raise ValueError("Package download exceeds reviewed bounds")
                    f.write(data)
                if res.headers.get("Content-Length") and total!=int(res.headers["Content-Length"]):raise ValueError("Truncated archive")
            if hash_file(part,"sha512")!=hexsha:raise ValueError("Package archive checksum mismatch")
            # Writes occur only within this job's dedicated cache; no shared cache overwrite.
            if p.exists():
                if hash_file(p,"sha512")!=hexsha:raise ValueError("Invalid concurrent cache write")
            else:os.link(part,p)
    if not p.is_file() or hash_file(p,"sha512")!=hexsha:raise ValueError("Cache bytes differ from exact lock")
    return p

def unpack(root,loc,row,cache,mode,offline):
    name,ver,hexsha=identity(loc,row); archive=get_archive(cache,hexsha,row["resolved"],offline)
    dest=root/loc
    if dest.exists() or any(p.is_symlink() for p in [dest,*dest.parents] if p!=root and p.is_relative_to(root)):
        raise ValueError("Destination must be fresh and nonlinked")
    with tarfile.open(archive,"r:gz") as t:
        members=t.getmembers(); physical=[m for m in members if not m.isdir()]
        if not physical or len(members)>60000 or sum(m.size for m in physical)>256*1024**2 or not all(m.isfile() or m.isdir() for m in members):
            raise ValueError("Unexpected type or size of official package")
        tops={PurePosixPath(m.name).parts[0] for m in members}
        if len(tops)!=1 or next(iter(tops)) not in {"package",name.split("/")[-1],NONSTANDARD.get((name,ver))}:raise ValueError("Unexpected vendor archive root")
        members,equivalent=paired(t,members,DUPLICATES.get((name,ver,hexsha)) if mode in {"admin","client"} else None)
        names=set(); normalized={}
        for m in members:
            if "\\" in m.name or ":" in m.name or m.name.startswith("/") or any(x in (".","..","") for x in m.name.rstrip("/").split("/")):
                raise ValueError("Unsafe package path")
            rel="/".join(PurePosixPath(m.name).parts[1:])
            if not rel:
                if not m.isdir():raise ValueError("Invalid archive root entry")
                continue
            if rel.split("/")[0]=="node_modules" or rel.casefold() in names:raise ValueError("Nested bundle or ambiguous duplicate path")
            names.add(rel.casefold())
            if m.isfile():normalized[rel]=m
        if "package.json" not in normalized or normalized["package.json"].size>2*1024**2:raise ValueError("Missing/oversized published metadata")
        meta=json.loads(t.extractfile(normalized["package.json"]).read())
        if (meta.get("name"),meta.get("version"))!=(name,ver) or meta.get("bundleDependencies") or meta.get("bundledDependencies"):
            raise ValueError("Wrong published package metadata or unsupported bundle")
        for key in ("dependencies","optionalDependencies","peerDependencies","peerDependenciesMeta","engines","os","cpu","libc"):
            if (row.get(key) or None)!=(meta.get(key) or None):raise ValueError("Unbound package manifest property "+key)
        hooks={k:meta.get("scripts",{}).get(k) for k in ("preinstall","install","postinstall") if meta.get("scripts",{}).get(k)}
        expected=({"fixture":FIXTURE_HOOKS,"client":CLIENT_HOOKS}.get(mode,{})).get((name,ver),{})
        if (hooks!=expected or (hooks and row.get("hasInstallScript") is not True) or
            ("binding.gyp" in normalized and not hooks)):raise ValueError("Unreviewed hook or implicit native build")
        h=hashlib.sha256();license_files=[];digests={}
        # Deflate is sequential. Repeated backwards seeks for JS archives with thousands
        # of files cost quadratic work. Keep archive offset order for extraction, then
        # canonicalize the *same* path/size/file-digest records for the signed identity.
        for rel,m in sorted(normalized.items(),key=lambda entry:entry[1].offset_data):
            f=dest.joinpath(*rel.split("/"));f.parent.mkdir(parents=True,exist_ok=True)
            data=t.extractfile(m).read();content=hashlib.sha256(data).hexdigest()
            with f.open("xb") as out:out.write(data)
            if os.name!="nt":f.chmod(0o755 if m.mode&0o111 else 0o644)
            if hash_file(f,"sha256")!=content:raise ValueError("Physical package write differs")
            if len(data)!=m.size:raise ValueError("Short archive member")
            digests[rel]=(len(data),content)
        for rel,(size,content) in sorted(digests.items()):
            h.update((rel+"\0"+str(size)+"\0"+content+"\n").encode())
            if re.search(r"(?:^|/)(?:licen[sc]e|notice|copying)(?:[.-]|$)",rel,re.I):license_files.append(rel)
    return {"name":name,"version":ver,"archiveSha512":hexsha,"files":len(normalized),"treeSha256":h.hexdigest(),
            "equivalentArchiveMembers":equivalent,"license":meta.get("license"),"licenseFiles":license_files,"hooks":hooks,"native":("binding.gyp" in normalized)}

def hydrate(root,cache,mode,paths,offline):
    root=root.resolve(strict=True)
    if root.is_symlink() or (root/"node_modules").exists() or (root/"node_modules").is_symlink():raise ValueError("Only a fresh isolated package tree may be hydrated")
    lock=root/"package-lock.json"
    raw_lock=exact_lock(lock,mode)
    doc=json.loads(lock.read_bytes()); rows=doc["packages"]
    if doc["lockfileVersion"]!=3 or mode not in {"fixture","tool"} or not paths or len(paths)!=len(set(paths)) or not set(paths)<=set(rows)-{""}:raise ValueError("Bad exact plan")
    if mode in {"fixture","tool"} and set(paths)!=set(rows)-{""}:raise ValueError("Incomplete bootstrap or fixed platform fixture scope")
    cache.mkdir(parents=True,exist_ok=True)
    if cache.is_symlink():raise ValueError("Symlink package cache")
    results={}
    for loc in sorted(paths,key=lambda x:(x.count("/"),x)):
        results[loc]=unpack(root,loc,rows[loc],cache,mode,offline)
    if exact_lock(lock,mode)!=raw_lock:raise ValueError("Lock changed during hydration")
    return {"lockSha256":PIN[mode],"rawLockSha256":raw_lock,"mode":mode,"packages":results}
