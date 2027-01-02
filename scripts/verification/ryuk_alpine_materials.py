"""Audit a complete, signed Alpine fixture package set without executing its contents."""
import base64
from hashlib import sha1, sha256
from io import BytesIO
import json
from pathlib import Path
import re
import subprocess
import tarfile
from tempfile import TemporaryDirectory
import zlib

from ryuk_public_advisories import read_fixed

BUNDLE = Path(__file__).resolve().parents[1] / "test-fixtures" / "ryuk"
KEY = "alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub"
INDEX_SIG = ".SIGN.RSA." + KEY
RUNTIME = {"alpine-baselayout","alpine-baselayout-data","alpine-keys","alpine-release",
           "apk-tools","busybox","busybox-binsh","ca-certificates-bundle","libapk","libcrypto3",
           "libssl3","musl","musl-utils","scanelf","ssl_client","zlib"}
WORLD = {"alpine-baselayout","alpine-keys","alpine-release","apk-tools","busybox","musl-utils"}
CAP = 32 * 1024**2


def require(ok, item):
    if not ok:
        raise ValueError("Invalid official Alpine fixture material: " + item)


def digest(b): return sha256(b).hexdigest()


def regular(path, cap):
    require(path.is_absolute() and path.parent.resolve(strict=True)==path.parent, "canonical supply directory")
    return read_fixed(path.parent,path,cap)


def split_streams(raw, count):
    seen=[]
    while raw:
        require(len(seen)<count, "unexpected stream")
        z=zlib.decompressobj(31)
        body=z.decompress(raw, CAP+1)
        require(z.eof and not z.unconsumed_tail and len(body)<=CAP, "gzip frame")
        seen.append((raw[:len(raw)-len(z.unused_data)], body))
        raw=z.unused_data
    require(len(seen)==count, "stream count")
    return seen


def named(data, wanted):
    with tarfile.open(fileobj=BytesIO(data),mode="r:") as t:
        rows=[m for m in t.getmembers() if m.name==wanted]
        require(len(rows)==1 and rows[0].isfile() and 0<rows[0].size<=CAP, "archive member")
        return t.extractfile(rows[0]).read()


def signature(verifier, pub, signature_bytes, payload, algorithm):
    require(algorithm in ("sha1","sha256") and 0<len(signature_bytes)<=4096, "signature shape")
    # apk v2 defines the signature algorithms; these public checks do not replace the locked SHA-256.
    with TemporaryDirectory() as tmp:
        sig=Path(tmp)/"signature"; sig.write_bytes(signature_bytes)
        key=Path(tmp)/"public.pem"; key.write_bytes(pub)
        proc=subprocess.run([str(verifier),"dgst","-"+algorithm,"-verify",str(key),"-signature",str(sig)],
                            input=payload,capture_output=True,timeout=20)
    require(proc.returncode==0, "publisher signature")


def index_rows(raw):
    out={}
    for block in raw.decode("utf8").strip().split("\n\n"):
        row={}
        for line in block.splitlines():
            require(len(line)>=2 and line[1]==":" and line[0] not in row, "index field")
            row[line[0]]=line[2:]
        require(row["P"] not in out, "duplicate index package")
        out[row["P"]]=row
    return out


def contract(lock):
    names=[x["package"] for x in lock["packages"]]
    require(set(names)==RUNTIME and len(names)==len(set(names)) and
            lock["trustKey"]["signatureName"]==INDEX_SIG and
            set(lock["world"])==WORLD and len(lock["world"])==len(WORLD),"package roles")
    for row in lock["packages"]:
        require(row["arch"]=="x86_64" and row["controlArch"] in ("x86_64","noarch") and 0<row["bytes"]<5_000_000 and
                re.fullmatch(r"[0-9a-z._+-]+-r[0-9]+",row["version"]) and
                all(re.fullmatch("[0-9a-f]{64}",row[k]) for k in ("sha256","controlSha256","dataSha256")) and
                re.fullmatch("[0-9a-f]{40}",row["commit"]),"package fields")


def read_package(raw, row, idx, verifier, pub):
    name=row["package"]; version=row["version"]
    require(len(raw)==row["bytes"] and digest(raw)==row["sha256"] and
            (idx["P"],idx["V"],idx["A"],idx.get("o",name),idx["L"],idx["c"],idx["C"],int(idx["S"]))==
            (name,version,row["arch"],row["origin"],row["license"],row["commit"],row["signedIndexControlChecksum"],len(raw)),
            "package and signed-index identity")
    parts=split_streams(raw,3); ctrl,ctrl_tar=parts[1]; data,data_tar=parts[2]
    signature(verifier,pub,named(parts[0][1],INDEX_SIG),ctrl,"sha1")
    require(digest(ctrl)==row["controlSha256"] and digest(data)==row["dataSha256"] and
            "Q1"+base64.b64encode(sha1(ctrl,usedforsecurity=False).digest()).decode()==idx["C"], "control and payload")
    fields={}
    for line in named(ctrl_tar,".PKGINFO").decode("utf8").splitlines():
        if " = " in line:
            k,val=line.split(" = ",1);fields.setdefault(k,[]).append(val)
    require(all(fields.get(k)==[v] for k,v in {"pkgname":name,"pkgver":version,"arch":row["controlArch"],
            "license":row["license"],"commit":row["commit"],"datahash":digest(data)}.items()),"signed package metadata")
    with tarfile.open(fileobj=BytesIO(ctrl_tar),mode="r:") as t:
        members=[m.name for m in t.getmembers() if m.isfile()]
        require(sorted(members)==sorted([".PKGINFO",*row["scripts"]]),"package lifecycle")
    return data_tar


def verify_materials(directory, indexfile, openssl, lockfile=None):
    directory=Path(directory)
    require(directory.is_dir() and directory.resolve(strict=True)==directory, "local supply directory")
    lock=json.loads(regular(lockfile or BUNDLE/"alpine-rootfs-lock.json",80000));contract(lock)
    pub=regular(BUNDLE/"alpine-public-6165ee59.pem",4096)
    require(digest(pub)==lock["trustKey"]["publicKeySha256"], "public distribution key")
    require(str(openssl) and Path(openssl).is_absolute() and Path(openssl).is_file(), "system verification tool")
    verified_tool=Path(openssl).resolve(strict=True)
    index=regular(indexfile,4*1024**2); ip=split_streams(index,2)
    signature(verified_tool,pub,named(ip[0][1],INDEX_SIG),ip[1][0],"sha1")
    actual=index_rows(named(ip[1][1],"APKINDEX")); received=[]
    for row in lock["packages"]:
        name,version=row["package"],row["version"]
        path=directory/(name+"-"+version+".apk")
        read_package(regular(path,row["bytes"]),row,actual[name],verified_tool,pub)
        received.append({k:row[k] for k in ("package","version","bytes","sha256","origin","commit","license","role","scripts")})
    return {"indexSha256":digest(index),"reviewedIndexSha256":lock["signedIndexAtReview"],"publicKeySha256":digest(pub),
            "records":received,"bootstrapDynamic":lock["bootstrapDynamic"],"actualInstallation":False,"scanPassed":False}
