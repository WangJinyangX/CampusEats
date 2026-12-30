"""Read-only installed Alpine inventory from an OCI layer view, without extracting the image."""
from io import BytesIO
from pathlib import PurePosixPath
import tarfile

from ryuk_fixture_oci import canonical_member, check, ident


def snapshot(image):
    current={}
    for data in image.layers:
        staged={}; masks=[]; seen=set()
        with tarfile.open(fileobj=BytesIO(data),mode="r:") as arc:
            for m in arc:
                if m.isdir() and m.name in (".","./",""):continue
                n=canonical_member(m.name); base=PurePosixPath(n).name
                check(n not in seen and len(current)+len(seen)<22000,"bounded distinct image paths including whiteouts")
                seen.add(n)
                if base.startswith(".wh."):
                    check(m.isfile() and not m.size,"known whiteout shape")
                    masks.append((n,base));continue
                value=None
                if m.isfile():
                    check(m.size<64*1024**2,"bounded rootfs member")
                    value=arc.extractfile(m).read(); typ="file"
                elif m.issym():
                    value=m.linkname;typ="symlink"
                elif m.islnk():
                    value=canonical_member(m.linkname);typ="hardlink"
                elif m.isdir():
                    typ="directory"
                else:
                    raise ValueError("Unexpected device or special rootfs member")
                staged[n]=(typ,m.mode,m.uid,m.gid,value)
        for n,b in masks:
            prefix=n[:-len(b)]
            if b==".wh..wh..opq":
                current={k:v for k,v in current.items() if not k.startswith(prefix)}
            else:
                x=prefix+b[4:]
                current={k:v for k,v in current.items() if k!=x and not k.startswith(x+"/")}
        current.update(staged)
    # Never interpret a filesystem symlink on the evaluation host.
    for n,v in list(current.items()):
        if v[0]=="hardlink":
            parent=current.get(v[4])
            check(parent and parent[0]=="file" and parent[1:4]==v[1:4],"known same-mode image hardlink")
            current[n]=parent
    return current


def file(tree, key):
    v=tree.get(key)
    check(v and v[0]=="file" and v[2]==0,"expected root-owned regular image file")
    return v[4]


def decode_db(data):
    out={}
    for block in data.decode("utf8").strip().split("\n\n"):
        row={}
        for line in block.splitlines():
            if len(line)>=2 and line[0] in "PVACoLc" and line[1]==":":
                k=line[0];check(k not in row,"duplicate installed package field");row[k]=line[2:]
        check(set(row)==set("PVACoLc") and row["P"] not in out,"installed package identity")
        out[row["P"]]=row
    return out


def expected_db(lock):
    return {r["package"]:{"P":r["package"],"V":r["version"],"A":r["arch"],"C":r["signedIndexControlChecksum"],
                          "o":r["origin"],"L":r["license"],"c":r["commit"]} for r in lock["packages"]}


def runtime(image,lock,elf_inventory):
    tree=snapshot(image)
    db=decode_db(file(tree,"lib/apk/db/installed"))
    check(db==expected_db(lock),"all signed packages actually installed including publisher hash")
    world=file(tree,"etc/apk/world").decode("ascii").splitlines()
    check(len(world)==len(set(world)) and set(world)==set(lock["world"]),"original package world")
    check(file(tree,"etc/apk/repositories").decode("ascii").splitlines()==[
          "https://cdn.alpinelinux.org/v3.25/main","https://cdn.alpinelinux.org/v3.25/community"],"original distro repositories")
    check(file(tree,"etc/alpine-release").strip()==b"3.25.1" and
          file(tree,"etc/ssl/certs/ca-certificates.crt").count(b"-----BEGIN CERTIFICATE-----")>0,"distro release and trust")
    for n in ("bin/sh","bin/sleep"):
        check(tree.get(n)==("symlink",0o777,0,0,"/bin/busybox"),"original busybox commands")
    shadow=[line.split(b":") for line in file(tree,"etc/shadow").splitlines() if line.startswith(b"root:")]
    check(len(shadow)==1 and shadow[0][1] in (b"*",b"!",b"!!") and tree["etc/shadow"][1]&0o007==0,"root account locked")
    elfs={k:ident(v[4])[7:] for k,v in tree.items() if v[0]=="file" and v[4][:4]==b"\x7fELF"}
    check(elfs==elf_inventory,"every installed ELF matches an actual signed package payload")
    cfg=image.config["config"]
    check(cfg.get("Cmd")==["/bin/sh"] and cfg.get("WorkingDir","/") in ("/","") and not cfg.get("Entrypoint") and
          cfg.get("User","") in ("","0","root") and cfg.get("Env")==[
          "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"] and
          not any(cfg.get(k) for k in ("ExposedPorts","Volumes","Healthcheck","OnBuild")),"original default clean runtime")
    return {"actualPkgCount":len(db),"world":sorted(world),"signedELFs":len(elfs),
            "installedDB":ident(file(tree,"lib/apk/db/installed")),"sha256":elfs}


def bootstrap_stage(image,lock,receipt):
    tree=snapshot(image);spec=lock["bootstrapDynamic"]
    wanted={k:r["sha256"] for k,r in spec["regular"].items()}
    # Never count the installed target under /rootfs as a library on the bootstrap loader path.
    external={k:v for k,v in tree.items() if not k.startswith(("rootfs/","publicrepo/"))}
    actual={k:ident(v[4])[7:] for k,v in external.items() if v[0]=="file"}
    check(actual==wanted,"bootstrap contains the exact six ELFs and no ambient configuration or provider")
    check({k:v[4] for k,v in external.items() if v[0]=="symlink"}=={k:r["target"] for k,r in spec["links"].items()},
          "no external loader path aliases")
    for k,r in spec["regular"].items():
        check(tree[k][1:4]==(r["mode"],0,0),"original ELF permissions/ownership")
    expected_inputs={k.replace("repo/","publicrepo/",1):h for k,h in receipt["files"].items() if k.startswith("repo/")}
    actual_inputs={k:ident(v[4])[7:] for k,v in tree.items() if k.startswith("publicrepo/") and v[0]=="file"}
    check(actual_inputs==expected_inputs,"the exact signed APK payloads, empty default list and index were used")
    check(decode_db(file(tree,"rootfs/lib/apk/db/installed"))==expected_db(lock),"actual signed installation before copy")
    return {"bootstrapELFs":len(wanted),"runtimePackages":len(lock["packages"]),"signedInputs":len(actual_inputs)}
