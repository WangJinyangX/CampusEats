"""Prepare a fresh, offline build context from the complete authenticated Alpine materials.

This module cannot build an image, start a service, or publish any file.
"""
import argparse
from io import BytesIO
import json
import os
import stat
import tarfile
from pathlib import Path

from ryuk_alpine_materials import BUNDLE, KEY, RUNTIME, digest, regular, require, split_streams, verify_materials
from ryuk_alpine_bootstrap import FILES, bootstrap, installation_helper, installation_command


def create(path, data):
    with path.open("xb") as f:
        f.write(data)


def materialize(directory, index_path, openssl, target):
    require(target.is_absolute() and target.parent.resolve(strict=True)==target.parent and
            not target.exists() and not target.is_symlink(),"fresh build context")
    receipt=verify_materials(directory,index_path,openssl)
    lock=json.loads(regular(BUNDLE/"alpine-rootfs-lock.json",80000))
    index=regular(index_path,4*1024**2)
    require(digest(index)==receipt["indexSha256"],"index changed after verification")
    key=regular(BUNDLE/"alpine-public-6165ee59.pem",4096)
    require(digest(key)==receipt["publicKeySha256"],"key changed after verification")
    target.mkdir(mode=0o700)
    for subdir in ("repo","repo/x86_64","keys","bootstrap"):
        (target/subdir).mkdir(mode=0o755)
    create(target/"keys"/KEY,key)
    create(target/"repo"/"empty",b"")
    create(target/"repo/x86_64/APKINDEX.tar.gz",index)
    create(target/"repositories",b"https://cdn.alpinelinux.org/v3.25/main\nhttps://cdn.alpinelinux.org/v3.25/community\n")
    recipe=regular(BUNDLE/"Alpine.fixture.Dockerfile",16*1024)
    guard=installation_command(lock["installationHelper"],lock["installationDeviceContract"])
    expected_instruction=("RUN --network=none --mount=type=bind,source=bootstrap/install-busybox,target=/fixture-tools/busybox,readonly "+
                          json.dumps(["/fixture-tools/busybox","sh","-ec",guard],ensure_ascii=True,separators=(",",":"))).encode()
    require(recipe.splitlines().count(expected_instruction)==1,"exact ephemeral guard recipe")
    create(target/"Dockerfile",recipe)
    # Only the fixed package paths verified above can enter this context, never the source directory as a whole.
    payloads={}; elf_inventory={}
    for row in receipt["records"]:
        filename=row["package"]+"-"+row["version"]+".apk"
        data=regular(directory/filename,row["bytes"])
        require(digest(data)==row["sha256"],"physical package changed after verification")
        pkg=row["package"]
        require(pkg in RUNTIME,"runtime-only input")
        signed_data=split_streams(data,3)[2][1]
        with tarfile.open(fileobj=BytesIO(signed_data),mode="r:") as arc:
            for m in arc:
                require(not m.islnk(),"review every new payload hardlink")
                if m.isfile():
                    f=arc.extractfile(m); head=f.read(4)
                    if head==bytes.fromhex("7f454c46"):
                        require(m.name not in elf_inventory and m.name and not m.name.startswith("/") and
                                all(x not in ("",".","..") for x in m.name.split("/")),"unique signed ELF path")
                        elf_inventory[m.name]=digest(head+f.read())
        if pkg in FILES.values() or pkg == lock["installationHelper"]["provider"]:
            payloads[pkg]=signed_data
        create(target/"repo/x86_64"/filename,data)
    material=bootstrap(lock["bootstrapDynamic"],payloads,{r["package"]:r["version"] for r in receipt["records"]})
    create(target/"bootstrap/root.tar",material)
    helper=lock["installationHelper"]
    helperrow=next(r for r in receipt["records"] if r["package"]==helper["provider"])
    helperfile=target/helper["contextMember"]
    create(helperfile,installation_helper(helper,payloads[helper["provider"]],helperrow))
    helperfile.chmod(helper["mode"])
    require(os.name=="nt" or stat.S_IMODE(helperfile.stat().st_mode)==helper["mode"],"fixture helper executable mode")
    expected={"keys/"+KEY,"repo/empty","repo/x86_64/APKINDEX.tar.gz","repositories","Dockerfile","bootstrap/root.tar",helper["contextMember"]}
    expected.update("repo/x86_64/"+r["package"]+"-"+r["version"]+".apk" for r in receipt["records"] if r["package"] in RUNTIME)
    actual={}
    for f in target.rglob("*"):
        require(f.resolve(strict=True)==f and not f.is_symlink(),"context has linked input")
        if f.is_dir():continue
        rel=f.relative_to(target).as_posix()
        require(rel in expected,"unexpected context member")
        if rel=="repo/empty":
            with f.open("rb") as fh:
                fd=os.fstat(fh.fileno())
                require(stat.S_ISREG(fd.st_mode) and os.path.samestat(fd,f.lstat()) and not fh.read(1),"empty sources list")
            actual[rel]=digest(b"")
        else:
            actual[rel]=digest(regular(f,8*1024**2))
    require(set(actual)==expected and len(actual)==23,"complete single-use context")
    return {"schema":1,"expectedRuntimePackages":len(RUNTIME),"bootstrapRuntimeProviders":len(set(FILES.values())),"files":actual,"installationHelper":helper,"verification":receipt,"signedRuntimeELFs":elf_inventory,
            "installedOrExecuted":False,"candidateReady":False}


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    for arg in ("directory","index","openssl","context","receipt"):
        parser.add_argument("--"+arg,type=Path,required=True)
    args=parser.parse_args()
    report=materialize(args.directory,args.index,args.openssl,args.context)
    require(args.receipt.is_absolute() and args.receipt.parent.resolve(strict=True)==args.receipt.parent and
            args.context!=args.receipt.parent and args.context not in args.receipt.parents,"separate local receipt")
    create(args.receipt,(json.dumps(report,sort_keys=True,indent=2)+"\n").encode())
