"""Build a normalized, minimal loader context from audited APK members (no execution)."""
from collections import Counter
from io import BytesIO
from pathlib import PurePosixPath
import struct
import tarfile

from ryuk_alpine_materials import digest, require

FILES = {
    "sbin/apk": "apk-tools",
    "lib/ld-musl-x86_64.so.1": "musl",
    "usr/lib/libapk.so.3.0.0": "libapk",
    "usr/lib/libssl.so.3": "libssl3",
    "usr/lib/libcrypto.so.3": "libcrypto3",
    "usr/lib/libz.so.1.4": "zlib",
}
LINKS = {
    "lib/libc.musl-x86_64.so.1": ("musl", "ld-musl-x86_64.so.1"),
    "usr/lib/libz.so.1": ("zlib", "libz.so.1.4"),
}
LOADER = "lib/ld-musl-x86_64.so.1"


def elf_identity(raw):
    """Only ELF64 little-endian, AMD64 PIE/DSO, resolved through its own program headers."""
    require(raw[:7]==b"\x7fELF\x02\x01\x01" and len(raw)>=64, "ELF header")
    typ,machine,version,_,phoff,_,_,ehsize,entsize,num=struct.unpack_from("<HHIQQQIHHH",raw,16)
    require((typ,machine,version,ehsize,entsize)==(3,62,1,64,56) and 0<num<=128 and
            64<=phoff<=len(raw)-56*num, "ELF program table")
    interp=[]; dynamic=[]; mappings=[]
    for i in range(num):
        pt,_,off,addr,_,size,_,_=struct.unpack_from("<IIQQQQQQ",raw,phoff+i*56)
        require(off<=len(raw) and size<=len(raw)-off, "ELF segment bounds")
        if pt==1:
            mappings.append((off,addr,size))
        elif pt==2:
            dynamic.append(raw[off:off+size])
        elif pt==3:
            v=raw[off:off+size]
            require(v.endswith(b"\0") and v.count(0)==1,"interpreter name")
            interp.append(v[:-1].decode("ascii"))
    require(len(dynamic)==1 and len(dynamic[0])%16==0 and len(interp)<=1,"ELF dynamic header")
    fields={}
    for t,v in struct.iter_unpack("<qQ",dynamic[0]):
        if t==0:
            break
        fields.setdefault(t,[]).append(v)
    else:
        raise ValueError("ELF missing dynamic terminator")
    require(len(fields.get(5,[]))==len(fields.get(10,[]))==1 and
            not any(k in fields for k in (15,29,0x6ffffefb,0x6ffffefc,0x7ffffffd,0x7fffffff)),
            "single string table and no extra loader search/auxiliary inputs")
    start=fields[5][0]; length=fields[10][0]
    tables=[off+start-addr for off,addr,size in mappings if addr<=start and start+length<=addr+size]
    require(len(tables)==1 and length>0,"ELF mapped string table")
    data=raw[tables[0]:tables[0]+length]
    def strings(tag):
        out=[]
        for n in fields.get(tag,[]):
            end=data.find(b"\0",n)
            require(0<=n<end<=len(data),"ELF dependency name")
            name=data[n:end].decode("ascii")
            require(name and "/" not in name and name not in (".",".."),"library basename")
            out.append(name)
        require(len(out)==len(set(out)),"duplicate library requirement")
        return sorted(out)
    return {"interp":interp,"needed":strings(1),"soname":strings(14)}


def graph(spec):
    require(set(spec)=={"regular","links"} and {n:r["provider"] for n,r in spec["regular"].items()}==FILES and
            {n:(r["provider"],r["target"]) for n,r in spec["links"].items()}==LINKS, "fixed dynamic input scope")
    libs={}; edges={}
    for name,row in spec["regular"].items():
        require(row["mode"]==0o755 and row["bytes"]>0 and len(row["sha256"])==64,"fixed ELF material")
        require(row["interp"]==(["/"+LOADER] if name=="sbin/apk" else []),"fixed musl interpreter only")
        require(len(row["soname"])==(0 if name=="sbin/apk" else 1),"one SONAME per provider")
        if row["soname"]:
            soname=row["soname"][0]
            require(soname not in libs,"unique SONAME")
            expected=[n for n in FILES if PurePosixPath(n).name==soname]
            expected += [str(PurePosixPath(k).parent/v[1]) for k,v in LINKS.items() if PurePosixPath(k).name==soname]
            require(expected==[name],"SONAME path resolves to provider")
            libs[soname]=name
        edges[name]=row["needed"]
    seen=set(); pending=["sbin/apk"]
    while pending:
        n=pending.pop()
        if n in seen:
            continue
        seen.add(n)
        require(set(edges[n])<=set(libs),"ELF needs unknown library")
        pending.extend(libs[x] for x in edges[n])
    require(seen==set(FILES),"no missing or unrelated bootstrap providers")
    return libs


def bootstrap(spec, payloads, packages):
    graph(spec)
    output=BytesIO(); used=set()
    with tarfile.open(fileobj=output,mode="w:",format=tarfile.USTAR_FORMAT) as dst:
        for pkg in sorted(set(FILES.values())):
            require(pkg in payloads,"same signed package provider")
            wanted={k for k,v in FILES.items() if v==pkg}|{k for k,v in LINKS.items() if v[0]==pkg}
            with tarfile.open(fileobj=BytesIO(payloads[pkg]),mode="r:") as source:
                rows=[m for m in source if m.name in wanted]
                require(Counter(m.name for m in rows)==Counter(wanted),"complete, unique archive members")
                for m in sorted(rows,key=lambda x:x.name):
                    name=m.name; member=tarfile.TarInfo(name); member.uid=member.gid=member.mtime=0
                    if name in FILES:
                        row=spec["regular"][name]
                        require(m.isfile() and m.uid==m.gid==0 and m.mode==row["mode"] and
                                m.size==row["bytes"] and packages[pkg]==row["version"],"original regular metadata")
                        data=source.extractfile(m).read()
                        require(digest(data)==row["sha256"] and elf_identity(data)==
                                {k:row[k] for k in ("interp","needed","soname")},"source ELF bytes and actual dependency tables")
                        member.mode=m.mode;member.size=len(data)
                        dst.addfile(member,BytesIO(data))
                    else:
                        row=spec["links"][name]
                        require(m.issym() and m.linkname==row["target"] and m.uid==m.gid==0 and
                                m.mode==row["mode"]==0o777,"original exact relative link")
                        member.type=tarfile.SYMTYPE;member.mode=m.mode;member.linkname=m.linkname
                        dst.addfile(member)
                    used.add(name)
    require(used==set(FILES)|set(LINKS),"complete bootstrap context")
    return output.getvalue()
