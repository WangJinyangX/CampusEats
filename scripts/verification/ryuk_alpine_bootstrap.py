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

INSTALL_HELPER = {'provider': 'busybox', 'version': '1.38.0-r13', 'sourceAPK': 'busybox-1.38.0-r13.apk', 'sourceAPKSHA256': 'c052b732278c0ddae64ae49c1e1c0c0243a2657402a3dbd2028d6e75f24b1c8b', 'sourceMember': 'bin/busybox', 'contextMember': 'bootstrap/install-busybox', 'bytes': 812800, 'sha256': '93c69241638bb5507938c9c6c60be12edfdc47aa94ed4292fb77264fb4ca140d', 'mode': 493, 'uid': 0, 'gid': 0, 'interp': ['/lib/ld-musl-x86_64.so.1'], 'needed': ['libc.musl-x86_64.so.1'], 'soname': [], 'license': 'GPL-2.0-only', 'role': 'read-only ephemeral install guard in fixture-materials RUN; never copied to final filesystem'}
INSTALL_DEVICES = {'upstream': 'apk-tools v3.0.15', 'officialSourceURL': 'https://distfiles.alpinelinux.org/distfiles/v3.25/apk-tools-v3.0.15.tar.gz', 'officialSourceSHA256': '98dc1c6b1dc502e720e8e083e55ec12729e72e218873f0fb1c586b94e6170fa5', 'officialSourceSHA512': 'e9e386d41107cd06a4e43e5c5506f4b481a13a6fafbd41156c76e642a010bd8ebb50bfe2968261f9daf5dfd9bde9d2805382e422f48e759cbc1cf581b832b429', 'aportsCommit': '1ab06b81452f9ddca1beed16552c2244afe2fac1', 'member': 'src/package.c', 'memberSHA256': '76ac11c419e96b92e937fe094c45357dc5cd2506dcb687902198bbc4c00f570c', 'function': 'make_device_tree', 'nodes': {'null': {'major': 1, 'minor': 3, 'mode': 438}, 'zero': {'major': 1, 'minor': 5, 'mode': 438}, 'random': {'major': 1, 'minor': 8, 'mode': 438}, 'urandom': {'major': 1, 'minor': 9, 'mode': 438}, 'console': {'major': 5, 'minor': 1, 'mode': 384}}, 'uid': 0, 'gid': 0, 'role': 'five exact temporary nodes only, after original apk lifecycle before same RUN commit'}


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


def installation_helper(spec, payload, package):
    """One separately locked signed BusyBox executable; not persistent bootstrap input."""
    require(spec == INSTALL_HELPER and package["package"] == spec["provider"] and
            package["version"] == spec["version"] and package["sha256"] == spec["sourceAPKSHA256"] and
            package["license"] == spec["license"], "fixed installation helper origin")
    with tarfile.open(fileobj=BytesIO(payload),mode="r:") as src:
        matches=[m for m in src if m.name==spec["sourceMember"]]
        require(len(matches)==1,"unique signed installation helper")
        m=matches[0]
        require(m.isfile() and m.uid==spec["uid"] and m.gid==spec["gid"] and
                m.mode==spec["mode"] and m.size==spec["bytes"],"installation helper physical metadata")
        data=src.extractfile(m).read()
        require(digest(data)==spec["sha256"] and elf_identity(data)==
                {k:spec[k] for k in ("interp","needed","soname")},"installation helper physical ELF")
    return data


def installation_command(helper, devices):
    """Derive the exact single RUN script solely from immutable reviewed inputs."""
    require(helper==INSTALL_HELPER and devices==INSTALL_DEVICES,"fixed installation device source contract")
    prefix="/rootfs/dev/"
    paths=[prefix+x for x in devices["nodes"]]
    script=[
        "set -eu",
        "set -o pipefail",
        "B=/fixture-tools/busybox",
        "export LC_ALL=C",
        "reject() { \"$B\" printf '%s\\n' DOT7_APK_DEVICES_REJECTED_V1; exit 1; }",
        "[ -f \"$B\" ] && [ ! -L \"$B\" ] && [ \"$(\"$B\" stat -c '%a:%u:%g:%h' \"$B\")\" = '755:0:0:1' ] || reject",
        "[ \"$(\"$B\" sha256sum \"$B\")\" = \""+helper["sha256"]+"  $B\" ] || reject",
        "/sbin/apk --root /rootfs --arch x86_64 --keys-dir etc/apk/keys --repositories-file /publicrepo/empty --network=no --no-logfile --no-progress --repository /publicrepo add --initdb alpine-baselayout alpine-keys alpine-release apk-tools busybox musl-utils",
        "[ -d /rootfs ] && [ ! -L /rootfs ] && [ \"$(\"$B\" stat -c '%a:%u:%g' /rootfs)\" = '755:0:0' ] || reject",
        "[ -d /rootfs/dev ] && [ ! -L /rootfs/dev ] && [ \"$(\"$B\" stat -c '%a:%u:%g' /rootfs/dev)\" = '755:0:0' ] || reject",
    ]
    for name,row in devices["nodes"].items():
        target=prefix+name
        expected=f"{row['major']:x}:{row['minor']:x}:{row['mode']:o}:{devices['uid']}:{devices['gid']}:1"
        script.append(f"[ -c {target} ] && [ ! -L {target} ] && [ \"$(\"$B\" stat -c '%t:%T:%a:%u:%g:%h' {target})\" = '{expected}' ] || reject")
    for target in ("/rootfs/dev/pts","/rootfs/dev/shm"):
        script.append(f"[ -d {target} ] && [ ! -L {target} ] && [ \"$(\"$B\" stat -c '%a:%u:%g' {target})\" = '755:0:0' ] || reject")
    directories=["/rootfs/dev","/rootfs/dev/pts","/rootfs/dev/shm"]
    subtree="\"$B\" find /rootfs/dev -xdev -print"
    script.extend([
        "devtree=$( "+subtree+" ) || reject",
        "devtree=$(\"$B\" printf '%s\\n' \"$devtree\" | \"$B\" sort) || reject",
        "devwant=$(\"$B\" printf '%s\\n' "+" ".join(sorted(directories+paths))+")",
        "[ \"$devtree\" = \"$devwant\" ] || reject",
    ])
    find="\"$B\" find /rootfs -xdev \\( -type c -o -type b -o -type p -o -type s \\) -print"
    script.extend([
        "found=$( "+find+" ) || reject",
        "found=$(\"$B\" printf '%s\\n' \"$found\" | \"$B\" sort) || reject",
        "want=$(\"$B\" printf '%s\\n' "+" ".join(sorted(paths))+")",
        "[ \"$found\" = \"$want\" ] || reject",
        "\"$B\" rm -- "+" ".join(paths),
        "left=$( "+find+" ) || reject",
        "[ -z \"$left\" ] || reject",
    ])
    for target in paths:
        script.append(f"[ ! -e {target} ] && [ ! -L {target} ] || reject")
    script.extend([
        "devtree=$( "+subtree+" ) || reject",
        "devtree=$(\"$B\" printf '%s\\n' \"$devtree\" | \"$B\" sort) || reject",
        "devwant=$(\"$B\" printf '%s\\n' "+" ".join(directories)+")",
        "[ \"$devtree\" = \"$devwant\" ] || reject",
    ])
    script.append("\"$B\" printf '%s\\n' DOT7_APK_DEVICES_VERIFIED_RETIRED_V1")
    return "; ".join(script)
