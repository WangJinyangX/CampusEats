"""Build and identify a synthetic Alpine fixture only in the repository's disposable upstream-test VM."""
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import sys
import tarfile
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
from uuid import uuid4

from prepare_ryuk_alpine_context import create, materialize
from ryuk_alpine_materials import BUNDLE, RUNTIME, regular
from ryuk_fixture_inventory import bootstrap_stage, runtime, snapshot
from ryuk_fixture_oci import ImageProofError, MAX_TAR, ValidatedImage, check
from ryuk_upstream_contract import checked_runner


class Direct(HTTPRedirectHandler):
    def redirect_request(self,*_args,**_kwargs):
        return None


def public_files():
    """Only these 16 checked repository rows and the signed official index may enter the fetch stage."""
    rows=json.loads(regular(BUNDLE/"alpine-rootfs-lock.json",80000))["packages"]
    check(isinstance(rows,list) and len(rows)==len(RUNTIME) and {r["package"] for r in rows}==RUNTIME,
          "exact official package roster")
    out={"APKINDEX.tar.gz":(4*1024**2,None)}
    for row in rows:
        version=row["version"]; digest=row["sha256"]; size=row["bytes"]
        check(re.fullmatch(r"[0-9][a-z0-9._+-]*-r[0-9]+",version) and isinstance(size,int) and 0<size<=8*1024**2
              and re.fullmatch(r"[0-9a-f]{64}",digest),"locked official package identity")
        out[row["package"]+"-"+version+".apk"]=(size,digest)
    return out


def get_public(name,dest,limit,expected=None,status=None):
    allowed=public_files()
    check(name in allowed and allowed[name]==(limit,expected),"fixed public package name, size and checksum")
    label="index" if name=="APKINDEX.tar.gz" else next(n for n in sorted(RUNTIME,key=len,reverse=True) if name.startswith(n+"-"))
    def phase(result):
        if status is not None:status["phase"]="fetch-"+label+"-"+result
    phase("request")
    url="https://dl-cdn.alpinelinux.org/alpine/v3.25/main/x86_64/"+name
    op=build_opener(ProxyHandler({}),Direct())
    for attempt in range(2):
        data=None  # A context manager cannot turn an incomplete read into successful bytes.
        try:
            with op.open(Request(url,headers={"Accept-Encoding":"identity"}),timeout=45) as r:
                phase("official-response")
                check(r.status==200 and r.geturl()==url and r.headers.get("Content-Encoding","identity")=="identity",
                      "official HTTPS package response")
                data=r.read(limit+1)
        except HTTPError as e:
            phase("http-"+str(e.code) if e.code in (301,302,307,308,400,403,404,410,429,500,502,503,504) else "http-other")
            if attempt or e.code not in (502,503,504):raise
            continue
        except (TimeoutError,URLError):
            phase("transport")
            if attempt:raise
            continue
        phase("verify-bytes")
        check(isinstance(data,bytes) and 0<len(data)<=limit and (expected is None or (len(data)==limit and sha256(data).hexdigest()==expected)),
              "bounded public file with locked identity")
        phase("store")
        create(dest/name,data)
        return
    raise RuntimeError("No verified response was obtained.")


def command(args,timeout=100):
    p=subprocess.run(args,capture_output=True,text=True,timeout=timeout)
    check(not p.returncode,"required local command")
    return p.stdout.strip()


def docker(*args):
    return command(["docker",*args])


def detail(tag):
    fmt='{"id":"{{.Id}}","layers":{{json .RootFS.Layers}},"os":"{{.Os}}","arch":"{{.Architecture}}","tags":{{json .RepoTags}},"refs":{{json .RepoDigests}}}'
    x=json.loads(docker("image","inspect","--format",fmt,tag))
    check(x["os"]=="linux" and x["arch"]=="amd64" and re.fullmatch(r"sha256:[a-f0-9]{64}",x["id"]) and
          isinstance(x["layers"],list) and x["layers"] and all(re.fullmatch(r"sha256:[a-f0-9]{64}",k) for k in x["layers"]),
          "actual daemon config/platform")
    return x


def daemon_roots():
    return set(docker("image","ls","--all","--no-trunc","--quiet").splitlines())


def check_fresh_tag(tag):
    check(re.fullmatch(r"campuseats-ryuk-(?:build|final):[a-f0-9]{32}",tag) and
          not docker("image","ls","--all","--no-trunc","-q",tag),"owned new image tag")


def owned(daemon,tag,current,prior):
    check(docker("info","--format","{{.ID}}")==daemon and current["id"] not in prior and
          current["tags"]==[tag] and not current["refs"] and
          not docker("ps","--all","--no-trunc","--quiet","--filter","ancestor="+current["id"]),
          "new exclusive config/tag and no consumer")


def classic_builder_listing(listing):
    # Inspect only the current builder, with no bootstrap. Do not print its endpoint or labels.
    if len(listing)>128*1024 or listing.count("\nNodes:\n")!=1:return False
    head,nodes=listing.split("\nNodes:\n",1)
    def values(part,name):
        return re.findall("^"+name+r":[ \t]*([^\r\n]+?)[ \t]*$",part,re.MULTILINE)
    return (values(head,"Name")==["default"] and values(head,"Driver")==["docker"]
            and values(nodes,"Name")==["default"] and
            values(nodes,"Endpoint") in (["default"],["unix:///var/run/docker.sock"])
            and values(nodes,"Status")==["running"])


def export_binding(img,metadata,daemon):
    if metadata.get("containerimage.digest")!=img.config_id:
        return img.bind_buildkit(metadata)
    # Observe the current builder, storage and endpoint; never modify the Docker configuration.
    check(docker("info","--format","{{.ID}}")==daemon,"same daemon before exporter classification")
    builder=docker("buildx","inspect")
    context=docker("context","show")
    socket=docker("context","inspect","--format","{{.Endpoints.docker.Host}}")
    classic=(context=="default" and socket=="unix:///var/run/docker.sock"
             and os.environ.get("BUILDX_BUILDER","") in ("","default") and classic_builder_listing(builder)
             and docker("info","--format","{{.Driver}}")=="overlay2")
    check(docker("info","--format","{{.ID}}")==daemon,"same daemon after exporter classification")
    return img.bind_buildkit(metadata,classic=classic)


def save_evidence(dest,tag,probe,metadata,daemon,short,status):
    check(short in {"build","final"},"known appliance stage")
    status["phase"]=short+"-saved-file"
    data=regular(dest,MAX_TAR)
    status["phase"]=short+"-saved-archive"
    try:
        img=ValidatedImage.from_docker_save(data,tag,probe["id"],probe["layers"])
        status["phase"]=short+"-buildkit-bind"
        binding=export_binding(img,metadata,daemon)
    except ImageProofError as exc:
        status["phase"]+="-"+exc.public_code
        raise
    return img,binding


def record_ownership(records,short,daemon,tag,probe,prior):
    check(short in {"build","final"} and short not in records,"new image ownership evidence")
    owned(daemon,tag,probe,prior)
    records[short]=probe


def retire(daemon,tag,prior,record):
    if not docker("image","ls","--all","--no-trunc","-q",tag):
        return
    current=detail(tag)
    check(record is not None and (current["id"],current["layers"])==(record["id"],record["layers"]),
          "only recorded config and layers may be retired")
    owned(daemon,tag,current,prior)
    docker("image","rm","--no-prune",tag)
    check(current["id"] not in daemon_roots() and not docker("image","ls","--all","--no-trunc","-q",tag),
          "retired target not an engine image")


def loader_map(text,spec):
    observed=set()
    for line in text.splitlines():
        line=line.strip()
        if not line:continue
        m=re.fullmatch(r"(?:([A-Za-z0-9_.+-]+)\s+=>\s+)?(/[A-Za-z0-9_./+-]+)\s+\(0x[a-fA-F0-9]+\)",line)
        check(m,"musl loader reports only explicit files in the scratch root")
        name,path=m.groups(); raw=path[1:]
        if raw in spec["links"]:
            r=spec["links"][raw];raw=str(Path(raw).parent/r["target"]).replace("\\","/")
        check(raw in spec["regular"],"unknown resolved bootstrap DSO or provider")
        if name:check(name in spec["regular"][raw]["soname"],"loader SONAME binding")
        observed.add(raw)
    check(observed==set(spec["regular"])-{"sbin/apk"},"complete actual loader resolution")
    return sorted(observed)


def runtime_probe(dname,tag,entry,args,nonce):
    check(docker("info","--format","{{.ID}}")==dname,"same actual daemon for runtime probe")
    # Docker removes only the newly named diagnostic container, never unknown resources.
    cname="campuseats-ryuk-apk-"+nonce+"-"+("loader" if entry.startswith("/lib/") else "version")
    check(not docker("ps","-aq","--filter","name=^/"+cname+"$"),"new probe name")
    return docker("run","--rm","--pull=never","--read-only","--network","none","--cap-drop","ALL",
                  "--security-opt","no-new-privileges","--name",cname,"--label","campuseats.fixture.owner="+nonce,
                  "--env","LD_PRELOAD=","--env","LD_LIBRARY_PATH=","--env","OPENSSL_CONF=/dev/null",
                  "--env","OPENSSL_MODULES=/unavailable","--env","OPENSSL_ENGINES=/unavailable",
                  "--entrypoint",entry,tag,*args)


def verified_apk_version(version,lock):
    # The locked official Alpine package's actual signed executable embeds
    # the package release suffix (-r0); accepting the upstream-only version
    # would reject the correct bytes, while a wildcard would conceal drift.
    rows=[x for x in lock["packages"] if x["package"]=="apk-tools"]
    check(len(rows)==1 and rows[0]["version"]=="3.0.15-r0" and rows[0]["arch"]=="x86_64",
          "fixed official apk release identity")
    check(type(version) is str and version=="apk-tools 3.0.15-r0, compiled for x86_64.",
          "actual official apk release version")
    return True


def verified_installation_marker(work):
    """Require the same actual first build's single fixed successful marker.

    The original stdout/stderr stay inside the private runner directory,
    including an empty stream. Only a bounded fixed count is returned.
    """
    cap=16*1024**2;total=0;markers=[]
    check(work.is_absolute() and work.resolve(strict=True)==work and not work.is_symlink(),
          "private device guard log directory")
    for name in ("build-private-build.stdout","build-private-build.stderr"):
        p=work/name
        check(p.resolve(strict=True)==p and not p.is_symlink(),"private device guard log path")
        fd=os.open(p,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_BINARY",0))
        with os.fdopen(fd,"rb") as fh:
            before=os.fstat(fh.fileno());named=p.lstat()
            ident=lambda x:(x.st_dev,x.st_ino,x.st_size,x.st_mtime_ns,x.st_mode,x.st_nlink)
            check(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and ident(before)==ident(named)
                  and 0<=before.st_size<=cap-total,"bounded private device guard log")
            raw=fh.read(before.st_size+1);total+=len(raw)
            check(len(raw)==before.st_size and total<=cap and ident(before)==ident(os.fstat(fh.fileno()))==ident(p.lstat())
                  and p.resolve(strict=True)==p,"unchanged private device guard log")
        for line in raw.splitlines():
            match=re.fullmatch(rb"#[1-9][0-9]{0,5} [0-9]+(?:\.[0-9]+)? DOT7_APK_DEVICES_(VERIFIED_RETIRED|REJECTED)_V1",line)
            if match:markers.append(match.group(1))
    check(markers==[b"VERIFIED_RETIRED"],"exact actual temporary device retirement")
    return 5


def build(environment,status):
    status["phase"]="runner"
    check(platform.system()=="Linux" and os.geteuid()!=0,"dedicated unprivileged Linux runner")
    root=Path(__file__).resolve().parents[2]
    tmp=Path(environment["RUNNER_TEMP"]).resolve(strict=True);work=tmp/"campuseats-ryuk-appliance"
    check(tmp!=root and tmp not in root.parents and root not in tmp.parents,"separate runner-private evidence")
    daemon=docker("info","--format","{{.ID}}");git=command(["git","-C",str(root),"rev-parse","HEAD"])
    checked_runner(environment,platform.machine(),root,git,docker("context","inspect","--format","{{.Endpoints.docker.Host}}"),daemon)
    work.mkdir(mode=0o700);supply=work/"supply";supply.mkdir(mode=0o700)
    lock=json.loads(regular(BUNDLE/"alpine-rootfs-lock.json",80000))
    status["phase"]="official-index-and-packages"
    get_public("APKINDEX.tar.gz",supply,4*1024**2,status=status)
    for r in lock["packages"]:
        get_public(r["package"]+"-"+r["version"]+".apk",supply,r["bytes"],r["sha256"],status)
    ctx=work/"context"
    status["phase"]="authenticate-all-16-and-bootstrap"
    received=materialize(supply,supply/"APKINDEX.tar.gz",Path("/usr/bin/openssl"),ctx)
    create(work/"signed-materials.json",json.dumps(received).encode())
    status["phase"]="initial-daemon"
    nonce=uuid4().hex
    outputs={}; priors=daemon_roots(); names={k:"campuseats-ryuk-"+k+":"+nonce for k in ("build","final")}
    for tag in names.values():check_fresh_tag(tag)
    first=None
    try:
        for short,target in (("build","fixture-materials"),("final","fixture-base")):
            status["phase"]=short+"-offline-install"
            tag=names[short]; meta=work/(short+"-private-bake.json")
            with (work/(short+"-private-build.stdout")).open("xb") as o,(work/(short+"-private-build.stderr")).open("xb") as e:
                p=subprocess.run(["docker","buildx","build","--platform","linux/amd64","--pull=false","--network=none",
                                 "--load","--metadata-file",str(meta),"--progress","plain","--target",target,
                                 "--tag",tag,str(ctx)],stdout=o,stderr=e,timeout=420)
            check(not p.returncode,"actual signed Alpine package installation and build")
            status["phase"]=short+"-config-and-owner"
            probe=detail(tag)
            # Never claim unrelated existing roots or tags, even if a repeated identical build hits the cache.
            record_ownership(outputs,short,daemon,tag,probe,priors)
            md=json.loads(regular(meta,2*1024**2))
            dest=work/(short+"-physical.tar")
            command(["docker","image","save","--output",str(dest),tag],240)
            actual,binding=save_evidence(dest,tag,probe,md,daemon,short,status)
            status["phase"]=short+"-physical-inventory"
            if short=="build":
                first=snapshot(actual)
                checks=bootstrap_stage(actual,lock,received)
                status["phase"]="build-temporary-device-proof"
                checks["temporaryDevicesValidated"]=verified_installation_marker(work)
                helper=received["installationHelper"]
                check(helper==lock["installationHelper"] and
                      received["files"][helper["contextMember"]]==helper["sha256"],
                      "actual read-only official installation helper")
                checks["installationHelperSHA256"]=helper["sha256"]
                # Independent raw package-DB pass for the actual installed root, in addition to the full image scan.
                # These are copied bytes, never a fabricated package database. No synthetic traffic data is involved.
                witness=work/"actual-stage-db-witness";witness.mkdir(mode=0o700)
                for rel in ("etc/alpine-release","usr/lib/os-release","lib/apk/db/installed"):
                    item=first.get("rootfs/"+rel)
                    check(item and item[0]=="file" and item[2]==0,"actual signed-install DB/OS identity witness")
                    dest=witness/rel;dest.parent.mkdir(parents=True,exist_ok=True);create(dest,item[4])
                status["phase"]="build-loader-map"
                trace=runtime_probe(daemon,tag,"/lib/ld-musl-x86_64.so.1",["--list","/sbin/apk"],nonce)
                checks["loadedBootstrapELFs"]=loader_map(trace,lock["bootstrapDynamic"])
                status["phase"]="build-apk-version-exec"
                version=runtime_probe(daemon,tag,"/sbin/apk",["--version"],nonce)
                status["phase"]="build-apk-version-identity"
                checks["apkVersionIdentityVerified"]=verified_apk_version(version,lock)
            else:
                check(probe["id"]!=outputs["build"]["id"] and first is not None,"distinct real build and runtime outputs")
                checks=runtime(actual,lock,received["signedRuntimeELFs"])
                final=snapshot(actual)
                copied={k[7:]:v for k,v in first.items() if k.startswith("rootfs/")}
                changed={k for k in set(final)|set(copied) if final.get(k)!=copied.get(k)}
                check(changed<={"etc/shadow"},"actual final-stage COPY compared to complete installed first-stage tree")
                checks["explicitRootLockOnly"]=sorted(changed)
            create(work/(short+"-inventory.json"),json.dumps(checks,sort_keys=True).encode())
            # Retain raw metadata privately on runner. The following is not the raw BuildKit original.
            output={"tag":tag,"engineId":probe["id"],"layers":probe["layers"],"buildkit":binding,
                    "metadataSha256":sha256(regular(meta,2*1024**2)).hexdigest(),**actual.summary()}
            create(work/(short+"-source.json"),json.dumps(output,sort_keys=True).encode())
    finally:
        for short in ("final","build"):
            retire(daemon,names[short],priors,outputs.get(short))
        check(daemon_roots()==priors,"dedicated daemon image inventory restored before the real cold target pull")
    status["phase"]="prepared"
    print("Alpine fixture: two real stages; 16 authenticated installed packages, 6 bootstrap ELFs, 5 verified temporary APK nodes retired; exact build refs retired.")


if __name__=="__main__":
    status={"phase":"initial"}
    try:build(os.environ,status)
    except (OSError,ValueError,RuntimeError,KeyError,TypeError,tarfile.TarError,subprocess.SubprocessError):
        print("Alpine fixture failed during "+status["phase"]+"; diagnostics remain runner-private.")
        sys.exit(1)
