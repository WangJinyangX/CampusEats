"""Private, additive comparison of maintained frontend hydration and the unmodified npm-ci builds.

Only constant phase names and bounded counts leave this ephemeral runner. No upload,
no changes to the original frontend, no execution of another repository or whole checkout.
"""
import base64
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import tempfile

from shadow_npm_readers import source_id, private_run

SCOPES = ("admin", "client")
PREFIX = tuple("frontend/" + x + "/" for x in (*SCOPES, "contracts", "shared"))
OUTPUT = {"admin":("dist",), "client":("dist/build/h5","dist/build/mp-weixin")}
PHASES = ("snapshot", "compiler", "plan", "cache", "materialize", "hooks", "trees", "scripts", "outputs")
RELEASE = re.compile(r"[a-f0-9]{40}")

def safe_name(s):
    p=PurePosixPath(s)
    return (not p.is_absolute() and "\\" not in s and ":" not in s and
            s==p.as_posix() and all(x not in ("", ".", "..", ".git", "node_modules") for x in p.parts)
            and not any(x.startswith(".env") for x in p.parts[:-1]) and (not p.name.startswith(".env") or p.name==".env.example")
            and s.startswith(PREFIX))

def git(root,args,data=None):
    res=subprocess.run(["git","-C",str(root),*args],stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                       input=data,stdin=subprocess.DEVNULL if data is None else None,timeout=45,check=False)
    if res.returncode:raise ValueError("Controlled source object unavailable")
    return res.stdout

def bind_baseline(root,name,data,mode):
    original=root/name
    if not safe_name(name) or original.resolve()!=original:raise ValueError("Baseline source path differs")
    descriptor=os.open(original,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0))
    with os.fdopen(descriptor,"rb") as actual:
        opened=os.fstat(actual.fileno());named=original.lstat()
        if (not stat.S_ISREG(opened.st_mode) or not stat.S_ISREG(named.st_mode) or
                (opened.st_dev,opened.st_ino)!=(named.st_dev,named.st_ino) or
                (sys.platform=="linux" and bool(opened.st_mode & 0o111)!=(mode=="100755")) or
                actual.read(len(data)+1)!=data):
            raise ValueError("Original npm baseline inputs differ from the frozen frontend source")

def export_selected(root,private,source):
    if not RELEASE.fullmatch(source) or git(root,["rev-parse","HEAD"]).decode().strip()!=source:
        raise ValueError("Not the actual checked-out source")
    entries=git(root,["ls-tree","-rlz",source,"--",*(p.rstrip("/") for p in PREFIX)]).split(b"\0")
    if not 1<len(entries)<1000 or entries[-1]!=b"":raise ValueError("Unknown frontend source inventory")
    paths=set();members=[];total=0
    for item in entries[:-1]:
        meta,raw=item.split(b"\t",1);mode,kind,oid,size=meta.decode().split()
        name=raw.decode()
        if mode not in ("100644","100755") or kind!="blob" or not RELEASE.fullmatch(oid) or not safe_name(name) or name in paths:
            raise ValueError("Unexpected frontend source member")
        if not size.isdigit() or int(size)>8*1024*1024:raise ValueError("Unexpected size of an owned frontend source")
        total+=int(size);paths.add(name);members.append((name,mode,oid,int(size)))
    if total>32*1024*1024:raise ValueError("Unexpected total size of the two frontend inputs")
    # One immutable Git batch, not one process per file; LENGTH preserves binary bodies.
    raw=git(root,["cat-file","--batch"],"".join(oid+"\n" for _,_,oid,_ in members).encode())
    cursor=0
    for name,mode,oid,size in members:
        expected=(oid+" blob "+str(size)+"\n").encode()
        if raw[cursor:cursor+len(expected)]!=expected:raise ValueError("Wrong controlled source object")
        cursor+=len(expected);data=raw[cursor:cursor+size];cursor+=size
        if len(data)!=size or raw[cursor:cursor+1]!=b"\n":raise ValueError("Truncated controlled source")
        cursor+=1
        bind_baseline(root,name,data,mode)
        dest=private/name;dest.parent.mkdir(parents=True,exist_ok=True)
        with dest.open("xb") as out:out.write(data)
        dest.chmod(0o700 if mode=="100755" else 0o600)
    if cursor!=len(raw):raise ValueError("Unbound extra Git output")
    if not all(p+"/package-lock.json" in paths for p in ("frontend/admin","frontend/client")):
        raise ValueError("Both original locks required")

def digest(p,algo):
    with p.open("rb") as f:return hashlib.file_digest(f,algo).hexdigest()

def local_public_cache(original_cache,dest,plan,lock):
    # Only read fixed, public SHA-512 objects, never cache indexes, npmrc or auth.
    tree=json.loads(plan.read_bytes());rows=json.loads(lock.read_bytes())["packages"];hexes=set()
    for loc in tree["physicalPaths"]:
        row=rows[loc];sri=row["integrity"]
        if not sri.startswith("sha512-"):raise ValueError("Not an exact SHA512 SRI")
        b=base64.b64decode(sri[7:],validate=True)
        if len(b)!=64 or base64.b64encode(b).decode()!=sri[7:]:raise ValueError("Noncanonical SRI")
        h=b.hex()
        if h in hexes:continue
        hexes.add(h);source=original_cache/h[:2]/h[2:4]/h[4:];target=dest/(h+".tgz")
        if source.exists():
            if source.resolve()!=source or not source.is_file() or digest(source,"sha512")!=h:raise ValueError("Mismatched npm cache content")
            if not target.exists():
                with source.open("rb") as inp,target.open("xb") as out:shutil.copyfileobj(inp,out)
            if digest(target,"sha512")!=h:raise ValueError("Unexpected recovery from official content cache")
    # A cache miss is not a skipped package: materialize fetches its pinned official
    # HTTPS tarball and rechecks its complete SRI independently.

def outputs(directory):
    if not directory.is_dir() or directory.resolve()!=directory:raise ValueError("Missing original build")
    result={}
    for base,dirs,files in os.walk(directory,followlinks=False):
        if any((Path(base)/d).is_symlink() for d in dirs):raise ValueError("Linked output directory")
        for name in files:
            p=Path(base)/name
            if not stat.S_ISREG(p.lstat().st_mode):raise ValueError("Unexpected output type")
            result[p.relative_to(directory).as_posix()]=digest(p,"sha256")
    if not result:raise ValueError("Empty build output")
    return result

def compare_outputs(old,new):
    a,b=outputs(old),outputs(new)
    if a!=b:raise ValueError("Output paths or committed bytes differ")
    return len(a)

def execute(root,base,env):
    if sys.platform!="linux":raise ValueError("Hosted Linux only")
    root=root.resolve(strict=True);base=base.resolve(strict=True)
    if root==base or base.is_relative_to(root):raise ValueError("Comparison must not enter an artifact")
    os.umask(0o077)
    ident=source_id(env);private=Path(tempfile.mkdtemp(prefix="campuseats-private-npm-business-",dir=base))
    bench=private/"sources";bench.mkdir();export_selected(root,bench,ident["revision"])
    home=private/"home";home.mkdir();cfg=private/"blank.npmrc";cfg.write_bytes(b"");globalcfg=private/"blank-global.npmrc";globalcfg.write_bytes(b"")
    subenv={"PATH":env["PATH"],"HOME":str(home),"TMPDIR":str(private),"CI":"true","LANG":"C.UTF-8",
            "npm_config_userconfig":str(cfg),"npm_config_globalconfig":str(globalcfg),
            "npm_config_update_notifier":"false","npm_config_color":"false","npm_config_fund":"false"}
    cache=private/"cas";cache.mkdir();original_cache=Path(env["HOME"])/".npm/_cacache/content-v2/sha512"
    toolkit=base/"campuseats-verified-installer/tool";tool=root/"scripts/node-verified-install";node=shutil.which("node",path=env["PATH"])
    if not node or not toolkit.is_dir():raise ValueError("Missing reviewed Node tool")
    ok=True
    for scope in SCOPES:
        src=root/"frontend"/scope;app=bench/"frontend"/scope
        saved=private/(scope+"-baseline.json");plan=private/(scope+"-plan.json");files=private/(scope+"-pre.json");hooks=private/(scope+"-hooks.json")
        phase="snapshot"
        def call(args):
            if private_run(args,root,private/(scope+"-"+phase+".out"),private/(scope+"-"+phase+".err"),subenv)!=0:
                raise ValueError("Private step failed")
        try:
            call([node,tool/"business_shadow.cjs","record",toolkit,src,scope,saved])
            if scope=="client":
                phase="compiler";regular=shutil.which("npm",path=env["PATH"])
                reference=private/"client-original-compiler-ls.json"
                # Unlike --parseable, both the ordinary command and its JSON variant
                # return failure when the queried packages are not found.
                if not regular or private_run([regular,"ls","fast-glob","chokidar","jimp","--all","--long","--json"],
                        src,reference,private/"client-original-compiler-ls.err",{**subenv,"npm_config_offline":"true"})!=0:
                    raise ValueError("Original compiler dependency query did not pass")
                call([node,tool/"business_shadow.cjs","reference",toolkit,src,scope,reference])
            phase="plan";call([node,tool/"frontend_plan.cjs",toolkit,app,scope,plan])
            phase="cache";local_public_cache(original_cache,cache,plan,app/"package-lock.json")
            phase="materialize";call([sys.executable,"-B",tool/"frontend_materialize.py","--root",app,"--cache",cache,"--plan",plan,"--receipt",files])
            phase="hooks";call([node,tool/"frontend_lifecycle.cjs",toolkit,app,scope,files,hooks,private/(scope+"-offline")])
            phase="trees";call([node,tool/"business_shadow.cjs","compare",toolkit,app,scope,saved])
            phase="scripts";call([node,tool/"business_shadow.cjs","scripts",toolkit,app,scope])
            phase="outputs";count=sum(compare_outputs(src/path,app/path) for path in OUTPUT[scope])
            print("Private frontend comparison passed:",scope,"physical nodes",len(json.loads(saved.read_bytes())["packages"]),
                  "verified compiler edges",len(json.loads(saved.read_bytes())["compilerEdges"]),
                  "observed original hooks",len(json.loads(hooks.read_bytes())["observedHooks"]),"byte-identical output files",count)
        except Exception:
            # No raw errors/paths/configuration/executable output enter Actions or artifact collection.
            assert phase in PHASES
            print("Private frontend comparison stopped:",scope,phase,file=sys.stderr);ok=False
    return ok

if __name__=="__main__":
    try:passed=execute(Path.cwd(),Path(os.environ["RUNNER_TEMP"]),os.environ)
    except Exception:
        print("Private frontend comparison setup did not complete.",file=sys.stderr);passed=False
    sys.exit(0 if passed else 1)
