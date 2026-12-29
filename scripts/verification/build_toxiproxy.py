"""Build only the reviewed Linux test helper. No daily services, pushes, or registry login."""
import argparse
from pathlib import Path
import json
import platform
import re
import shutil
import subprocess
import tarfile
import zipfile
import hashlib

from stage_archive import export
from toxiproxy_provenance import (
    REF, SPEC, actual_packages, bind_cache, linked, module_cache, overlay_proof, resolution_overlay, sha, tool_modules, verified_downloads,
)

ROOT = Path(__file__).resolve().parents[2]
RECIPE = ROOT/"scripts/test-fixtures/maintained-toxiproxy.Dockerfile"


def write(path, value):
    with path.open("x",encoding="utf-8") as f:
        json.dump(value,f,sort_keys=True,indent=2); f.write("\n")


def verified_tool(archive,work,spec):
    wanted=spec["tool"]
    if archive.stat().st_size!=wanted["bytes"] or sha(archive)!=wanted["sha256"]:
        raise ValueError("Official Go distribution does not match")
    with tarfile.open(archive,"r:gz") as tf:
        for member in tf.getmembers():
            parts=Path(member.name).parts
            if not parts or parts[0]!="go" or ".." in parts or not (member.isdir() or member.isfile()):
                raise ValueError("Unexpected Go distribution layout")
        tf.extractall(work,filter="data") # Exact trusted archive; no symlinks or absolute names.
    gohome=work/"go"
    if (gohome/"VERSION").read_text().splitlines()[0]!=wanted["version"]:raise ValueError("Official tool version")
    return gohome


def source_proof(spec,rec):
    if (rec["Path"],rec["Version"],rec["Sum"],rec["GoModSum"])!=(spec["module"],spec["version"],spec["sourceSum"],spec["goModSum"]):
        raise ValueError("Source fails exact Go module identity")
    archive=Path(rec["Zip"])
    if archive.stat().st_size!=spec["sourceArchiveBytes"] or sha(archive)!=spec["sourceArchiveSha256"]:raise ValueError("Source archive bytes differ")
    source=Path(rec["Dir"])
    info=json.loads(Path(rec["Info"]).read_bytes())
    origin=info.get("Origin",rec.get("Origin",{}))
    if (origin.get("URL"),origin.get("Hash"),origin.get("Ref"))!=("https://github.com/Shopify/toxiproxy",spec["git"],"refs/tags/"+spec["version"]):
        raise ValueError("Official module origin missing or different")
    if sha(source/"LICENSE")!=spec["licenseSha256"]:raise ValueError("Source license mismatch")
    return source,{"git":spec["git"],"module":rec["Path"],"version":rec["Version"],"sum":rec["Sum"],"modSum":rec["GoModSum"],
                  "archiveSha256":sha(Path(rec["Zip"])),"goModSha256":sha(Path(rec["GoMod"])),"licenseSha256":spec["licenseSha256"]}


def source_tree(archive, checkout, module, version):
    # A signed ZIP alone is not the identity of files after extraction or tests.
    prefix=module+"@"+version+"/"
    expected={}
    with zipfile.ZipFile(archive) as entries:
        for m in entries.infolist():
            if not m.filename.startswith(prefix) or m.is_dir():raise ValueError("Unexpected public source file")
            rel=m.filename[len(prefix):]
            if not rel or ".." in Path(rel).parts or Path(rel).is_absolute() or rel in expected:raise ValueError("Unreviewed module member")
            with entries.open(m) as stream:expected[rel]=hashlib.file_digest(stream,"sha256").hexdigest()
    actual={}
    for f in checkout.rglob("*"):
        if f.is_symlink():raise ValueError("Link in actual module sources")
        if not f.is_dir():
            if not f.is_file():raise ValueError("Unexpected module source type")
            actual[f.relative_to(checkout).as_posix()]=sha(f)
    if actual!=expected:raise ValueError("Actual module source tree differs from the official archive")
    return hashlib.sha256(json.dumps(expected,sort_keys=True,separators=(",",":")).encode()).hexdigest()


def archive_leaves(path,config,expected):
    # export() verifies platform, config bytes and every ordered layer digest.
    export(path,config)
    with tarfile.open(path,"r:*") as tf:
        [index]=json.load(tf.extractfile("manifest.json")); leaves={}
        for layer in index["Layers"]:
            with tf.extractfile(layer) as stream,tarfile.open(fileobj=stream,mode="r|*") as entries:
                for entry in entries:
                    if entry.isdir():continue
                    key=entry.name.removeprefix("./")
                    if not entry.isfile() or key in leaves or key not in expected:raise ValueError("Extra/changed image entry")
                    if key in ("toxiproxy","toxiproxy-cli") and not entry.mode&0o111:raise ValueError("Did not export real executables")
                    with entries.extractfile(entry) as f:
                        leaves[key]=hashlib.file_digest(f,"sha256").hexdigest()
        if leaves!=expected:raise ValueError("Candidate image differs from the two built ELFs and license")


def main():
    a=argparse.ArgumentParser()
    a.add_argument("--tool",type=Path,required=True)
    a.add_argument("--work",type=Path,required=True)
    a.add_argument("--receipt-dir",type=Path,required=True)
    a.add_argument("--source",required=True)
    args=a.parse_args()
    if platform.system()!="Linux" or platform.machine() not in ("x86_64","amd64"):
        raise ValueError("Use the dedicated Linux/amd64 test-builder, not the daily service")
    if not re.fullmatch("[0-9a-f]{40}",args.source) or subprocess.check_output(["git","rev-parse","HEAD"],cwd=ROOT,text=True).strip()!=args.source:
        raise ValueError("Source is not the current fixed checkout")
    spec=json.loads(SPEC.read_bytes())
    work=args.work.resolve();work.mkdir(mode=0o700,exist_ok=False)
    reports=args.receipt_dir.resolve();reports.mkdir(parents=True,exist_ok=False)
    ctx=work/"context";ctx.mkdir()
    gohome=verified_tool(args.tool,work,spec);go=str(gohome/"bin/go")
    env={"PATH":str(gohome/"bin")+":/usr/bin:/bin","HOME":str(work),"GOENV":"off","GOWORK":"off","GOFLAGS":"",
         "GOROOT":str(gohome),"GOTOOLCHAIN":"local","GOPATH":str(work/"gopath"),"GOCACHE":str(work/"gocache"),
         "GOPROXY":"https://proxy.golang.org","GOSUMDB":"sum.golang.org","GONOPROXY":"","GONOSUMDB":"",
         "GOPRIVATE":"","GOVCS":"*:off","CGO_ENABLED":"0","GOOS":"linux","GOARCH":"amd64","GOAMD64":"v1","GOBIN":str(work/"bin")}
    def run(args,cwd=work,timeout=300,process_env=env):
        return subprocess.check_output(args,cwd=cwd,env=process_env,text=True,timeout=timeout)
    if run([go,"version"]).strip()!=("go version "+spec["tool"]["version"]+" linux/amd64"):raise ValueError("Wrong compiler")
    rec=json.loads(run([go,"mod","download","-json",spec["module"]+"@"+spec["version"]]))
    src,root_meta=source_proof(spec,rec)
    root_meta["sourceTreeSha256"]=source_tree(Path(rec["Zip"]),src,spec["module"],spec["version"])
    write(reports/"source.json",root_meta)
    mod=resolution_overlay(src,work);alt="-modfile="+str(mod)
    downloads=verified_downloads(run([go,"mod","download",alt,"-json","all"],src),spec)
    run([go,"mod","verify",alt],src)
    compile_graph=actual_packages(run([go,"list",alt,"-mod=readonly","-deps","-json",*[x["package"] for x in spec["binary"].values()]],src),downloads,spec)
    vendors=tool_modules(gohome)
    cc=Path("/usr/bin/gcc").resolve(strict=True)
    race_env=dict(env,CGO_ENABLED="1",CC=str(cc))
    race_graph=actual_packages(run([go,"list",alt,"-mod=readonly","-race","-deps","-test","-json","./..."],src,process_env=race_env),downloads,spec)
    cache=work/"gopath/pkg/mod/cache/download"
    before=module_cache(cache)
    # Execute the original Makefile unit/race contract; CI still exercises real application disruption separately.
    race_tools={"compilerSha256":sha(cc),"compilerVersion":run([str(cc),"--version"]).splitlines()[0],
                "compilerPackage":run(["dpkg-query","-S",str(cc)]).strip()}
    proc=subprocess.run([go,"test",alt,"-mod=readonly","-race","-timeout","1m","-json","-count=1","./..."],cwd=src,env=race_env,stdout=subprocess.PIPE,text=True,timeout=600)
    (work/"upstream-test-private.jsonl").write_text(proc.stdout,encoding="utf-8")
    summary={}; tests=0; ran={}
    for line in proc.stdout.splitlines():
        event=json.loads(line); action=event.get("Action")
        if action in ("pass","fail","skip"):
            if event.get("Test"):
                tests+=int(action=="pass")
                if "/" not in event["Test"]:ran.setdefault(event["Package"],{})[event["Test"]]=action
            else:summary[event["Package"]]=action
    identity_ok={k:sorted(v) for k,v in ran.items()}==spec["upstreamTests"]
    if proc.returncode or not tests or not summary or "fail" in summary.values() or not identity_ok:
        write(reports/"upstream-tests.json",{"source":args.source,"expectedSetMatched":identity_ok,"passedCount":tests,"exit":proc.returncode})
        raise ValueError("Upstream suite did not pass")
    if not all(v=="pass" for group in ran.values() for v in group.values()):raise ValueError("Unexpected skipped top-level upstream test")
    write(reports/"upstream-tests.json",{"source":args.source,"tests":ran,"raceCompiler":race_tools,"testsPassed":tests,"exit":proc.returncode})
    if root_meta["sourceTreeSha256"]!=source_tree(Path(rec["Zip"]),src,spec["module"],spec["version"]):raise ValueError("Source changed in upstream tests")
    meta={}; leaves={}
    for name,binary in spec["binary"].items():
        opts="-s -w -X "+spec["module"]+".Version="+spec["version"][1:]
        run([go,"install","-trimpath","-ldflags",opts,binary["package"]+"@"+spec["version"]])
        exe=work/"bin"/binary["package"].rsplit("/",1)[1]
        meta[name]=linked(run([go,"version","-m",str(exe)]),spec,name)
        leaves[name]=sha(exe);shutil.copy2(exe,ctx/name)
        check=subprocess.run([str(exe),"-version" if name=="toxiproxy" else "--version"],env=env,cwd=work,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=10)
        if check.returncode or spec["version"][1:] not in check.stdout:raise ValueError("Actual helper version did not match")
    after=module_cache(cache);bind_cache(before,after,downloads,spec)
    write(reports/"effective-sum.json",overlay_proof(src,mod,after))
    raw_cache=lambda data:[{"module":list(k),"files":v} for k,v in sorted(data.items())]
    write(reports/"build-inputs.json",{"source":args.source,"distribution":spec["tool"],"toolVendors":sorted(vendors),
           "normalCompilePackages":compile_graph,"raceTestPackages":race_graph,
           "cacheBeforeTestsAndInstalls":raw_cache(before),"cacheAfterTestsAndInstalls":raw_cache(after),
           "downloads":[{"module":list(k),**v} for k,v in sorted(downloads.items())]})
    coords=set(after)|set(downloads)|vendors|{(spec["module"],spec["version"]),("stdlib",spec["tool"]["version"][2:])}
    write(reports/"build-inputs.cdx.json",{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
           "metadata":{"component":{"type":"application","name":"B2-test-proxy-build","version":args.source}},
           "components":[{"type":"library","name":k,"version":v,"purl":"pkg:golang/"+k+"@"+v} for k,v in sorted(coords)]})
    leaves["licenses/toxiproxy-LICENSE"]=spec["licenseSha256"];shutil.copyfile(src/"LICENSE",ctx/"LICENSE")
    subprocess.run(["docker","build","--pull=false","--network=none","--platform=linux/amd64","--file",str(RECIPE),"--tag",REF,"--iidfile",str(work/"iid"),str(ctx)],check=True,timeout=180)
    config=(work/"iid").read_text().strip()
    if not re.fullmatch(r"sha256:[a-f0-9]{64}",config):raise ValueError("No built config identity")
    archived=work/"helper.tar"
    subprocess.run(["docker","image","save","-o",str(archived),REF],check=True)
    archive_leaves(archived,config,leaves)
    write(reports/"built.json",{"format":"campuseats-derived-toxiproxy-v1","source":args.source,"config":config,"requested":REF,
           "dockerArchiveSha256":sha(archived),"recipeSha256":sha(RECIPE),"officialSource":root_meta,
           "runtimeFiles":leaves,"buildInfo":meta,"compiler":spec["tool"],"checks":"both version outputs and exported rootfs verified"})
    print("Built and bound the test-only Toxiproxy server and CLI from the fixed upstream source.")
if __name__=="__main__":main()
