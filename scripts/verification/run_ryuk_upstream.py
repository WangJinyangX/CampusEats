"""Run original upstream tests only on a fresh, purpose-specific GitHub-hosted VM."""
import argparse
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
from uuid import uuid4

from build_toxiproxy import verified_tool
from go_test_helper_scope import evaluate, retained_test_links, unavailable
from prepare_ryuk import BUNDLE, digest, exact_tree, prepare, tree_files
from ryuk_cold_pull import PulledFixture
from ryuk_upstream_contract import TARGET, checked_runner, immutable_test_asset, locked_graph, results
from toxiproxy_provenance import actual_packages, bind_cache, module_cache, overlay_proof, resolution_overlay, sha, tool_modules, verified_downloads

ROOT = Path(__file__).resolve().parents[2]
SCOPES = ("container", "network", "volume", "image")


def call(cmd, home=None, env=None, timeout=90):
    # Never send raw runner diagnostics into the public log.
    p = subprocess.run(cmd,cwd=home,env=env,capture_output=True,text=True,timeout=timeout)
    if p.returncode:
        raise RuntimeError("Command failed")
    return p.stdout.strip()


def d(*args):
    return call(["docker",*args])


def jsonfile(path, data):
    with path.open("x",encoding="utf8") as f:
        json.dump(data,f,sort_keys=True,indent=2);f.write("\n")


def daemon_inventory(daemon):
    if d("info","--format","{{.ID}}")!=daemon:raise ValueError("Different runner daemon")
    def rows(*args):
        result=d(*args)
        return set(result.splitlines()) if result else set()
    return {"containers":rows("ps","-aq","--no-trunc"),"volumes":rows("volume","ls","--format","{{.Name}}"),
            "networks":rows("network","ls","--no-trunc","--format","{{.ID}} {{.Name}}"),
            "images":rows("image","ls","--all","--no-trunc","-q")}


def private_initial(inventory):
    if (inventory["containers"] or inventory["volumes"] or len(inventory["networks"])!=3
            or not all(re.fullmatch(r"[0-9a-f]{64} (bridge|host|none)",n) for n in inventory["networks"])
            or {n.partition(" ")[2] for n in inventory["networks"]}!={"bridge","none","host"}
            or any(not re.fullmatch(r"sha256:[0-9a-f]{64}",s) for s in inventory["images"])):
        raise ValueError("Not a fresh dedicated Docker test VM")


def post_state(prior, after, original_pass, expected_engine_id):
    # No repair or deletion: unknown objects must still fail and remain for the runner's own retirement.
    stable=all(prior[k]==after[k] for k in ("containers","volumes","networks"))
    lost=prior["images"]-after["images"];added=after["images"]-prior["images"]
    valid=stable and not lost and not (added-{expected_engine_id}) and (not original_pass or expected_engine_id in added)
    return {"daemonRetirementMatched":bool(valid),"baselineImages":len(prior["images"]),"missingBaselineImages":len(lost),
            "unexpectedNewImages":len(added-{expected_engine_id}),"additionalContainers":len(after["containers"]-prior["containers"]),
            "additionalVolumes":len(after["volumes"]-prior["volumes"]),
            "changedNetworkEntries":len(after["networks"]^prior["networks"])}


class Sentinels:
    """Four foreign-session resources. Only remove exact objects after checking their label and the daemon."""
    def __init__(self, work, daemon):
        self.n="campuseats-foreign-"+uuid4().hex
        self.work=work; self.daemon=daemon; self.ids={}

    def same(self):
        if d("info","--format","{{.ID}}")!=self.daemon: raise ValueError("Runner daemon changed")

    def snapshot(self, kind, ident):
        # Do not inspect environment values or unrelated metadata.
        labels=".Config.Labels" if kind in ("container","image") else ".Labels"
        identifier=".Id" if kind in ("container","image") else ".ID" if kind=="network" else ".Name"
        return d(kind,"inspect","--format","{{"+identifier+"}} {{index "+labels+' "org.testcontainers.sessionID"}}',ident)

    def validate(self, kind):
        self.same()
        if self.snapshot(kind,self.ids[kind])!=self.ids[kind]+" "+self.n:
            raise ValueError("Foreign-session sentinel identity changed")

    def create(self):
        self.same()
        ctx=self.work/"sentinel";ctx.mkdir()
        (ctx/"Dockerfile").write_text("FROM scratch\nCOPY marker /marker\n",encoding="utf8")
        (ctx/"marker").write_text(self.n,encoding="ascii")
        labs=["--label","org.testcontainers=true","--label","org.testcontainers.sessionID="+self.n]
        tag="campuseats-upstream-sentinel:"+self.n
        if d("image","ls","--no-trunc","-q",tag):raise ValueError("Sentinel name already exists")
        call(["docker","build","--pull=false","--network=none",*labs,"--tag",tag,str(ctx)],timeout=180)
        image=d("image","inspect","--format","{{.Id}}",tag)
        if not re.fullmatch("sha256:[0-9a-f]{64}",image):raise ValueError("Bad sentinel image")
        self.ids["image"]=image;self.validate("image")
        self.ids["network"]=d("network","create","--internal",*labs,self.n)
        self.ids["volume"]=d("volume","create",*labs,self.n)
        self.ids["container"]=d("container","create","--network","none",*labs,image,"/not-run")
        if not all(re.fullmatch("[0-9a-f]{64}",self.ids[k]) for k in ("container","network")) or self.ids["volume"]!=self.n:
            raise ValueError("Bad sentinel identifiers")
        for k in SCOPES:self.validate(k)

    def survived(self):
        for k in SCOPES:self.validate(k)
        if set(self.ids)!=set(SCOPES):raise ValueError("Missing foreign sentinel")

    def retire(self):
        errors=[]
        for kind in SCOPES:
            if kind not in self.ids:continue
            try:
                self.validate(kind)
                d(kind,"rm",*(["--no-prune"] if kind=="image" else []),self.ids[kind])
                self.same()
                fmt={"container":("ps","-aq","--no-trunc"),"network":("network","ls","--no-trunc","-q"),
                     "volume":("volume","ls","--format","{{.Name}}"),"image":("image","ls","--no-trunc","-q")}[kind]
                if self.ids[kind] in d(*fmt).splitlines():raise ValueError("Sentinel still present")
            except (ValueError,RuntimeError,subprocess.SubprocessError):errors.append(kind)
        if errors:raise ValueError("Could not verify retiring every owned foreign-session sentinel")


def run(args, status):
    if platform.system()!="Linux" or os.geteuid()==0:raise ValueError("Hosted unprivileged user required")
    root=ROOT;tmp=Path(os.environ["RUNNER_TEMP"]).resolve(strict=True); workspace=root.resolve(strict=True)
    if workspace==tmp or workspace in tmp.parents or tmp in workspace.parents:raise ValueError("Fresh runner-private scope required")
    socket=d("context","inspect","--format","{{.Endpoints.docker.Host}}")
    daemon=d("info","--format","{{.ID}}")
    git=call(["git","rev-parse","HEAD"],root)
    checked_runner(os.environ,platform.machine(),workspace,git,socket,daemon)
    with PulledFixture(tmp,daemon) as fixture:
        run_with_fixture(args,status,root,tmp,git,daemon,fixture)


def run_with_fixture(args,status,root,tmp,git,daemon,fixture):
    work=tmp/"campuseats-ryuk-upstream-private"; work.mkdir(mode=0o700,exist_ok=False)
    upstream_spec=json.loads((BUNDLE/"source-lock.json").read_bytes())
    ts=json.loads((BUNDLE.parent/"toxiproxy-source.json").read_bytes())["tool"]
    if ts["version"]!=upstream_spec["tool"] or args.tool.resolve().parent!=tmp:raise ValueError("Missing pinned tool in runner temp")
    tool=verified_tool(args.tool,work,{"tool":ts});go=str(tool/"bin/go")
    env={"PATH":str(tool/"bin")+":/usr/bin:/bin","HOME":str(work),"GOENV":"off","GOWORK":"off","GOROOT":str(tool),
         "GOTOOLCHAIN":"local","GOPATH":str(work/"gopath"),"GOCACHE":str(work/"gocache"),"GOFLAGS":"","GOPROXY":"https://proxy.golang.org",
         "GOSUMDB":"sum.golang.org","GONOSUMDB":"","GOPRIVATE":"","GONOPROXY":"","GOVCS":"*:off","GOOS":"linux","GOARCH":"amd64","GOAMD64":"v1","CGO_ENABLED":"0"}
    if call([go,"version"],work,env)!="go version go1.27.5 linux/amd64":raise ValueError("Tool identity differs")
    status["phase"]="source"
    src=work/"source"
    original=json.loads(call([go,"mod","download","-json",TARGET+"@"+upstream_spec["version"]],work,env,300))
    prepare(Path(original["Zip"]),Path(original["Info"]),src)
    if (original["Sum"],original["GoModSum"])!=(upstream_spec["sourceSum"],upstream_spec["goModSum"]):raise ValueError("Original Go authentication failed")
    # Pin only the existing test's actual Alpine input; leave the true scratch ImageBuild context unchanged.
    expected=dict(upstream_spec["prepared"]); testpath=src/"reaper_test.go"
    with testpath.open("r+b") as sourcefile:
        pinned=immutable_test_asset(sourcefile.read(),fixture.src.ref);sourcefile.seek(0);sourcefile.write(pinned);sourcefile.truncate()
    expected["reaper_test.go"]=digest(pinned);exact_tree(tree_files(src),expected)
    if (src/"testdata/Dockerfile").read_bytes().splitlines()[0]!=b"FROM scratch":raise ValueError("Actual ImageBuild input changed")
    stage_spec={"module":TARGET,"version":upstream_spec["version"],"tool":ts,"binary":{"ryuk":{"package":TARGET}},
                "sourceArchiveSha256":upstream_spec["sourceSha256"],"sourceSum":upstream_spec["sourceSum"]}
    status["phase"]="materials"
    status["materialStep"]="overlay"
    alt=resolution_overlay(src,work)
    mflag="-modfile="+str(alt)
    status["materialStep"]="official-download"
    actual_download=call([go,"mod","download",mflag,"-json","all"],src,env,600)
    status["materialStep"]="download-identity"
    downloads=verified_downloads(actual_download,stage_spec)
    status["materialStep"]="source-lock"
    locked_graph(downloads,upstream_spec)
    status["selectedModules"]=len(downloads)
    status["materialStep"]="go-verify"
    call([go,"mod","verify",mflag],src,env,300)
    status["materialStep"]="compiler-identity"
    cc=Path("/usr/bin/gcc").resolve(strict=True);race_env=dict(env,CC=str(cc),CGO_ENABLED="1")
    status["materialStep"]="normal-graph"
    normal=actual_packages(call([go,"list",mflag,"-mod=readonly","-deps","-json","."],src,env,300),downloads,stage_spec)
    status["materialStep"]="race-graph"
    race=actual_packages(call([go,"list",mflag,"-mod=readonly","-race","-deps","-test","-json","./..."],src,race_env,300),downloads,stage_spec)
    status["materialStep"]="compiler-vendor"
    vendors=tool_modules(tool)
    status["materialStep"]="physical-modules"
    cache=work/"gopath/pkg/mod/cache/download";before=module_cache(cache)
    status["materialStep"]="compiler-package"
    jsonfile(work/"roles-before.json",{"normal":normal,"race":race,"compiler":{"sha256":sha(cc),"package":call(["dpkg-query","-S",str(cc)]),
             "version":call([str(cc),"--version"]).splitlines()[0]},"vendors":sorted(vendors)})
    status.update(selectedModules=len(downloads),compilePackages=len(normal),racePackages=len(race))
    status["materialStep"]="daemon-baseline"
    prior=daemon_inventory(daemon);private_initial(prior)
    jsonfile(work/"pre-daemon.json",{k:sorted(v) for k,v in prior.items()})
    status["materialStep"]="complete"
    sent=Sentinels(work,daemon)
    linked=None
    test_dir=work/"actual-original-go-test-work";test_dir.mkdir(mode=0o700)
    test_env=dict(race_env,GOTMPDIR=str(test_dir))
    try:
        status["phase"]="isolation";sent.create()
        status["phase"]="upstream"
        fixture.cold()  # still absent immediately before the original SDK create -> pull -> create sequence
        # Original upstream uses go test -race ./...; don't suppress or retry a failed/skipped case.
        raw=work/"original-upstream.jsonl";err=work/"upstream.stderr"
        with raw.open("xb") as out, err.open("xb") as diag:
            # -work retains only the actual executable from the same original invocation.
            proc=subprocess.run([go,"test",mflag,"-mod=readonly","-race","-count=1","-json","-work","./..."],
                                cwd=src,env=test_env,stdout=out,stderr=diag,timeout=1200)
        with raw.open(encoding="utf8") as f:summary=results(f,proc.returncode)
        status.update(summary)
        if not summary["allOriginalTests"]:raise ValueError("Original upstream test gate failed")
        try:
            linked,link_proof=retained_test_links(test_dir,raw,err,go,test_env,src,(TARGET,upstream_spec["version"]),downloads)
            jsonfile(work/"original-test-link-proof-private.json",link_proof)
            status["originalTestLinkProofAvailable"]=True
        except (KeyError,ValueError,TypeError,OSError,RuntimeError,subprocess.SubprocessError):
            # An unavailable linked proof cannot erase the original test result
            # or qualify any actual downloaded-module exemption.
            linked=None;status["originalTestLinkProofAvailable"]=False
        status["phase"]="postconditions"
        jsonfile(work/"actual-alpine.json",fixture.validate())
        exact_tree(tree_files(src),expected); sent.survived();status["foreignSentinelsSurvived"]=4
    finally:
        try:
            sent.retire();status["foreignSentinelsRetired"]=len(sent.ids)
        finally:
            after_daemon=daemon_inventory(daemon)
            jsonfile(work/"post-daemon.json",{k:sorted(v) for k,v in after_daemon.items()})
            status.update(post_state(prior,after_daemon,status["allOriginalTests"],fixture.pulled_id))
            if not status["daemonRetirementMatched"]:raise ValueError("Unexpected final Docker resources")
    after=module_cache(cache);bind_cache(before,after,downloads,stage_spec)
    jsonfile(work/"checksum-overlay.json",overlay_proof(src,alt,after))
    coords=set(after)|set(downloads)|vendors|{(TARGET,upstream_spec["version"]),("stdlib","1.27.5")}
    def records(data):return [{"coord":list(k),"files":v} for k,v in sorted(data.items())]
    jsonfile(work/"actual-materials.json",{"before":records(before),"after":records(after),"selection":upstream_spec["selected"]})
    bom=work/"inputs.cdx.json";jsonfile(bom,{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
        "metadata":{"component":{"type":"application","name":"B2-Ryuk-upstream-test-inputs","version":git}},
        "components":[{"type":"library","name":n,"version":v,"purl":"pkg:golang/"+n+"@"+v} for n,v in sorted(coords)]})
    status["phase"]="advisories";out=work/"official-go-advisories"
    with (work/"advisories.stdout").open("xb") as stdout, (work/"advisories.stderr").open("xb") as stderr:
        audit=subprocess.run([sys.executable,"-B",str(ROOT/"scripts/verification/audit_maven_advisories.py"),str(bom),str(out),"--ecosystem","Go"],
                             stdout=stdout,stderr=stderr,timeout=300)
    report=json.loads((out/"result.json").read_bytes())
    if report["coordinatesChecked"]!=len(coords) or report["revision"]!=git or report["bomSha256"]!=sha(bom):raise ValueError("Incomplete actual audit")
    status.update(advisoryCoordinates=len(coords),rawAdvisoryPairs=report["advisoryPackagePairs"],advisoryExit=audit.returncode)
    if audit.returncode or report["advisoryPackagePairs"]:
        if audit.returncode!=1 or not report["advisoryPackagePairs"]:raise ValueError("Original Go audit did not complete")
        progress={"goScopePhase":"source-binding"}
        try:
            disposition=evaluate("ryuk",git,work,args.tool.resolve(strict=True),tool,bom,out,audit.returncode,
                downloads,before,after,normal,race,linked,(TARGET,upstream_spec["version"]),
                upstream_spec["sourceSha256"],upstream_spec["sourceSum"],sha(BUNDLE/"source-lock.json"),progress=progress)
        except (KeyError,ValueError,TypeError,OSError,RuntimeError,subprocess.SubprocessError):
            status.update(unavailable(progress))
            raise ValueError("Unresolved Go input advisories") from None
        status.update(disposition)
        if disposition["goUnresolved"]:raise ValueError("Unresolved Go input advisories")
    status["phase"]="done"


def public_main():
    a=argparse.ArgumentParser();a.add_argument("--tool",type=Path,required=True)
    status={"phase":"preflight","allOriginalTests":False}
    try:run(a.parse_args(),status)
    except (KeyError,ValueError,OSError,RuntimeError,subprocess.SubprocessError):
        print(json.dumps(status,sort_keys=True));return 1
    print(json.dumps(status,sort_keys=True));return 0

if __name__=="__main__":raise SystemExit(public_main())
