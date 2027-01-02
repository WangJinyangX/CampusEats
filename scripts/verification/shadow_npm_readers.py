"""Compare original and maintained npm readers privately; export only fixed counts/status.

The original release checks still run separately. No raw stdout, stderr, JSON or failed
payload from a shadow command belongs in the encrypted upload or in the Actions log.
"""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

SCOPES = {"fixture":"scripts/test-fixtures", "admin":"frontend/admin", "client":"frontend/client"}
STEPS = ("originalSbom", "maintainedSbom", "physicalCoverage", "originalAudit", "maintainedAudit", "compareAudit")
HEX = re.compile(r"[0-9a-f]{40}")

def private_run(args,work,output,error,env):
    with output.open("xb") as out,error.open("xb") as err:
        try:
            return subprocess.run(args,cwd=work,env=env,stdin=subprocess.DEVNULL,stdout=out,stderr=err,timeout=180,check=False).returncode
        except (OSError,subprocess.TimeoutExpired) as failure:
            err.write(("\n"+str(failure)).encode("utf8",errors="replace"))
            return 126

def source_id(env):
    source=env.get("GITHUB_SHA","");run=env.get("GITHUB_RUN_ID","");attempt=env.get("GITHUB_RUN_ATTEMPT","")
    if not HEX.fullmatch(source) or not re.fullmatch(r"[1-9][0-9]*",run) or not re.fullmatch(r"[1-9][0-9]*",attempt):
        raise ValueError("Unbound CI execution")
    return {"revision":source,"run":int(run),"attempt":int(attempt)}

def simple_codes():
    return {step:None for step in STEPS}

def safe_row(codes,numbers):
    if set(codes)!=set(STEPS):raise ValueError("Unknown status fields")
    if any(v is not None and (type(v) is not int or not -255<=v<=255) for v in codes.values()):
        raise ValueError("Invalid process exit status")
    fields={"components","dependencies","critical","high","moderate","low","info","total"}
    if set(numbers)-fields or any(type(v) is not int or not 0<=v<=1_000_000 for v in numbers.values()):
        raise ValueError("Unapproved numeric fields")
    return {"exit":{k:codes[k] for k in STEPS},"counts":{k:numbers[k] for k in sorted(numbers)}}

def publish(root,ident,steps,passed):
    if set(ident)!={"revision","run","attempt"} or set(steps)!=set(SCOPES) or type(passed) is not bool:
        raise ValueError("Unexpected export")
    known=source_id({"GITHUB_SHA":ident["revision"],"GITHUB_RUN_ID":str(ident["run"]),"GITHUB_RUN_ATTEMPT":str(ident["attempt"])})
    if known!=ident:raise ValueError("Invalid receipt identity")
    clean={}
    for scope,row in steps.items():
        if set(row)!={"exit","counts"}:raise ValueError("Unapproved receipt field")
        clean[scope]=safe_row(row["exit"],row["counts"])
    doc={"schema":"campuseats-reader-shadow-counts-v1",**ident,"scopes":clean,"passed":passed}
    out=root/".local/security/resolved/npm-reader-comparison-v1.json"
    with out.open("x",encoding="utf8") as f:json.dump(doc,f,separators=(",",":"),sort_keys=True)
    return doc


def public_line(doc,env):
    """Same existing typed receipt only, independently validate public scope.

    No child stdout/stderr, raw advisory/BOM, filenames or diagnostic text is
    copied. Missing comparison results remain null/absent, never zero.
    """
    if type(doc) is not dict or set(doc)!={"schema","revision","run","attempt","scopes","passed"}:
        raise ValueError("Unexpected public comparison shape")
    ident=source_id(env)
    if (doc["schema"]!="campuseats-reader-shadow-counts-v1" or
            type(doc["run"]) is not int or type(doc["attempt"]) is not int or
            not 0<doc["run"]<10**18 or not 0<doc["attempt"]<10**9 or
            any(doc[k]!=v for k,v in ident.items()) or type(doc["passed"]) is not bool or
            type(doc["scopes"]) is not dict or set(doc["scopes"])!=set(SCOPES)):
        raise ValueError("Unbound public comparison")
    clean={}
    for scope in SCOPES:
        row=doc["scopes"][scope]
        if type(row) is not dict or set(row)!={"exit","counts"} or type(row["exit"]) is not dict or type(row["counts"]) is not dict:
            raise ValueError("Unapproved public comparison row")
        clean[scope]=safe_row(row["exit"],row["counts"])
    bounded={"schema":"campuseats-reader-shadow-counts-v1",**ident,"scopes":clean,"passed":doc["passed"]}
    return json.dumps(bounded,separators=(",",":"),sort_keys=True,ensure_ascii=True)


def run_all(root,tmp_parent,env):
    root=root.resolve(strict=True);tmp_parent=tmp_parent.resolve(strict=True)
    if tmp_parent==root or tmp_parent.is_relative_to(root):raise ValueError("Private files must be outside checkout and archive")
    if sys.platform!="linux":raise ValueError("Hosted Linux comparison only")
    os.umask(0o077)
    private=Path(tempfile.mkdtemp(prefix="campuseats-private-npm-comparison-",dir=tmp_parent))
    home=private/"home";home.mkdir();conf=private/"blank.npmrc";conf.write_bytes(b"")
    glob=private/"blank-global.npmrc";glob.write_bytes(b"")
    subenv={"PATH":env["PATH"],"HOME":str(home),"TMPDIR":str(private),"LANG":"C.UTF-8","CI":"true",
            "npm_config_userconfig":str(conf),"npm_config_globalconfig":str(glob),"npm_config_color":"false","npm_config_update_notifier":"false"}
    ident=source_id(env);helper=tmp_parent/"campuseats-verified-installer"/"tool"
    node=shutil.which("node",path=subenv["PATH"]);npm=shutil.which("npm",path=subenv["PATH"])
    tool=root/"scripts/node-verified-install";verify=root/"scripts/verification"
    if not node or not npm:raise ValueError("Required original tools unavailable")
    steps={}
    def call(name,args,out=None):
        output=private/(name+".stdout") if out is None else out
        rc=private_run(args,root,output,private/(name+".stderr"),subenv)
        return rc,output
    rc,v=call("node-version",[node,"-p","process.versions.node"])
    if rc or v.read_bytes().strip()!=b"24.24.0":raise ValueError("Unexpected Node runtime")
    rc,v=call("npm-version",[npm,"--version"])
    if rc or v.read_bytes().strip()!=b"11.21.3":raise ValueError("Unexpected comparison CLI")
    rc,_=call("unit",[node,"--test",tool/"npm_core_sbom.test.cjs",tool/"frontend_plan.test.cjs"])
    if rc:raise ValueError("Reader self-tests failed")
    rc,_=call("renderer",[sys.executable,"-B",tool/"prepare_renderer.py","--tool",helper])
    if rc:raise ValueError("Official renderer or license validation failed")
    ok=True
    for scope,location in SCOPES.items():
        codes=simple_codes();nums={};package=root/location
        def sub(step,args,raw=None):
            result,path=call(scope+"-"+step,args,raw)
            codes[step]=result
            return result,path
        if (package/"node_modules").is_dir():
            old_b=private/(scope+"-prior.cdx.json");new_b=private/(scope+"-scoped.cdx.json")
            old_a=private/(scope+"-prior-audit.json");new_a=private/(scope+"-scoped-audit.json")
            sub("originalSbom",[npm,"sbom","--prefix",package,"--sbom-format=cyclonedx","--include=dev","--include=optional"],old_b)
            sub("maintainedSbom",[node,tool/"npm_core_sbom.cjs",helper,package,scope,new_b,old_b])
            if scope=="fixture":
                sub("physicalCoverage",[sys.executable,"-B",verify/"fixture_install_coverage.py",package,new_b,private/"fixture-paths.json"])
            sub("originalAudit",[npm,"audit","--prefix",package,"--cache",private/(scope+"-original-empty-cache"),
                "--registry=https://registry.npmjs.org","--include=dev","--include=optional","--include=peer","--audit-level=info","--json"],old_a)
            sub("maintainedAudit",[node,tool/"npm_core_audit.cjs",helper,package,scope,private/(scope+"-scoped-empty-cache"),new_a])
            sub("compareAudit",[node,tool/"compare_audit.cjs",old_a,new_a])
            if codes["originalSbom"]==codes["maintainedSbom"]==0:
                doc=json.loads(new_b.read_bytes())
                if doc["bomFormat"]!="CycloneDX":raise ValueError("Unknown SBOM")
                nums.update(components=len(doc["components"]),dependencies=len(doc["dependencies"]))
            if codes["compareAudit"]==0:
                counts=json.loads(new_a.read_bytes())["metadata"]["vulnerabilities"]
                for name in ("critical","high","moderate","low","info","total"):nums[name]=counts[name]
        required=set(STEPS)-({"physicalCoverage"} if scope!="fixture" else set())
        if any(codes[step]!=0 for step in required):ok=False
        steps[scope]=safe_row(codes,nums)
    # Deliberately no URL, path, advisory body, warning, exception text or free-form field.
    doc=publish(root,ident,steps,ok)
    # Independently revalidate the exact existing numeric receipt before
    # making its fixed safe projection visible. The original gate is unchanged.
    print(public_line(doc,env))
    return ok

if __name__=="__main__":
    try: passed=run_all(Path.cwd(),Path(os.environ["RUNNER_TEMP"]),os.environ)
    except Exception:
        # Private child diagnostics never reach a public workflow or the artifact collector.
        print("Private comparison did not complete; no unvalidated output was exported.",file=sys.stderr)
        sys.exit(1)
    print("Reader comparison "+("passed." if passed else "did not pass."))
    sys.exit(0 if passed else 1)
