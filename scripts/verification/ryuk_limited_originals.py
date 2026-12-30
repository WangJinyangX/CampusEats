"""Fail-closed checks for the one approved CampusEats Ryuk run. No general-purpose log transfer."""
import hashlib
import json
import re
import subprocess
from datetime import datetime
from pathlib import Path

from ryuk_public_advisories import VENDOR, approved_coordinates, physical_coordinates, read_fixed, strict
from ryuk_upstream_contract import TARGET, qualified_tests
from toxiproxy_provenance import module_cache

OLD_HEAD = "ad08c6a0aa8aa310b2b640758c4aadf5772879b6"
ROLE_HASHES = {
    "normal": "e61e3a29b104ab133855935bc2838ef7608b8d665f2926ca7419d2f842dfac1b",
    "race": "97f9466cd587207a56f46e873a3c1bc0c5e74f7cb4c132d964e698e817ce7cb4",
}
NAMES = qualified_tests()
HASH = re.compile(r"[0-9a-f]{64}")
TIMESTAMP = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]00:00)")
ELAPSED = re.compile(r"[0-9]{1,4}(?:\.[0-9]{1,9})?")
LIMITS = {"original-upstream.jsonl": 2*1024**2, "roles-before.json": 1024**2,
          "actual-materials.json": 4*1024**2, "alpine-scan/original.json": 4*1024**2,
          "alpine-scan/components.cdx.json": 4*1024**2}


def check(condition):
    if not condition:
        raise ValueError("Unapproved evidence")


def canonical_sha(data):
    return hashlib.sha256(json.dumps(data, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def one_update(event, env, merge_parents):
    # Match the approved PR's *one* normal fast-forward, not every subsequent workflow on this source.
    before, after = event.get("before"), event.get("after")
    pr = event.get("pull_request", {})
    check(env.get("GITHUB_EVENT_NAME")=="pull_request" and env.get("GITHUB_JOB")=="ryuk-upstream" and
          env.get("RUNNER_ENVIRONMENT")=="github-hosted" and env.get("RUNNER_OS")=="Linux" and
          env.get("GITHUB_RUN_ATTEMPT")=="1" and env.get("GITHUB_REPOSITORY")=="WangJinyangX/CampusEats")
    check(event.get("action")=="synchronize" and event.get("number")==26 and before==OLD_HEAD and
          type(after) is str and re.fullmatch(r"[0-9a-f]{40}",after) and after!=before and
          pr.get("head",{}).get("sha")==after and pr["head"].get("ref")=="feat/outbox-observability" and
          pr.get("base",{}).get("ref")=="master" and
          all(pr[k].get("repo",{}).get("full_name")==env["GITHUB_REPOSITORY"] for k in ("head","base")) and
          env.get("GITHUB_REF")=="refs/pull/26/merge" and merge_parents==[pr["base"].get("sha"),after])


def go_output(value, name):
    # Types and package may be valid even if Output carries arbitrary private process output.
    # Do not pass general slog, errors, stack traces, commands, or user-controlled strings.
    check(type(value) is str and value.endswith("\n") and len(value)<=512)
    line=value[:-1]
    check("\n" not in line and "\r" not in line)
    if name:
        check(line in {p + name for p in ("=== RUN   ","=== PAUSE ","=== CONT  ","=== NAME  ")} or
              bool(re.fullmatch(r" {0,12}--- (?:PASS|FAIL|SKIP): "+re.escape(name)+r" \([0-9]{1,4}\.[0-9]{2}s\)",line)))
    else:
        check(line in {"PASS","FAIL"} or bool(re.fullmatch(r"(?:ok  |FAIL)\t"+re.escape(TARGET)+r"\t[0-9]{1,4}\.[0-9]{3}s",line)))


def test_stream(raw):
    check(raw and raw.endswith(b"\n"))
    rows=raw.splitlines()
    check(0<len(rows)<=12000)
    for row in rows:
        check(0<len(row)<=2048)
        event=strict(row)
        check(type(event) is dict and {"Action","Package","Time"}<=event.keys()<=
              {"Action","Package","Time","Test","Elapsed","Output"} and event["Package"]==TARGET)
        check(type(event["Time"]) is str and TIMESTAMP.fullmatch(event["Time"]))
        datetime.fromisoformat(event["Time"].replace("Z","+00:00"))
        act=event["Action"]; name=event.get("Test")
        check(act in ("start","run","pause","cont","pass","bench","fail","output","skip"))
        if "Test" in event:check(name in NAMES)
        if "Elapsed" in event:
            t=event["Elapsed"];check(type(t) in (int,float) and 0<=t<=1800 and ELAPSED.fullmatch(str(t)))
        check(("Output" in event)==(act=="output"))
        if act=="output":go_output(event["Output"],name)


def roles(raw, work):
    r=strict(raw)
    check(type(r) is dict and set(r)=={"normal","race","vendors","compiler"})
    for key,expected in ROLE_HASHES.items():check(canonical_sha(r[key])==expected)
    vendors=set()
    for path,expected in VENDOR.items():
        data=read_fixed(work,work/"go"/path,192*1024)
        check(hashlib.sha256(data).hexdigest()==expected)
        vendors.update(tuple(x[2:].split()) for x in data.decode("ascii").splitlines() if x.startswith("# "))
    check(r["vendors"]==[list(t) for t in sorted(vendors)])
    bind_compiler(r["compiler"],Path("/usr/bin/gcc").resolve(strict=True))


def bind_compiler(cc,exe):
    check(type(cc) is dict and set(cc)=={"sha256","package","version"} and
          type(cc["sha256"]) is str and HASH.fullmatch(cc["sha256"]) and
          type(cc["package"]) is str and re.fullmatch(r"gcc-([0-9]{1,2})-x86-64-linux-gnu: /usr/bin/x86_64-linux-gnu-gcc-\1",cc["package"]) and
          type(cc["version"]) is str and re.fullmatch(r"x86_64-linux-gnu-gcc-([0-9]{1,2}) \(Ubuntu [0-9a-z.+~:-]{4,48}\) \1\.[0-9]{1,2}\.[0-9]{1,2}",cc["version"]))
    # Rebind the named compiler identity, not an arbitrary token in a hash-shaped field.
    with exe.open("rb") as f:check(hashlib.file_digest(f,"sha256").hexdigest()==cc["sha256"])

    def read_public(argv):
        reply=subprocess.run(argv,env={"PATH":"/usr/bin:/bin","LC_ALL":"C"},capture_output=True,timeout=10,check=True)
        check(0<len(reply.stdout)<=16384)
        return reply.stdout.decode("ascii").strip()
    package=read_public(["/usr/bin/dpkg-query","-S",str(exe)])
    version=read_public([str(exe),"--version"]).splitlines()[0]
    check(package==cc["package"] and version==cc["version"])


def materials(raw, work):
    a,m,s=approved_coordinates(work)
    expected=physical_coordinates(work,a,m,s)
    r=strict(raw)
    check(set(r)=={"before","after","selection"} and r["selection"]==s)
    # The raw receipt is made from this exact public resolver cache. No paths, filenames or text from the workspace.
    actual=module_cache(work/"gopath/pkg/mod/cache/download")
    after={tuple(row["coord"]):row["files"] for row in r["after"]}
    check(after==actual)
    for group in ("before","after"):
        for row in r[group]:
            pair=tuple(row["coord"]);files=row["files"]
            check(set(row)=={"coord","files"} and pair in actual and files and set(files)<=set(actual[pair]) and
                  (pair[0],pair[1].removeprefix("v")) in expected)
            for ext,val in files.items():
                check(ext in ("info","mod","zip","ziphash") and val==actual[pair][ext] and
                      set(val)==({"bytes","sha256","sum"} if ext in ("mod","ziphash") else {"bytes","sha256"}))


def contents(work,source,state):
    from ryuk_limited_alpine import official_data, trivy, cdx
    check(type(source) is str and re.fullmatch(r"[0-9a-f]{40}",source))
    check(work.is_dir() and work.resolve(strict=True)==work and not work.is_symlink())
    selected={}; available={n for n in LIMITS if (work/n).exists() or (work/n).is_symlink()}
    check(available and (state!="success" or available==set(LIMITS)))
    # A partial failed run can preserve strictly checked files that actually exist, never a fabricated replacement.
    for name in sorted(available):
        selected[name]=read_fixed(work,work/name,LIMITS[name])
    if "original-upstream.jsonl" in selected:test_stream(selected["original-upstream.jsonl"])
    if "roles-before.json" in selected:roles(selected["roles-before.json"],work)
    if "actual-materials.json" in selected:materials(selected["actual-materials.json"],work)
    actual="alpine-scan/original.json"; sbom="alpine-scan/components.cdx.json"
    if sbom in selected:check(actual in selected)
    if actual in selected:
        cfg,cat=official_data(work);meta,pkgs=trivy(selected[actual],cfg,cat)
        if sbom in selected:cdx(selected[sbom],meta,pkgs)
    return {"resolved/ryuk-run-once/"+k:v for k,v in selected.items()}
