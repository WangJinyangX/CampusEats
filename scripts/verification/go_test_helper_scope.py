"""Exact scope of actual, disposable Go helper inputs. Original advisory evidence stays intact.
This is not a scan, an ignored-ID list, or a production runtime risk exception.
Only the same hosted job's complete physical and raw advisory records can support disposition.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
from urllib.request import Request, build_opener, ProxyHandler
from datetime import datetime

from audit_maven_advisories import NoRedirect, public_coords
from stock_public_role import bounded, strict, load_pages, ordinary, ident, cross
from toxiproxy_provenance import tool_modules, module_cache, bind_cache

ROOT=Path(__file__).resolve().parents[2]
POLICY=Path(__file__).with_name("go-test-helper-exact-scope-v1.json")
POLICY_SHA="bee1eff3b97ce49cfd6bbd84855b52aa9f1948f154547f3587c0fcb823552031"
HEX=re.compile(r"[0-9a-f]{64}")
ADVISORY=re.compile(r"(?:(?:GO|CVE)-[0-9]{4}-[0-9]{4,8}|GHSA-[23456789cfghjmpqrvwx]{4}(?:-[23456789cfghjmpqrvwx]{4}){2})")
WHEN=re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z")
VENDORS=("go/src/cmd/vendor/","go/src/vendor/")
NORM_IDS={"GO-2026-5970","GHSA-jpjm-c3r5-q96r"}
REPO="WangJinyangX/CampusEats"
ROOTS={"toxiproxy":"B2-test-proxy-build","ryuk":"B2-Ryuk-upstream-test-inputs"}
SCOPE_PHASES={"helper-inputs","source-binding","policy","official-archive","official-tool-files",
              "official-vendor-manifests","official-vendor-paths","physical-cache","actual-graph-and-links",
              "authenticated-downloads","actual-helper-executables","original-public-audit-replay","exact-disposition",
              "private-receipt","complete"}


def need(ok):
    if not ok:raise ValueError("exact-current-go-scope-unavailable")


def unavailable(progress):
    # Only a fixed phase is observable; exception text and private material never are.
    phase=progress.get("goScopePhase")
    return {"goScopeAvailable":False,"goOriginalRawRetained":True,
            "goScopePhase":phase if isinstance(phase,str) and phase in SCOPE_PHASES else "unavailable"}


def raw_sha(data):
    return hashlib.sha256(data).hexdigest()


def read_json(path,limit=4*1024**2):
    return strict(bounded(path.absolute(),limit))


def save_private(path,data):
    with path.open("x",encoding="utf-8") as f:
        json.dump(data,f,sort_keys=True,indent=2);f.write("\n")


def policy_document():
    raw=bounded(POLICY,128*1024)
    need(raw_sha(raw)==POLICY_SHA)
    policy=strict(raw)
    need(policy["schema"]=="campuseats-go-test-helper-exact-scope-v1" and len(policy["vendorRecords"])==20
         and len(policy["ryukGrpc"]["officialRecords"])==10)
    risk=policy["normRisk"]["officialAliasReview"]
    need(risk["coordinate"]==["golang.org/x/text","0.37.0"] and risk["cve"]=="CVE-2026-56852"
         and set(risk["officialRecords"])==NORM_IDS
         and {row["id"] for row in policy["vendorRecords"] if row["kind"]=="actual-unremediated"}==NORM_IDS)
    return policy


def hosted_source(kind,source):
    env=os.environ
    current=subprocess.check_output(["git","rev-parse","HEAD"],cwd=ROOT,text=True,timeout=15).strip()
    need(kind in ROOTS and re.fullmatch(r"[0-9a-f]{40}",source) and current==source==env.get("GITHUB_SHA")
         and env.get("GITHUB_REPOSITORY")==REPO and env.get("GITHUB_ACTIONS")=="true"
         and env.get("RUNNER_ENVIRONMENT")=="github-hosted" and env.get("RUNNER_OS")=="Linux"
         and env.get("GITHUB_JOB")==("verify" if kind=="toxiproxy" else "ryuk-upstream")
         and re.fullmatch(r"[1-9][0-9]{0,17}",env.get("GITHUB_RUN_ID",""))
         and re.fullmatch(r"[1-9][0-9]{0,7}",env.get("GITHUB_RUN_ATTEMPT","")))
    return {"source":source,"run":int(env["GITHUB_RUN_ID"]),"attempt":int(env["GITHUB_RUN_ATTEMPT"]),"role":kind}


def complete_raw(kind,bom_path,directory,identity,actual_coords,raw_exit):
    # Reconcile original full provider pages against the actual requested BOM.
    # No fresh vulnerability lookup and no rewrite/filter of the original result.
    bom_raw=bounded(bom_path,4*1024**2);bom=strict(bom_raw)
    need(bom.get("bomFormat")=="CycloneDX" and bom.get("specVersion")=="1.6"
         and bom.get("metadata",{}).get("component")=={"type":"application","name":ROOTS[kind],"version":identity["source"]})
    components=bom["components"]
    need(type(components) is list and all(type(x) is dict and set(x)=={"type","name","version","purl"}
         and x["type"]=="library" and x["purl"]=="pkg:golang/"+x["name"]+"@"+x["version"] for x in components))
    coords=public_coords(components,"Go")
    need(len(coords)==len(components) and set(coords)=={(n,v.removeprefix("v")) for n,v in actual_coords} and len(coords)<=1000)
    pages=load_pages(directory);seen=set();found={};serial=0;tokens={c:set() for c in coords}
    for start in range(0,len(coords),80):
        pending=[(c,None) for c in coords[start:start+80]]
        while pending:
            serial+=1;need(serial<=100 and serial in pages);q,r=pages[serial]
            expected=[]
            for (n,v),token in pending:
                query={"package":{"ecosystem":"Go","name":n},"version":v}
                if token is not None:query["page_token"]=token
                expected.append(query)
            need(q=={"queries":expected} and type(r) is dict and set(r)=={"results"}
                 and type(r["results"]) is list and len(r["results"])==len(pending))
            nxt=[]
            for (coord,_),item in zip(pending,r["results"]):
                need(type(item) is dict and set(item)<={"vulns","next_page_token"} and type(item.get("vulns",[])) is list)
                for a in item.get("vulns",[]):
                    need(type(a) is dict and set(a)=={"id","modified"} and ADVISORY.fullmatch(a["id"]) and WHEN.fullmatch(a["modified"]))
                    ident=(*coord,a["id"]);need(ident not in found);found[ident]=a["modified"]
                if "next_page_token" in item:
                    token=item["next_page_token"]
                    need(type(token) is str and 0<len(token)<=4096 and token.isascii()
                         and all(32<ord(c)<127 for c in token) and token not in tokens[coord])
                    tokens[coord].add(token);nxt.append((coord,token))
                else:need(coord not in seen);seen.add(coord)
            pending=nxt
    need(seen==set(coords) and set(pages)==set(range(1,serial+1)))
    report_raw=bounded(directory/"result.json",4*1024**2);report=strict(report_raw)
    need(set(report)=={"source","ecosystem","revision","timeUtc","bomSha256","coordinatesChecked","advisoryPackagePairs","affected"}
         and report["source"]=="OSV querybatch" and report["ecosystem"]=="Go" and report["revision"]==identity["source"]
         and report["bomSha256"]==raw_sha(bom_raw) and type(report["coordinatesChecked"]) is int and report["coordinatesChecked"]==len(coords)
         and type(report["advisoryPackagePairs"]) is int and report["advisoryPackagePairs"]==len(found)
         and raw_exit==(1 if found else 0))
    expected_rows={}
    need(type(report["affected"]) is list)
    for row in report["affected"]:
        need(type(row) is dict and set(row)=={"package","version","advisories"} and type(row["advisories"]) is dict and row["advisories"])
        coord=(row["package"],row["version"]);need(coord in seen and coord not in expected_rows);expected_rows[coord]=row["advisories"]
    flattened={(*coord,i):m for coord,values in expected_rows.items() for i,m in values.items()}
    need(flattened==found)
    return found,raw_sha(report_raw)


def vendor_manifest_map(manifest,expected):
    # Compare the entire official compiler/stdlib manifest, not merely
    # affected-module records. Original exact manifest SHA is checked by caller.
    lines=manifest.decode("utf8").splitlines();actual={}
    for line in lines:
        if line.startswith("# "):
            fields=line.split()
            need(len(fields)==3 and fields[1] not in actual)
            actual[fields[1]]=fields[2]
    need(actual==expected)
    return set(lines),actual


def actual_vendor_scope(policy,archive,gohome,progress):
    progress["goScopePhase"]="official-archive"
    spec=policy["officialGoDistribution"]
    need(spec["version"]=="1.27.5" and bounded(archive,spec["bytes"],spec["bytes"],only_hash=True)==spec["sha256"]
         and (gohome/"VERSION").read_text().splitlines()[0]=="go1.27.5")
    progress["goScopePhase"]="official-tool-files"
    for rel,item in policy["toolFiles"].items():
        need(rel.startswith("go/"));path=gohome/rel[3:]
        need(bounded(path,item["bytes"],item["bytes"],only_hash=True)==item["sha256"])
    progress["goScopePhase"]="official-vendor-manifests"
    manifests={};vendors=set()
    for prefix in VENDORS:
        d=gohome/prefix[3:];manifest=bounded(d/"modules.txt",4*1024**2)
        need(raw_sha(manifest)==policy["vendorManifestSHA256"][prefix])
        manifests[prefix],actual=vendor_manifest_map(manifest,policy["vendorModules"][prefix])
        vendors.update(actual.items())
    need(vendors==tool_modules(gohome))
    progress["goScopePhase"]="official-vendor-paths"
    for row in policy["vendorRecords"]:
        need(set(row["externalPaths"])==set(row["physicalVendorPaths"]))
        for public,roots in row["physicalVendorPaths"].items():
            need(public.startswith(("golang.org/x/",)) and ".." not in public.split("/") and set(roots)==set(VENDORS))
            for prefix,expected in roots.items():
                base=gohome/prefix[3:];package=base/public
                need((public in manifests[prefix])==expected["listed"])
                files={}
                if package.exists():
                    need(package.is_dir() and package.resolve(strict=True)==package and not package.is_symlink())
                    for f in package.iterdir():
                        need(not f.is_symlink())
                        if f.is_dir():continue
                        need(f.is_file());h=bounded(f,16*1024**2,only_hash=True)
                        files[public+"/"+f.name]={"bytes":f.stat().st_size,"sha256":h}
                need(files==expected["files"] and len(files)==expected["physicalFiles"])
    return vendors


def live_roles(normal,race,downloads,root_coord,linked):
    need(type(normal) is dict and bool(normal) and type(race) is dict and bool(race) and (linked is None or type(linked) is dict and bool(linked)))
    linked=linked or {}
    known=set(downloads)|{root_coord,("stdlib","1.27.5"),("generated-test",root_coord[0])}
    for graph in (normal,race):
        need(all(type(p) is str and type(m) is list and len(m)==2 and tuple(m) in known for p,m in graph.items()))
    for name,record in linked.items():
        need(type(name) is str and type(record) is list and len(record)==2
             and (name,record[0]) in downloads and record[1]==downloads[name,record[0]]["Sum"])
    return {tuple(m) for graph in (normal,race) for m in graph.values()}|{(name,v[0]) for name,v in linked.items()}


def current_go_release(policy,work):
    # The only actual additional unresolved risk is the known unremediated
    # official vendor code. Refuse future unsupported evidence: same release
    # family plus same exact original official Linux archive at current use.
    try:
        spec=policy["officialGoDistribution"];risk=policy["normRisk"]
        endpoint=risk["officialCurrentReleaseEndpoint"]
        need(endpoint=="https://go.dev/dl/?mode=json")
        request=Request(endpoint,headers={"Accept":"application/json","User-Agent":"CampusEats-exact-tool-risk"})
        with build_opener(NoRedirect()).open(request,timeout=25) as response:
            need(response.status==200 and response.geturl()==endpoint)
            raw=response.read(1024*1024+1)
        need(len(raw)<=1024*1024);doc=strict(raw)
        need(type(doc) is list and all(type(r) is dict and type(r.get("stable")) is bool for r in doc))
        stable={r["version"] for r in doc if r["stable"]}
        need(stable==set(risk["originalOfficialSupportedReleases"]))
        rows=[f for r in doc if r["version"]=="go"+spec["version"] for f in r["files"] if f["filename"]=="go1.27.5.linux-amd64.tar.gz"]
        need(len(rows)==1 and rows[0]["sha256"]==spec["sha256"] and rows[0]["size"]==spec["bytes"])
        with (work/"go-scope-release-freshness.json").open("xb") as out:out.write(raw)
        return raw_sha(raw)
    except (OSError,ValueError,KeyError,TypeError,IndexError,RuntimeError):
        return None


def provider_time(value):
    # Preserve all nine possible fractional digits; only trailing-zero spellings coincide.
    if not isinstance(value,str) or not WHEN.fullmatch(value):return None
    try:datetime.fromisoformat(value.replace("Z","+00:00"))
    except ValueError:return None
    part=value[19:-1]
    return value[:19],(part[1:] if part else "").ljust(9,"0")


def fixed_norm_detail(policy,raw,ident):
    if ident not in NORM_IDS or not isinstance(raw,bytes) or not 0<len(raw)<=500000:return None
    try:
        current=strict(raw);wanted=policy["normRisk"]["officialAliasReview"]["officialRecords"][ident]
        sem=raw_sha(json.dumps({k:v for k,v in current.items() if k!="modified"},sort_keys=True,separators=(",",":"),ensure_ascii=True).encode())
        if (current["id"]!=ident or current.get("withdrawn") or provider_time(current.get("modified")) is None
                or sem!=wanted["detailCanonicalExceptModifiedSHA256"]):return None
        return {"rawSHA256":raw_sha(raw),"detailModified":current["modified"],"semanticSHA256":sem}
    except (ValueError,KeyError,TypeError,AttributeError):return None


def current_public_norm_detail(policy,ident):
    # Same public official OSV service as the original audit. No arbitrary IDs,
    # redirect, credentials, or body export; at most one GET per fixed ID.
    if ident not in NORM_IDS:return None
    try:
        url="https://api.osv.dev/v1/vulns/"+ident
        req=Request(url,headers={"Accept":"application/json","User-Agent":"CampusEats-exact-tool-risk"})
        with build_opener(ProxyHandler({}),NoRedirect()).open(req,timeout=20) as response:
            if response.status!=200 or response.geturl()!=url:return None
            raw=response.read(500001)
        return fixed_norm_detail(policy,raw,ident)
    except (ValueError,OSError):return None


def norm_provider_proof(policy,found,*,allow_live=False):
    review=policy["normRisk"]["officialAliasReview"];coord=tuple(review["coordinate"])
    known={i:{provider_time(v) for v in review["officialRecords"][i]["approvedProviderModified"]} for i in NORM_IDS}
    need(all(t and None not in t for t in known.values()))
    relevant={key:v for key,v in found.items() if key[:2]==coord and key[2] in NORM_IDS}
    newer={k for k,v in relevant.items() if provider_time(v) is not None and provider_time(v)>max(known[k[2]])}
    live={}
    if allow_live and newer:
        # A later official query-index timestamp alone is not a changed vulnerability.
        # Recheck BOTH whole official definitions except only the modified field.
        live={i:current_public_norm_detail(policy,i) for i in sorted(NORM_IDS)}
        if any(v is None for v in live.values()):return {},{i:v for i,v in live.items() if v is not None}
    valid={key:v for key,v in relevant.items() if provider_time(v) in known[key[2]] or (key in newer and set(live)==NORM_IDS)}
    return valid,live


def affected_package_is_present(row,found,downloads,after,normal,race):
    # The official Go advisory lists import packages, not directory prefixes.
    # A separate subpackage (e.g. http2/hpack) is not the http2 package.
    # Actual -test list variants keep the same package and a bracketed suffix.
    name,version=row["coordinate"]
    affected={prefix+pkg for pkg in row["externalPaths"] for prefix in ("","vendor/","cmd/vendor/")}
    for graph in (normal,race):
        for path,owner in graph.items():
            base,sep,suffix=path.partition(" [")
            if base not in affected:
                continue
            if sep and not re.fullmatch(r"[A-Za-z0-9_.+/\-]+\.test\]",suffix):
                return True
            if base.startswith(("vendor/","cmd/vendor/")):
                return True
            # A directly imported, different version is not the absent old
            # vendor source only when its actual owner, authenticated archive,
            # descriptor and same complete official raw query are all bound.
            if type(owner) is not list or len(owner)!=2:
                return True
            current=tuple(owner)
            if current[0]!=name or current[1]=="v"+version or current not in downloads:
                return True
            if any(k[:2]==(name,current[1].removeprefix("v")) for k in found):
                return True
            material=after.get(current,{})
            source=downloads[current]
            if not ({"mod","zip","ziphash"}<=set(material)
                    and material["zip"].get("sha256")==source.get("archiveSha256")
                    and material["mod"].get("sha256")==source.get("goModSha256")
                    and material["mod"].get("sum")==source.get("GoModSum")
                    and material["ziphash"].get("sum")==source.get("Sum")
                    and all(source.get(k) for k in ("archiveSha256","goModSha256","GoModSum","Sum"))):
                return True
    return False


def decisions(policy,kind,found,vendor,downloads,before,after,owners,normal,race,linked,root_lock_sha,freshness,norm_provider):
    # Pair matching is a condition, never a count-based removal. A separately
    # downloaded copy of a vendor coordinate cannot inherit the Go-distro scope.
    known={}
    for row in policy["vendorRecords"]:
        n,v=row["coordinate"];coord=(n,"v"+v);key=(n,v,row["id"])
        if key not in found or coord not in vendor or coord in downloads or coord in before or coord in after:continue
        if row["kind"]=="actual-unremediated":
            if not freshness or norm_provider.get(key)!=found[key]:continue
            disposition="accepted-unremediated-internal-go-tool-risk"
        else:
            if found[key]!=row["providerModified"]:continue
            need(row["kind"] in ("absent-vendor-implementation","official-vendor-backport",
                 "official-stdlib-backport-external-implementation-absent","official-go127-unicode17-scope"))
            if row["kind"] in ("absent-vendor-implementation","official-stdlib-backport-external-implementation-absent"):
                if affected_package_is_present(row,found,downloads,after,normal,race):continue
            disposition="reviewed-official-go-distribution-scope"
        known[key]={"decision":disposition,"officialDetailSHA256":row["officialDetailSHA256"],"role":"exact official Go distribution vendor in disposable upstream helper build/test only"}
    if kind=="toxiproxy":
        row=policy["toxiproxyDescriptor"];n,v=row["coordinate"];coord=(n,v);key=(n,v[1:],row["id"])
        if (found.get(key)==row["providerModified"] and coord not in downloads and coord not in owners and coord not in vendor
                and after.get(coord)=={"mod":row["physicalMod"]}
                and (coord not in before or before[coord]==after[coord]) and (n,row["actualExpectedSelected"]) in downloads):
            known[key]={"decision":"historical-descriptor-no-source-implementation","officialDetailSHA256":row["officialDetailSHA256"],"role":"only actual authenticated old go.mod, no old code or linked package; current supported selected source retained"}
    if kind=="ryuk":
        row=policy["ryukGrpc"];n,v=row["coordinate"];coord=(n,v);expected={(n,v[1:],x["id"]):x["providerModified"] for x in row["officialRecords"]}
        observed={k:x for k,x in found.items() if k[:2]==(n,v[1:])}
        f=after.get(coord,{})
        intersects=lambda p:p==n or p.startswith(n+"/")
        if (root_lock_sha==row["sourceLockSHA256"] and observed==expected and coord in downloads and downloads[coord]==row["downloadedSource"]
                and {"mod","zip","info","ziphash"}==set(f) and before.get(coord)==f
                and f["zip"]["sha256"]==row["downloadedSource"]["archiveSha256"] and f["mod"]["sha256"]==row["downloadedSource"]["goModSha256"]
                and f["ziphash"]["sum"]==row["downloadedSource"]["Sum"] and f["mod"]["sum"]==row["downloadedSource"]["GoModSum"]
                and not any(m[0]==n for m in owners) and not any(intersects(p) for graph in (normal,race) for p in graph)
                and bool(linked) and n not in linked):
            for x in row["officialRecords"]:
                known[(n,v[1:],x["id"])]={"decision":"downloaded-source-not-compiled-tested-or-linked","officialDetailSHA256":x["officialDetailSHA256"],"role":"actual authenticated affected grpc source ZIP retained; no module or affected package in same actual execution graphs or original linked test ELF"}
    return known


def evaluate(kind,source,work,archive,gohome,bom,directory,raw_exit,downloads,before,after,normal,race,linked,root_coord,root_archive,root_sum,root_lock_sha=None,*,progress):
    progress["goScopePhase"]="source-binding"
    identity=hosted_source(kind,source)
    progress["goScopePhase"]="policy"
    policy=policy_document();vendors=actual_vendor_scope(policy,archive,gohome,progress)
    progress["goScopePhase"]="physical-cache"
    need(work.resolve(strict=True)==work and gohome==work/"go")
    live=module_cache(work/"gopath/pkg/mod/cache/download");need(live==after)
    bind_cache(before,after,downloads,{"module":root_coord[0],"version":root_coord[1],
       "sourceArchiveSha256":root_archive,"sourceSum":root_sum})
    progress["goScopePhase"]="actual-graph-and-links"
    owners=live_roles(normal,race,downloads,root_coord,linked)
    actual=set(after)|set(downloads)|vendors|{root_coord,("stdlib","1.27.5")}
    progress["goScopePhase"]="original-public-audit-replay"
    found,raw_hash=complete_raw(kind,bom,directory,identity,actual,raw_exit)
    progress["goScopePhase"]="exact-disposition"
    norm_provider,norm_detail=norm_provider_proof(policy,found,allow_live=True)
    freshness=current_go_release(policy,work) if norm_provider else None
    resolved=decisions(policy,kind,found,vendors,downloads,before,after,owners,normal,race,linked,root_lock_sha,freshness,norm_provider)
    need(set(resolved)<=set(found))
    risk=sum(x["decision"]=="accepted-unremediated-internal-go-tool-risk" for x in resolved.values())
    public={"goScopeAvailable":True,"goScopePhase":"complete","goOriginalRawPairs":len(found),"goRawExit":raw_exit,
            "goReviewedNotApplicable":len(resolved)-risk,"goAcceptedRisk":risk,"goUnresolved":len(found)-len(resolved),"goOriginalRawRetained":True}
    progress["goScopePhase"]="private-receipt"
    save_private(work/"go-advisory-disposition-private.json",{"identity":identity,"policySHA256":POLICY_SHA,
        "originalRawReportSHA256":raw_hash,"sameOfficialGoReleaseFreshnessSHA256":freshness,"originalRawExit":raw_exit,
        "actualNormProviderRows":[{"coordinate":list(k[:2]),"id":k[2],"providerModified":v} for k,v in sorted(norm_provider.items())],
        "sameWholeOfficialNormAliasDetailEvidence":norm_detail,
        "findings":[{"coordinate":list(k[:2]),"id":k[2],"providerModified":v,**resolved.get(k,{"decision":"unresolved"})}
                    for k,v in sorted(found.items())],"counts":public})
    progress["goScopePhase"]="complete"
    return public


def original_work_marker(raw,stderr):
    # Go1.27.5 testflag.go sets BuildJSON for -json by default; action.go
    # sends WORK through the default printer, and load/printer.go emits a
    # global build-output event on stdout (not the test's stderr).
    markers=[]
    for line in bounded(raw,2*1024**2).splitlines():
        event=strict(line)
        need(type(event) is dict)
        output=event.get("Output")
        if event.get("Action")=="build-output" and isinstance(output,str) and output.startswith("WORK="):
            need(set(event)=={"ImportPath","Action","Output"} and event["ImportPath"]==""
                 and output.endswith("\n") and output.count("\n")==1 and "\r" not in output)
            markers.append(output[5:-1])
    # No text fallback: this exact original invocation has JSON build output.
    # Refuse ambiguous input rather than selecting a path from arbitrary test text.
    status=bounded(stderr,4*1024**2).decode("utf8")
    need(len(markers)==1 and not any(line.startswith("WORK=") for line in status.splitlines()))
    return markers[0]


def retained_test_links(test_dir,raw,stderr,go,env,source,root_coord,downloads):
    # The original go test invocation with -work retains its own actual executable.
    # No new compilation/test or arbitrary runner paths are used here.
    work=Path(original_work_marker(raw,stderr));need(work.is_absolute() and work.resolve(strict=True)==work and work.parent==test_dir)
    need(re.fullmatch(r"go-build[0-9]+",work.name) and work.is_dir())
    name=root_coord[0].rsplit("/",1)[-1]+".test"
    files=[f for f in work.glob("b*/"+name) if f.is_file()]
    need(len(files)==1 and files[0].resolve(strict=True)==files[0] and not files[0].is_symlink())
    binary=files[0];first=ordinary(binary,stat.S_ISREG)
    need(first.st_nlink==1 and 0<first.st_size<=128*1024**2)
    binary_sha=bounded(binary,128*1024**2,first.st_size,only_hash=True)
    with binary.open("rb") as f:
        need(cross(ident(os.fstat(f.fileno())))==cross(ident(first)) and f.read(4)==b"\x7fELF")
    need(ident(ordinary(binary,stat.S_ISREG))==ident(first))
    proc=subprocess.run([go,"version","-m",str(binary)],cwd=source,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30)
    need(proc.returncode==0 and len(proc.stdout)<=128*1024 and not proc.stderr)
    need(ident(ordinary(binary,stat.S_ISREG))==ident(first)
         and bounded(binary,128*1024**2,first.st_size,only_hash=True)==binary_sha
         and ident(ordinary(binary,stat.S_ISREG))==ident(first))
    lines=proc.stdout.decode("utf8").splitlines();need(bool(lines) and lines[0].endswith(": go1.27.5"))
    rows=[line.strip().split("\t") for line in lines[1:]]
    need([r for r in rows if r[0]=="path"]==[["path",root_coord[0]+".test"]] and
         [r for r in rows if r[0]=="mod"]==[["mod",root_coord[0],"(devel)"]])
    linked={};settings={}
    # Go1.27.5 cmd/go/internal/load/pkg.go setBuildInfo emits these
    # keys; GetArchEnv is GOAMD64 for this actual amd64 invocation.
    valid_settings={"-asan","-asmflags","-buildmode","-compiler","-gccgoflags","-gcflags","-ldflags",
        "-cover","-msan","-race","-tags","-trimpath","DefaultGODEBUG","CGO_ENABLED","CGO_CFLAGS",
        "CGO_CPPFLAGS","CGO_CXXFLAGS","CGO_LDFLAGS","GOARCH","GOEXPERIMENT","GOFIPS140","GOOS",
        "GOAMD64","vcs","vcs.revision","vcs.time","vcs.modified"}
    for r in rows:
        if r[0]=="dep":
            need(len(r)==4 and r[1] not in linked and (r[1],r[2]) in downloads and r[3]==downloads[r[1],r[2]]["Sum"])
            linked[r[1]]=r[2:]
        elif r[0]=="build":
            need(len(r)==2)
            key,sep,value=r[1].partition("=")
            need(sep=="=" and key in valid_settings and key not in settings)
            settings[key]=value
        elif r[0] not in ("path","mod"):need(False)
    need(linked and settings.get("CGO_ENABLED")=="1" and settings.get("GOOS")=="linux" and settings.get("GOARCH")=="amd64" and settings.get("-race")=="true")
    return linked,{"actualOriginalTestELFSHA256":binary_sha,"actualOriginalTestELFBytes":first.st_size,
                   "actualGoBuildInfoSHA256":raw_sha(proc.stdout),"linkedModuleCount":len(linked),"actualOriginalTestBuildInfo":True}

def cache_dict(rows,coord_key):
    result={}
    for row in rows:
        coord=tuple(row[coord_key]);need(len(coord)==2 and coord not in result);result[coord]=row["files"]
    return result


def toxiproxy_main(raw_exit,progress):
    progress["goScopePhase"]="helper-inputs"
    work=Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)/"b2-fault-proxy"
    archive=work.parent/"campuseats-go1.27.5.linux-amd64.tar.gz"
    out=ROOT/".local/security/resolved/toxiproxy-build";need(out.resolve(strict=True)==out)
    spec=read_json(ROOT/"scripts/test-fixtures/toxiproxy-source.json");profile=read_json(ROOT/"scripts/test-fixtures/toxiproxy-maintenance.json")
    declared={(x["module"],x["version"]):x for x in profile["selected"]}
    roles=read_json(out/"build-inputs.json");built=read_json(out/"built.json");tests=read_json(out/"upstream-tests.json");source=roles["source"]
    progress["goScopePhase"]="source-binding"
    hosted_source("toxiproxy",source)
    progress["goScopePhase"]="helper-inputs"
    need(built["source"]==source==tests["source"] and tests["exit"]==0 and tests["testsPassed"]>=176 and roles["distribution"]==spec["tool"]==built["compiler"])
    progress["goScopePhase"]="authenticated-downloads"
    downloads={}
    for r in roles["downloads"]:
        coord=tuple(r["module"]);need(coord not in downloads);downloads[coord]={k:v for k,v in r.items() if k!="module"}
    need(set(declared)==set(downloads))
    for coord,r in declared.items():
        need(downloads[coord]=={"Sum":r["sum"],"GoModSum":r["modSum"],"archiveSha256":r["zipSha256"],"goModSha256":r["modSha256"]})
    root=(spec["module"],spec["version"]);after=cache_dict(roles["cacheAfterTestsAndInstalls"],"module")
    need(after[root]["zip"]["sha256"]==spec["sourceArchiveSha256"] and after[root]["ziphash"]["sum"]==spec["sourceSum"])
    progress["goScopePhase"]="actual-helper-executables"
    link={}
    need(set(built["buildInfo"])==set(spec["binary"]))
    for name,b in built["buildInfo"].items():
        need(b["actualMain"]==[root[0],"(devel)"] and b["compiler"]=="go1.27.5" and b["package"]==spec["binary"][name]["package"])
        for n,x in b["linked"].items():need(link.setdefault(n,x)==x)
    return evaluate("toxiproxy",source,work,archive,work/"go",out/"build-inputs.cdx.json",out/"public-module-advisories",raw_exit,downloads,
        cache_dict(roles["cacheBeforeTestsAndInstalls"],"module"),after,roles["normalCompilePackages"],roles["raceTestPackages"],link,root,spec["sourceArchiveSha256"],spec["sourceSum"],progress=progress)


def main():
    cli=argparse.ArgumentParser();cli.add_argument("--raw-exit",type=int,required=True);args=cli.parse_args()
    progress={"goScopePhase":"helper-inputs"}
    try:
        result=toxiproxy_main(args.raw_exit,progress);print(json.dumps(result,sort_keys=True));return 1 if result["goUnresolved"] else 0
    except (OSError,ValueError,KeyError,TypeError,RuntimeError,subprocess.SubprocessError):
        print(json.dumps(unavailable(progress),sort_keys=True));return 1


if __name__=="__main__":raise SystemExit(main())
