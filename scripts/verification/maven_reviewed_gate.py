"""Match complete raw OSV evidence and physical inputs against the reviewed B2 decision.

This is a candidate-specific applicability check, not an ignored advisory ID.
All raw OSV evidence/exit statuses and any failure remain available separately.
"""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from urllib.request import Request, build_opener

from audit_maven_advisories import NoRedirect, public_coords
from maven_binary_scope import canonical, sha
from review_maven_descriptors import observations

IDS=re.compile(r"GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}")
HEX=re.compile(r"[0-9a-f]{64}")
SOURCE=re.compile(r"[0-9a-f]{40}")
# These source roots own every compiled project module and the build's project configuration;
# the classifier separately rebinds the actual authoritative JARs, plugins and test runner.
BUILD_INPUTS=("pom.xml",".mvn","mvnw","mvnw.cmd","campuseats-api","campuseats-common","campuseats-server","scripts/test-fixtures")

def read(p):return json.loads(p.read_bytes())
def record(obj):return sha(canonical(obj))

def owned_source(root,revision):
    if not SOURCE.fullmatch(revision):raise ValueError("Unknown revision")
    raw=subprocess.run(["git","-C",str(root),"ls-tree","-rz",revision,"--",*BUILD_INPUTS],check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE).stdout
    members=raw.split(b"\x00");names=set()
    if not raw or members[-1]!=b"":raise ValueError("Incomplete project input tree")
    for line in members[:-1]:
        ident,name=line.split(b"\t",1);mode,kind,oid=ident.split();name=name.decode()
        if (kind!=b"blob" or mode not in (b"100644",b"100755") or not SOURCE.fullmatch(oid.decode()) or
                not any(name==p or name.startswith(p+"/") for p in BUILD_INPUTS) or name in names):
            raise ValueError("Unexpected project source tree")
        names.add(name)
    if not {"pom.xml","campuseats-api/pom.xml","campuseats-common/pom.xml","campuseats-server/pom.xml"}.issubset(names):
        raise ValueError("Missing compiled project sources")
    return sha(raw)

def profile(scope,spec,raw,project):
    mods=scope["reactorModules"];p=scope["packagedInputs"]
    def material(ident):
        # The JSON identity is a tagged array: a project component has module and version,
        # whereas external material has one content digest. Arrays sort and serialize
        # identically to the historical tuple representation without ambiguous tuple arity.
        if ident in mods:return ["project",mods[ident]["module"],mods[ident]["version"]]
        return ["external",ident]
    return {
        "upstreamRules":record(spec),"ownedInputs":project,"advisoryPairs":record(raw["affected"]),
        "artifactLedger":record(sorted(scope["ledger"],key=canonical)),
        "externalArchives":record(scope["archives"]),"embeddedImplementations":record(scope["embedded"]),
        "executedPluginGoals":record(sorted(scope["pluginGoals"],key=canonical)),
        "actualTestJars":record(sorted(material(row["sha256"]) for row in scope["testClasspath"])),
        "runtimeLibraries":record(sorted((material(k),v) for k,v in p["ordinary"].items())),
        "metadataOnlyStarters":record(p["metadataOnlyStarters"]),"packagingTool":record(p["packagingOnly"]),
        "packagedMembers":record(sorted((k,material(v)) for k,v in p["packaged"].items())),
    }

def project_binaries(scope):
    # The separately reproduced application includes these exact two reactor archives.
    # Preserve the original raw results but require a new review on any byte change.
    application=scope["application"]["sha256"]
    if not HEX.fullmatch(application):raise ValueError("Invalid application material identity")
    reactors=[]
    for digest,item in scope["reactorModules"].items():
        if not HEX.fullmatch(digest):raise ValueError("Invalid reactor material identity")
        reactors.append({"module":item["module"],"version":item["version"],"sha256":digest})
    if sorted(v["module"] for v in reactors)!=["campuseats-api","campuseats-common"]:
        raise ValueError("Incomplete or duplicated reactor material identity")
    return {"application":application,"reactors":sorted(reactors,key=lambda v:v["module"])}

def queries(bom,raw,folder):
    coords=public_coords(read(bom)["components"],"Maven")
    if raw["bomSha256"]!=sha(bom.read_bytes()) or raw["coordinatesChecked"]!=len(coords):
        raise ValueError("Raw scan and fresh physical inventory disagree")
    found={};num=0
    for offset in range(0,len(coords),80):
        pending=[(k,None) for k in coords[offset:offset+80]]
        while pending:
            num+=1
            if num>100:raise ValueError("Unbounded original pagination")
            req=read(folder/f"request-{num}.json");res=read(folder/f"response-{num}.json")["results"]
            expected=[{"package":{"ecosystem":"Maven","name":n},"version":v,**({"page_token":tok} if tok else {})} for (n,v),tok in pending]
            if req!={"queries":expected} or len(res)!=len(expected):raise ValueError("Missing original query coverage")
            following=[]
            for (key,old),entry in zip(pending,res):
                if not isinstance(entry,dict) or "error" in entry:raise ValueError("Unresolved original response")
                ledger=found.setdefault(key,{})
                for hit in entry.get("vulns",[]):
                    ident=hit["id"];upd=hit["modified"]
                    if (not isinstance(ident,str) or not isinstance(upd,str) or (ident in ledger and ledger[ident]!=upd)):
                        raise ValueError("Inconsistent original advisory evidence")
                    ledger[ident]=upd
                token=entry.get("next_page_token")
                if token:
                    if old==token:raise ValueError("Repeated cursor")
                    following.append((key,token))
            pending=following
    reqfiles={k.name for k in folder.glob("request-*.json")};resfiles={k.name for k in folder.glob("response-*.json")}
    if reqfiles!={f"request-{n}.json" for n in range(1,num+1)} or resfiles!={f"response-{n}.json" for n in range(1,num+1)}:
        raise ValueError("Unexpected additional or missing raw query data")
    expected=[{"package":n,"version":v,"advisories":hits} for (n,v),hits in sorted(found.items()) if hits]
    if expected!=raw["affected"] or sum(len(x["advisories"]) for x in expected)!=raw["advisoryPackagePairs"]:
        raise ValueError("Raw results do not match the retained batches")
    return num

def official_contents(blob):
    def unique(items):
        obj={}
        for key,value in items:
            if key in obj:raise ValueError("Duplicate official JSON field")
            obj[key]=value
        return obj
    def unexpected_number(_):
        # None of the 23 reviewed records contains a JSON numeric scalar. Do not
        # permit float coalescence, ambiguous non-finite tokens, or new numeric data.
        raise ValueError("Unreviewed numeric field in official JSON")
    return json.loads(blob.decode("utf-8"),object_pairs_hook=unique,parse_constant=unexpected_number,
                      parse_int=unexpected_number,parse_float=unexpected_number)

def metadata(spec,ident,physical,expected):
    rule=spec["publishedAdvisories"][ident]
    if not IDS.fullmatch(ident) or not HEX.fullmatch(rule["rawOfficialRecordSha256"]) or not HEX.fullmatch(expected):
        raise ValueError("Unknown approved upstream identity")
    doc=official_contents(physical);actual=record(doc)
    if actual!=expected or doc["id"]!=ident or doc.get("withdrawn") or doc["modified"]!=rule["modified"]:
        raise ValueError("Changed official advisory contents require fresh review")
    return {"endpoint":"https://api.osv.dev/v1/vulns/"+ident,"reviewedRawSha256":rule["rawOfficialRecordSha256"],
            "receivedRawSha256":sha(physical),"fullContentsSha256":actual,"bytes":len(physical),
            "modified":doc["modified"],"observedUtc":datetime.now(timezone.utc).isoformat()}

def fetch(ident):
    if not IDS.fullmatch(ident):raise ValueError("Only exact pre-reviewed public advisory IDs")
    url="https://api.osv.dev/v1/vulns/"+ident
    with build_opener(NoRedirect()).open(Request(url,headers={"User-Agent":"CampusEats-authorized-public-record-recheck"}),timeout=40) as res:
        if res.status!=200 or res.geturl()!=url:raise ValueError("Official metadata unavailable")
        raw=res.read(2*1024*1024+1)
        if len(raw)>2*1024*1024:raise ValueError("Overlarge official response")
        return raw

def adjudicate(raw,scope,spec,policy,project,scanner_exit,revision,raw_files,upstream,save_verified=None):
    if not SOURCE.fullmatch(revision) or revision!=raw["revision"] or scope["source"]!=revision or scanner_exit not in (0,1):
        raise ValueError("Incomplete scan or wrong candidate")
    count=raw["advisoryPackagePairs"]
    if bool(count)!=(scanner_exit==1):raise ValueError("Raw findings exit code is inconsistent")
    report=observations(raw,scope,spec)
    # Even if an upstream ID vanishes, do not carry the historical classification onto
    # different bytes/results. An intentional change of this policy gets independent review.
    if (policy["format"]!="campuseats-reviewed-maven-material-v1" or
            policy["profile"]!=profile(scope,spec,raw,project) or policy["projectBinaries"]!=project_binaries(scope) or count!=policy["rawAdvisoryPairs"]
            or raw["coordinatesChecked"]!=policy["queriedCoordinates"] or
            len(report["reviewableExactDescriptorPairs"])!=count or not raw_files):
        raise ValueError("Physical input or original finding set changed; do not inherit previous review")
    ids={x["advisory"] for x in report["reviewableExactDescriptorPairs"]}
    if not ids or ids!=set(spec["publishedAdvisories"]):raise ValueError("Unreviewed upstream finding set")
    accepted=policy["completeOfficialContents"]
    if set(accepted)!=ids:raise ValueError("Unbound reviewed public record")
    bindings={}
    for ident in sorted(ids):
        physical=upstream(ident)
        bindings[ident]=metadata(spec,ident,physical,accepted[ident])
        # Only content proven identical in every field to this exact public source
        # may be added to the existing protected archive. Unmatched data stays private.
        if save_verified is not None:save_verified(ident,physical)
    return {**report,"evidenceStatus":"Current physical classification; independent final-candidate review remains mandatory.",
            "officialPublicRecordBindings":bindings,"rawScannerExit":scanner_exit,"completeRawBatches":raw_files,"officialAdvisoryRecordsRechecked":len(ids),
            "rawAdvisoryPairs":count,"exactNotApplicablePairs":count,"applicableOrUnknownPairs":0,
            "currentApplicationSha256":scope["application"]["sha256"],"approvedClosureProfileSha256":record(policy["profile"]),
            "checkedUtc":datetime.now(timezone.utc).isoformat()}

def main():
    p=argparse.ArgumentParser()
    for k in ("directory","scope","spec","policy","bom","out"):p.add_argument("--"+k,type=Path,required=True)
    p.add_argument("--raw-exit",type=int,required=True);p.add_argument("--revision",required=True);a=p.parse_args()
    raw=read(a.directory/"result.json");scope=read(a.scope);spec=read(a.spec);policy=read(a.policy)
    temp_root=Path(os.environ.get("RUNNER_TEMP") or tempfile.gettempdir()).resolve(strict=True)
    if temp_root==Path.cwd() or temp_root.is_relative_to(Path.cwd()):
        raise ValueError("Unverified official response must not enter the checkout")
    private=Path(tempfile.mkdtemp(prefix="campuseats-official-recheck-",dir=temp_root))
    def get_and_preserve(ident):
        physical=fetch(ident)
        with (private/(ident+".json")).open("xb") as f:f.write(physical)
        return physical
    original_dir=a.out.parent/"verified-official-maven-advisories"
    original_dir.mkdir(exist_ok=False)
    def save_verified(ident,physical):
        with (original_dir/(ident+".json")).open("xb") as f:f.write(physical)
    result=adjudicate(raw,scope,spec,policy,owned_source(Path.cwd(),a.revision),a.raw_exit,a.revision,queries(a.bom,raw,a.directory),get_and_preserve,save_verified)
    with a.out.open("xb") as f:f.write(canonical(result))
    print("Original Maven scanner exit",a.raw_exit,"raw pairs",result["rawPairs"],"exactly inapplicable",result["exactNotApplicablePairs"],
          "unresolved/physical",result["applicableOrUnknownPairs"],"; not a release authorization")
if __name__=="__main__":main()
