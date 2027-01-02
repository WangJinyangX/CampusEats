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
from time import monotonic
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

MYBATIS_EXACT_APPROVAL="183bd089e9889447eee208296d8a2982a1f520385585d730fe5d934f337db4b4"


def mybatis_core_rebind(scope,spec,raw,policy,project):
    """Reconstruct the old exact profile for one reviewed official core update.

    No other artifact, metadata, classpath, embedded implementation, or source
    change is accepted. The current application is proved by the original
    collect/bind/package/observations and real lifecycle, not an invented hash.
    Call only after current physical observations and complete original queries.
    """
    approval=policy.get("approvedMybatisCoreMaintenance")
    if approval is None:
        return None

    def need(ok,phase):
        if not ok:raise ValueError("MyBatis exact maintenance mismatch: "+phase)

    need(record(approval)==MYBATIS_EXACT_APPROVAL
         and approval["oldOwnedInputs"]==policy["profile"]["ownedInputs"]
         and project==approval["newOwnedInputs"], "source-role")
    old=approval["oldCore"];new=approval["newCore"]
    family="org.mybatis:mybatis";parent="org.mybatis:mybatis-parent"
    oldsha=old["jarSha256"];newsha=new["jarSha256"]
    def core_row(c,kind):
        ver=c["version"]
        return {"role":"resolver","path":f"org/mybatis/mybatis/{ver}/mybatis-{ver}.{kind}",
                "family":family,"version":ver,"sha256":c[kind+"Sha256"]}
    def parent_row(c):
        ver=c["parentVersion"]
        return {"role":"resolver","path":f"org/mybatis/mybatis-parent/{ver}/mybatis-parent-{ver}.pom",
                "family":parent,"version":ver,"sha256":c["parentPomSha256"]}
    old_core=[core_row(old,"jar"),core_row(old,"pom")]
    new_core=[core_row(new,"jar"),core_row(new,"pom")]
    old_parent=parent_row(old);new_parent=parent_row(new)
    ledger=scope["ledger"];bykey={(row["role"],row["path"]):row for row in ledger}
    need(len(bykey)==len(ledger), "duplicate-material")
    def present(row):
        return bykey.get((row["role"],row["path"]))
    # Upstream parent metadata may already be needed by another dependency.
    # Both candidate historical parent variants below must match exactly one
    # previously reviewed whole ledger digest; no extra artifact can disappear.
    need(all(present(r)==r for r in [*new_core,new_parent])
         and present(old_core[0]) is None
         and present(old_core[1]) in (None,old_core[1])
         and present(old_parent) in (None,old_parent), "official-core-and-parent-material")
    known_keys={(r["role"],r["path"]) for r in [*old_core,*new_core,old_parent,new_parent]}
    common=[r for r in ledger if (r["role"],r["path"]) not in known_keys]
    # Require exactly the official current binary index and no old binary.
    archives=dict(scope["archives"])
    need(newsha in archives and archives[newsha]==new["archiveIndex"]
         and oldsha not in archives, "official-current-binary")
    del archives[newsha];archives[oldsha]=old["archiveIndex"]
    test=scope["testClasspath"]
    need(sum(r["sha256"]==newsha for r in test)==1
         and not any(r["sha256"]==oldsha for r in test), "actual-test-library")
    normalized_test=[dict(r,sha256=oldsha) if r["sha256"]==newsha else r for r in test]
    pkg=scope["packagedInputs"];ordinary=dict(pkg["ordinary"]);packaged=dict(pkg["packaged"])
    oldpath="BOOT-INF/lib/mybatis-"+old["version"]+".jar"
    newpath="BOOT-INF/lib/mybatis-"+new["version"]+".jar"
    nested=scope["application"]["index"]["nested"]
    need(ordinary.get(newsha)==[family,new["version"]] and oldsha not in ordinary
         and packaged.get(newpath)==newsha and oldpath not in packaged
         and sum(x["path"]==newpath and x["sha256"]==newsha and x["index"]==new["archiveIndex"] for x in nested)==1
         and not any(x["sha256"]==oldsha for x in nested)
         and pkg["applicationSha256"]==scope["application"]["sha256"],
         "actual-packaged-library")
    del ordinary[newsha];ordinary[oldsha]=[family,old["version"]]
    del packaged[newpath];packaged[oldpath]=oldsha
    need(project_binaries(scope)["reactors"]==policy["projectBinaries"]["reactors"],
         "unchanged-reactor-bytes")
    # All original queries/physical descriptor observations execute first.
    # The new application digest is recorded, while only the allowed jar and
    # exact vendor POM/parent identities are reversed for historical comparison.
    variant=dict(scope,archives=archives,testClasspath=normalized_test,
                 packagedInputs=dict(pkg,ordinary=ordinary,packaged=packaged))
    matches=[]
    for retained_new_parent in (False,True):
        prior=[*common,*old_core,old_parent]+([new_parent] if retained_new_parent else [])
        variant["ledger"]=prior
        coords={(r["family"],r["version"]) for r in prior if r["role"]=="resolver"}
        coords.update((r["group"]+":"+r["name"],r["version"]) for r in scope["embedded"])
        if len(coords)==policy["queriedCoordinates"] and profile(variant,spec,raw,approval["oldOwnedInputs"])==policy["profile"]:
            matches.append(retained_new_parent)
    need(len(matches)==1, "whole-prior-profile")
    return {"schema":"campuseats-actual-mybatis-core-exact-maintenance-v1",
            "approvalSha256":MYBATIS_EXACT_APPROVAL,
            "source":scope["source"],"actualOwnedInputs":project,
            "normalizedHistoricalProfileSha256":record(policy["profile"]),
            "actualProfileSha256":record(profile(scope,spec,raw,project)),
            "actualApplicationSha256":scope["application"]["sha256"],
            "actualCoreJarSha256":newsha,"actualCorePomSha256":new["pomSha256"],
            "officialEmbeddedOgnl":approval["officialEmbeddedOgnl"],
            "historicalParent53AlreadyPresent":matches[0],
            "actualCoordinates":raw["coordinatesChecked"],"actualRawPairs":raw["advisoryPackagePairs"],
            "unchangedReactors":True,"actualPhysicalClosureReviewed":True}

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


# The public projection is bounded and never contains dependency names, raw records,
# hashes of private artifacts, paths, exceptions, or free text. It is not a gate.
PUBLIC_PROFILE_FIELDS=("upstreamRules","ownedInputs","advisoryPairs","artifactLedger",
    "externalArchives","embeddedImplementations","executedPluginGoals","actualTestJars",
    "runtimeLibraries","metadataOnlyStarters","packagingTool","packagedMembers")

def mismatch_public_context(env,revision):
    return (env.get("GITHUB_ACTIONS")=="true" and env.get("RUNNER_ENVIRONMENT")=="github-hosted"
            and env.get("RUNNER_OS")=="Linux" and env.get("GITHUB_REPOSITORY")=="WangJinyangX/CampusEats"
            and env.get("GITHUB_JOB")=="verify" and env.get("GITHUB_EVENT_NAME")=="pull_request"
            and env.get("GITHUB_REF")=="refs/pull/26/merge" and env.get("GITHUB_SHA")==revision
            and bool(SOURCE.fullmatch(revision)))

def mismatch_public(raw,scope,spec,policy,project,scanner_exit,revision,raw_files,report,upstream,env):
    if not mismatch_public_context(env,revision) or raw["revision"]!=revision or scope["source"]!=revision:
        return None
    run=env.get("GITHUB_RUN_ID","");attempt=env.get("GITHUB_RUN_ATTEMPT","")
    if not re.fullmatch(r"[1-9][0-9]{0,15}",run) or not re.fullmatch(r"[1-9][0-9]{0,2}",attempt):
        return None
    if int(run)>2**53-1:
        return None
    count=raw["advisoryPackagePairs"];coordinates=raw["coordinatesChecked"]
    if (type(scanner_exit) is not int or scanner_exit not in (0,1) or bool(count)!=(scanner_exit==1)
            or any(type(v) is not int or not 0<=v<=1000000 for v in (count,coordinates))
            or type(raw_files) is not int or not 1<=raw_files<=100
            or policy["format"]!="campuseats-reviewed-maven-material-v1"):
        return None
    fields=set(PUBLIC_PROFILE_FIELDS)
    expected=policy["profile"];actual=profile(scope,spec,raw,project)
    if (set(expected)!=fields or set(actual)!=fields or
            any(not isinstance(v,str) or not HEX.fullmatch(v) for v in (*expected.values(),*actual.values()))):
        return None
    binaries=project_binaries(scope); approved=policy["projectBinaries"]
    def binary_shape(obj):
        return (isinstance(obj,dict) and set(obj)=={"application","reactors"}
                and isinstance(obj["application"],str) and bool(HEX.fullmatch(obj["application"]))
                and isinstance(obj["reactors"],list) and len(obj["reactors"])==2
                and all(isinstance(m,dict) and set(m)=={"module","version","sha256"}
                        and isinstance(m["version"],str) and bool(re.fullmatch(r"[0-9A-Za-z.+-]{1,60}",m["version"]))
                        and isinstance(m["sha256"],str) and bool(HEX.fullmatch(m["sha256"])) for m in obj["reactors"])
                and [m["module"] for m in obj["reactors"]]==["campuseats-api","campuseats-common"])
    if not binary_shape(binaries) or not binary_shape(approved):
        return None
    same={name:actual[name]==expected[name] for name in PUBLIC_PROFILE_FIELDS}
    pairs=report["reviewableExactDescriptorPairs"]
    if not isinstance(pairs,list) or len(pairs)>1000000 or any(not isinstance(x,dict) or not isinstance(x.get("advisory"),str) for x in pairs):
        return None
    ids={x["advisory"] for x in pairs};accepted=policy["completeOfficialContents"]
    ids_match=(len(ids)==23 and ids==set(spec["publishedAdvisories"])==set(accepted)
               and all(IDS.fullmatch(i) and isinstance(accepted[i],str) and HEX.fullmatch(accepted[i]) for i in ids))
    count_match=type(policy["rawAdvisoryPairs"]) is int and count==policy["rawAdvisoryPairs"]==41
    coordinates_match=type(policy["queriedCoordinates"]) is int and coordinates==policy["queriedCoordinates"]==629
    descriptors_match=len(pairs)==count
    checked=None; status="not_checked"
    # Do not query unknown/new IDs or infer a finding from a count. This is only
    # the exact old reviewed public set bound to complete current raw batches.
    if (not same["ownedInputs"]
            and expected["ownedInputs"]=="828a9d1e0d28824b985437dbfa263a6a3580c2da902f23ebb0c67cb77b33ba72"
            and actual["ownedInputs"]=="ba46b40a503bb2d3045b17696f47410cd7d7736b0fc5d305e0b2ba62baec2caf"
            and all(value for key,value in same.items() if key!="ownedInputs")
            and binaries==approved and count_match and coordinates_match and descriptors_match and ids_match):
        checked=0;status="all_match";deadline=monotonic()+180
        for ident in sorted(ids):
            if monotonic()>=deadline:
                status="unavailable";break
            try:
                physical=upstream(ident)
            except (ValueError, OSError, RuntimeError):
                status="unavailable";break
            if not isinstance(physical,bytes) or not 0<len(physical)<=2*1024*1024:
                status="unavailable";break
            try:
                metadata(spec,ident,physical,accepted[ident])
            except (ValueError,KeyError,TypeError,UnicodeError):
                status="mismatch";break
            checked+=1
        if status=="all_match" and checked!=23:
            return None
    return {"schema":"campuseats-maven-mismatch-counts-v1","source":revision,"run":int(run),"attempt":int(attempt),
            "originalGatePassed":False,"profileMatches":same,"applicationMatches":binaries["application"]==approved["application"],
            "reactorsMatch":binaries["reactors"]==approved["reactors"],"rawScannerExit":scanner_exit,
            "coordinates":coordinates,"rawPairs":count,"completeRawBatches":raw_files,
            "rawPairCountMatches":count_match,"coordinateCountMatches":coordinates_match,
            "exactDescriptorCountMatches":descriptors_match,"reviewedAdvisoryIdsMatch":ids_match,
            "officialStatus":status,"officialRecordsMatched":checked}

def emit_mismatch_public(make,env,revision):
    if not mismatch_public_context(env,revision):
        return
    try:public=make()
    except Exception:public=None
    if public is None:
        public={"schema":"campuseats-maven-mismatch-counts-v1","projectionAvailable":False,
                "reason":"invalid-or-unavailable-fixed-shape","originalGatePassed":False}
    print(json.dumps(public,sort_keys=True,separators=(",",":")))

def adjudicate(raw,scope,spec,policy,project,scanner_exit,revision,raw_files,upstream,save_verified=None,on_mismatch=None):
    if not SOURCE.fullmatch(revision) or revision!=raw["revision"] or scope["source"]!=revision or scanner_exit not in (0,1):
        raise ValueError("Incomplete scan or wrong candidate")
    count=raw["advisoryPackagePairs"]
    if bool(count)!=(scanner_exit==1):raise ValueError("Raw findings exit code is inconsistent")
    report=observations(raw,scope,spec)
    # Even if an upstream ID vanishes, do not carry the historical classification onto
    # different bytes/results. An intentional change of this policy gets independent review.
    exact_original=(policy["profile"]==profile(scope,spec,raw,project)
                    and policy["projectBinaries"]==project_binaries(scope)
                    and raw["coordinatesChecked"]==policy["queriedCoordinates"])
    maintenance=None
    if not exact_original and policy.get("approvedMybatisCoreMaintenance"):
        try:
            maintenance=mybatis_core_rebind(scope,spec,raw,policy,project)
        except (ValueError,KeyError,TypeError) as problem:
            # Fixed local phase only, no raw coordinate, path or private bytes.
            reason=str(problem)
            if mismatch_public_context(os.environ,revision) and reason in {
                    "MyBatis exact maintenance mismatch: "+x for x in
                    ("source-role","duplicate-material","official-core-and-parent-material",
                     "official-current-binary","actual-test-library","actual-packaged-library",
                     "unchanged-reactor-bytes","whole-prior-profile")}:
                print(json.dumps({"schema":"campuseats-mybatis-core-maintenance-mismatch-v1",
                                  "reason":reason,"originalGatePassed":False},separators=(",",":")))
    if (policy["format"]!="campuseats-reviewed-maven-material-v1" or
            not (exact_original or maintenance is not None) or count!=policy["rawAdvisoryPairs"]
            or len(report["reviewableExactDescriptorPairs"])!=count or not raw_files):
        failure="Physical input or original finding set changed; do not inherit previous review"
        if on_mismatch is not None:
            # Report the same original gate failure without propagating a diagnostic exception.
            try:on_mismatch(report)
            except Exception:
                raise ValueError(failure) from None
        raise ValueError(failure)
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
            **({"currentMybatisCoreMaintenance":maintenance} if maintenance is not None else {}),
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
    project=owned_source(Path.cwd(),a.revision);batches=queries(a.bom,raw,a.directory)
    def on_mismatch(report):
        emit_mismatch_public(lambda:mismatch_public(
            raw,scope,spec,policy,project,a.raw_exit,a.revision,batches,report,get_and_preserve,os.environ),
            os.environ,a.revision)
    result=adjudicate(raw,scope,spec,policy,project,a.raw_exit,a.revision,batches,get_and_preserve,save_verified,on_mismatch)
    with a.out.open("xb") as f:f.write(canonical(result))
    print("Original Maven scanner exit",a.raw_exit,"raw pairs",result["rawPairs"],"exactly inapplicable",result["exactNotApplicablePairs"],
          "unresolved/physical",result["applicableOrUnknownPairs"],"; not a release authorization")
if __name__=="__main__":main()
