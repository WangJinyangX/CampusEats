"""Project only reviewed metadata into public output; raw reports remain in sealed evidence."""
import argparse
import hashlib
import json
from pathlib import Path
import re

SERVICES=("mysql","redis","server","web")
REV=re.compile(r"[a-f0-9]{40}")
HEX=re.compile(r"sha256:[a-f0-9]{64}")
VERSION=re.compile(r"[\w.+-]{1,100}")
PACKAGE=re.compile(r"[\w.-]+")

def digest(f):
    with f.open("rb") as s:return hashlib.file_digest(s,"sha256").hexdigest()
def read(p):
    if p.is_symlink() or not p.is_file():raise ValueError("Original is not a regular file")
    return json.loads(p.read_bytes())

def public_rows(rows):
    if not isinstance(rows,list) or sorted(x.get("service","") for x in rows)!=sorted(SERVICES):raise ValueError("Incomplete runtime set")
    out=[]
    for row in rows:
        if not HEX.fullmatch(row.get("imageId","")) or row.get("status") not in ("passed","failed"):
            raise ValueError("Runtime image identity/state unknown")
        # No raw errors, logs, filenames, registry credentials, URL, usernames, or titles.
        out.append({"service":row["service"],"imageId":row["imageId"],"status":row["status"]})
    return sorted(out,key=lambda r:r["service"])

def public_bom(raw):
    if raw.get("bomFormat")!="CycloneDX" or not raw.get("components"):raise ValueError("Runtime BOM incomplete")
    out=[]
    for c in raw["components"]:
        group,name,version=(c.get(x,"") for x in ("group","name","version"))
        if not all(PACKAGE.fullmatch(s) for s in (group,name)) or not VERSION.fullmatch(version):raise ValueError("Unreviewed package identity")
        purl=f"pkg:maven/{group}/{name}@{version}"
        if c.get("purl","").split("?")[0]!=purl:raise ValueError("Unexpected actual runtime component type")
        descriptor={"type":"library","group":group,"name":name,"version":version,"purl":purl}
        licenses=[]
        for item in c.get("licenses",[]):
            v=item.get("license",{}).get("id")
            if v and re.fullmatch(r"[A-Za-z0-9.+-]{1,100}",v):licenses.append({"license":{"id":v}})
        if licenses:descriptor["licenses"]=licenses
        out.append(descriptor)
    return {"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":out}

def write_new(path,value):
    with path.open("x",encoding="utf-8") as f:json.dump(value,f,sort_keys=True,separators=(",",":"));f.write("\n")

INPUT_REVIEW_SHA="7abb3aecdf25decf10c506169798148d9d6ad11be542d2acbeb085b466795c65"
INPUT_REVIEW_CLASS={"server-parent-0":"nondistributed-build-parent","web-parent-0":"nondistributed-build-parent",
                    "server-parent-1":"pre-maintenance-runtime-parent","web-parent-1":"pre-maintenance-runtime-parent",
                    "mysql-parent-0":"pre-maintenance-runtime-parent","redis-parent-0":"pre-maintenance-copied-binary-source-parent",
                    "redis-parent-1":"pre-maintenance-runtime-parent"}
LINKED_PARENT={"server":"server-parent-0","web":"web-parent-0","redis":"redis-parent-0"}
INPUT_HEX=re.compile(r"[a-f0-9]{64}")


def exact_input_review(scope,row):
    r=row.get("inputScopeReview")
    if not isinstance(r,dict):return False
    role=row.get("name")
    if (r.get("schema")!="campuseats-exact-input-role-scope-v1" or r.get("policySha256")!=INPUT_REVIEW_SHA
        or r.get("actualAccepted") is not True or r.get("notRawZero") is not True
        or r.get("requiresActualFinalQualification") is not True
        or type(row.get("originalRawGateExit")) is not int or row["originalRawGateExit"]!=1
        or type(r.get("originalGateExit")) is not int or r["originalGateExit"]!=1
        or not all(isinstance(r.get(k),str) and INPUT_HEX.fullmatch(r[k]) for k in ("rawReportSha256","gateSha256"))
        or not all(type(r.get(k)) is int and r[k]>=0 for k in ("rawCount","matchedKnownRows","pendingBakedJarRows","supplementalCount"))):return False
    if scope=="parents":
        kind=INPUT_REVIEW_CLASS.get(role)
        return (kind is not None and r.get("classification")==kind and row.get("status")=="reviewed-exact-"+kind
                and r.get("parentRole")==role and r["pendingBakedJarRows"]==0 and r["matchedKnownRows"]==r["rawCount"])
    if scope=="stages":
        if (role not in LINKED_PARENT or row.get("status")!="reviewed-exact-linked-stage-input"
            or r.get("classification")!="linked-stage-input" or r.get("parentRole")!=LINKED_PARENT[role]
            or not isinstance(r.get("copyIdentitySha256"),str) or not INPUT_HEX.fullmatch(r["copyIdentitySha256"])
            or r.get("originalBakedAndCopyGatesCompleted") is not True or type(r.get("actualBakedJarRows")) is not int):return False
        web_count=r.get("webStockMultiplicityRows",0)
        if type(web_count) is not int or not 0<=web_count<=3 or (web_count and (role!="web" or not isinstance(r.get("webStockMultiplicityProofSha256"),str) or not INPUT_HEX.fullmatch(r["webStockMultiplicityProofSha256"]))):return False
        dcloud=r.get("webDcloudRows",0)
        if type(dcloud) is not int or dcloud not in (0,16) or (dcloud and (role!="web" or not all(isinstance(r.get(k),str) and INPUT_HEX.fullmatch(r[k]) for k in ("webDcloudOwnerProofSha256","webDcloudH5ProofSha256")))):return False
        jar=r["actualBakedJarRows"]
        return (r["rawCount"]==r["matchedKnownRows"]+jar+dcloud and r["pendingBakedJarRows"]==jar
                and (jar==0 or (role=="server" and jar==2 and isinstance(r.get("bakedJarReviewSha256"),str)
                    and INPUT_HEX.fullmatch(r["bakedJarReviewSha256"]))))
    return False


def require_input_reviews_final(stages,parents,stage_rows,source,run,attempt):
    policy_path=Path(__file__).parent/"input-role-exact-review-r1.json"
    if digest(policy_path)!=INPUT_REVIEW_SHA:raise ValueError("Exact input review policy differs")
    policy=read(policy_path)
    if set(parents)!=set(INPUT_REVIEW_CLASS) or set(stage_rows)!=set(SERVICES):raise ValueError("Exact input review role set differs")
    for name,row in parents.items():
        ident=row.get("identity",{}); expected=policy["roles"][name]["identity"]
        if (ident.get("parent")!=expected["parent"] or ident.get("manifest")!=expected["parent"].split("@")[0]+"@"+expected["selectedManifest"]
            or ident.get("config")!=expected["config"] or ident.get("platform")!=expected["platform"]
            or ident.get("recipeSha256")!=expected["recipeSha256"]):raise ValueError("Exact parent identity differs")
        if exact_input_review("parents",row):
            review=row["inputScopeReview"]
            if review["rawCount"]!=policy["roles"][name]["rawCount"] or review["supplementalCount"]!=len(policy["roles"][name]["supplemental"]):raise ValueError("Exact parent findings coverage differs")
    final=read(stages.parent/"final"/"summary.json")
    if not isinstance(final,list) or len(final)!=4 or {r.get("service") for r in final}!=set(SERVICES):raise ValueError("Incomplete actual final images")
    final_rows={r["service"]:r for r in final}
    candidate=read(stages/"candidate-inputs.json")
    if not isinstance(candidate,list) or len(candidate)!=4 or {r.get("service") for r in candidate}!=set(SERVICES):raise ValueError("Incomplete actual candidate identities")
    candidate_rows={r["service"]:r for r in candidate}
    for name,row in stage_rows.items():
        ident=row.get("identity",{}); can=candidate_rows[name]; fin=final_rows[name]
        if (can.get("source")!=source or can.get("platform")!="linux/amd64"
            or not all(can.get(k)==ident.get(k) for k in ("stage","inputConfig","finalConfig","archiveSha256","recipeSha256"))
            or not isinstance(ident.get("finalConfig"),str) or not HEX.fullmatch(ident["finalConfig"])
            or fin.get("imageId")!=ident["finalConfig"] or fin.get("status")!="passed"
            or fin.get("sourceRevision")!=source or str(fin.get("run"))!=str(run) or str(fin.get("attempt"))!=str(attempt)
            or any(type(fin.get(k)) is not int or fin[k]!=0 for k in ("osScanExit","osSbomExit"))
            or (name=="server" and any(type(fin.get(k)) is not int or fin[k]!=0 for k in ("javaScanExit","javaGateExit")))
            or not (type(fin.get("osGateExit")) is int and (fin["osGateExit"]==0 or (name=="mysql" and fin["osGateExit"]==1
                and type(fin.get("mysqlReviewedGateExit")) is int and fin["mysqlReviewedGateExit"]==0
                and isinstance(fin.get("mysqlVendorResidualReview"),dict) and fin["mysqlVendorResidualReview"].get("actualAccepted") is True
                and fin["mysqlVendorResidualReview"].get("unresolvedCount")==0)))):raise ValueError("Actual final image gates or identity incomplete")
        if name in LINKED_PARENT:
            expected=policy["roles"][LINKED_PARENT[name]]
            if ident.get("recipeSha256")!=expected["identity"]["recipeSha256"]:raise ValueError("Exact linked stage recipe differs")
            copy_path=stages/"stages"/(name+"-copy-identity.json")
            copy=read(copy_path); copies=copy.get("copies",[])
            if (copy.get("stage")!=ident["inputConfig"] or copy.get("final")!=ident["finalConfig"]
                or len(copies)!=len(policy["stageCopiedEdges"][name])
                or {(c.get("source"),c.get("destination")) for c in copies}!={tuple(x) for x in policy["stageCopiedEdges"][name]}
                or not all(type(c.get("entries")) is int and c["entries"]>0 and isinstance(c.get("sha256"),str) and INPUT_HEX.fullmatch(c["sha256"]) for c in copies)):raise ValueError("Actual COPY evidence missing or differs")
            if exact_input_review("stages",row):
                review=row["inputScopeReview"]
                if digest(copy_path)!=review["copyIdentitySha256"] or review["matchedKnownRows"]>expected["rawCount"] or review["supplementalCount"]>len(expected["supplemental"]):raise ValueError("Exact linked input review changed")
                if review.get("webStockMultiplicityRows",0):
                    stock_path=stages/"stages"/"web-old-package-ownership.json"
                    stock=read(stock_path); exact=policy["webStageSpecificInheritedMultiplicity"]
                    if (digest(stock_path)!=review["webStockMultiplicityProofSha256"] or stock.get("schema")!="campuseats-web-stage-old-public-package-ownership-v1"
                        or stock.get("source")!=source or str(stock.get("run"))!=str(run) or str(stock.get("attempt"))!=str(attempt)
                        or stock.get("stage")!=ident["inputConfig"] or stock.get("final")!=ident["finalConfig"]
                        or stock.get("archiveSha256")!=ident["archiveSha256"] or stock.get("recipeSha256")!=ident["recipeSha256"]
                        or stock.get("actualThreeExactInheritedStockPhysical") is not True or stock.get("originalGateUnchanged") is not True
                        or stock.get("notRiskAcceptanceOfOldCoordinates") is not True
                        or stock.get("rawReportSha256")!=review["rawReportSha256"] or stock.get("gateSha256")!=review["gateSha256"]):raise ValueError("Actual exact Web stock multiplicity evidence differs")
                    for known in exact["threeExactRows"]:
                        name,version=known["stageTuple"][2:4]; found=stock.get("stockPackages",{}).get(name,{})
                        manifest=found.get("manifest",{}); owner=found.get("npmOwnerManifest",{})
                        if (found.get("path")!=known["stockPath"] or (manifest.get("name"),manifest.get("version"))!=(name,version)
                            or not INPUT_HEX.fullmatch(manifest.get("sha256","")) or type(manifest.get("bytes")) is not int or manifest["bytes"]<=0
                            or (owner.get("name"),owner.get("version"))!=("npm",exact["stockNpmVersion"])
                            or not INPUT_HEX.fullmatch(owner.get("sha256",""))):raise ValueError("Actual stock npm manifest evidence differs")
                if review.get("webDcloudRows",0):
                    owner_path=stages/"stages"/"web-old-package-ownership.json"
                    h5_path=stages/"stages"/"baked-web-h5-bundle-origin.json"
                    owner=read(owner_path); exact=policy["webStageDcloudExactBundledBuildScope"]
                    if (digest(owner_path)!=review["webDcloudOwnerProofSha256"] or owner.get("schema")!="campuseats-web-stage-old-public-package-ownership-v1"
                        or owner.get("source")!=source or str(owner.get("run"))!=str(run) or str(owner.get("attempt"))!=str(attempt)
                        or owner.get("stage")!=ident["inputConfig"] or owner.get("final")!=ident["finalConfig"]
                        or owner.get("archiveSha256")!=ident["archiveSha256"] or owner.get("recipeSha256")!=ident["recipeSha256"]
                        or owner.get("originalGateUnchanged") is not True or owner.get("notRiskAcceptanceOfOldCoordinates") is not True
                        or owner.get("rawReportSha256")!=review["rawReportSha256"] or owner.get("gateSha256")!=review["gateSha256"]
                        or len(owner.get("oldPackageDiagnostics",[]))!=4):raise ValueError("Current exact DCloud physical owner evidence differs")
                    for expected in exact["manifests"]:
                        matched=[v for v in owner["oldPackageDiagnostics"] if all(v.get(k)==expected[k] for k in ("purl","package","version"))]
                        if len(matched)!=1:raise ValueError("Missing exact bundled coordinate")
                        v=matched[0]
                        if (v.get("actualRawRows")!=expected["rawCount"] or v.get("inventoryMatchCounts")!=expected["inventoryMatchCounts"] or v.get("unresolvedOwner") is not False
                            or v.get("knownPublicLocationCount")!=1 or len(v.get("locations",[]))!=1):raise ValueError("Exact bundled inventory coverage differs")
                        loc=v["locations"][0]
                        if (loc.get("role")!="client" or loc.get("lockOwner")!=exact["currentOwner"] or loc.get("ownerExpectedVersion")!=exact["currentOwnerVersion"]
                            or loc.get("locationKind")!="fixed-package-manifest-locator"
                            or any(loc.get(k)!=expected[k] for k in ("actualOwnerManifest","actualOldManifest"))):raise ValueError("Actual bundled manifest identity differs")
                    edges=[c for c in copies if c.get("source")=="/workspace/frontend/client/dist/build/h5" and c.get("destination")=="/usr/share/nginx/html/app"]
                    h5=edges[0].get("h5BundleRoleProof",{}) if len(edges)==1 else {}
                    if (h5.get("schema")!="campuseats-actual-h5-bundle-copy-origin-v1" or h5.get("actualAccepted") is not True
                        or h5.get("stage")!=ident["inputConfig"] or h5.get("final")!=ident["finalConfig"] or h5.get("actualAllDeliveredJavaScriptCovered") is not True
                        or h5.get("notUniversalAbsenceOfCompilerInfluence") is not True
                        or type(h5.get("actualOwnerModules")) is not int or type(h5.get("actualModuleRecords")) is not int or not 0<=h5["actualOwnerModules"]<=h5["actualModuleRecords"]
                        or type(h5.get("actualQualifiedOtherOwnerModules")) is not int or h5["actualQualifiedOtherOwnerModules"]!=h5["actualOwnerModules"]
                        or any(type(h5.get(k)) is not int or h5[k]!=0 for k in ("actualUnqualifiedOwnerModules","actualOldSubtreeModules","actualDirectOwnerMarkers","actualUnboundJavaScript"))
                        or any(type(h5.get(k)) is not int or h5[k]<=0 for k in ("actualChunkCount","actualModuleRecords","actualLicenseBytes"))
                        or not INPUT_HEX.fullmatch(h5.get("actualLicenseSha256","")) or h5.get("receiptSha256")!=review["webDcloudH5ProofSha256"]
                        or digest(h5_path)!=review["webDcloudH5ProofSha256"]):raise ValueError("Actual same-COPY H5 bundle provenance differs")
                    graph=read(h5_path)
                    proofs=h5.get("actualOwnerModuleProofs"); modules=graph.get("ownerModuleRecords")
                    if (not isinstance(proofs,list) or not isinstance(modules,list) or len(proofs)!=h5["actualOwnerModules"]
                        or len(modules)!=len(proofs) or graph.get("ownerModules")!=len(proofs)):
                        raise ValueError("Actual public owner module provenance missing")
                    for module,proof in zip(modules,proofs):
                        name=proof.get("publicFile")
                        exact_vue_shared=name=="node_modules/@vue/shared/dist/shared.esm-bundler.js"
                        if (not isinstance(name,str) or not re.fullmatch(r"[A-Za-z0-9@._+\-]+(?:/[A-Za-z0-9@._+\-]+)*\.(?:js|mjs|cjs|ts|json)",name)
                            or any(part in (".","..") for part in name.split("/"))
                            or name.startswith(("lib/dom2/","lib/vapor/")) or (not exact_vue_shared and re.search(r"(?:^|/)(?:node_modules|vendor|bundled|bundle)(?:/|$)|\.min\.",name))
                            or module.get("kind")!="other-public-owner-module" or module.get("reason")!="exact-file-and-transformed-module-bound"
                            or any(proof.get(k)!=module.get(k) for k in ("publicFile","sourceBytes","sourceSha256","transformedBytes","transformedSha256","originalLength","renderedLength","oldMarkerCount"))
                            or not all(type(proof.get(k)) is int and 0<proof[k]<=256*1024 for k in ("sourceBytes","transformedBytes"))
                            or not all(type(proof.get(k)) is int and proof[k]>=0 for k in ("originalLength","renderedLength"))
                            or type(proof.get("oldMarkerCount")) is not int or proof["oldMarkerCount"]!=0
                            or not all(isinstance(proof.get(k),str) and INPUT_HEX.fullmatch(proof[k]) for k in ("sourceSha256","transformedSha256"))):
                            raise ValueError("Actual same-stage public owner module provenance differs")
                        if exact_vue_shared:
                            expected={"name":"@vue/shared","version":"3.4.21","manifestBytes":1082,
                                      "manifestSha256":"85a8b32bb4a95752a7f958c7668bd69d656823f6401b76cbbb5921b4144c264c"}
                            if (proof.get("nestedPublicPackage")!=expected or module.get("nestedPublicPackage")!=expected
                                or proof["sourceBytes"]!=20762 or proof["sourceSha256"]!="84052e948a75e01a987b726c7fafa042e0911348c22168252644bf9146f9cef9"):
                                raise ValueError("Exact nested Vue shared package provenance differs")
                        elif proof.get("nestedPublicPackage") is not None or module.get("nestedPublicPackage") is not None:
                            raise ValueError("Unexpected nested package provenance")

                if review["actualBakedJarRows"]:
                    proof_path=stages/"stages"/"baked-server-trivy-reviewed-jar-applicability.json"
                    proof=read(proof_path)
                    if (digest(proof_path)!=review["bakedJarReviewSha256"] or proof.get("schema")!="campuseats-baked-maven-reviewed-trivy-jar-v1"
                        or proof.get("source")!=source or str(proof.get("run"))!=str(run) or str(proof.get("attempt"))!=str(attempt)
                        or proof.get("stage")!=ident["inputConfig"] or proof.get("final")!=ident["finalConfig"]
                        or str(proof.get("archiveSha256", "")).lower()!=ident["archiveSha256"].lower() or str(proof.get("recipeSha256", "")).lower()!=ident["recipeSha256"].lower()
                        or proof.get("actualAccepted") is not True or proof.get("notRawZero") is not True
                        or any(type(proof.get(k)) is not int or proof[k]!=v for k,v in (("originalImageGateExit",1),("rawJarRecords",2),("exactInapplicableJarRecords",2),("unresolvedJarRecords",0)))
                        or proof.get("rawReportSha256")!=review["rawReportSha256"] or proof.get("gateSha256")!=review["gateSha256"]):raise ValueError("Actual baked JAR review differs")
                    baked_path=stages/"stages"/"baked-server-maven-descriptor-applicability.json"
                    baked=read(baked_path)
                    if (digest(baked_path)!=proof.get("bakedReviewSha256")
                        or baked.get("schema")!="campuseats-baked-maven-exact-reviewed-subset-v1"
                        or any(baked.get(k)!=proof.get(k) for k in ("source","run","attempt","stage","final","archiveSha256","recipeSha256"))
                        or baked.get("actualAccepted") is not True or baked.get("notRawZero") is not True
                        or type(baked.get("applicableOrUnknownPairs")) is not int or baked["applicableOrUnknownPairs"]!=0):raise ValueError("Referenced actual baked Maven review differs")


def stage_row_passed(scope,row):
    """Mirror the original scan-build-inputs exact helper completion predicates."""
    if row.get("status")=="passed":return True
    if scope!="helpers":return exact_input_review(scope,row)
    identity=row.get("identity")
    if not isinstance(identity,dict):return False
    if row.get("status")=="passed-with-exact-nondelivery-ryuk-linked-coverage-limitation":
        return (identity.get("requested")=="testcontainers/ryuk:0.14.0"
                and row.get("linkedCoverageLimitation")=="stock-ryuk-linked-inventory-unavailable-in-original-full-scan"
                and row.get("linkedCoverageComplete") is False
                and type(row.get("availableRawGateExit")) is int and row["availableRawGateExit"]==0)
    if row.get("status")=="passed-with-exact-maintained-mysql-reviewed-residuals":
        review=row.get("mysqlVendorResidualReview")
        return (identity.get("requested")=="campuseats-mysql:v1"
                and isinstance(review,dict) and review.get("actualAccepted") is True
                and type(review.get("originalGateExit")) is int and review["originalGateExit"]==1
                and type(review.get("unresolvedCount")) is int and review["unresolvedCount"]==0
                and review.get("notRawZero") is True)
    return False


def stage_evidence(stages,source,run,attempt):
    result={}; scoped={}; reviewed_input=False
    for scope in ("parents","stages","helpers"):
        path=stages/scope/"summary.json"; rows=read(path)
        if not isinstance(rows,list) or not rows:raise ValueError("Empty stage result")
        if not all(row.get("sourceRevision")==source and stage_row_passed(scope,row) and str(row.get("run"))==str(run) and str(row.get("attempt"))==str(attempt) for row in rows):
            raise ValueError("A stage did not pass in this exact run")
        names={r.get("name") for r in rows}
        if len(names)!=len(rows):raise ValueError("Duplicate or missing stage identity")
        if scope=="stages" and names!=set(SERVICES):raise ValueError("Incomplete candidate stage set")
        if scope=="parents" and not all(any(n and re.fullmatch(re.escape(s)+r"-parent-\d+",n) for n in names) for s in SERVICES):
            raise ValueError("A base-recipe scope is missing")
        if scope=="helpers" and ("prometheus-rules" not in names or len(names)<5):
            raise ValueError("Incomplete actually executed helpers")
        result[scope]=digest(path)
        if scope in ("parents","stages"):
            scoped[scope]={r["name"]:r for r in rows}
            reviewed_input=reviewed_input or any(exact_input_review(scope,r) for r in rows)
    if reviewed_input:require_input_reviews_final(stages,scoped["parents"],scoped["stages"],source,run,attempt)
    return result

def make(reports,out,source,run,attempt,state,release):
    if not REV.fullmatch(source) or not all(re.fullmatch("[1-9][0-9]*",str(x)) for x in (run,attempt)) or state not in ("success","failure","skipped","cancelled"):
        raise ValueError("Unsupported run identity/state")
    out.mkdir(exist_ok=False)
    rec={"format":"campuseats-public-evidence-v1","source":source,"run":str(run),"attempt":str(attempt),"state":state}
    final=reports/"final"; summary_file=final/"summary.json"; bom_file=final/"server-runtime-sbom.cdx.json"
    if summary_file.exists():
        try: rows=public_rows(read(summary_file))
        except ValueError:
            if release:raise
            rows=None
        if rows is not None:rec.update(runtime=rows,originalSummarySha256=digest(summary_file))
    if release:
        if state!="success" or not rec.get("runtime") or not all(x["status"]=="passed" for x in rec["runtime"]):
            raise ValueError("Public release qualification is incomplete")
        stage_hashes=stage_evidence(reports/"stages",source,run,attempt)
        write_new(out/"summary.json",rows);write_new(out/"server-runtime-sbom.cdx.json",public_bom(read(bom_file)))
        rec.update(originalRuntimeBomSha256=digest(bom_file),stageOriginalSha256=stage_hashes)
    write_new(out/"evidence.json",rec)
    check(out,release)

def check(root,release):
    expect={"evidence.json","summary.json","server-runtime-sbom.cdx.json"} if release else {"evidence.json"}
    entries=list(root.iterdir())
    if {p.name for p in entries}!=expect or any(p.is_symlink() or not p.is_file() for p in entries):raise ValueError("Unexpected public artifact member")

def main():
    p=argparse.ArgumentParser();p.add_argument("reports",type=Path);p.add_argument("out",type=Path);p.add_argument("--source",required=True);p.add_argument("--run",required=True);p.add_argument("--attempt",required=True);p.add_argument("--state",required=True);p.add_argument("--release",action="store_true")
    a=p.parse_args();make(a.reports,a.out,a.source,a.run,a.attempt,a.state,a.release)
if __name__=="__main__":main()
