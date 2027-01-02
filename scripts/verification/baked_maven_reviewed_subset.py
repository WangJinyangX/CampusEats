"""Require the separately reviewed current Maven closure for its real baked subset.

This is not another scan or a component exclusion. Original baked OSV responses
and exit remain intact; missing or different physical inputs fail. The package
stage deliberately skipped tests: do not create an artificial Surefire scope.
"""
import argparse
import json
import os
from pathlib import Path
import re

from maven_binary_scope import canonical, path_ref, sha
from maven_reviewed_gate import (
    HEX, IDS, SOURCE, mybatis_core_rebind, official_contents, owned_source, profile, project_binaries, queries, record,
)


class Mismatch(ValueError):
    pass


def require(condition, phase):
    if not condition:
        raise Mismatch(phase)


def read(path):
    return json.loads(path.read_bytes())


def identity(doc, revision):
    require(doc["bomFormat"] == "CycloneDX"
            and doc["metadata"]["component"]["version"] == revision,
            "bom-identity")


def prior_review(scope, raw, reviewed, spec, policy, project, revision):
    # Re-use the actual current installed gate's completed receipt, including its
    # fetched/verified full upstream records. No second external query is made.
    count = policy["rawAdvisoryPairs"]
    exact_original = (raw["coordinatesChecked"] == policy["queriedCoordinates"]
                      and profile(scope,spec,raw,project) == policy["profile"]
                      and project_binaries(scope) == policy["projectBinaries"])
    maintenance = None if exact_original else mybatis_core_rebind(scope,spec,raw,policy,project)
    require(exact_original or (maintenance is not None
                               and reviewed.get("currentMybatisCoreMaintenance")==maintenance),
            "current-reviewed-maintenance-receipt")
    require(scope["source"] == raw["revision"] == reviewed["source"] == revision
            and raw["source"] == "OSV querybatch" and raw["ecosystem"] == "Maven"
            and policy["format"] == "campuseats-reviewed-maven-material-v1"
            and raw["advisoryPackagePairs"] == count == 41
            and reviewed["rawPairs"] == reviewed["rawAdvisoryPairs"] == count
            and reviewed["rawScannerExit"] == 1
            and reviewed["exactNotApplicablePairs"] == count
            and reviewed["applicableOrUnknownPairs"] == 0
            and type(reviewed["completeRawBatches"]) is int
            and 0 < reviewed["completeRawBatches"] <= 100
            and reviewed["rawResultSha256"] == record(raw)
            and reviewed["inventoriedBinaryScopeSha256"] == record(scope)
            and reviewed["upstreamReviewSha256"] == record(spec)
            and reviewed["approvedClosureProfileSha256"] == record(policy["profile"])
            and reviewed["currentApplicationSha256"] == reviewed["applicationSha256"]
                == scope["application"]["sha256"]
            and raw["bomSha256"] == scope["resolverBomSha256"],
            "current-reviewed-receipt")
    descriptors = {(x["package"], x["version"]): x for x in spec["descriptors"]}
    rows = {(r["artifact"], r["version"], r["advisory"], r["descriptorSha256"])
            for r in reviewed["reviewableExactDescriptorPairs"]}
    expected = set()
    for row in raw["affected"]:
        key = row["package"], row["version"]
        d = descriptors[key]
        for advisory, modified in row["advisories"].items():
            require(advisory in d["advisories"] and IDS.fullmatch(advisory)
                    and modified == spec["publishedAdvisories"][advisory]["queryModified"],
                    "current-reviewed-tuple")
            expected.add((*key, advisory, d["sha256"]))
    require(len(expected) == len(rows) == len(reviewed["reviewableExactDescriptorPairs"]) == count
            and rows == expected, "current-reviewed-tuple")
    ids = {x[2] for x in expected}
    saved = reviewed["officialPublicRecordBindings"]
    require(len(ids) == reviewed["officialAdvisoryRecordsRechecked"] == 23
            and ids == set(saved) == set(policy["completeOfficialContents"])
                == set(spec["publishedAdvisories"]), "current-official-bindings")
    for ident in ids:
        row = saved[ident]; rule = spec["publishedAdvisories"][ident]
        require(row["endpoint"] == "https://api.osv.dev/v1/vulns/" + ident
                and row["fullContentsSha256"] == policy["completeOfficialContents"][ident]
                and row["reviewedRawSha256"] == rule["rawOfficialRecordSha256"]
                and bool(HEX.fullmatch(row["receivedRawSha256"]))
                and row["modified"] == rule["modified"]
                and type(row["bytes"]) is int and 0 < row["bytes"] <= 2 * 1024 * 1024,
                "current-official-bindings")


def material_rows(doc, role, revision):
    identity(doc, revision)
    rows = {}
    embedded = []
    plugins = {}
    for c in doc["components"]:
        if role == "resolver" and str(c.get("bom-ref", "")).startswith("urn:campuseats:embedded:"):
            embedded.append(canonical(c))
            continue
        path, digest = path_ref(c, role)
        key = role, path
        require(key not in rows, "duplicate-physical-role")
        rows[key] = dict(role=role, path=path, family=c["group"]+":"+c["name"],
                         version=c["version"], sha256=digest)
        if path.endswith(".jar") and role == "resolver":
            require(c["purl"] not in plugins, "duplicate-plugin-coordinate")
            plugins[c["purl"]] = digest
    require(len(set(embedded)) == len(embedded), "duplicate-embedded-role")
    return rows, set(embedded), plugins


def physical_subset(scope, host_boms, baked_boms, goals, revision):
    old_physical = {}
    actual = {}
    old_embedded = set()
    new_embedded = set()
    plugins = {}
    for role in ("resolver", "launcher"):
        old, old_e, _ = material_rows(host_boms[role], role, revision)
        new, new_e, p = material_rows(baked_boms[role], role, revision)
        require(new and all(old.get(key) == row for key, row in new.items())
                and (role != "launcher" or new == old), "physical-role-subset")
        old_physical.update(old); actual.update(new)
        old_embedded.update(old_e); new_embedded.update(new_e); plugins.update(p)
    prior = {(x["role"], x["path"]): x for x in scope["ledger"]}
    require(len(prior) == len(scope["ledger"]) and prior == old_physical,
            "current-physical-ledger")
    require(old_embedded == {canonical(c) for c in scope["embedded"]}
            and len(old_embedded) == len(scope["embedded"])
            and new_embedded <= old_embedded, "embedded-role-subset")
    require(goals["source"] == revision and bool(HEX.fullmatch(goals["successfulBuildLogSha256"]))
            and type(goals["actualArtifacts"]) is int
            and goals["actualArtifacts"] == sum(k[0] == "resolver" for k in actual)
            and type(goals["embeddedComponents"]) is int
            and goals["embeddedComponents"] == len(new_embedded), "package-goal-receipt")
    original = {(g["goal"], g["plugin"], g["sha256"]) for g in scope["pluginGoals"]}
    observed = {(g["goal"], g["plugin"], plugins[g["plugin"]]) for g in goals["executedGoals"]}
    require(observed and len(observed) == len(goals["executedGoals"])
            and len({v[0] for v in observed}) == len(observed)
            and observed <= original, "physical-goal-subset")
    return {"actualBakedArtifactRows": len(actual), "actualBakedEmbeddedRows": len(new_embedded),
            "actualBakedExecutedGoals": len(observed)}


def copy_identity(copy, stage, final, application=None):
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", stage)
            and re.fullmatch(r"sha256:[0-9a-f]{64}", final)
            and copy["stage"] == stage and copy["final"] == final,
            "baked-stage-final-identity")
    rows = copy["copies"]
    expected = {
        ("/workspace/campuseats-server/target/campuseats-server.jar", "/app/app.jar"),
        ("/workspace/campuseats-server/target/bom.json", "/app/sbom.cdx.json"),
        ("/workspace/campuseats-server/target/runtime-manifest.sha256", "/app/runtime-manifest.sha256"),
    }
    require(len(rows) == 3 and {(r["source"], r["destination"]) for r in rows} == expected
            and all(type(r["entries"]) is int and r["entries"] > 0
                    and bool(HEX.fullmatch(r["sha256"])) for r in rows),
            "baked-copy-identity")
    app = next(r for r in rows if r["destination"] == "/app/app.jar")
    require(app["entries"] == 1 and bool(HEX.fullmatch(app["fileSha256"]))
            and type(app["fileBytes"]) is int and app["fileBytes"] > 0, "baked-copy-identity")
    if application is not None:
        require(app["fileSha256"] == application["sha256"]
                and app["fileBytes"] == application["bytes"], "baked-application-bytes-differ")


def current_package_shape(boms, goals, revision):
    resolver, embedded, plugins = material_rows(boms["resolver"], "resolver", revision)
    launcher, _, _ = material_rows(boms["launcher"], "launcher", revision)
    require(resolver and launcher and goals["source"] == revision
            and HEX.fullmatch(goals["successfulBuildLogSha256"])
            and type(goals["actualArtifacts"]) is int and goals["actualArtifacts"] == len(resolver)
            and type(goals["embeddedComponents"]) is int and goals["embeddedComponents"] == len(embedded),
            "current-baked-material-shape")
    records = [(g["goal"], g["plugin"]) for g in goals["executedGoals"]]
    require(records and len({v[0] for v in records}) == len(records)
            and all(v[1] in plugins for v in records), "current-baked-material-shape")


def same_exact_pr():
    return (os.environ.get("GITHUB_EVENT_NAME") == "pull_request"
            and os.environ.get("GITHUB_REF") == "refs/pull/26/merge")


def write(path, obj):
    with path.open("xb") as f:
        f.write(canonical(obj))


def exact_aliases(review, policy, spec, directory):
    # Only the exact public upstream records already fetched and verified by the
    # installed gate in this same run, not arbitrary or previously sealed data.
    result = {}
    for ident, row in review["officialPublicRecordBindings"].items():
        require(IDS.fullmatch(ident), "official-alias-identity")
        raw = (directory/(ident+".json")).read_bytes()
        doc = official_contents(raw)
        require(sha(raw) == row["receivedRawSha256"]
                and record(doc) == row["fullContentsSha256"] == policy["completeOfficialContents"][ident]
                and doc["id"] == ident and doc["modified"] == spec["publishedAdvisories"][ident]["modified"],
                "official-alias-identity")
        aliases = doc.get("aliases", [])
        require(isinstance(aliases,list) and all(isinstance(v,str) for v in aliases),
                "official-alias-identity")
        result[ident] = set(aliases)
    return result


def ognl_public_diagnostic(v, result, physical, scope):
    # Strictly diagnostic: never participates in the reviewed descriptor gate.
    # The exact public GitHub advisory maps this CVE to ognl:ognl (GHSA-
    # crwc-vw2r-qr6m, metadata updated 2026-12-28). Unknown strings are withheld.
    if (v.get("VulnerabilityID")!="CVE-2026-113730" or v.get("Severity")!="MEDIUM"
            or (v.get("DataSource") or {}).get("ID")!="ghsa" or v.get("Status")!="fixed"):
        return None
    name=v.get("PkgName");version=v.get("InstalledVersion")
    if not isinstance(version,str) or not re.fullmatch(r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}",version):
        return {"publicCoordinateObserved":False,"notRiskAcceptance":True}
    parts=tuple(map(int,version.split(".")))
    if (3,4,0)<=parts<=(3,4,12):fixed="3.4.13"
    elif parts<=(3,3,5):fixed="3.3.6"
    else:
        return {"publicCoordinateObserved":False,"notRiskAcceptance":True}
    purl="pkg:maven/ognl/ognl@"+version
    def known_purl(p):
        return p==purl
    reported=(v.get("PkgIdentifier") or {}).get("PURL")
    same=[p for p in (result.get("Packages") or []) if isinstance(p,dict)
          and (p.get("Name"),p.get("Version"))==(name,version)]
    inventory_public=any(known_purl((q.get("Identifier") or {}).get("PURL")) for q in same)
    name_public=name=="ognl:ognl"
    if not same or not (name_public or known_purl(reported) or inventory_public):
        return {"publicCoordinateObserved":False,"notRiskAcceptance":True}
    response={"publicCoordinateObserved":True,"package":"ognl:ognl","purl":purl,
              "installedVersion":version,"officialFixedVersion":fixed,
              "scannerFixedVersionMatchesOfficial":v.get("FixedVersion")==fixed,
              "exactNameVersionInventoryMatches":len(same),
              "rawPublicNameMatches":name_public,"rawPublicPurlMatches":known_purl(reported),
              "inventoryPublicPurlMatches":inventory_public,
              "reportedContainerArtifactObserved":False,"notRiskAcceptance":True}
    # Only a scanner-reported, already physically known container file is
    # projected, never the raw path. This is not proof of shaded class presence.
    def public_container(path):
        if not isinstance(path,str):
            return None
        rel=path.removeprefix("/")
        owner=physical.get(rel)
        if owner is None:
            app="workspace/campuseats-server/target/campuseats-server.jar"
            nested=scope["application"]["index"]["nested"]
            members=scope["packagedInputs"]["ordinary"]
            hits=[]
            for n in nested:
                if rel not in (app+"/"+n["path"],app+":"+n["path"]):
                    continue
                coord=members.get(n["sha256"])
                if isinstance(coord,list) and len(coord)==2:
                    hits.append({"family":coord[0],"version":coord[1],"sha256":n["sha256"]})
            if len(hits)==1:owner=hits[0]
        if (owner and isinstance(owner.get("family"),str)
                and re.fullmatch(r"[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+",owner["family"])
                and not owner["family"].startswith("com.campuseats:")
                and isinstance(owner.get("version"),str)
                and re.fullmatch(r"[A-Za-z0-9_.+-]{1,80}",owner["version"])
                and isinstance(owner.get("sha256"),str) and HEX.fullmatch(owner["sha256"])):
            return {k:owner[k] for k in ("family","version","sha256")}
        return None

    # Bounded exact same-name/version inventory: candidates remain separate
    # from a single raw finding's own location, never assert shaded ownership.
    if len(same)<=8:
        candidates={canonical(c):c for q in same if (c:=public_container(q.get("FilePath")))}
        response["reportedInventoryContainerArtifacts"]=[candidates[k] for k in sorted(candidates)]
    path=v.get("PkgPath")
    if isinstance(path,str) and any(q.get("FilePath")==path for q in same):
        owner=public_container(path)
        if owner:
            response.update(reportedContainerArtifactObserved=True,
                            reportedContainerArtifact=owner["family"],
                            reportedContainerVersion=owner["version"],
                            reportedContainerSha256=owner["sha256"])
    return response

def trivy_jar_join(report, gate, baked_boms, review, aliases, scope, stage):
    # Keep all other OS/Go findings untouched. Only these exactly observed two
    # rows may be classified here, never all JAR findings or an ID globally.
    require(report["Metadata"]["ImageID"] == stage and isinstance(gate["findings"], list)
            and type(gate["count"]) is int and gate["count"] == len(gate["findings"])
            and gate["count"] > 0, "trivy-current-report-identity")
    physical = {}
    for role,prefix in (("resolver","workspace/build-evidence/repository/"),
                        ("launcher","usr/share/maven/")):
        rows, _, _ = material_rows(baked_boms[role],role,scope["source"])
        physical.update({prefix+row["path"]:row for row in rows.values()})
    # A packaged application path alone is not evidence for an affected
    # POM-only coordinate. Do not infer nested membership from its outer hash.
    # Only exact already physically reviewed public Maven coordinates may be
    # projected. Never print arbitrary scanner strings, targets or paths.
    public = {}
    for c in baked_boms["resolver"]["components"]:
        if str(c.get("bom-ref","")).startswith("urn:campuseats:embedded:"):
            continue
        family = c["group"]+":"+c["name"]
        if (re.fullmatch(r"[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+",family)
                and not family.startswith("com.campuseats:")
                and re.fullmatch(r"[A-Za-z0-9_.+-]+",c["version"])):
            purl="pkg:maven/"+c["group"]+"/"+c["name"]+"@"+c["version"]
            public[(family,c["version"])] = purl
    approved={}
    for d in review["reviewableExactDescriptorPairs"]:
        approved.setdefault((d["artifact"],d["version"]),{})[d["advisory"]]=d["descriptorSha256"]
    rows=[]; gate_rows=[]; seen=set()
    for result in report["Results"]:
        if result.get("Class")!="lang-pkgs" or result.get("Type")!="jar":
            continue
        for v in result.get("Vulnerabilities") or []:
            require(isinstance(v,dict), "trivy-jar-record-shape")
            gate_rows.append(dict(target=result["Target"],**{
                "class":"lang-pkgs","type":"jar","id":v["VulnerabilityID"],
                "package":v["PkgName"],"severity":v["Severity"],
                "installedVersion":v["InstalledVersion"],"fixedVersion":v.get("FixedVersion"),
            }))
            key=v["PkgName"],v["InstalledVersion"]
            purl=public.get(key)
            ident=v.get("PkgIdentifier",{})
            reported=ident.get("PURL")
            # Qualifier-free canonical identity or the exact POM qualifier.
            coord_match=bool(purl and reported in (purl,purl+"?type=pom"))
            matches=approved.get(key,{})
            ids={i for i in matches if v["VulnerabilityID"] in aliases[i]}
            # Match the raw row to an actual package inventory entry and known
            # existing physical file. Do not infer one duplicate from counts.
            path=v.get("PkgPath"); uid=ident.get("UID"); pkgid=v.get("PkgID")
            owner=physical.get(path.removeprefix("/")) if isinstance(path,str) else None
            actual_owner=bool(owner and owner["role"]=="resolver" and owner["path"].endswith(".pom")
                              and (owner["family"],owner["version"])==key
                              and len(ids)==1 and owner["sha256"]==matches[next(iter(ids))])
            inventories=[]
            for q in result.get("Packages") or []:
                if not isinstance(q,dict) or (q.get("Name"),q.get("Version"))!=key:
                    continue
                qid=q.get("Identifier",{})
                if (q.get("FilePath")==path and qid.get("PURL")==reported
                        and isinstance(uid,str) and uid and qid.get("UID")==uid
                        and isinstance(pkgid,str) and pkgid and q.get("ID")==pkgid):
                    inventories.append(q)
            exact = (v["VulnerabilityID"]=="CVE-2026-113730" and v["Severity"]=="MEDIUM"
                     and v.get("DataSource",{}).get("ID")=="ghsa"
                     and v.get("Status")=="fixed" and isinstance(v.get("FixedVersion"),str)
                     and bool(v["FixedVersion"]) and coord_match and len(ids)==1
                     and bool(actual_owner) and len(inventories)==1)
            distinct=(key,reported,path,uid,pkgid)
            if distinct in seen:exact=False
            seen.add(distinct)
            row={"coordinateVerified":coord_match,"physicalOwnerVerified":bool(actual_owner),
                 "inventoryMatched":len(inventories)==1,"reviewedAdvisoryAliasMatched":len(ids)==1,
                 "exact":exact}
            if purl:
                row.update(package=key[0],version=key[1],purl=purl)
            supplemental=ognl_public_diagnostic(v,result,physical,scope)
            if supplemental is not None:row["officialOgnlDiagnostic"]=supplemental
            rows.append(row)
    original=[r for r in gate["findings"] if r.get("class")=="lang-pkgs" and r.get("type")=="jar"]
    require(len(rows)==len(gate_rows)==len(original)==2
            and sorted(map(canonical,gate_rows))==sorted(map(canonical,original)),
            "trivy-jar-original-gate-shape")
    return rows

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--revision",required=True);p.add_argument("--stage",required=True)
    p.add_argument("--final",required=True);p.add_argument("--raw-exit",type=int,required=True)
    p.add_argument("--archive-sha",required=True);p.add_argument("--recipe-sha",required=True)
    args=p.parse_args()
    baked=Path(".local/security/stages/stages")
    disposition=None; complete=False
    # Fixed paths in the already existing ephemeral hosted workflow. No other
    # checkout, developer cache, network request, or repeated native read.
    try:
        rev=args.revision; run=os.environ.get("GITHUB_RUN_ID","");attempt=os.environ.get("GITHUB_RUN_ATTEMPT","")
        require(os.environ.get("GITHUB_ACTIONS")=="true"
                and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted"
                and os.environ.get("RUNNER_OS")=="Linux"
                and os.environ.get("GITHUB_REPOSITORY")=="WangJinyangX/CampusEats"
                and os.environ.get("GITHUB_JOB")=="verify"
                and os.environ.get("GITHUB_SHA")==rev
                and SOURCE.fullmatch(rev) and args.raw_exit==1
                and re.fullmatch(r"[1-9][0-9]{0,15}",run)
                and re.fullmatch(r"[1-9][0-9]{0,2}",attempt)
                and HEX.fullmatch(args.archive_sha.lower()) and HEX.fullmatch(args.recipe_sha.lower()),
                "same-hosted-role")
        binding={"source":rev,"run":run,"attempt":attempt,"stage":args.stage,"final":args.final,
                 "archiveSha256":args.archive_sha,"recipeSha256":args.recipe_sha}
        candidates=read(baked.parent/"candidate-inputs.json")
        server=[row for row in candidates if row["service"]=="server"]
        require(len(server)==1 and server[0]["source"]==rev and server[0]["platform"]=="linux/amd64"
                and server[0]["stage"]=="build" and server[0]["inputConfig"]==args.stage
                and server[0]["finalConfig"]==args.final and server[0]["archiveSha256"]==args.archive_sha
                and server[0]["recipeSha256"]==args.recipe_sha, "same-bake-export-identity")
        host=Path(".local/security/resolved")
        verification=Path("scripts/verification")
        baked_files={"resolver":baked/"baked-server-full.cdx.json",
                     "launcher":baked/"baked-server-launcher.cdx.json"}
        baked_boms={k:read(v) for k,v in baked_files.items()}
        goals=read(baked/"baked-server-goals.json")
        actual=read(baked/"baked-server-advisories/result.json")
        copy=read(baked/"server-copy-identity.json")
        copy_identity(copy,args.stage,args.final)
        current_package_shape(baked_boms,goals,rev)
        require(actual["source"]=="OSV querybatch" and actual["ecosystem"]=="Maven"
                and actual["revision"]==rev and type(actual["advisoryPackagePairs"]) is int
                and actual["advisoryPackagePairs"]>0,"baked-full-raw-result")
        batches=queries(baked_files["resolver"],actual,baked/"baked-server-advisories")
        disposition={**binding,"rawScannerExit":args.raw_exit,"rawPairs":actual["advisoryPackagePairs"],
                     "actualBakedCoordinates":actual["coordinatesChecked"],"completeRawBatches":batches,
                     "bakedRawSha256":record(actual),"bakedCopyIdentitySha256":record(copy)}
        complete=True
        scope=read(host/"actual-maven-binary-scope.json")
        raw=read(host/"maven-advisories/result.json")
        review=read(host/"maven-descriptor-applicability.json")
        spec=read(verification/"maven-descriptor-scope-r1.json")
        policy=read(verification/"maven-reviewed-material-r1.json")
        prior_review(scope,raw,review,spec,policy,owned_source(Path.cwd(),rev),rev)
        host_files={"resolver":host/"maven.cdx.json","launcher":host/"maven-launcher.cdx.json"}
        require(all(sha(path.read_bytes())==scope[role+"BomSha256"]
                    for role,path in host_files.items()), "current-bom-binding")
        require(actual["advisoryPackagePairs"]==raw["advisoryPackagePairs"]
                and actual["affected"]==raw["affected"],"baked-exact-advisories")
        stats=physical_subset(scope,{k:read(v) for k,v in host_files.items()},baked_boms,goals,rev)
        copy_identity(copy,args.stage,args.final,scope["application"])
        receipt={"schema":"campuseats-baked-maven-exact-reviewed-subset-v1",**disposition,
                 "actualAccepted":True,"existingCurrentReviewedReceiptSha256":record(review),
                 "sameApplicationSha256":scope["application"]["sha256"],
                 "exactNotApplicablePairs":actual["advisoryPackagePairs"],
                 "applicableOrUnknownPairs":0,"notRawZero":True,**stats}
        proof=baked/"baked-server-maven-descriptor-applicability.json"
        write(proof,receipt)
        print(json.dumps({"schema":receipt["schema"],"actualAccepted":True,
                          "rawPairs":receipt["rawPairs"],"notRawZero":True,
                          "actualBakedCoordinates":receipt["actualBakedCoordinates"]},
                         sort_keys=True,separators=(",",":")))

        # Independent Trivy record join; failing it does not invalidate the
        # actual baked OSV result and never passes the Stage's separate gate.
        jar_proof={"schema":"campuseats-baked-maven-reviewed-trivy-jar-v1",**binding,
                   "actualAccepted":False,"notRawZero":False,"originalImageGateExit":None,
                   "rawJarRecords":None,"exactInapplicableJarRecords":0,"unresolvedJarRecords":None,
                   "bakedReviewSha256":sha(proof.read_bytes())}
        try:
            report_bytes=(baked/"server.json").read_bytes()
            gate_bytes=(baked/"server-findings.json").read_bytes()
            rows=trivy_jar_join(json.loads(report_bytes),json.loads(gate_bytes.decode("utf-8-sig")),
                               baked_boms,review,exact_aliases(review,policy,spec,
                               host/"verified-official-maven-advisories"),scope,args.stage)
            accepted=sum(r["exact"] for r in rows)
            jar_proof.update(actualAccepted=accepted==2,rawJarRecords=len(rows),
                       originalImageGateExit=1,notRawZero=True,
                       exactInapplicableJarRecords=accepted,unresolvedJarRecords=len(rows)-accepted,
                       rawReportSha256=sha(report_bytes),gateSha256=sha(gate_bytes),safeRows=rows)
        except Exception:
            jar_proof["reason"]="invalid-or-unavailable-exact-jar-join"
        write(baked/"baked-server-trivy-reviewed-jar-applicability.json",jar_proof)
        print(json.dumps({"schema":jar_proof["schema"],"actualAccepted":jar_proof["actualAccepted"],
                          "rawJarRecords":jar_proof["rawJarRecords"],
                          "unresolvedJarRecords":jar_proof["unresolvedJarRecords"],
                          "safeRows":jar_proof.get("safeRows",[])},sort_keys=True,separators=(",",":")))
        return 0
    except Mismatch as e:
        reason=str(e) # Only fixed local phase names supplied by require().
    except Exception:
        reason="invalid-or-unavailable-fixed-shape"
    # Only a fully observed original baked query/identity with a known
    # classification mismatch can continue the exact PR26 diagnostic. Unknown/
    # incomplete identity or malformed data hard-fail normally, also on PR26.
    if (complete and reason in {"baked-exact-advisories","physical-role-subset",
            "embedded-role-subset","physical-goal-subset","baked-application-bytes-differ"}
            and same_exact_pr()):
        write(baked/"baked-server-maven-review-unresolved.json",{
            "schema":"campuseats-baked-maven-reviewed-subset-unresolved-v1",**disposition,
            "actualAccepted":False,"diagnosticContinuationOnly":True,"finalMustReject":True,
            "reason":reason})
        print(json.dumps({"schema":"campuseats-baked-maven-reviewed-subset-unresolved-v1",
                          "actualAccepted":False,"reason":reason},separators=(",",":")))
        return 2
    print(json.dumps({"schema":"campuseats-baked-maven-exact-reviewed-subset-v1",
                      "actualAccepted":False,"reason":reason},separators=(",",":")))
    return 1


if __name__=="__main__":
    raise SystemExit(main())
