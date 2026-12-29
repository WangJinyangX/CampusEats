"""Compare raw dated findings to reviewed POM and binary bytes; never turn errors into an exemption.

This is evidence for the independent candidate review. The caller retains raw OSV
results unchanged, and an incompatible new closure requires fresh engineering work.
"""
import argparse
import json
from pathlib import Path
from maven_binary_scope import FAMILIES,HEX,canonical,sha

def unique(items,key):
    out={}
    for x in items:
        k=key(x)
        if k in out: raise ValueError("Duplicate evidence key")
        out[k]=x
    return out

def observations(raw,scope,spec):
    if (raw["source"]!="OSV querybatch" or raw["ecosystem"]!="Maven" or not raw["coordinatesChecked"] or
        raw["revision"]!=scope["source"] or scope["format"]!="campuseats-actual-maven-binary-scope-v1" or
        not scope.get("pluginGoals") or not scope.get("testClasspath") or
        not HEX.fullmatch(scope["sourceReceiptSha256"]) or spec["format"]!="campuseats-maven-descriptor-scope-r1"):
        raise ValueError("Missing matching lifecycle, test classpath or actual candidate input")
    resolver=[a for a in scope["ledger"] if a["role"]=="resolver"]
    coords={(a["family"],a["version"]) for a in resolver}
    coords.update((r["group"]+":"+r["name"],r["version"]) for r in scope["embedded"])
    if len(coords)!=raw["coordinatesChecked"] or scope.get("resolverBomSha256")!=raw.get("bomSha256"):
        raise ValueError("Original SBOM or advisory-query denominator mismatch")
    descriptors=unique(spec["descriptors"],lambda r:(r["package"],r["version"]))
    families={r["family"]:{x["sha256"]:x["gav"] for x in r["compiled"]} for r in spec["observedBinaryFamilies"]}
    if set(families)!=set(FAMILIES):raise ValueError("Missing explicitly reviewed namespace")
    overlaps=unique(spec["overlappingNamespaces"],lambda r:(r["family"],r["sha256"]))
    artifacts=scope["archives"]
    if set(artifacts)!={x["sha256"] for x in scope["ledger"] if x["path"].endswith(".jar")}:
        raise ValueError("Incomplete physical archive coverage")
    providers={};known_nested={}
    for r in scope["ledger"]:
        if r["path"].endswith(".jar"):
            providers.setdefault(r["sha256"],set()).add(r["family"]+"@"+r["version"])
    modules=scope["reactorModules"]
    if {m["module"] for m in modules.values()}!={"campuseats-api","campuseats-common"} or len(modules)!=2:
        raise ValueError("First-party reactor sources not completely bound")
    for x in scope["embedded"]:
        if (x["group"]+":"+x["name"],x["version"]) in descriptors:
            raise ValueError("Affected nested or shaded component is physically present")
    def inspect(archive,identity,gavs,*,top=False):
        for s in archive["families"]:
            fam=s["family"]; prefix=s["prefix"]; classes=s["classes"]
            if fam not in families or not classes:raise ValueError("Unknown class family")
            if top:raise ValueError("Reviewed family unexpectedly present in first-party application classes")
            if not prefix and families[fam].get(identity) in gavs:
                continue
            o=overlaps.get((fam,identity))
            actual=[prefix+n for n in classes]
            if (not o or o["container"] not in gavs or len(actual)!=o["classCount"] or
                any(not n.startswith(o["onlyPrefix"]) or o["absentClass"] in n for n in actual) or
                sha("\n".join(sorted(actual)).encode())!=o["classPathsSha256"]):
                raise ValueError("Unreviewed implementation, namespace overlap or relocation")
        for n in archive["nested"]:
            ident=n["sha256"]
            if not HEX.fullmatch(ident):raise ValueError("Unbound nested JAR")
            if top and ident not in providers and ident not in known_nested and ident not in modules:
                raise ValueError("Packaged library absent from original resolver and tool inputs")
            if ident in modules and (n["index"]!=modules[ident]["index"] or n["index"]["nested"] or n["index"]["families"]):
                raise ValueError("Unreviewed or repackaged implementation inside first-party reactor module")
            if ident in artifacts and canonical(n["index"])!=canonical(artifacts[ident]):
                raise ValueError("Packaged library differs from the inspected physical package")
            prior=known_nested.setdefault(ident,n["index"])
            if canonical(n["index"])!=canonical(prior):raise ValueError("Inconsistent nested library index")
            inspect(n["index"],ident,providers.get(ident,set()))
    for ident,a in artifacts.items():
        inspect(a,ident,providers[ident])
    app=scope["application"]
    if not app["index"]["nested"] or not app["bytes"] or not HEX.fullmatch(app["sha256"]):
        raise ValueError("Missing packaged candidate")
    pkg=scope["packagedInputs"]
    if (pkg["applicationSha256"]!=app["sha256"] or not HEX.fullmatch(pkg["runtimeBomSha256"]) or
        pkg["coordinateCount"]!=len(pkg["ordinary"])+len(pkg["metadataOnlyStarters"]) or
        pkg["packaged"]!={n["path"]:n["sha256"] for n in app["index"]["nested"]} or
        set(pkg["packaged"].values())!=set(pkg["ordinary"])|{pkg["packagingOnly"]["sha256"]}):
        raise ValueError("Runtime package content not equal to its own build SBOM and explicit plugin source")
    inspect(app["index"],app["sha256"],set(),top=True)
    if not set(modules).issubset({a["sha256"] for a in app["index"]["nested"]}):
        raise ValueError("Packaged application lacks either actual first-party module")
    if not scope.get("surefireSuites"):raise ValueError("No actual test suitereport identity")
    for item in scope["testClasspath"]:
        if item["sha256"] not in (set(providers)|set(modules)) or not HEX.fullmatch(item["sha256"]):
            raise ValueError("Unknown artifact in physical test classpath")
    candidate=[]
    for r in raw["affected"]:
        key=(r["package"],r["version"])
        rule=descriptors.get(key)
        if key not in coords or not rule or not r["advisories"]:
            raise ValueError("New/unclassified Maven advisory remains open")
        physical=[x for x in scope["ledger"] if (x["family"],x["version"])==key]
        if not physical or any(x["role"]!="resolver" or x["path"]!=rule["path"] or x["sha256"]!=rule["sha256"] or not x["path"].endswith(".pom") for x in physical):
            raise ValueError("Affected coordinates do not resolve solely to reviewed exact upstream XML")
        for ident,modified in sorted(r["advisories"].items()):
            entry=spec["publishedAdvisories"].get(ident)
            if not entry or ident not in rule["advisories"] or modified!=entry["queryModified"] or not HEX.fullmatch(entry["rawOfficialRecordSha256"]):
                raise ValueError("Unreviewed or changed upstream advisory")
            candidate.append({"artifact":key[0],"version":key[1],"descriptorSha256":rule["sha256"],"advisory":ident,"reviewedCompiledBehavior":entry["componentBehavior"]})
    if len(candidate)!=raw["advisoryPackagePairs"] or len({(x["artifact"],x["version"],x["advisory"]) for x in candidate})!=len(candidate):
        raise ValueError("Raw advisory-pair ledger mismatch")
    return {"source":scope["source"],"rawPairs":raw["advisoryPackagePairs"],"reviewableExactDescriptorPairs":candidate,
            "evidenceStatus":"Candidate-specific physical classification only; not release authorization.","applicationSha256":app["sha256"],
            "rawResultSha256":sha(canonical(raw)),"inventoriedBinaryScopeSha256":sha(canonical(scope)),"upstreamReviewSha256":sha(canonical(spec))}

def main():
    p=argparse.ArgumentParser()
    for k in ("raw","scope","spec","out"):p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args(); result=observations(*(json.loads(f.read_bytes()) for f in (a.raw,a.scope,a.spec)))
    with a.out.open("xb") as f:f.write(canonical(result))
    print("Bound",result["rawPairs"],"raw advisory pairs and retained individual findings; no release decision.")
if __name__=="__main__":main()
