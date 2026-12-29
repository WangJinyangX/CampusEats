"""Inventory actual Maven binaries before evaluating descriptor-only advisory hits.

This collector does not suppress findings or approve a release. It requires the
same isolated repository, Maven home, repackaged project JAR and CI revision as
the raw lifecycle audit. Non-matching bytes always fail rather than being mapped
to the cached result of a different build.
"""
import argparse
from collections import Counter, defaultdict
import hashlib
from io import BytesIO
import json
import os
import xml.etree.ElementTree as ET
from pathlib import Path, PurePosixPath
import re
from zipfile import ZipFile

from actual_maven_inputs import embedded_jackson
from maven_packaged_inputs import bind_package

FAMILIES = {
    "com.fasterxml.jackson.core:jackson-core": "com/fasterxml/jackson/core/",
    "com.fasterxml.jackson.core:jackson-databind": "com/fasterxml/jackson/databind/",
    "com.squareup.okhttp3:okhttp": "okhttp3/",
    "commons-io:commons-io": "org/apache/commons/io/",
    "io.airlift:aircompressor": "io/airlift/compress/",
    "org.apache.commons:commons-lang3": "org/apache/commons/lang3/",
    "org.codehaus.plexus:plexus-utils": "org/codehaus/plexus/util/",
    "org.ini4j:ini4j": "org/ini4j/",
}
HEX = re.compile(r"[a-f0-9]{64}")
REALPATH = {"resolver": "campuseats:actual-resolved-path", "launcher": "campuseats:distribution-path"}
VERSION_PREFIX = re.compile(r"^META-INF/versions/[0-9]+/")

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")

def path_ref(row, role):
    props = [p["value"] for p in row["properties"] if p["name"] == REALPATH[role]]
    hashes = [h["content"] for h in row["hashes"] if h["alg"] == "SHA-256"]
    if len(props) != 1 or len(hashes) != 1 or not HEX.fullmatch(hashes[0]):
        raise ValueError("Missing actual Maven input identity")
    rel = props[0]
    if not re.fullmatch(r"[A-Za-z0-9_+./-]+", rel) or rel.startswith("/") or any(c in ("", ".", "..") for c in rel.split("/")):
        raise ValueError("Unexpected Maven input path")
    return rel, hashes[0]

def jar_index(raw, level=0, budget=None):
    if budget is None:
        budget = {"archives": 0, "contents": 0}
    budget["archives"] += 1
    budget["contents"] += len(raw)
    if budget["archives"] > 4096 or budget["contents"] > 1536 * 1024 ** 2:
        raise ValueError("Aggregate nested archive exceeds inspection bounds")
    if level > 3 or len(raw) > 384 * 1024 ** 2:
        raise ValueError("Nested archive exceeds inspection bounds")
    members, nested, matches, roots = set(), [], defaultdict(list), Counter()
    with ZipFile(BytesIO(raw)) as jar:
        files = jar.infolist()
        if len(files) > 100000 or sum(f.file_size for f in files) > 1024 ** 3:
            raise ValueError("Oversize compilation archive")
        for entry in files:
            name = entry.filename
            if name in members or PurePosixPath(name).is_absolute() or ".." in PurePosixPath(name).parts or "\\" in name:
                raise ValueError("Duplicate or unsafe JAR member")
            members.add(name)
            if entry.is_dir():
                continue
            if name.lower().endswith(".jar"):
                if entry.file_size > 128 * 1024 ** 2: raise ValueError("Oversize embedded JAR")
                b = jar.read(entry); nested.append({"path":name,"sha256":sha(b),"index":jar_index(b,level+1,budget)})
                continue
            if not name.endswith(".class"):
                continue
            normalized = VERSION_PREFIX.sub("", name.removeprefix("BOOT-INF/classes/"))
            # Never infer a relocated implementation solely from a package substring:
            # preserve its full prefix and the actual class names for independent review.
            roots[normalized.split("/",1)[0]] += 1
            for family, ns in FAMILIES.items():
                if normalized.startswith(ns):
                    prefix = ""
                elif "/" + ns in normalized:
                    prefix = normalized.split("/" + ns, 1)[0] + "/"
                else:
                    continue
                matches[family,prefix].append(normalized.removeprefix(prefix))
    return {"classes":sum(roots.values()), "classRoots":dict(sorted(roots.items())), "nested":nested,
            "families":[{"family":k[0],"prefix":k[1],"classes":sorted(v)} for k,v in sorted(matches.items())]}

def collect(boms, roots, revision, application, goals):
    if not re.fullmatch(r"[0-9a-f]{40}", revision) or set(roots) != set(REALPATH) or set(boms) != set(REALPATH):
        raise ValueError("Missing scoped build or revision")
    ledger, archives, seen_paths, execution = [], {}, set(), {}
    expected_embedded, actual_embedded = [], []
    if (goals.get("source")!=revision or not HEX.fullmatch(goals.get("successfulBuildLogSha256","")) or
        not goals.get("executedGoals") or not isinstance(goals["executedGoals"],list)):
        raise ValueError("Missing actual audited Maven lifecycle")

    for role, doc in boms.items():
        if doc["bomFormat"]!="CycloneDX" or doc["metadata"]["component"]["version"]!=revision:
            raise ValueError("Wrong build identity")
        home=roots[role].resolve(strict=True)
        for row in doc["components"]:
            # Embedded components reported by actual_maven_inputs have no physical
            # Maven path. Their parent is an independently hashed/inspected input.
            if role=="resolver" and str(row.get("bom-ref","")).startswith("urn:campuseats:embedded:"):
                expected_embedded.append(canonical(row))
                continue
            rel, expected=path_ref(row,role)
            key=role,rel
            if key in seen_paths:raise ValueError("Duplicate Maven artifact path")
            seen_paths.add(key)
            full=(home/rel).resolve(strict=True)
            if not full.is_relative_to(home) or not full.is_file():raise ValueError("Escaping or absent Maven artifact")
            raw=full.read_bytes()
            if sha(raw)!=expected:raise ValueError("Physical Maven artifact does not match this run")
            kind=PurePosixPath(rel).suffix
            if kind not in {".pom",".jar"}:raise ValueError("Unsupported Maven binary input")
            ledger.append({"role":role,"path":rel,"family":row["group"]+":"+row["name"],"version":row["version"],"sha256":expected})
            if kind==".jar":
                if expected not in archives:
                    archives[expected]=jar_index(raw)
                if role=="resolver":
                    with ZipFile(BytesIO(raw)) as z:
                        actual_embedded.extend(canonical(x) for x in embedded_jackson(z,row["purl"],expected))
                        if "META-INF/maven/plugin.xml" in z.namelist():
                            execution[row["purl"]]=expected
    if (sorted(expected_embedded)!=sorted(actual_embedded) or goals.get("embeddedComponents")!=len(actual_embedded) or
        goals.get("actualArtifacts")!=sum(x["role"]=="resolver" for x in ledger)):
        raise ValueError("Embedded Maven inputs or actual input denominator differ from original")
    bound_goals=[]
    for goal in goals["executedGoals"]:
        if not goal.get("plugin") in execution or not re.fullmatch(r"[a-zA-Z0-9_.+-]+:[a-zA-Z0-9_.+-]+:[a-zA-Z0-9_.+-]+",goal.get("goal","")):
            raise ValueError("Observed Maven execution lacks plugin bytes")
        bound_goals.append(dict(goal,sha256=execution[goal["plugin"]]))
    if len({x["goal"] for x in bound_goals})!=len(bound_goals):
        raise ValueError("Repeated Maven goal identity")
    if not archives or not any(z["role"]=="launcher" for z in ledger) or not any(z["role"]=="resolver" and z["path"].endswith(".jar") for z in ledger):
        raise ValueError("No actual resolver or launcher JARs")
    # Check the actual product package in addition to testing the resolver. Final
    # candidate images and all stages retain separate independent G07 checks.
    b=application.read_bytes()
    product=jar_index(b)
    if not product["nested"]:raise ValueError("Unpackaged or empty executable application")
    return {"format":"campuseats-actual-maven-binary-scope-v1","source":revision,
            "ledger":sorted(ledger,key=lambda z:(z["role"],z["path"])),"archives":archives,
            "sourceReceiptSha256":sha(canonical(goals)), "pluginGoals":bound_goals,
            "embedded":[json.loads(x) for x in sorted(actual_embedded)],
            "application":{"sha256":sha(b),"bytes":len(b),"index":product}}

# Surefire 3.5.6 Classpath.java:98-103 deliberately serializes *each* member
# plus a separator. ClasspathConfiguration.java:84-88 copies the JVM launch
# path to surefire.real.class.path before replacing java.class.path.
SUREFIRE_BOOTER_356="5b1c75591b42467926b22ba0e80e2e68cb4779024097694f34a53321ba5acf9d"

def decode_fork_classpath(test,driver):
    def one(name):
        rows=test.findall('./properties/property[@name="'+name+'"]')
        if len(rows)!=1 or not rows[0].get("value"):raise ValueError("Missing/repeated fork classpath property")
        return rows[0].get("value")
    displayed=one("java.class.path"); pieces=displayed.split(os.pathsep)
    if pieces[-1]=="":
        # It is not safe to ignore an empty JVM classpath in general: Java may
        # interpret one as the fork working directory. Allow only the identified
        # provider's mirrored metadata rendering, never quotes or arbitrary blanks.
        if (driver!=SUREFIRE_BOOTER_356 or one("surefire.test.class.path")!=displayed):
            raise ValueError("Unproven Surefire display separator")
        real=one("surefire.real.class.path")
        if os.pathsep in real or not Path(real).is_absolute() or not re.fullmatch(r"surefirebooter-[0-9_]+\.jar",Path(real).name):
            raise ValueError("Unbound original fork launcher")
        pieces.pop()
    if not pieces or any(not raw or not Path(raw).is_absolute() for raw in pieces):
        raise ValueError("Relative or empty true fork classpath element")
    return pieces

def bind_scopes(result, workspace, boms):
    # Do not publish physical host paths. Report only pinned external or reactor identities.
    workspace=workspace.resolve(strict=True)
    for role in REALPATH:
        result[role+"BomSha256"]=sha(boms[role].read_bytes())
    ns="{http://maven.apache.org/POM/4.0.0}"
    version=ET.parse(workspace/"pom.xml").getroot().findtext(ns+"version")
    if not re.fullmatch(r"[A-Za-z0-9_.+-]+",version or ""):raise ValueError("Unknown first-party reactor version")
    reactors={}
    for name in ("campuseats-common","campuseats-api"):
        f=(workspace/name/"target"/(name+"-"+version+".jar")).resolve(strict=True)
        if not f.is_relative_to(workspace) or not f.is_file():raise ValueError("Missing built reactor module bytes")
        raw=f.read_bytes(); ident=sha(raw)
        reactors[ident]={"module":name,"version":version,"index":jar_index(raw)}
    result["reactorModules"]=reactors
    approved=set(result["archives"])|set(reactors)
    reports=sorted(workspace.glob("campuseats-*/target/surefire-reports/TEST-*.xml"))
    if not reports:raise ValueError("Missing real test fork classpaths")
    actuals={}; suite_refs={}
    booters=[e["sha256"] for e in result["ledger"] if e["role"]=="resolver"
             and e["family"]=="org.apache.maven.surefire:surefire-booter" and e["version"]=="3.5.6"
             and e["path"]=="org/apache/maven/surefire/surefire-booter/3.5.6/surefire-booter-3.5.6.jar"]
    driver=booters[0] if len(booters)==1 else None
    for report in reports:
        test=ET.parse(report).getroot()
        members=[]
        for raw in decode_fork_classpath(test,driver):
            fp=Path(raw).resolve(strict=True)
            if fp.is_dir():
                try:rel=fp.relative_to(workspace).as_posix()
                except ValueError:raise ValueError("External test class directory")
                if not re.fullmatch(r"campuseats-(common|api|server)/target/(test-classes|classes)",rel):raise ValueError("Unknown test class directory")
                members.append({"reactorClassDirectory":rel});continue
            if not fp.is_file() or fp.suffix!=".jar":raise ValueError("Unknown test dependency input")
            if fp not in actuals:actuals[fp]=sha(fp.read_bytes())
            if actuals[fp] not in approved:raise ValueError("Test classpath JAR not in the original physical closure")
            members.append({"sha256":actuals[fp]})
        ident=test.get("name")
        if not ident or ident in suite_refs:raise ValueError("Unknown/repeating test suite identity")
        suite_refs[ident]={"classpathSha256":sha(canonical(members)),"size":len(members),"reportSha256":sha(report.read_bytes())}
    if not actuals:raise ValueError("Empty test jar classpath")
    result["testClasspath"]=[{"sha256":ident} for ident in sorted(set(actuals.values()))]
    result["surefireSuites"]=suite_refs
    return result

def main():
    p=argparse.ArgumentParser()
    for k in ["resolver-bom","launcher-bom","repo","home","application","goals","workspace","output"]:
        p.add_argument("--"+k,required=True,type=Path)
    p.add_argument("--sha",required=True); a=p.parse_args()
    result=collect({k:json.loads(v.read_bytes()) for k,v in {"resolver":a.resolver_bom,"launcher":a.launcher_bom}.items()},
                   {"resolver":a.repo,"launcher":a.home},a.sha,a.application,json.loads(a.goals.read_bytes()))
    bind_scopes(result,a.workspace,{"resolver":a.resolver_bom,"launcher":a.launcher_bom})
    result["packagedInputs"]=bind_package(a.application,a.workspace/"campuseats-server/target/bom.json",[(entry,a.repo/entry["path"]) for entry in result["ledger"] if entry["role"]=="resolver"],result["reactorModules"])
    with a.output.open("xb") as f:f.write(canonical(result))
    print("Bound",len(result["ledger"]),"physical Maven artifacts and the executable application; raw advisory decisions unchanged.")
if __name__=="__main__":main()
