"""Verify a project-maintained Go build without claiming it is an upstream release binary."""
import hashlib
import json
from pathlib import Path
import zipfile

from toxiproxy_provenance import SPEC, many, sha, sums

PROFILE = SPEC.with_name("toxiproxy-maintenance.json")
HISTORY = SPEC.with_name("toxiproxy-maintained-history.sum")


def ledger_proof(src, sumfile, lock, history=HISTORY):
    # Keep the official and prior maintenance ledgers intact as history, not as
    # effective dependencies. The latter is the actual Go-generated download lock.
    if sha(history)!=lock["historicalMaintainedSumSha256"] or sha(sumfile)!=lock["maintainedSumSha256"]:
        raise ValueError("Historical or effective dependency checksum ledger changed")
    original=sums(src/"go.sum");previous=sums(history);effective=sums(sumfile)
    if not original.items()<=previous.items() or not effective.items()<=previous.items():
        raise ValueError("Original checksums or effective reviewed material changed")
    selected={}
    for r in lock["selected"]:
        coord=(r["module"],r["version"])
        if coord in selected:raise ValueError("Duplicate selected module")
        selected[coord]=r
    if not selected or any(effective.get((coord,kind))!=r[field]
                           for coord,r in selected.items() for kind,field in ((False,"sum"),(True,"modSum"))):
        raise ValueError("Actual effective ledger lacks selected source or module checksum")
    return {"historicalMaintainedSumSha256":sha(history),"historicalMaintainedRows":len(previous),
            "officialUpstreamRows":len(original),"effectiveRows":len(effective),
            "historicalNonEffectiveRows":len(previous.keys()-effective.keys()),
            "officialNonEffectiveRows":len(original.keys()-effective.keys())}

def inputs(src, work):
    lock=json.loads(PROFILE.read_bytes())
    if lock["schema"]!="campuseats-toxiproxy-public-inputs-v1" or lock["releaseIdentity"]!="2.13.0-campuseats.2":
        raise ValueError("Unknown maintained test-helper profile")
    mod=work/"maintained.mod";sumfile=mod.with_suffix(".sum")
    for original, template, target, source_key, target_key in (
        ("go.mod","toxiproxy-maintained.mod",mod,"officialSourceModuleSha256","maintainedModSha256"),
        ("go.sum","toxiproxy-maintained.sum",sumfile,"officialSourceSumSha256","maintainedSumSha256")):
        data=SPEC.with_name(template).read_bytes()
        if sha(src/original)!=lock[source_key] or hashlib.sha256(data).hexdigest()!=lock[target_key]:
            raise ValueError("Official source or project-maintained dependency input changed")
        with target.open("xb") as f:f.write(data)
    ledger_proof(src,sumfile,lock)
    return mod,lock

def checked_sources(downloads, lock, stream, output):
    spec={(r["module"],r["version"]):r for r in lock["selected"]}
    actual={(r["Path"],r["Version"]):Path(r["Zip"]) for r in many(stream)}
    if not spec or len(spec)!=len(lock["selected"]) or set(actual)!=set(downloads) or set(actual)!=set(spec):
        raise ValueError("Complete actual Go download graph differs from the maintained profile")
    with output.open("xb") as notices:
        for key in sorted(spec):
            r=spec[key];d=downloads[key];z=actual[key]
            if z.stat().st_size!=r["zipBytes"] or (d["archiveSha256"],d["Sum"],d["goModSha256"],d["GoModSum"])!=(r["zipSha256"],r["sum"],r["modSha256"],r["modSum"]):
                raise ValueError("A downloaded module differs from its official reviewed archive or module declaration")
            # Retain license/notice bytes directly from each already authenticated upstream archive.
            if not r["licenseFiles"]:raise ValueError("Missing dependency notices")
            with zipfile.ZipFile(z) as archive:
                for name,expected in sorted(r["licenseFiles"].items()):
                    path=key[0]+"@"+key[1]+"/"+name
                    if archive.namelist().count(path)!=1:raise ValueError("Missing or duplicate module notice")
                    raw=archive.read(path)
                    if hashlib.sha256(raw).hexdigest()!=expected:raise ValueError("Changed module notice")
                    notices.write(("\n["+path+"]\n").encode("utf-8")+raw+b"\n")

def build_profile(spec, lock):
    # The two executables keep their original module denotations; versions/h1 come exclusively from the new reviewed inputs.
    rows={r["module"]:[r["version"],r["sum"]] for r in lock["selected"]}
    if len(rows)!=len(lock["selected"]):raise ValueError("Duplicate maintained module")
    return {**spec, "binary":{n:{**b,"linked":{k:rows[k] for k in b["linked"]}} for n,b in spec["binary"].items()}}

def finished(src, mod, lock):
    if (sha(src/"go.mod"),sha(src/"go.sum"),sha(mod),sha(mod.with_suffix(".sum"))) != (
            lock["officialSourceModuleSha256"],lock["officialSourceSumSha256"],lock["maintainedModSha256"],lock["maintainedSumSha256"]):
        raise ValueError("Source or locked maintained inputs changed during the build")
    return {"kind":"local maintenance, not the official versioned Go installation","upstreamModSha256":sha(src/"go.mod"),
            "upstreamSumSha256":sha(src/"go.sum"),"effectiveModSha256":sha(mod),"effectiveSumSha256":sha(mod.with_suffix(".sum")),
            "inputProfileSha256":sha(PROFILE),"maintainedDisplayVersion":lock["releaseIdentity"],
            **ledger_proof(src,mod.with_suffix(".sum"),lock)}


def original_test_events(lines, expected):
    # Keep original names private. The public/controlled summary only carries prior allowed top-level names and counts.
    running=set();ended={};packages={};top={}
    for line in lines:
        event=json.loads(line);action=event["Action"];pkg=event.get("Package");name=event.get("Test")
        if not name and action in ("pass","fail","skip"):
            if pkg in packages:raise ValueError("Repeated package exit")
            packages[pkg]=action
        if not name or action not in ("run","pass","fail","skip"):continue
        if not isinstance(pkg,str) or pkg not in expected or name.split("/")[0] not in expected[pkg]:
            raise ValueError("An upstream registration does not match its package")
        key=(pkg,name)
        if action=="run":
            if key in running:raise ValueError("Repeated upstream case")
            running.add(key)
        else:
            if key not in running or key in ended:raise ValueError("Unexpected upstream terminal event")
            ended[key]=action
            if "/" not in name:top.setdefault(pkg,{})[name]=action
    valid=({p:sorted(v) for p,v in top.items()}==expected and running==set(ended) and len(ended)>=176 and
           all(v=="pass" for v in ended.values()) and all(packages.get(p)=="pass" for p in expected) and
           packages and "fail" not in packages.values())
    return top,len(ended),bool(valid)
