"""Run between Maven and tee in the ephemeral repository CI, not against a daily engine.

For each Testcontainers start, inspect the real container while it still exists.
Only record exact image/config/platform identity and hashed run evidence.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

START = re.compile(r"\bContainer ([A-Za-z0-9_./:@-]+) is starting: ([a-f0-9]{64})\b")
CONFIG = re.compile(r"sha256:[0-9a-f]{64}")
EXPECTED = frozenset(("mysql:8.4", "redis:7.4-alpine", "testcontainers/ryuk:0.14.0",
  "ghcr.io/shopify/toxiproxy@sha256:927c797a2115a193ae3a527e5a36782b938419904ac6706ca0efa029ebea58cb"))

def hosted():
    if (os.getenv("RUNNER_ENVIRONMENT"),os.getenv("GITHUB_REPOSITORY")) != ("github-hosted","WangJinyangX/CampusEats"):
        raise ValueError("Read identities only on the repository's ephemeral hosted CI runner")
    if not re.fullmatch(r"[a-f0-9]{40}",os.getenv("GITHUB_SHA","")): raise ValueError("Missing source identity")

def show(*args):
    return subprocess.check_output(["docker",*args],text=True,timeout=12).strip()

def inspect(ref,cid):
    if ref not in EXPECTED:raise ValueError("Review the new test fixture reference before qualification")
    config=show("container","inspect","--format","{{.Image}}",cid)
    if not CONFIG.fullmatch(config):raise ValueError("Missing live fixture's image")
    raw=show("image","inspect","--format","{{.Id}} {{.Os}}/{{.Architecture}} {{json .RepoDigests}}",config)
    identity,platform,refs=raw.split(" ",2); refs=json.loads(refs)
    if identity!=config or platform!="linux/amd64" or not isinstance(refs,list) or not refs:
        raise ValueError("Missing platform/config/registry identity for the actual fixture")
    if any(not re.fullmatch(r"[\w.\-/]+@sha256:[0-9a-f]{64}",r) for r in refs):
        raise ValueError("Invalid fixture reference")
    return {"config":config,"platform":platform,"registryRefs":sorted(refs),"container":cid,"requested":ref}

def consume(lines,inspector,echo):
    rows={}; found=set(); errors=[]
    for line in lines:
        echo(line)
        if " is starting: " not in line or "Container " not in line:continue
        match=START.search(line)
        if not match:
            errors.append("A container start could not be bound to its ID");continue
        ref,cid=match.groups()
        if cid in rows:continue
        try: rows[cid]=inspector(ref,cid);found.add(ref)
        except (ValueError,subprocess.SubprocessError,OSError) as ex:errors.append(type(ex).__name__+": "+str(ex)[:320])
    if EXPECTED-found:errors.append("Missing observed fixture kinds: "+", ".join(sorted(EXPECTED-found)))
    return {"instances":list(rows.values()),"errors":errors}

def main():
    p=argparse.ArgumentParser();p.add_argument("output",type=Path);args=p.parse_args();hosted()
    with args.output.open("x",encoding="utf-8") as out:
        rec=consume(sys.stdin,inspect,lambda s:print(s,end="",flush=True))
        rec.update(source=os.environ["GITHUB_SHA"],finished=datetime.now(timezone.utc).isoformat())
        json.dump(rec,out,sort_keys=True)
    if rec["errors"]:raise SystemExit("Incomplete fixture coverage; see protected original")
    print(f"Bound {len(rec['instances'])} synthetic containers to their actual image identities.")

if __name__=="__main__":main()
