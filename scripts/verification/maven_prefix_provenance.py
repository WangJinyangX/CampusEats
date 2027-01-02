"""Strongly bind live Maven Central discovery files to this one real, fresh resolution.

SHA-1 in a Resolver tracking *name* only identifies its URL; it is not a content
signature. Actual inputs, both repository samples and any export use full SHA-256.
Unverified response bytes and diagnostic strings never enter the sealed output.
"""
import argparse
from datetime import timezone
from email.utils import parsedate_to_datetime
import hashlib
import json
import os
from pathlib import Path,PurePosixPath
import re
import time
from urllib.request import build_opener,HTTPRedirectHandler,Request

IDS=("central","maven-central")
HOSTS=("repo.maven.apache.org","repo1.maven.org")
ENDPOINTS={"https://"+h+"/maven2" for h in HOSTS}
LIMIT=16*1024*1024
SAFE_PATH=re.compile(r"/[A-Za-z0-9_.+@/-]+")
sha=lambda b:hashlib.sha256(b).hexdigest()
def rawdoc(data):
    if not 0<len(data)<=LIMIT:raise ValueError("Unexpected public prefix file size")
    lines=data.decode("ascii").splitlines()
    if len(lines)<2 or lines[0]!="## repository-prefixes/2.0" or any(
        not SAFE_PATH.fullmatch(s) or any(p in ("",".","..") for p in s.split("/")[1:]) for s in lines[1:]):
        raise ValueError("Invalid public Maven Central discovery file")
    # Keep the exact original counting/order separate from normalized routing semantics.
    return lines[1:]
def byteset(values):return sha(("\n".join(sorted(values))+"\n").encode("ascii"))
def stamp():return int(time.time()*1000)
def typesafe(value):return type(value) is int and value>=0
def identity(source,run,attempt):
    if not re.fullmatch(r"[0-9a-f]{40}",source) or any(not re.fullmatch(r"[1-9][0-9]*",str(v)) for v in (run,attempt)):
        raise ValueError("Invalid source/run/attempt")
    return {"source":source,"run":str(run),"attempt":str(attempt)}
def dump(path,obj):
    with path.open("x",encoding="utf8") as f:json.dump(obj,f,sort_keys=True,separators=(",",":"))
class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args):raise ValueError("Redirect not allowed for public source")
def sample(directory,phase,who):
    if phase not in {"before","after"}:raise ValueError("Unexpected phase")
    rows={}
    for host in HOSTS:
        url="https://"+host+"/maven2/.meta/prefixes.txt";began=stamp()
        try:
            with build_opener(NoRedirect()).open(Request(url,headers={"Accept-Encoding":"identity"}),timeout=15) as res:
                if res.status!=200 or res.geturl()!=url:raise ValueError("Unknown endpoint")
                body=res.read(LIMIT+1);rawdoc(body)
                if res.headers.get("Content-Length") and int(res.headers["Content-Length"])!=len(body):raise ValueError("Short read")
                date=parsedate_to_datetime(res.headers["Date"]).astimezone(timezone.utc)
                modified=parsedate_to_datetime(res.headers["Last-Modified"]).astimezone(timezone.utc)
                if modified>date:raise ValueError("Invalid source timestamps")
            f=directory/(phase+"-"+host+".txt");f.write_bytes(body)
            rows[host]={"source":url,"fetchedFromMs":began,"fetchedUntilMs":stamp(),"serverDateMs":int(date.timestamp()*1000),
                        "lastModifiedMs":int(modified.timestamp()*1000),"bytes":len(body),"sha256":sha(body)}
        except Exception:
            rows[host]={"available":False,"fetchedFromMs":began,"fetchedUntilMs":stamp()}
    dump(directory/(phase+".json"),{**who,"samples":rows})

def capture_local(directory,repo):
    # Save original bytes before format validation or interpretation, and only privately.
    meta=repo/".meta";captures=directory/"resolver-originals";captures.mkdir()
    if meta.is_symlink() or not meta.is_dir():raise ValueError("Unexpected resolver metadata directory")
    for name in [f"prefixes-{alias}.txt" for alias in IDS]+["resolver-status.properties"]:
        p=meta/name
        if p.exists():
            if p.is_symlink() or not p.is_file() or p.stat().st_size>LIMIT:raise ValueError("Invalid bounded discovery input")
            b=p.read_bytes()
            with (captures/name).open("xb") as f:f.write(b)
def routed(directory):
    lines=(directory/"effective-origins.tsv").read_text().splitlines()
    if not lines or lines[0]!="campuseats-effective-repository-origins-v2":raise ValueError("Missing live Maven source observer")
    claims={a:{"effective":set(),"observed":set(),"downloaded":set()} for a in IDS}
    for line in lines[1:]:
        fields=line.split("\t")
        if len(fields)!=3:raise ValueError("Malformed Maven origin event")
        phase,alias,url=fields
        if phase not in {"effective","observed","downloaded"} or alias not in IDS or url.rstrip("/") not in ENDPOINTS or url not in {url.rstrip("/"),url.rstrip("/")+"/"}:
            raise ValueError("Unverified Maven repository origin")
        claims[alias][phase].add(url)
    for item in claims.values():
        if (not item["observed"] or not item["downloaded"].issubset(item["observed"]) or
            len({v.rstrip("/") for v in item["effective"]|item["observed"]})!=1):
            raise ValueError("Missing, ambiguous or unobserved repository endpoint")
    return {a:sorted(xs["observed"]|xs["effective"]) for a,xs in claims.items()}, {a:len(xs["downloaded"]) for a,xs in claims.items()}
def route_identifier(alias,url):
    return alias+"-"+hashlib.sha1(url.encode("ascii"),usedforsecurity=False).hexdigest()
def path_applies(rel,prefixes):
    parts=PurePosixPath(rel).parts
    return any("/"+"/".join(parts[:i]) in prefixes for i in range(1,len(parts)+1))
def check(directory,repo,prefix_rows,components,who,export):
    spec=json.loads((directory/"start.json").read_bytes());end=json.loads((directory/"end.json").read_bytes())
    for d in (spec,end):
        if any(d[k]!=v for k,v in who.items()):raise ValueError("Foreign source sample")
    if not typesafe(spec["ms"]) or not typesafe(end["ms"]) or spec["ms"]>end["ms"]:raise ValueError("Unbound build time")
    sources,successful=routed(directory);private=directory/"resolver-originals"
    status=(private/"resolver-status.properties").read_text(encoding="ascii")
    revisions={}
    public_material={};prefixes={};sources_summary={}
    for phase in ("before","after"):
        q=json.loads((directory/(phase+".json")).read_bytes())
        if any(q[k]!=v for k,v in who.items()) or set(q["samples"])!=set(HOSTS):raise ValueError("Foreign sampling scope")
        revisions[phase]=q["samples"]
    if {p["path"] for p in prefix_rows}!={".meta/prefixes-"+a+".txt" for a in IDS}:raise ValueError("Missing both live aliases")
    for alias in IDS:
        file="prefixes-"+alias+".txt";body=(private/file).read_bytes();raw=rawdoc(body);digest=sha(body)
        saved=next(p for p in prefix_rows if p["path"]==".meta/"+file)
        if body!=(repo/".meta"/file).read_bytes() or not (saved["sha256"]==digest and len(body)==saved["bytes"] and len(raw)==saved["entries"]):
            raise ValueError("Snapshots do not match the actual Maven inputs and original log count")
        times=re.findall(r"^"+re.escape(file)+r"\.lastUpdated=([0-9]+)\s*$",status,re.M)
        if len(times)!=1 or not spec["ms"]<=int(times[0])<=end["ms"]:raise ValueError("Unknown live Resolver update time")
        origin=sources[alias][0].rstrip("/");host=origin.split("/")[2];valid=[]
        for phase in revisions:
            meta=revisions[phase][host]
            if meta.get("sha256")!=digest:continue
            companion=(directory/(phase+"-"+host+".txt")).read_bytes()
            if (companion!=body or sha(companion)!=digest or len(companion)!=meta["bytes"] or
                meta["source"]!="https://"+host+"/maven2/.meta/prefixes.txt" or
                not spec["ms"]<=meta["fetchedFromMs"]<=meta["fetchedUntilMs"]<=end["ms"]):
                raise ValueError("Source bytes and observed original disagree")
            valid.append({"phase":phase,"begin":meta["fetchedFromMs"],"end":meta["fetchedUntilMs"],
                          "serverDate":meta["serverDateMs"],"lastModified":meta["lastModifiedMs"]})
        if not valid:raise ValueError("No independently observed live HTTPS original matches the exact Resolver snapshot")
        prefixes[alias]=set(raw);public_material[alias]=body.decode("ascii")
        sources_summary[alias]={"origin":origin,"observedSpellings":sources[alias],"successfulDownloadOriginSpellings":successful[alias],"capturedMs":int(times[0]),"checkedPublicSha256":digest,
                "bytes":len(body),"entries":len(raw),"unique":len(set(raw)),"setSha256":byteset(set(raw)),"publicMatches":valid}
    ids={route_identifier(name,spelling):name for name,spellings in sources.items() for spelling in spellings};index={};track=[]
    for row in components:
        prop=[p["value"] for p in row["properties"] if p["name"]=="campuseats:actual-resolved-path"]
        if len(prop)!=1:raise ValueError("Unbound physical coordinate")
        rel=prop[0];parts=PurePosixPath(rel)
        if parts.is_absolute() or any(x in (".","..","") for x in parts.parts):raise ValueError("Invalid physical input")
        marker=(repo/rel).parent/"_remote.repositories"
        if marker not in index:
            if marker.is_symlink() or not marker.is_file() or marker.stat().st_size>LIMIT:raise ValueError("Missing actual resolver source tracking")
            index[marker]=marker.read_text(encoding="iso8859-1").splitlines()
        name=parts.name+">"
        observed={v[len(name):-1] for v in index[marker] if v.startswith(name) and v.endswith("=")}
        if not observed or any(x not in ids for x in observed):raise ValueError("Physical Maven artifact has no approved effective source")
        if not all(path_applies(rel,v) for v in prefixes.values()):raise ValueError("Discovery snapshot change affects an actual input")
        checks=[x["content"] for x in row["hashes"] if x["alg"]=="SHA-256"]
        if len(checks)!=1 or not re.fullmatch(r"[0-9a-f]{64}",checks[0]):raise ValueError("Missing real input SHA-256")
        track.append(rel+"\0"+checks[0]+"\0"+",".join(sorted(ids[x] for x in observed)))
    if not track:raise ValueError("No physical Maven input was checked")
    left,right=(prefixes[a] for a in IDS)
    changed={"centralOnly":len(left-right),"otherOnly":len(right-left),"intersection":len(left&right),
             "centralOnlySetSha256":byteset(left-right),"otherOnlySetSha256":byteset(right-left)}
    built=json.loads((directory/"observer-build.json").read_bytes())
    if set(built)!={"sourceSha256","javaClassSha256","descriptorSha256","jarSha256","mavenCoreSha256","compilerSha256","compilerVersionSha256"} or not all(re.fullmatch(r"[0-9a-f]{64}",x) for x in built.values()):
        raise ValueError("Unknown observer identity")
    if built["jarSha256"]!=sha((directory/"campuseats-source-observer.jar").read_bytes()) or built["sourceSha256"]!=sha(Path(__file__).with_name("PrefixSourceSpy.java").read_bytes()):
        raise ValueError("Foreign observer executable or source")
    summary={**who,"aliases":sources_summary,"routingDifference":changed,"actualArtifactCount":len(track),"actualHashRouteSha256":byteset(track),"observer":built}
    # Both exact contents here are already byte-equal to separately downloaded PUBLIC originals;
    # never export any local config, error payload, transfer log or general repository file.
    if export is not None:dump(export,{**summary,"verifiedPublicOfficialText":public_material})
    return summary

def main():
    p=argparse.ArgumentParser();p.add_argument("phase",choices=["begin","finish"]);p.add_argument("--private",type=Path,required=True);p.add_argument("--repo",type=Path,required=True)
    p.add_argument("--source",required=True);p.add_argument("--run",required=True);p.add_argument("--attempt",required=True);a=p.parse_args()
    who=identity(a.source,a.run,a.attempt);os.umask(0o077);private=a.private
    if a.phase=="begin":
        private.mkdir()
        if a.repo.exists():raise ValueError("Resolver was not previously empty")
        dump(private/"start.json",{**who,"ms":stamp()});sample(private,"before",who)
    else:
        capture_local(private,a.repo);sample(private,"after",who);dump(private/"end.json",{**who,"ms":stamp()})
if __name__=="__main__":main()
