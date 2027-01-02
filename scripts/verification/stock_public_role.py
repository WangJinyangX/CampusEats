"""Preview only: exact observed stock npm public identity and original audit replay.

No execution of Node or npm, no network, no new uploaded artifact. The exact PR
diagnostic emits only a bounded projection. A match does NOT accept risks or
replace the original full audit gate.
"""
from __future__ import annotations
import hashlib, json, os, re, stat, subprocess, sys, urllib.request
from pathlib import Path

PIN="bb69e877c30ee0d1eab4d4d2b09bc6dd39b2dc6a16985fe3ee9e31ae859ac04b"
POLICY_PIN="bd10fd69e60c6361feeb6864ce062d5cfea20495683c8697c24508c7644b39ee"
CURRENT_ADDITIONAL_PAIRS=[['glob', '13.0.6', 'GHSA-ph72-6qx5-m2gq', '2026-12-30T21:45:09.336738Z'], ['glob', '13.0.6', 'GHSA-w4g8-mp59-hhc3', '2026-12-31T00:45:47.294594Z']]
CURRENT_REVIEWED_PAIR_COUNT=42
ROLE_PATHS=('.gitattributes', 'deploy/docker/web.Dockerfile', 'frontend/admin', 'frontend/client', 'frontend/contracts', 'frontend/shared', 'scripts/audit-resolved-inputs.ps1', 'scripts/build-frontends.ps1', 'scripts/node-verified-install', 'scripts/test-fixtures', 'scripts/verification/check-client-audit.mjs', 'scripts/verification/fixture_install_coverage.py', 'scripts/verification/npm_launcher_inventory.py', 'scripts/verification/shadow_frontend_business.py', 'scripts/verification/shadow_npm_readers.py')
FRESHNESS_URL="https://registry.npmjs.org/-/package/npm/dist-tags"
NAME=re.compile(r"(?:@[a-z0-9_.-]+/)?[a-z0-9_.-]+")
VERSION=re.compile(r"[0-9][0-9A-Za-z_.+-]*")
ADVISORY=re.compile(r"GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}")
MODIFIED=re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z")
HASH=re.compile(r"[0-9a-f]{64}")
SHA1=re.compile(r"[0-9a-f]{40}")

def need(ok):
    if not ok: raise ValueError("stock-public-role-proof-invalid")

def strict(raw):
    def pairs(items):
        result={}
        for k,v in items:
            need(k not in result);result[k]=v
        return result
    def bad(_): raise ValueError("stock-public-role-proof-invalid")
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=bad)

def integer(x,maximum):
    need(type(x) is int and 0<=x<=maximum)
    return x

def relative(v):
    need(type(v) is str and 0<len(v)<=512 and v.isascii())
    parts=v.split("/")
    need(all(p and p not in (".","..") and not any(ord(c)<32 or ord(c)==127 or c in "\\:" for c in p)
             for p in parts))
    return parts

def ordinary(p,kind):
    need(p.is_absolute() and p.resolve(strict=True)==p)
    s=p.lstat()
    need(kind(s.st_mode) and not getattr(s,"st_file_attributes",0)&getattr(stat,"FILE_ATTRIBUTE_REPARSE_POINT",0x400))
    return s

def ident(s):
    return (s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns,
            getattr(s,"st_file_attributes",0))

def cross(v):
    return (*v[:6],v[7]) if os.name=="nt" else v

def bounded(p,maximum,expected_size=None,*,only_hash=False):
    before=ordinary(p,stat.S_ISREG)
    need(before.st_nlink==1 and before.st_size<=maximum and (expected_size is None or before.st_size==expected_size))
    h=hashlib.sha256(); full=bytearray(); total=0
    fd=os.open(p,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_BINARY",0))
    with os.fdopen(fd,"rb") as f:
        opened=os.fstat(f.fileno())
        need(cross(ident(opened))==cross(ident(before)) and ident(p.lstat())==ident(before))
        while b:=f.read(min(1024*1024,before.st_size+1-total)):
            total+=len(b);need(total<=before.st_size)
            h.update(b)
            if not only_hash: full.extend(b)
        need(total==before.st_size and ident(os.fstat(f.fileno()))==ident(opened) and
             ident(p.lstat())==ident(before) and p.resolve(strict=True)==p)
    return h.hexdigest() if only_hash else bytes(full)

def safe_member(root,name):
    parts=relative(name);p=root
    for part in parts[:-1]:
        p=p/part;ordinary(p,stat.S_ISDIR)
    return root.joinpath(*parts)

def ordinary_pull_request(env):
    # Only the actual same-repository, master-target merge context. A numeric
    # ref by itself is not a proof of its repository or branch. The official
    # runner event is read once per binding, never printed or retained.
    ref=env.get("GITHUB_REF"); head_ref=env.get("GITHUB_HEAD_REF")
    match=re.fullmatch(r"refs/pull/([1-9][0-9]{0,15})/merge",ref) if isinstance(ref,str) else None
    need(match is not None and int(match[1])<=2**53-1 and env.get("GITHUB_BASE_REF")=="master"
         and type(head_ref) is str and bool(head_ref))
    event_path=env.get("GITHUB_EVENT_PATH")
    need(type(event_path) is str and bool(event_path))
    doc=strict(bounded(Path(event_path),2*1024**2))
    need(isinstance(doc,dict) and type(doc.get("number")) is int and doc["number"]==int(match[1])
         and isinstance(doc.get("repository"),dict) and doc["repository"].get("full_name")==env["GITHUB_REPOSITORY"])
    pr=doc.get("pull_request")
    need(isinstance(pr,dict) and type(pr.get("number")) is int and pr["number"]==doc["number"])
    for role,branch in (("base","master"),("head",head_ref)):
        row=pr.get(role)
        need(isinstance(row,dict) and row.get("ref")==branch and
             isinstance(row.get("repo"),dict) and row["repo"].get("full_name")==env["GITHUB_REPOSITORY"] and
             type(row.get("sha")) is str and SHA1.fullmatch(row["sha"]))
    # The actual test-merge source is GITHUB_SHA, not the PR branch-tip SHA.
    # binding and main still require that source, then the real checkout HEAD.


def ordinary_release_tag(env):
    # The original publisher accepts a stable vX.Y.Z lightweight commit tag
    # from master. The official push payload must describe this creation,
    # not a deletion, replacement, force-push or a different repository.
    ref=env.get("GITHUB_REF")
    need(type(ref) is str and re.fullmatch(r"refs/tags/v[0-9]+\.[0-9]+\.[0-9]+",ref)
         and env.get("GITHUB_REF_TYPE")=="tag" and env.get("GITHUB_REF_NAME")==ref.removeprefix("refs/tags/"))
    event_path=env.get("GITHUB_EVENT_PATH")
    need(type(event_path) is str and bool(event_path))
    doc=strict(bounded(Path(event_path),2*1024**2))
    need(isinstance(doc,dict) and doc.get("ref")==ref and doc.get("created") is True
         and doc.get("deleted") is False and doc.get("forced") is False
         and doc.get("before")=="0"*40 and doc.get("after")==env.get("GITHUB_SHA")
         and isinstance(doc.get("repository"),dict)
         and doc["repository"].get("full_name")==env["GITHUB_REPOSITORY"])


def release_tag_checkout(env,workspace,git_head):
    # Tag Verify fetches master history only on the tag run; a normal PR/push
    # keeps its original shallow checkout. Verify actual lightweight object,
    # exact checked-out source, and ancestry, not equality to a moving tip.
    ref=env["GITHUB_REF"]
    need(SHA1.fullmatch(git_head) and git_head==env["GITHUB_SHA"]
         and re.fullmatch(r"refs/tags/v[0-9]+\.[0-9]+\.[0-9]+",ref))
    def query(*args):
        result=subprocess.run(["git",*args],cwd=workspace,stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=15,check=True)
        return result.stdout.decode("ascii").strip()
    need(query("cat-file","-t",ref)=="commit" and query("rev-parse","--verify",ref)==git_head)
    master=query("rev-parse","--verify","refs/remotes/origin/master^{commit}")
    need(SHA1.fullmatch(master))
    subprocess.run(["git","merge-base","--is-ancestor",git_head,master],cwd=workspace,
                   stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                   timeout=15,check=True)

def binding(env,git_head):
    required={"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Linux",
              "GITHUB_REPOSITORY":"WangJinyangX/CampusEats","GITHUB_JOB":"verify"}
    need(all(env.get(k)==v for k,v in required.items()))
    event=env.get("GITHUB_EVENT_NAME")
    if event=="pull_request":
        ordinary_pull_request(env)
    elif event!="push":
        need(False)
    elif env.get("GITHUB_REF")!="refs/heads/master":
        ordinary_release_tag(env)
    rev,run,attempt=(env.get(k,"") for k in ("GITHUB_SHA","GITHUB_RUN_ID","GITHUB_RUN_ATTEMPT"))
    need(type(rev) is str and SHA1.fullmatch(rev) and rev==git_head and type(run) is str and
         re.fullmatch(r"[1-9][0-9]{0,15}",run) and type(attempt) is str and re.fullmatch(r"[1-9][0-9]{0,3}",attempt))
    need(int(run)<=2**53-1)
    return {"source":rev,"run":int(run),"attempt":int(attempt)}

def fixed_candidates(p):
    raw=bounded(p,300000,284744)
    need(hashlib.sha256(raw).hexdigest()==PIN)
    d=strict(raw)
    need(d["schema"]=="campuseats-stock-npm-fixed-public-candidate-v1" and d["npmVersion"]=="11.21.3" and
         d["nodeVersion"]=="24.24.0" and len(d["manifests"])==144 and len(d["files"])==1927 and len(d["pairs"])==40)
    return d

def verify_file_tree(root,files):
    ordinary(root,stat.S_ISDIR)
    observed=set()
    expected_dirs={str(Path(*relative(s)[:k])).replace(os.sep,"/") for s in files for k in range(1,len(relative(s)))}
    stack=[(root,"")]
    while stack:
        p,prefix=stack.pop()
        ordinary(p,stat.S_ISDIR)
        with os.scandir(p) as entries:
            for ent in entries:
                rel=f"{prefix}/{ent.name}" if prefix else ent.name
                relative(rel)
                if ent.is_dir(follow_symlinks=False):
                    need(rel in expected_dirs)
                    stack.append((p/ent.name,rel));continue
                need(ent.is_file(follow_symlinks=False) and rel in files and rel not in observed)
                row=files[rel]
                need(set(row)=={"bytes","sha256"} and HASH.fullmatch(row["sha256"]) and
                     bounded(safe_member(root,rel),256*1024**2,integer(row["bytes"],256*1024**2),only_hash=True)==row["sha256"])
                observed.add(rel)
    need(observed==set(files))
    return len(observed)

def bom_coordinates(bom,root_hash,manifest_rows,source):
    need(type(bom) is dict and set(bom)=={"bomFormat","specVersion","version","metadata","components"} and
         bom["bomFormat"]=="CycloneDX" and bom["specVersion"]=="1.5" and type(bom["version"]) is int and bom["version"]==1)
    metadata=bom["metadata"]
    need(metadata=={"component":{"type":"application","name":"campuseats-build-tool-input","version":source},
                    "properties":[{"name":"campuseats:npm-cli-sha256","value":root_hash}]})
    seen=set(); coords=set()
    for row in bom["components"]:
        need(type(row) is dict and set(row)=={"type","name","version","properties"} and row["type"]=="library")
        props=row["properties"];need(type(props) is list and len(props)==2)
        need(all(type(p) is dict and set(p)=={"name","value"} for p in props))
        props={p["name"]:p["value"] for p in props}
        need(set(props)=={"campuseats:manifest","campuseats:manifest-sha256"})
        p=props["campuseats:manifest"];relative(p);need(p in manifest_rows and p not in seen)
        exp=manifest_rows[p];need(exp=={"name":row["name"],"version":row["version"],"sha256":props["campuseats:manifest-sha256"]})
        seen.add(p);coords.add((exp["name"],exp["version"]))
    need(seen==set(manifest_rows))
    return sorted(coords)

def audit_pair_roster(data):
    need(type(data) is list); result={}
    for name,version,advisory,modified in data:
        need(NAME.fullmatch(name) and VERSION.fullmatch(version) and ADVISORY.fullmatch(advisory) and MODIFIED.fullmatch(modified))
        key=(name,version,advisory);need(key not in result);result[key]=modified
    return result

def current_reviewed_pairs(material):
    # The immutable historical forty-row material remains unchanged.
    old=audit_pair_roster(material["pairs"]);additional=audit_pair_roster(CURRENT_ADDITIONAL_PAIRS)
    need(len(old)==40 and len(additional)==2 and not (set(old)&set(additional)))
    return old|additional

def scan_pages(coords,pages):
    # Exact original querybatch policy, 80 coordinates at a time, continuation
    # tokens and raw response rows. Reject unknown shape, duplicate advisory
    # and incomplete coverage; never issue a fresh request.
    need(coords==sorted(set(coords)) and coords and len(coords)<=1000)
    seen_tokens={c:set() for c in coords}; checked_coords=set(); found={};serial=0
    for start in range(0,len(coords),80):
        pending=[(c,None) for c in coords[start:start+80]]
        while pending:
            serial+=1;need(serial<=100 and serial in pages)
            req,res=pages[serial]
            expected=[]
            for (name,v),token in pending:
                need(NAME.fullmatch(name) and VERSION.fullmatch(v))
                q={"package":{"ecosystem":"npm","name":name},"version":v}
                if token is not None:q["page_token"]=token
                expected.append(q)
            need(req=={"queries":expected} and type(res) is dict and set(res)=={"results"} and
                 type(res["results"]) is list and len(res["results"])==len(pending))
            nxt=[]
            for (coord,old),item in zip(pending,res["results"]):
                need(type(item) is dict and set(item)<={"vulns","next_page_token"} and type(item.get("vulns",[])) is list)
                for a in item.get("vulns",[]):
                    need(type(a) is dict and set(a)=={"id","modified"} and
                         type(a["id"]) is str and ADVISORY.fullmatch(a["id"]) and type(a["modified"]) is str and MODIFIED.fullmatch(a["modified"]))
                    key=(*coord,a["id"]);need(key not in found);found[key]=a["modified"]
                if "next_page_token" in item:
                    token=item["next_page_token"]
                    need(type(token) is str and 0<len(token)<=4096 and token.isascii() and
                         all(32<ord(c)<127 for c in token) and token not in seen_tokens[coord])
                    seen_tokens[coord].add(token);nxt.append((coord,token))
                else:
                    need(coord not in checked_coords);checked_coords.add(coord)
            pending=nxt
    need(checked_coords==set(coords) and set(pages)==set(range(1,serial+1)))
    return found,serial

def result_roster(raw,coords,found,source,bom_hash):
    doc=strict(raw)
    need(type(doc) is dict and set(doc)=={"source","ecosystem","revision","timeUtc","bomSha256",
         "coordinatesChecked","advisoryPackagePairs","affected"} and doc["source"]=="OSV querybatch" and
         doc["ecosystem"]=="npm" and doc["revision"]==source and doc["bomSha256"]==bom_hash and
         integer(doc["coordinatesChecked"],1000)==len(coords) and integer(doc["advisoryPackagePairs"],10000)==len(found) and
         type(doc["timeUtc"]) is str and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?\+00:00",doc["timeUtc"]))
    need(type(doc["affected"]) is list)
    affected=set();pairs={}
    for r in doc["affected"]:
        need(type(r) is dict and set(r)=={"package","version","advisories"} and type(r["advisories"]) is dict and r["advisories"])
        coord=(r["package"],r["version"]);need(coord in set(coords) and coord not in affected);affected.add(coord)
        for a,m in r["advisories"].items():
            key=(*coord,a);need(key not in pairs);pairs[key]=m
    need(pairs==found)
    return len(affected)

def load_pages(root):
    ordinary(root,stat.S_ISDIR)
    members={}
    with os.scandir(root) as entries:
        for ent in entries:
            need(ent.is_file(follow_symlinks=False))
            p=root/ent.name
            if ent.name=="result.json":continue
            m=re.fullmatch(r"(request|response)-([1-9][0-9]{0,2})\.json",ent.name)
            if m:
                key=(m[1],int(m[2])); need(key not in members)
                members[key]=strict(bounded(p,4*1024**2));continue
            # Original scanner may retain a bounded transport class record. It is
            # not an advisory response, and neither its raw bytes nor text are needed.
            need(re.fullmatch(r"transport-[1-9][0-9]{0,2}-[12]\.json",ent.name) and ordinary(p,stat.S_ISREG).st_size<=4096)
    indexes={i for _,i in members};need(indexes and len(indexes)<=100 and len(members)==2*len(indexes))
    return {i:(members[("request",i)],members[("response",i)]) for i in indexes}

def projection(identity,files,manifests,coord_count,pairs,affected,pages,expected):
    # No package name/version, advisory ID, path, raw bytes, error message or
    # arbitrary value can cross this output boundary.
    need(set(identity)=={"source","run","attempt"} and SHA1.fullmatch(identity["source"]) and
         0<integer(identity["run"],9999999999999999) and 0<integer(identity["attempt"],9999))
    need(files==1927 and manifests==144 and coord_count==144 and 0<=affected<=144 and 0<pages<=100)
    return {"schema":"campuseats-stock-npm-public-role-preview-v1","identity":identity,
            "phase":"complete","nodePhysicalMatch":True,"stockPhysicalFilesMatched":files,
            "stockManifestEntriesMatched":manifests,"coordinateCount":coord_count,
            "actualAffectedVersions":integer(affected,144),"actualPairs":integer(len(pairs),10000),
            "actualQueryPages":integer(pages,100),"candidatePairs":len(expected),"allAdvisoryTuplesExact":pairs==expected,
            "originalAuditGatePreserved":True,"riskAccepted":False,"notFormalCandidate":True}

def capture_stock(env,identity,material,diagnostic=None):
    # Exact GitHub-hosted setup-node official distribution; no package command
    # runs here, and arbitrary local executables/paths are not accepted.
    import shutil
    if diagnostic is not None: diagnostic["stage"]="stock-path-and-platform"
    need(os.name=="posix")
    tr=Path(env["RUNNER_TOOL_CACHE"]);need(tr==Path("/opt/hostedtoolcache"));ordinary(tr,stat.S_ISDIR)
    base=tr/"node"/"24.24.0"/"x64"
    ordinary(base,stat.S_ISDIR);ordinary(base/"bin",stat.S_ISDIR)
    node=base/"bin"/"node";npm=base/"bin"/"npm";npx=base/"bin"/"npx"
    need(env.get("PATH") and shutil.which("node",path=env["PATH"])==str(node)
         and shutil.which("npm",path=env["PATH"])==str(npm) and shutil.which("npx",path=env["PATH"])==str(npx))
    # CAMPUSEATS_FIXTURE_NODE is set after setup-node during existing fixture
    # initialization; requiring it at the final comparison is separate.
    # The exact original symlinks are only the two official bin entries.
    stock=base/"lib"/"node_modules"/"npm";ordinary(stock,stat.S_ISDIR)
    if diagnostic is not None: diagnostic["stage"]="stock-official-link-binding"
    for p,entry in ((npm,"npm-cli.js"),(npx,"npx-cli.js")):
        target=stock/"bin"/entry
        need(stat.S_ISLNK(p.lstat().st_mode) and os.readlink(p)=="../lib/node_modules/npm/bin/"+entry and p.resolve(strict=True)==target)
    if diagnostic is not None: diagnostic["stage"]="stock-node-bytes"
    nd=material["node"];need(set(nd)=={"bytes","sha256"} and
         bounded(node,256*1024**2,integer(nd["bytes"],256*1024**2),only_hash=True)==nd["sha256"])
    if diagnostic is not None: diagnostic["stage"]="stock-npm-file-tree"
    files=verify_file_tree(stock,material["files"])
    return {"identity":identity,"materialSHA256":PIN,"nodePhysicalMatch":True,
            "stockPhysicalFilesMatched":files,
            "npmCliSHA256":material["files"]["bin/npm-cli.js"]["sha256"],
            "npxCliSHA256":material["files"]["bin/npx-cli.js"]["sha256"]}

def require_same_receipt(pre,post):
    need(type(pre) is dict and type(post) is dict and pre==post and
         set(pre)=={"identity","materialSHA256","nodePhysicalMatch","stockPhysicalFilesMatched","npmCliSHA256","npxCliSHA256"} and
         pre["materialSHA256"]==PIN and pre["nodePhysicalMatch"] is True and type(pre["stockPhysicalFilesMatched"]) is int and
         pre["stockPhysicalFilesMatched"]==1927 and all(type(pre[k]) is str and HASH.fullmatch(pre[k]) for k in ("npmCliSHA256","npxCliSHA256")))

def private_receipt(env):
    root=Path(env["RUNNER_TEMP"])
    ordinary(root,stat.S_ISDIR)
    d=root/"campuseats-stock-npm-private-role-v1"
    ordinary(d,stat.S_ISDIR)
    need(not (d.lstat().st_mode & 0o077))
    workspace=Path(env["GITHUB_WORKSPACE"]);ordinary(workspace,stat.S_ISDIR)
    need(d!=workspace and not d.is_relative_to(workspace))
    return d/"pre.json"

def capture_pre(env,git_head,material_path,diagnostic=None):
    identity=binding(env,git_head)
    root=Path(env["RUNNER_TEMP"]);ordinary(root,stat.S_ISDIR)
    workspace=Path(env["GITHUB_WORKSPACE"]);ordinary(workspace,stat.S_ISDIR)
    d=root/"campuseats-stock-npm-private-role-v1"
    need(d!=workspace and not d.is_relative_to(workspace))
    d.mkdir(mode=0o700,exist_ok=False)
    receipt=private_receipt(env)
    if diagnostic is not None: diagnostic["stage"]="stock-fixed-material"
    data=capture_stock(env,identity,fixed_candidates(material_path),diagnostic)
    if diagnostic is not None: diagnostic["stage"]="stock-pre-receipt-write"
    raw=json.dumps(data,sort_keys=True,separators=(",",":")).encode()
    need(len(raw)<=4096)
    fd=os.open(receipt,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,"O_NOFOLLOW",0),0o600)
    with os.fdopen(fd,"wb") as f:f.write(raw)
    return data

def observe(env,git_head,workspace,material_path,diagnostic=None):
    # Private preview adapter: the pre-receipt is an exclusive bounded
    # same-run artifact outside checkout, created immediately after setup-node.
    # It is never externally published; only the fixed command emits a projection.
    identity=binding(env,git_head)
    need(workspace==Path(env["GITHUB_WORKSPACE"]))
    ordinary(workspace,stat.S_ISDIR)
    if diagnostic is not None: diagnostic["stage"]="stock-fixed-material"
    material=fixed_candidates(material_path)
    if diagnostic is not None: diagnostic["stage"]="stock-pre-receipt"
    pre=strict(bounded(private_receipt(env),4096))
    post=capture_stock(env,identity,material,diagnostic)
    if diagnostic is not None: diagnostic["stage"]="stock-same-pre-post"
    require_same_receipt(pre,post)
    if diagnostic is not None: diagnostic["stage"]="stock-fixture-node-binding"
    need(env.get("CAMPUSEATS_FIXTURE_NODE")==str(Path(env["RUNNER_TOOL_CACHE"])/"node"/"24.24.0"/"x64"/"bin"/"node"))
    if diagnostic is not None: diagnostic["stage"]="stock-bom-coordinate-binding"
    bom_path=safe_member(workspace,".local/security/resolved/npm-launcher.cdx.json")
    raw=bounded(bom_path,2*1024**2)
    coords=bom_coordinates(strict(raw),post["npmCliSHA256"],material["manifests"],identity["source"])
    auditroot=workspace/".local"/"security"/"resolved"/"npm-launcher-advisories"
    ordinary(auditroot,stat.S_ISDIR)
    if diagnostic is not None: diagnostic["stage"]="stock-complete-query-pages"
    found,pages=scan_pages(coords,load_pages(auditroot))
    if diagnostic is not None: diagnostic["stage"]="stock-result-roster"
    affected=result_roster(bounded(auditroot/"result.json",2*1024**2),coords,found,identity["source"],hashlib.sha256(raw).hexdigest())
    expected=current_reviewed_pairs(material)
    if diagnostic is not None:
        diagnostic["stage"]="stock-complete-physical-audit-projection"
        # Report only validated actual tuples for the five previously reviewed public coordinates.
        # Other coordinates contribute counts only; never output unexpected package names.
        try:
            known={k[:2] for k in expected}
            current=[[*k,found[k]] for k in sorted(found) if k[:2] in known]
            diagnostic["validatedPairCounts"]={"actual":len(found),"expected":len(expected),
                "changedOrNew":sum(expected.get(k)!=v for k,v in found.items()),
                "missing":sum(k not in found for k in expected),
                "outsideKnownCoordinates":sum(k[:2] not in known for k in found)}
            diagnostic["knownCoordinatePairs"]=current if len(current)<=64 else None
        except Exception:
            diagnostic["validatedPairCounts"]=None
            diagnostic["knownCoordinatePairs"]=None
    result=projection(identity,post["stockPhysicalFilesMatched"],len(material["manifests"]),len(coords),found,affected,pages,expected)
    result["samePreAndPostPhysicalIdentity"]=True
    return result

def current_git_head(workspace):
    r=subprocess.run(["git","rev-parse","HEAD"],cwd=workspace,stdin=subprocess.DEVNULL,
                     stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=15,check=True)
    head=r.stdout.decode("ascii").strip()
    need(SHA1.fullmatch(head))
    return head

def reviewed_policy(path):
    raw=bounded(path,16384)
    need(hashlib.sha256(raw).hexdigest()==POLICY_PIN)
    policy=strict(raw)
    need(policy["schema"]=="campuseats-npm-stock-reviewed-role-risk-v1" and
         policy["scope"]=="github-hosted-verify-stock-npm-cli" and policy["fixedPublicMaterialSHA256"]==PIN and
         type(policy["originalRawAdvisoryPairs"]) is int and policy["originalRawAdvisoryPairs"]==40 and
         type(policy["originalRawScannerExit"]) is int and policy["originalRawScannerExit"]==1 and
         type(policy["currentReviewedRawAdvisoryPairs"]) is int and policy["currentReviewedRawAdvisoryPairs"]==CURRENT_REVIEWED_PAIR_COUNT and
         policy["currentStockGlobExtension"]["exactAdditionalPairs"]==CURRENT_ADDITIONAL_PAIRS and
         policy["reviewedPhysicalFiles"]==1927 and policy["reviewedCoordinates"]==144 and
         policy["roleTreeInputs"]==list(ROLE_PATHS) and HASH.fullmatch(policy["roleTreeSHA256"]) and
         HASH.fullmatch(policy["verifyWorkflowSHA256"]) and
         policy["officialFreshness"]=={"url":FRESHNESS_URL,"requiredTags":{"latest":"12.2.3","next-11":"11.21.3","next-12":"12.2.3"}})
    return policy

def current_role_tree(workspace,git_head):
    need(SHA1.fullmatch(git_head))
    r=subprocess.run(["git","ls-tree","-rz",git_head,"--",*ROLE_PATHS],
                     cwd=workspace,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=15,check=True)
    raw=r.stdout;need(0<len(raw)<=2*1024**2 and raw.endswith(b"\0"))
    names=set()
    for row in raw[:-1].split(b"\0"):
        ident,name=row.split(b"\t",1);mode,kind,oid=ident.split()
        name=name.decode("utf8")
        need(mode in (b"100644",b"100755") and kind==b"blob" and SHA1.fullmatch(oid.decode("ascii")) and
             name not in names and any(name==x or name.startswith(x+"/") for x in ROLE_PATHS))
        names.add(name)
    need(all(any(n==x or n.startswith(x+"/") for n in names) for x in ROLE_PATHS))
    return hashlib.sha256(raw).hexdigest(),len(names)

class NoPublicRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None

def current_official_release_tags():
    request=urllib.request.Request(FRESHNESS_URL,headers={"Accept":"application/json",
                "User-Agent":"CampusEats-public-stock-reviewed-role"})
    with urllib.request.build_opener(NoPublicRedirect()).open(request,timeout=20) as response:
        need(response.status==200 and response.geturl()==FRESHNESS_URL)
        raw=response.read(65536+1)
    need(0<len(raw)<=65536)
    tags=strict(raw)
    need(type(tags) is dict and all(type(tags.get(k)) is str for k in ("latest","next-11","next-12")))
    return {k:tags[k] for k in ("latest","next-11","next-12")}

def reviewed_risk_projection(report,raw_exit,policy,role_sha,role_blobs,workflow_sha,tags):
    # An exception or stale/new evidence is never an acceptance. The original
    # audit still wrote its full reports and exited nonzero. Only this known
    # role's exact forty original records plus the two specifically reviewed
    # current glob advisory tuples can be classified as reviewed risk.
    need(type(raw_exit) is int and raw_exit==1 and policy["originalRawScannerExit"]==1 and
         role_sha==policy["roleTreeSHA256"] and role_blobs==policy["roleTreeBlobCount"] and
         workflow_sha==policy["verifyWorkflowSHA256"] and tags==policy["officialFreshness"]["requiredTags"])
    need(report["schema"]=="campuseats-stock-npm-public-role-preview-v1" and report["phase"]=="complete" and
         report["nodePhysicalMatch"] is True and report["samePreAndPostPhysicalIdentity"] is True and
         report["allAdvisoryTuplesExact"] is True and report["originalAuditGatePreserved"] is True and
         report["riskAccepted"] is False and report["stockPhysicalFilesMatched"]==1927 and
         report["stockManifestEntriesMatched"]==144 and report["coordinateCount"]==144 and
         report["actualPairs"]==report["candidatePairs"]==policy["currentReviewedRawAdvisoryPairs"]==CURRENT_REVIEWED_PAIR_COUNT and
         report["notFormalCandidate"] is True)
    return {"schema":"campuseats-stock-npm-reviewed-risk-v1","identity":report["identity"],
            "scope":"github-hosted-verify-stock-npm-cli","riskAccepted":True,
            "rawScannerExit":raw_exit,"rawAdvisoryPairs":report["actualPairs"],"acceptedRiskPairs":CURRENT_REVIEWED_PAIR_COUNT,
            "physicalFilesMatched":report["stockPhysicalFilesMatched"],"coordinatesMatched":report["coordinateCount"],
            "allAdvisoryTuplesExact":True,"samePreAndPostPhysicalIdentity":True,
            "roleSourceMatched":True,"officialReleaseTagsMatch":True,"originalRawReportsUnchanged":True,
            "otherAuditGatesUnchanged":True,"policySHA256":POLICY_PIN,"notFormalCandidate":True}

def main(argv=None,env=None):
    argv=sys.argv[1:] if argv is None else argv
    env=os.environ if env is None else env
    phase=("decide" if argv and argv[0]=="decide" else
           argv[0] if len(argv)==1 and argv[0] in ("pre","post") else "unknown")
    diagnostic={"stage":"invocation"}
    try:
        need(phase!="unknown")
        if phase=="decide":
            need(len(argv)==2 and argv[1]=="1")
        diagnostic["stage"]="hosted-run-binding"
        identity=binding(env,env.get("GITHUB_SHA",""))
        diagnostic["stage"]="workspace-binding"
        workspace=Path(__file__).resolve().parents[2]
        need(workspace==Path(env["GITHUB_WORKSPACE"]) and workspace==Path.cwd().resolve(strict=True))
        diagnostic["stage"]="checkout-binding"
        git_head=current_git_head(workspace);need(git_head==identity["source"])
        if env.get("GITHUB_EVENT_NAME")=="push" and env.get("GITHUB_REF_TYPE")=="tag":
            diagnostic["stage"]="release-tag-checkout-binding"
            release_tag_checkout(env,workspace,git_head)
        material=workspace/"scripts"/"verification"/"fixed-linux-stock-public.json"
        if phase=="pre":
            diagnostic["stage"]="stock-pre-custody"
            capture_pre(env,git_head,material,diagnostic)
            report={"schema":"campuseats-stock-npm-public-role-preview-v1","identity":identity,
                    "phase":"pre","projectionAvailable":True,"originalAuditGatePreserved":True,"riskAccepted":False}
        else:
            diagnostic["stage"]="stock-observe"
            report=observe(env,git_head,workspace,material,diagnostic)
            if phase=="decide":
                diagnostic["stage"]="reviewed-policy-binding"
                policy=reviewed_policy(workspace/"scripts"/"verification"/"stock-npm11-reviewed-risk-r1.json")
                diagnostic["stage"]="role-tree-binding"
                role_sha,role_blobs=current_role_tree(workspace,git_head)
                diagnostic["stage"]="workflow-binding"
                workflow_sha=bounded(workspace/".github"/"workflows"/"verify.yml",128*1024,only_hash=True)
                diagnostic["stage"]="official-release-metadata"
                tags=current_official_release_tags()
                diagnostic["stage"]="reviewed-risk-exact-comparison"
                diagnostic["comparison"]={"roleTreeMatched":role_sha==policy["roleTreeSHA256"] and role_blobs==policy["roleTreeBlobCount"],
                    "workflowMatched":workflow_sha==policy["verifyWorkflowSHA256"],
                    "officialTagsMatched":tags==policy["officialFreshness"]["requiredTags"],
                    "allAdvisoryTuplesExact":report["allAdvisoryTuplesExact"],
                    "actualPairs":report["actualPairs"],"reviewedPairs":policy["currentReviewedRawAdvisoryPairs"]}
                report=reviewed_risk_projection(report,1,policy,role_sha,role_blobs,workflow_sha,tags)
    except Exception:
        report={"schema":"campuseats-stock-npm-public-role-preview-v1","phase":phase,
                "projectionAvailable":False,"reason":"invalid-or-unavailable-fixed-shape",
                "originalAuditGatePreserved":True,"riskAccepted":False,
                "diagnostic":diagnostic}
    print(json.dumps(report,sort_keys=True,separators=(",",":")),flush=True)
    return 1 if phase=="decide" and report["riskAccepted"] is not True else 0

if __name__=="__main__":
    raise SystemExit(main())
