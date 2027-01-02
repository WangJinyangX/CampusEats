"""Seal only CampusEats build evidence; never publish plaintext or a private key.

The GitHub artifact's service digest and exact successful workflow identity must also
be checked on retrieval; confidentiality by itself does not authenticate the sender.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import tarfile
from tempfile import TemporaryDirectory
from io import BytesIO

COLLECT=("resolved","stages","final")
MAX_FILES=10000
MAX_BYTES=5*1024**3
RECIPIENT="47d4aff44f4179d3e0dd74296cb949b7e0ce4a4d04d09c40e74e44909ab19b04"


def digest(path):
    with path.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()


def safe_name(name):
    p=PurePosixPath(name)
    if p.is_absolute() or not p.parts or any(not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9._-]*",s) for s in p.parts):
        raise ValueError("Unexpected evidence path")
    return name


def require_identity(source,run,attempt,state):
    if not re.fullmatch("[0-9a-f]{40}",source) or not all(re.fullmatch("[1-9][0-9]*",str(x)) for x in (run,attempt)):
        raise ValueError("Require exact GitHub source, run and attempt")
    if state not in ("success","failure","cancelled","skipped"):raise ValueError("Unknown step outcome")


def manifest(root,source,run,attempt,state):
    require_identity(source,run,attempt,state)
    records={}
    for scope in COLLECT:
        directory=root/scope
        if not directory.exists():continue
        if directory.is_symlink() or not directory.is_dir():raise ValueError("Unsafe scope")
        for path in sorted(directory.rglob("*")):
            if path.is_symlink():raise ValueError("Unsafe evidence link")
            if path.is_dir():continue
            if not path.is_file() or (path.suffix not in (".json",".log",".txt") and not (scope=="final" and path.name=="server-runtime-manifest.sha256")):raise ValueError("Unexpected original type")
            name=safe_name(path.relative_to(root).as_posix())
            records[name]={"sha256":digest(path),"bytes":path.stat().st_size}
    if len(records)>MAX_FILES or sum(v["bytes"] for v in records.values())>MAX_BYTES:raise ValueError("Evidence bound exceeded")
    if state=="success" and not all(any(k.startswith(s+"/") for k in records) for s in COLLECT):
        raise ValueError("Successful run is missing a required original scope")
    return {"format":"campuseats-g07-v1","source":source,"run":str(run),"attempt":str(attempt),"state":state,"files":records}


def pin(cert):
    der=subprocess.check_output(["openssl","x509","-in",str(cert),"-outform","DER"])
    if hashlib.sha256(der).hexdigest()!=RECIPIENT:raise ValueError("Public certificate is not the reviewed recipient")


def private_area(root):
    if root.is_symlink() or not root.is_dir():raise ValueError("Pass an existing protected evidence directory")
    if os.name=="nt":
        env=dict(os.environ,CAMPUS_REPORT_PRIVATE=str(root.resolve()))
        code="$a=Get-Acl -LiteralPath $env:CAMPUS_REPORT_PRIVATE; $i=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value;$ok=@($i,'S-1-5-18','S-1-5-32-544'); if(!$a.AreAccessRulesProtected -or $a.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $ok){exit 3};foreach($r in $a.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){if($r.IdentityReference.Value -notin $ok){exit 3}}"
        subprocess.run(["pwsh","-NoProfile","-NoLogo","-NonInteractive","-Command",code],env=env,check=True)
    elif root.stat().st_mode&0o077:raise ValueError("Private evidence directory must not be group/world accessible")


def seal(args):
    if os.environ.get("GITHUB_REPOSITORY")!="WangJinyangX/CampusEats" or os.environ.get("RUNNER_ENVIRONMENT")!="github-hosted":
        raise ValueError("Only seal from the actual repository's ephemeral workflow")
    if os.environ.get("GITHUB_SHA")!=args.source or os.environ.get("GITHUB_RUN_ID")!=str(args.run) or os.environ.get("GITHUB_RUN_ATTEMPT")!=str(args.attempt):
        raise ValueError("Unexpected job identity")
    public=getattr(args,"profile","build")=="ryuk-public-osv"
    if public:
        tmp=os.environ.get("RUNNER_TEMP")
        if (os.environ.get("GITHUB_JOB")!="ryuk-upstream" or not tmp or
                args.reports!=Path(tmp)/"campuseats-ryuk-upstream-private" or args.out!=Path(tmp)/"campuseats-ryuk-public-go-sealed"):
            raise ValueError("Public-input receipt is limited to the dedicated job")
    if getattr(args,"profile","build")=="ryuk-run-once":
        from ryuk_limited_originals import one_update
        tmp=Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
        if args.reports!=tmp/"campuseats-ryuk-upstream-private" or args.out!=tmp/"campuseats-ryuk-authorized-once":
            raise ValueError("Unexpected one-time evidence location")
        raw=subprocess.check_output(["git","cat-file","commit",args.source],cwd=Path(__file__).resolve().parents[2])
        parents=[v[7:].decode("ascii") for v in raw.partition(bytes([10,10]))[0].splitlines() if v.startswith(b"parent ")]
        event=json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes())
        one_update(event,os.environ,parents)
    seal_payload(args)


def seal_payload(args):
    pin(args.cert)
    limited=None
    if getattr(args,"profile","build")=="ryuk-public-osv":
        from ryuk_public_advisories import FORMAT, originals
        require_identity(args.source,args.run,args.attempt,args.state)
        limited=originals(args.reports,args.source)
        doc={"format":FORMAT,"source":args.source,"run":str(args.run),"attempt":str(args.attempt),"state":args.state,
             "files":{k:{"sha256":hashlib.sha256(v).hexdigest(),"bytes":len(v)} for k,v in limited.items()}}
    elif getattr(args,"profile","build")=="ryuk-run-once":
        from ryuk_limited_originals import contents
        require_identity(args.source,args.run,args.attempt,args.state)
        limited=contents(args.reports,args.source,args.state)
        doc={"format":"campuseats-ryuk-once-v1","source":args.source,"run":str(args.run),"attempt":str(args.attempt),"state":args.state,
             "files":{k:{"sha256":hashlib.sha256(v).hexdigest(),"bytes":len(v)} for k,v in limited.items()}}
    else:
        doc=manifest(args.reports,args.source,args.run,args.attempt,args.state)
    args.out.mkdir(exist_ok=False)
    with TemporaryDirectory() as tmp:
        bundled=Path(tmp)/"originals.tar.gz"
        with tarfile.open(bundled,"w:gz",compresslevel=3) as archive:
            content=json.dumps(doc,sort_keys=True,separators=(",",":")).encode()
            entry=tarfile.TarInfo("manifest.json");entry.size=len(content);entry.mode=0o600;archive.addfile(entry,BytesIO(content))
            for name in doc["files"]:
                before=doc["files"][name]
                info=tarfile.TarInfo(name);info.size=before["bytes"];info.mode=0o600
                if limited is not None:
                    archive.addfile(info, BytesIO(limited[name]))  # Same immutable validated bytes, no path re-open.
                else:
                    with (args.reports/name).open("rb") as f:archive.addfile(info,f)
                    if digest(args.reports/name)!=before["sha256"]:raise ValueError("An original changed while sealing")
        encrypted=args.out/"originals.cms"
        subprocess.run(["openssl","cms","-encrypt","-binary","-aes-256-gcm","-outform","DER","-in",str(bundled),"-out",str(encrypted),
                        "-recip",str(args.cert),"-keyopt","rsa_padding_mode:oaep","-keyopt","rsa_oaep_md:sha256","-keyopt","rsa_mgf1_md:sha256"],check=True)
        public={k:v for k,v in doc.items() if k!="files"}
        public.update(recipientSha256=RECIPIENT,cipherSha256=digest(encrypted),cipherBytes=encrypted.stat().st_size,
                      files=len(doc["files"]),manifestSha256=hashlib.sha256(content).hexdigest())
        (args.out/"receipt.json").write_text(json.dumps(public,sort_keys=True,indent=2)+"\n","utf8")


def verify(args):
    pin(args.cert);private_area(args.private)
    envelope=args.source_dir/"originals.cms";receipt=json.loads((args.source_dir/"receipt.json").read_bytes())
    from ryuk_public_advisories import FORMAT, PREFIX
    limited=getattr(args,"profile","build")=="ryuk-public-osv"
    once=getattr(args,"profile","build")=="ryuk-run-once"
    want={"format":"campuseats-ryuk-once-v1" if once else FORMAT if limited else "campuseats-g07-v1","source":args.source,"run":str(args.run),"attempt":str(args.attempt),"recipientSha256":RECIPIENT}
    if any(receipt.get(k)!=v for k,v in want.items()) or receipt["cipherBytes"]!=envelope.stat().st_size or receipt["cipherSha256"]!=digest(envelope):
        raise ValueError("The downloaded envelope has a different identity")
    with TemporaryDirectory(dir=args.private) as tmp:
        plain=Path(tmp)/"originals.tar.gz"
        subprocess.run(["openssl","cms","-decrypt","-binary","-inform","DER","-in",str(envelope),"-out",str(plain),
                        "-recip",str(args.cert),"-inkey",str(args.key)],check=True)
        with tarfile.open(plain,"r|gz") as archive:
            doc=None;seen=set();total=0
            for item in archive:
                if not item.isfile() or item.name in seen:raise ValueError("Unexpected archive member")
                safe_name(item.name);seen.add(item.name);total+=item.size
                if total>MAX_BYTES+8*1024*1024 or len(seen)>MAX_FILES+1:raise ValueError("Evidence bound exceeded")
                with archive.extractfile(item) as stream:
                    if doc is None:
                        if item.name!="manifest.json" or item.size>8*1024*1024:raise ValueError("Wrong manifest")
                        raw=stream.read()
                        if hashlib.sha256(raw).hexdigest()!=receipt["manifestSha256"]:raise ValueError("Manifest hash mismatch")
                        doc=json.loads(raw)
                        if any(doc.get(k)!=v for k,v in want.items() if k!="recipientSha256") or doc["state"]!=receipt["state"]:raise ValueError("Unbound manifest")
                    else:
                        if limited and not re.fullmatch(re.escape(PREFIX)+r"(?:request|response)-[1-4]\.json",item.name):
                            raise ValueError("Unknown public-input original")
                        if once:
                            from ryuk_limited_originals import LIMITS
                            allowed={"resolved/ryuk-run-once/"+k:v for k,v in LIMITS.items()}
                            if item.name not in allowed or not 0<item.size<=allowed[item.name]:
                                raise ValueError("Unknown one-time original")
                        row=doc["files"].get(item.name,{})
                        if not item.name.startswith(tuple(k+"/" for k in COLLECT)) or row.get("bytes")!=item.size or row.get("sha256")!=hashlib.file_digest(stream,"sha256").hexdigest():
                            raise ValueError("Original evidence does not match")
            if doc is None or set(doc["files"])|{"manifest.json"}!=seen or len(doc["files"])!=receipt["files"]:raise ValueError("Missing originals")
    print(f"Verified {receipt['files']} sealed originals, workflow state={receipt['state']}; independent acceptance still required.")


if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("mode",choices=["seal","verify"]);p.add_argument("--source",required=True);p.add_argument("--run",required=True);p.add_argument("--attempt",required=True)
    p.add_argument("--profile",choices=("build","ryuk-public-osv","ryuk-run-once"),default="build")
    p.add_argument("--cert",type=Path,default=Path(__file__).with_name("g07-evidence-recipient.crt"))
    for arg in ("reports","out","source-dir","private","key"):p.add_argument("--"+arg,type=Path)
    p.add_argument("--state"); a=p.parse_args()
    if a.mode=="seal":seal(a)
    else:verify(a)
