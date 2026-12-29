"""Acquire only the unmodified npm CycloneDX renderer and its full Artistic-2.0 license.

The release's npm-registry gitHead and its annotated release ref independently contained
both identical UTF-8/LF objects; Node's official Windows ZIP contains the matching CRLF text.
No package manager, optional programs or executables are distributed by this helper.
"""
from pathlib import Path
import argparse, hashlib, urllib.request
SOURCE="https://raw.githubusercontent.com/npm/cli/29d36eeb0dea9b9ad59a246115045effd4872ca0/"
FILES={"sbom-cyclonedx.js":("lib/utils/sbom-cyclonedx.js",6002,"d0d52d302b2593688ded664e3990757f9e09e1ace77a894c27e48e171d8f0f4b"),
       "LICENSE":("LICENSE",9742,"7610d223851f421d315df5e77974f1c68a04b97e02060e5bbbcf13d95e3ca257")}
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args):raise ValueError("Unapproved source redirect")

def content(entry,cache=None):
    member,length,expected=entry
    if cache:
        raw=(cache/member).read_bytes()
        lf=raw.replace(b"\r\n",b"\n")
        if raw not in (lf,lf.replace(b"\n",b"\r\n")):raise ValueError("Mixed line endings in local release")
    else:
        url=SOURCE+member
        with urllib.request.build_opener(NoRedirect).open(url,timeout=30) as response:
            if response.geturl()!=url:raise ValueError("Unexpected source redirect")
            lf=response.read(length+1)
    if len(lf)!=length or hashlib.sha256(lf).hexdigest()!=expected:raise ValueError("Upstream renderer or license bytes differ")
    return lf
def prepare(tool,cache=None):
    directory=tool.resolve(strict=True)/"official-npm-renderer-11.21.3"
    if directory.exists():raise ValueError("Preserve prior source")
    contents={name:content(entry,cache) for name,entry in FILES.items()}
    directory.mkdir()
    for name,b in contents.items():
        with (directory/name).open("xb") as dest:dest.write(b)
    print("Two original npm release files verified (renderer and complete license).")
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--tool",required=True,type=Path);p.add_argument("--verified-npm-source",type=Path)
    a=p.parse_args();prepare(a.tool,a.verified_npm_source)
