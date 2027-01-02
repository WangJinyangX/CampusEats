"""Only the four observed old public npm coordinates and three inherited stock rows.

Read the already produced original report; use a single stopped exact stage image
only for fixed public package manifests. No new scan, package install or raw output.
An absent location/owner remains unknown. This diagnostic accepts no old app finding.
"""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import tarfile
import threading

HEX = re.compile(r"[a-f0-9]{64}")
IMAGE = re.compile(r"sha256:[a-f0-9]{64}")
SAFE_PART = re.compile(r"[A-Za-z0-9@._+-]{1,128}")
PACKAGE = re.compile(r"(?:@[a-z0-9_.-]+/)?[a-z0-9_.-]+")
VERSION = re.compile(r"[0-9]+(?:\.[0-9]+){2}(?:[-+][A-Za-z0-9.-]+)?")
OLD = {"@intlify/core-base": "11.4.6", "@intlify/shared": "11.4.6",
       "vue-i18n": "11.4.6", "@vue/server-renderer": "3.5.14"}
STOCK = {"minimatch": "10.2.5", "postcss-selector-parser": "7.1.6"}
OWNER = "/usr/local/lib/node_modules/npm"
LABEL = "campuseats.purpose=web-stage-public-owner-probe"

def digest(b):
    return hashlib.sha256(b).hexdigest()

def read(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError("missing original")
    return json.loads(path.read_bytes())

def purl(name, version):
    return "pkg:npm/" + name.replace("@", "%40") + "@" + version

def core(value):
    if not isinstance(value, str):
        return ""
    return value.split("?", 1)[0].split("#", 1)[0]

def raw_matching(report):
    out = {name: {"records": [], "inventory": [], "locators": []} for name in OLD | STOCK}
    for result in report.get("Results", []):
        if result.get("Class") != "lang-pkgs" or result.get("Type") != "node-pkg":
            continue
        pkgs = result.get("Packages", [])
        if len(pkgs) > 4096:
            raise ValueError("bounded inventory exceeded")
        for name, ver in (OLD | STOCK).items():
            rows = [v for v in result.get("Vulnerabilities", []) if v.get("PkgName") == name and v.get("InstalledVersion") == ver]
            if not rows:
                continue
            names = [v for v in pkgs if v.get("Name") == name]
            exact = [v for v in names if v.get("Version") == ver]
            if len(exact) != 1:
                continue
            pkg = exact[0]
            records = []
            for v in rows:
                actual = core((v.get("PkgIdentifier") or {}).get("PURL")) or core((pkg.get("Identifier") or {}).get("PURL"))
                if actual != purl(name, ver):
                    continue
                records.append(v)
            out[name]["records"].extend(records)
            out[name]["inventory"].append((len(names), len(exact)))
            for obj in [pkg, *records, {"Target": result.get("Target")}]:
                for field in ("PkgPath", "FilePath", "Path", "Target"):
                    if isinstance(obj.get(field), str):
                        out[name]["locators"].append((field, obj[field]))
                locations = obj.get("Locations") or []
                if isinstance(locations, list):
                    for loc in locations[:16]:
                        if isinstance(loc, dict):
                            for field in ("Path", "FilePath"):
                                if isinstance(loc.get(field), str):
                                    out[name]["locators"].append(("Locations."+field, loc[field]))
    return out

def public_locator(value, name, locks):
    # Only canonical paths under the two actual public npm install roots.
    # Never emit the raw path; known owner/name/role and fixed locator kind only.
    if not isinstance(value, str) or len(value) > 512 or "\\" in value:
        return None
    path = PurePosixPath("/" + value.lstrip("/"))
    parts = path.parts[1:]
    if any(part in (".", "..") or not SAFE_PART.fullmatch(part) for part in parts):
        return None
    if len(parts) < 5 or parts[:2] != ("workspace", "frontend") or parts[2] not in locks or parts[3] != "node_modules":
        return None
    role = parts[2]
    # Find the exact longest lock-owned public package prefix. Arbitrary names
    # inside a published package are never printed or treated as known owners.
    matches = []
    for k, row in locks[role]["packages"].items():
        if not k.startswith("node_modules/"):
            continue
        kparts = PurePosixPath(k).parts
        if tuple(parts[3:3+len(kparts)]) == kparts:
            owner = k.rsplit("/node_modules/", 1)[-1] if "/node_modules/" in k else k.removeprefix("node_modules/")
            version = row.get("version")
            if PACKAGE.fullmatch(owner) and isinstance(version, str) and VERSION.fullmatch(version):
                matches.append((len(kparts), owner, version, "/workspace/frontend/"+role+"/"+k+"/package.json"))
    if not matches:
        return None
    _, owner, version, owner_manifest = max(matches)
    if path.name in ("package-lock.json", "npm-shrinkwrap.json"):
        return role, owner, version, "owner-lock-locator", owner_manifest, None
    # Only a package.json location or an exact package directory ending in the
    # four known names may be copied. No arbitrary file, source or credential.
    nameparts = tuple(name.split("/"))
    if path.name == "package.json":
        if tuple(parts[-1-len(nameparts):-1]) != nameparts:
            return role, owner, version, "other-owner-manifest-locator", owner_manifest, None
        candidate = str(path)
    elif tuple(parts[-len(nameparts):]) == nameparts:
        candidate = str(path / "package.json")
    else:
        return role, owner, version, "owner-location-not-fixed-manifest", owner_manifest, None
    return role, owner, version, "fixed-package-manifest-locator", owner_manifest, candidate

def native(*args):
    return subprocess.check_output(["docker", *args], text=True, stderr=subprocess.DEVNULL, timeout=30).strip()

def copy_manifest(cid, path):
    # Bound transfer and exclude non-regular/multi-member tar entries. Nothing
    # is extracted to host disk; only the public name/version/hash are retained.
    with subprocess.Popen(["docker", "cp", cid+":"+path, "-"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as proc:
        timer = threading.Timer(30, proc.kill)
        timer.start()
        try:
            data = proc.stdout.read(131073)
            if len(data) > 131072:
                proc.kill()
                return None
            if proc.wait(timeout=30) != 0:
                return None
        finally:
            timer.cancel()
            proc.stdout.close()
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tar:
        members = tar.getmembers()
        if len(members) != 1 or not members[0].isfile() or PurePosixPath(members[0].name).name != "package.json" or not 0 < members[0].size <= 65536:
            return None
        body = tar.extractfile(members[0]).read(65537)
    if len(body) != members[0].size:
        return None
    j = json.loads(body)
    name, version = j.get("name"), j.get("version")
    if not isinstance(name, str) or not PACKAGE.fullmatch(name) or not isinstance(version, str) or not VERSION.fullmatch(version):
        return None
    return {"name": name, "version": version, "bytes": len(body), "sha256": digest(body)}

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", required=True); ap.add_argument("--stage", required=True)
    ap.add_argument("--final", required=True); ap.add_argument("--archive-sha", required=True)
    ap.add_argument("--recipe-sha", required=True)
    a = ap.parse_args()
    root = Path.cwd()
    if (os.getenv("GITHUB_ACTIONS") != "true" or os.getenv("RUNNER_ENVIRONMENT") != "github-hosted"
        or os.getenv("GITHUB_REPOSITORY") != "WangJinyangX/CampusEats" or a.source != os.getenv("GITHUB_SHA")
        or not re.fullmatch(r"[a-f0-9]{40}", a.source) or not all(str(os.getenv(k, "")).isdigit() for k in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT"))
        or not IMAGE.fullmatch(a.stage) or not IMAGE.fullmatch(a.final)
        or not HEX.fullmatch(a.archive_sha.lower()) or not HEX.fullmatch(a.recipe_sha.lower())):
        raise ValueError("unbound hosted stage")
    out = root/".local/security/stages/stages"
    policy = read(root/"scripts/verification/input-role-exact-review-r1.json")["webStageSpecificInheritedMultiplicity"]
    candidates = [r for r in read(out.parent/"candidate-inputs.json") if r.get("service") == "web"]
    if len(candidates) != 1 or any(candidates[0].get(k) != v for k, v in dict(source=a.source, stage="build", platform="linux/amd64",
        inputConfig=a.stage, finalConfig=a.final, archiveSha256=a.archive_sha, recipeSha256=a.recipe_sha).items()):
        raise ValueError("candidate mismatch")
    copy = read(out/"web-copy-identity.json")
    if copy.get("stage") != a.stage or copy.get("final") != a.final:
        raise ValueError("copy identity mismatch")
    report_bytes = (out/"web.json").read_bytes()
    report = json.loads(report_bytes)
    gate_bytes = (out/"web-findings.json").read_bytes()
    gate = json.loads(gate_bytes.decode("utf-8-sig"))
    if report.get("Metadata", {}).get("ImageID") != a.stage or gate.get("count") != len(gate.get("findings", [])) or not gate["count"]:
        raise ValueError("report identity/gate mismatch")
    locks = {}
    for role in ("admin", "client"):
        content = (root/"frontend"/role/"package-lock.json").read_bytes()
        if digest(content) != policy[role+"LockSha256"]:
            raise ValueError("exact current public lock differs")
        locks[role] = json.loads(content)
    matches = raw_matching(report)
    diag = []
    locs = {}
    for name, ver in OLD.items():
        group = matches[name]
        unique = set()
        for field, value in group["locators"][:64]:
            loc = public_locator(value, name, locks)
            if loc is not None:
                unique.add(loc)
        locs[name] = sorted(unique, key=lambda x: tuple(str(v) for v in x))[:8]
        diag.append({"purl": purl(name, ver), "package": name, "version": ver,
            "actualRawRows": len(group["records"]), "inventoryMatchCounts": group["inventory"],
            "knownPublicLocationCount": len(locs[name]), "unresolvedOwner": True, "locations": []})
    # The three exact current stage variants only, not every duplicate name.
    stocks = {}
    for item in policy["threeExactRows"]:
        t = item["stageTuple"]; name, ver, advisory = t[2:5]
        group = matches[name]
        if group["inventory"] == [(3,1)] and sum(r.get("VulnerabilityID") == advisory for r in group["records"]) == 1:
            stocks[(name, advisory)] = item["stockPath"]
    stock_manifest = {}
    observed_npm = None
    cid = None
    completed = False
    try:
        if stocks or any(locs.values()):
            # The original verify_stage_copies loaded and checked this exact
            # stage already; never pull/load an absent stage for a diagnostic.
            if native("image", "inspect", "--format", "{{.Id}}", a.stage) != a.stage:
                raise ValueError("existing exact stage image unavailable")
            cid = native("create", "--pull", "never", "--network", "none", "--read-only", "--label", LABEL, "--entrypoint", "/bin/true", a.stage)
            if not HEX.fullmatch(cid) or native("inspect", "--format", "{{.Image}}", cid) != a.stage:
                raise ValueError("unbound inspection container")
            if stocks:
                npm = copy_manifest(cid, OWNER+"/package.json")
                if npm and npm["name"] == "npm":
                    observed_npm = npm
                if npm and npm["name"] == "npm" and npm["version"] == policy["stockNpmVersion"]:
                    for name, path in sorted(set((name, path) for (name, _), path in stocks.items())):
                        meta = copy_manifest(cid, path)
                        if meta and meta["name"] == name and meta["version"] == STOCK[name]:
                            stock_manifest[name] = {"path": path, "manifest": meta, "npmOwnerManifest": npm}
            for row in diag:
                for role, owner, expected, kind, owner_path, target in locs[row["package"]]:
                    evidence = {"role": role, "lockOwner": owner, "ownerExpectedVersion": expected, "locationKind": kind}
                    try:
                        own = copy_manifest(cid, owner_path)
                        if own and own["name"] == owner and own["version"] == expected:
                            evidence["actualOwnerManifest"] = own
                            if target:
                                old = copy_manifest(cid, target)
                                if old and old["name"] == row["package"] and old["version"] == row["version"]:
                                    evidence["actualOldManifest"] = old
                                    row["unresolvedOwner"] = False
                    except (OSError, ValueError, subprocess.SubprocessError, tarfile.TarError):
                        evidence["actualPublicManifestUnavailable"] = True
                    row["locations"].append(evidence)
        completed = True
    finally:
        if cid is not None:
            if not HEX.fullmatch(cid) or native("inspect", "--format", "{{.Image}}|{{index .Config.Labels \"campuseats.purpose\"}}", cid) != a.stage+"|web-stage-public-owner-probe":
                raise ValueError("unknown inspection ownership")
            native("rm", "-v", cid)
    exact_stock = len(stocks) == 3 and set(stock_manifest) == set(STOCK) and completed
    result = {"schema": "campuseats-web-stage-old-public-package-ownership-v1", "source": a.source,
        "run": os.environ["GITHUB_RUN_ID"], "attempt": os.environ["GITHUB_RUN_ATTEMPT"], "stage": a.stage, "final": a.final,
        "archiveSha256": a.archive_sha, "recipeSha256": a.recipe_sha,
        "rawReportSha256": digest(report_bytes), "gateSha256": digest(gate_bytes),
        "actualThreeExactInheritedStockPhysical": exact_stock, "stockPackages": stock_manifest, "stockNpmOwnerObserved": observed_npm,
        "oldPackageDiagnostics": diag, "originalGateUnchanged": True, "notRiskAcceptanceOfOldCoordinates": True}
    with (out/"web-old-package-ownership.json").open("x", encoding="utf-8") as f:
        json.dump(result, f, sort_keys=True, separators=(",", ":"))
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))

if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, tarfile.TarError):
        print('{"schema":"campuseats-web-stage-old-public-package-ownership-v1","diagnosticUnavailable":true,"notRiskAcceptanceOfOldCoordinates":true}')
        raise SystemExit(1)
