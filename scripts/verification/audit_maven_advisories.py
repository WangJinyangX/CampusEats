import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import time
from http.client import RemoteDisconnected
from urllib.request import HTTPRedirectHandler, Request, build_opener


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, new_url):
        return None


def public_coords(components, ecosystem):
    if ecosystem == "Maven":
        coords = sorted({(c["group"] + ":" + c["name"], c["version"]) for c in components})
        valid = r"[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+"
    elif ecosystem == "npm":
        coords = sorted({(c["name"], c["version"]) for c in components})
        valid = r"(?:@[a-z0-9_.-]+/)?[a-z0-9_.-]+"
    elif ecosystem == "Go":
        from toxiproxy_provenance import public_mod
        coords = sorted({(c["name"], c["version"]) for c in components})
        for name, v in coords:
            if name=="stdlib":
                if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+",v):raise ValueError("Require the real fixed Go standard library")
            else:public_mod(name,v)
        coords = sorted({(name,v.removeprefix("v")) for name,v in coords})
        valid = r"[a-zA-Z0-9_./-]+"
    else:
        raise ValueError("Unsupported public advisory ecosystem")
    if not coords or any(name.startswith(("com.campuseats:", "campuseats-", "@campuseats/"))
                         or not re.fullmatch(valid, name) or not re.fullmatch(r"[A-Za-z0-9_.+-]+", version)
                         for name, version in coords):
        raise ValueError("Require an explicitly resolved external package inventory")
    return coords


def main():
    cli = argparse.ArgumentParser(description="Audit only resolved public package/version coordinates; never upload a project file.")
    cli.add_argument("bom", type=Path)
    cli.add_argument("out", type=Path)
    cli.add_argument("--ecosystem", choices=("Maven", "npm", "Go"), default="Maven")
    cfg = cli.parse_args()
    raw = cfg.bom.read_bytes()
    doc = json.loads(raw)
    components = doc["components"]
    coords = public_coords(components, cfg.ecosystem)
    cfg.out.mkdir(exist_ok=False)
    findings = {}
    opener = build_opener(NoRedirect())
    serial = 0
    for start in range(0, len(coords), 80):
        pending = [(coord, None) for coord in coords[start:start + 80]]
        while pending:
            serial += 1
            if serial > 100:
                raise RuntimeError("Unbounded pagination; incomplete")
            batch = []
            for (name, version), token in pending:
                q = {"package": {"ecosystem": cfg.ecosystem, "name": name}, "version": version}
                if token:
                    q["page_token"] = token
                batch.append(q)
            data = json.dumps({"queries": batch}, separators=(",", ":")).encode()
            req = Request("https://api.osv.dev/v1/querybatch", data=data, headers={"Content-Type": "application/json", "User-Agent": "CampusEats-dependency-audit"})
            (cfg.out / f"request-{serial}.json").write_bytes(data)
            for attempt in (1, 2):
                try:
                    with opener.open(req, timeout=40) as res:
                        if res.status != 200:
                            raise RuntimeError("Advisory database unavailable")
                        body = res.read()
                    break
                except (RemoteDisconnected, TimeoutError, ConnectionResetError) as error:
                    record = {"batch": serial, "attempt": attempt, "error": type(error).__name__,
                              "timeUtc": datetime.now(timezone.utc).isoformat()}
                    (cfg.out / f"transport-{serial}-{attempt}.json").write_text(json.dumps(record), "utf-8")
                    if attempt == 2: raise
                    time.sleep(3)
            (cfg.out / f"response-{serial}.json").write_bytes(body)
            payload = json.loads(body)
            if len(payload.get("results", [])) != len(pending):
                raise RuntimeError("Incomplete advisory response")
            next_page = []
            for (key, old_token), item in zip(pending, payload["results"]):
                if not isinstance(item, dict) or "error" in item:
                    raise ValueError("Incomplete package result")
                records = findings.setdefault(key, {})
                for advisory in item.get("vulns", []):
                    records[advisory["id"]] = advisory["modified"]
                if token := item.get("next_page_token"):
                    if token == old_token:
                        raise RuntimeError("Repeated advisory cursor")
                    next_page.append((key, token))
            pending = next_page
    if set(findings) != set(coords):
        raise RuntimeError("Not all coordinates completed")
    rows = [{"package": name, "version": v, "advisories": advisories} for (name, v), advisories in sorted(findings.items()) if advisories]
    report = {"source": "OSV querybatch", "ecosystem": cfg.ecosystem, "revision": doc["metadata"]["component"]["version"],
              "timeUtc": datetime.now(timezone.utc).isoformat(), "bomSha256": hashlib.sha256(raw).hexdigest(),
              "coordinatesChecked": len(coords), "advisoryPackagePairs": sum(len(r["advisories"]) for r in rows), "affected": rows}
    (cfg.out / "result.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n", "utf-8")
    print(f"{len(coords)} complete {cfg.ecosystem} coordinates; {len(rows)} affected package versions; {report['advisoryPackagePairs']} package/advisory pairs.")
    return 1 if rows else 0


if __name__ == "__main__":
    raise SystemExit(main())
