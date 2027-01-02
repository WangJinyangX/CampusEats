"""Check full-suite collection and the selected unchanged eight tests on the ephemeral real runner."""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import zipfile
import xml.etree.ElementTree as ET

CLUSTER = "com.campuseats.infra.ClusterCoordinationIntegrationTest"
CASES = frozenset("""twoCacheNodesObserveOneTransactionalVersionAndRejectLateOldFill
expiredWorkerCannotCompleteNewOwnersLease independentNodesShareAdmissionCounters
concurrentProductionBootstrapCreatesOnlyOneForcedChangeAdministrator
productionBootstrapRefusesPreexistingDemoEmployeesWithoutChangingThem
sharedOutboxGaugesMatchFixtureAndDoNotTreatFailedAsWaiting expiredOutboxAttemptDoesNotClaimTwoAcceptedEvents
finalRetryCanRecoverWithAnExplicitAuthorizedRetry""".split())


def verify(reports, minimum):
    actual, names, hashes = {}, set(), {}
    for file in reports:
        raw = file.read_bytes()
        xml = ET.fromstring(raw)
        name = xml.attrib["name"]
        tests = xml.findall("./testcase")
        if (xml.tag != "testsuite" or name in actual or len(tests) != int(xml.attrib["tests"])
                or any(int(xml.attrib[k]) for k in ("errors", "failures", "skipped"))
                or any(x.find(tag) is not None for x in tests for tag in ("skipped", "failure", "error"))):
            raise ValueError("Incomplete/failed Surefire suite: " + name)
        actual[name] = len(tests)
        hashes[name] = hashlib.sha256(raw).hexdigest()
        if name == CLUSTER:
            names = {x.attrib["name"] for x in tests}
    if any(actual.get(k, 0) < n for k, n in minimum.items()) or names != CASES:
        raise ValueError("A prior class count or an unchanged pilot case is missing")
    return {"counts": actual, "surefireSha256": hashes, "caseNames": sorted(names)}


TOXIPROXY_SHA256 = "510d86b5f2e80cd78fd464c58c52bed876733557e380287b8f81ce5ef878ab65"


def verify_fixture_classpath(entries):
    """Verify actual forked server-test inputs, not only a dependency declaration or a stale cache."""
    client = []
    jars = sorted(set(p for p in entries if p.suffix == ".jar"))
    if not jars:
        raise ValueError("No physical server test classpath")
    for jar in jars:
        if not jar.is_file():
            raise ValueError("Missing actual test-classpath JAR")
        with zipfile.ZipFile(jar) as archive:
            names = archive.namelist()
            if any(n.startswith("org/testcontainers/") and n.endswith(".class") for n in names):
                raise ValueError("The superseded Java container launcher remains on the actual test classpath")
            if "eu/rekawek/toxiproxy/ToxiproxyClient.class" in names:
                client.append((jar.name, hashlib.sha256(jar.read_bytes()).hexdigest()))
    if client != [("toxiproxy-java-2.1.11.jar", TOXIPROXY_SHA256)]:
        raise ValueError("The actual test classpath does not bind exactly the official proxy client")
    return {"classpathJarCount":len(jars),"realProxyClient":client[0][1],"retiredLauncherClassCount":0}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("mode", choices=["normal", "faults"])
    p.add_argument("daemon_before", type=Path)
    p.add_argument("output", type=Path)
    a = p.parse_args()
    if (os.getenv("RUNNER_ENVIRONMENT"), os.getenv("GITHUB_REPOSITORY")) != ("github-hosted", "WangJinyangX/CampusEats"):
        raise ValueError("Use the isolated repository CI runner")
    root = Path(__file__).resolve().parents[2]
    baseline = json.loads((root / "scripts/verification/fixture-suite-baseline.json").read_bytes())
    if len(baseline["counts"]) != 64 or sum(baseline["counts"].values()) != 382:
        raise ValueError("Unexpected baseline")
    d = subprocess.check_output(["docker", "info", "--format", "{{.ID}}"], text=True, timeout=20).strip()
    if not d or d != a.daemon_before.read_text().strip():
        raise ValueError("Docker daemon identity changed")
    outcome = verify(sorted(root.glob("*/target/surefire-reports/TEST-*.xml")), baseline["counts"]) if a.mode == "normal" else {}
    if a.mode == "normal":
        report = root / "campuseats-server/target/surefire-reports/TEST-com.campuseats.infra.RedisFailureIntegrationTest.xml"
        prop = ET.parse(report).find('./properties/property[@name="java.class.path"]')
        if prop is None or not prop.get("value"):
            raise ValueError("Missing actual server test fork classpath")
        outcome["testDependencies"] = verify_fixture_classpath([Path(v) for v in prop.attrib["value"].split(os.pathsep)])
    fault_owners = {}
    if a.mode == "faults":
        log = (a.output.parent / "fixture-pilot-faults.log").read_text()
        for mode, uid, count in re.findall(r"(?m)^EXPECTED-FAULT (cancel|unhealthy) ([0-9a-f-]{36}) ([12])$", log):
            if uid in fault_owners or mode in {x[0] for x in fault_owners.values()}:
                raise ValueError("Repeated fault session")
            fault_owners[uid] = (mode, int(count))
        if set(fault_owners.values()) != {("cancel", 1), ("unhealthy", 2)}:
            raise ValueError("Incomplete lifecycle exercises")
    work = root / "campuseats-server/target/fixture-owners"
    contracts = json.loads((root / "scripts/verification/fixture-normal-suites.json").read_bytes())
    databases = []
    if not contracts or set(contracts.values()) - set(baseline["counts"]):
        raise ValueError("An owned adapter suite is not tied to the original business coverage")
    counts = []
    for file in sorted(work.glob("*.tsv")):
        if a.mode == "faults" and file.stem not in fault_owners:
            continue
        rows = [x.split("\t") for x in file.read_text().splitlines()]
        if not rows or len(rows[0]) != 4 or rows[0][:3] != ["owner", file.stem, "24.24.0"] or rows[0][3] not in contracts:
            raise ValueError("Missing fixture ownership")
        types = Counter(x[0] for x in rows[1:])
        ids = [x[1] for x in rows[1:] if len(x) == 2 and re.fullmatch(r"[a-f0-9]{64}", x[1])]
        fault_network = rows[0][3] == "redis_failure_test"
        expected_types = {"container", "reaper", "network"} if fault_network else {"container", "reaper"}
        if (len(ids) != len(rows) - 1 or len(set(ids)) != len(ids) or types.get("reaper") != 1
                or set(types) != expected_types or (fault_network and types["network"] != 1)):
            raise ValueError("Incomplete exact fixture/reaper identities")
        subprocess.run(["node", str(root / "scripts/test-fixtures/cluster-worker.cjs"), "--verify-retired", file.stem],
                       check=True, timeout=75)
        if a.mode == "faults" and fault_owners[file.stem][1] != types["container"]:
            raise ValueError("Ownership does not match the independently observed lifecycle")
        if a.mode == "normal":
            expected_containers = 4 if fault_network else (1 if rows[0][3] in {"test", "storage_test", "refund_contract_test"} else 2)
            if types["container"] != expected_containers:
                raise ValueError("Container count differs from the original business suite topology")
        databases.append(rows[0][3])
        counts.append(types["container"])
    if (a.mode == "normal" and sorted(databases) != sorted(contracts)) or (a.mode == "faults" and databases != ["cluster_test"] * 2):
        raise ValueError("Fixture ownership does not match the expected per-class databases")
    if a.mode == "faults" and sorted(counts) != [1, 2]:
        raise ValueError("Missing expected independently retired fixture sessions")
    outcome.update({"mode": a.mode, "source": os.environ["GITHUB_SHA"], "run": os.environ["GITHUB_RUN_ID"],
                    "attempt": os.environ["GITHUB_RUN_ATTEMPT"], "ownedCounts": sorted(counts), "originalDatabases": sorted(databases),
                    "daemonSha256": hashlib.sha256(d.encode()).hexdigest()})
    with a.output.open("x", encoding="utf-8") as f:
        json.dump(outcome, f, sort_keys=True)
    if a.mode == "normal":
        print(f"{len(outcome['counts'])} suites / {sum(outcome['counts'].values())} passed, pilot 8/8.")
    print(f"{a.mode}: {len(counts)} fixture sessions independently confirmed retired.")


if __name__ == "__main__":
    main()
