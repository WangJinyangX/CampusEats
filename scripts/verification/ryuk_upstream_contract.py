"""Strict helpers for the dedicated Ryuk upstream test VM. No shared Docker operation."""
import json
import re

TARGET = "github.com/testcontainers/moby-ryuk"
IMAGE = "docker.io/library/alpine@sha256:4982316723c1242097cdb63f1362899011d8f95168da8a619a774453b7d9e1c1"
CONFIG = "sha256:846446f1570e732233d3026bfa80b922f2b2dee4a2bc9f0bf57825171ef9bd49"
DIFFID = "sha256:192ef72f2d77ba1ab2ecf129e48326122398b53a3b67f8b5301e97c807a02eb3"
GROUPS = {
    "Test_newReaper": "basic with-config bad-config with-client",
    "Test_newReaper_Run": "end-to-end container-created network-created volume-created image-created not-found "
                          "container-remove-error network-remove-error volume-remove-error image-remove-error "
                          "container-list-error network-list-error volume-list-error image-list-error",
    "TestShutdownSignal": "slow-timeout fast-client-disconnect immediate-no-clients shutdown-timeout",
    "Test_loadConfig": "defaults custom " + " ".join("invalid-RYUK_" + name for name in
                          ("PORT","CONNECTION_TIMEOUT","RECONNECTION_TIMEOUT","SHUTDOWN_TIMEOUT","VERBOSE",
                           "REQUEST_TIMEOUT","REMOVE_RETRIES","RETRY_OFFSET")),
}
TOP = set(GROUPS) | {"TestAbortedClient", "TestReapContainer", "TestReapNetwork", "TestReapVolume", "TestReapImage"}


def qualified_tests():
    return TOP | {top + "/" + part for top, parts in GROUPS.items() for part in parts.split()}


def results(lines, rc):
    expected = qualified_tests(); ran = set(); ended = {}; packages = []
    for raw in lines:
        e = json.loads(raw)
        if e.get("Package") not in (None, TARGET):
            raise ValueError("Unexpected test package")
        name = e.get("Test"); action = e.get("Action")
        if name and action in ("run","pass","skip","fail"):
            if name not in expected or (action == "run" and name in ran) or (action != "run" and name in ended):
                raise ValueError("Unreviewed or repeated test")
            if action == "run": ran.add(name)
            else: ended[name] = action
        if not name and action in ("pass","fail","skip"): packages.append(action)
    ok = rc == 0 and ran == expected == set(ended) and set(ended.values()) == {"pass"} and packages == ["pass"]
    return {"expected":len(expected), "started":len(ran), "passed":list(ended.values()).count("pass"),
            "skipped":list(ended.values()).count("skip"), "failed":list(ended.values()).count("fail"),
            "allOriginalTests":ok, "packageExit":rc}


def immutable_test_asset(raw, ref):
    before = b'testImage        = "alpine:latest"'
    if raw.count(before) != 1 or b'archive.Tar("testdata", compression.None)' not in raw:
        raise ValueError("Upstream fixture/image identity changed")
    match=re.fullmatch(r"127[.]0[.]0[.]1:([1-9][0-9]{1,4})/campuseats/ryuk-fixture@sha256:[0-9a-f]{64}",ref)
    if not match or not 1024<=int(match[1])<=65535:
        raise ValueError("Only the real dedicated runner fixture source is allowed")
    return raw.replace(before, b'testImage        = "' + ref.encode() + b'"')


def checked_runner(env, machine, root, current, socket, daemon):
    if env.get("RUNNER_ENVIRONMENT")!="github-hosted" or env.get("GITHUB_ACTIONS")!="true" or env.get("GITHUB_JOB")!="ryuk-upstream":
        raise ValueError("Exclusive non-local hosted job required")
    if env.get("GITHUB_REPOSITORY")!="WangJinyangX/CampusEats" or env.get("RUNNER_OS")!="Linux" or env.get("RUNNER_ARCH")!="X64" or machine!="x86_64":
        raise ValueError("Unexpected upstream acceptance environment")
    if env.get("GITHUB_WORKSPACE")!=str(root) or not re.fullmatch("[0-9a-f]{40}",current) or current!=env.get("GITHUB_SHA"):
        raise ValueError("Hosted checkout identity mismatch")
    if socket!="unix:///var/run/docker.sock" or env.get("DOCKER_HOST") or env.get("DOCKER_CONTEXT") or not re.fullmatch("[a-zA-Z0-9:-]{8,100}",daemon):
        raise ValueError("Dedicated local runner daemon required")
    for k in ("GITHUB_RUN_ID","GITHUB_RUN_ATTEMPT"):
        if not re.fullmatch("[1-9][0-9]*",env.get(k,"")):raise ValueError("Incomplete job identity")


def locked_graph(downloads, spec):
    want={(row["module"],row["version"]):row for row in spec["selected"]}
    if len(want)!=len(spec["selected"]) or set(want)!=set(downloads):
        raise ValueError("Actual Go source graph changed")
    for coord, row in downloads.items():
        v=want[coord]
        if (row["archiveSha256"],row["goModSha256"],row["Sum"],row["GoModSum"]) != (
                v["zipSha256"],v["goModSha256"],v["sum"],v["goModSum"]):
            raise ValueError("Actual public module source differs from the lock")
