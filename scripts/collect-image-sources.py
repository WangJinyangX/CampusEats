"""Collect matching source/build inputs before redistributing application images.

Uses each installed APK's aports commit and checksums, not today's aports branch.
Only runs against explicit images without networking or business mounts.
"""
import argparse
import concurrent.futures
import hashlib
import http.client
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import time
import unicodedata
import urllib.request
import urllib.parse
import urllib.error
import zipfile


def download(url):
    data = bytearray()
    validator = None
    total = None
    attempt = 0
    while True:
        headers = {"User-Agent": "CampusEats-sources"}
        if data and validator:
            headers.update({"Range": f"bytes={len(data)}-", "If-Range": validator})
        else:
            data.clear()
        request = urllib.request.Request(url, headers=headers)
        if url.startswith((
            "https://api.github.com/repos/alpinelinux/aports/contents/",
            "https://api.github.com/repos/adoptium/temurin21-binaries/releases/tags/",
        )) and (token := os.environ.get("CAMPUS_SOURCE_GITHUB_TOKEN")):
            request.add_unredirected_header("Authorization", f"Bearer {token}")
        try:
            with urllib.request.urlopen(request, timeout=120) as response:
                if response.status == 206:
                    content_range = re.fullmatch(r"bytes (\d+)-(\d+)/(\d+)", response.headers.get("Content-Range", ""))
                    if not data or content_range is None or int(content_range[1]) != len(data) or int(content_range[3]) != total:
                        raise ValueError(f"Source download range differs from this transfer: {url}")
                elif response.status == 200:
                    # A changed validator or a server ignoring Range starts a fresh response.
                    data.clear()
                    length = response.headers.get("Content-Length")
                    total = int(length) if length else None
                    validator = response.headers.get("ETag") or response.headers.get("Last-Modified")
                else:
                    raise ValueError(f"Unexpected source download status: {response.status}")
                try:
                    data.extend(response.read())
                except http.client.IncompleteRead as error:
                    data.extend(error.partial)
                    raise
                if total is not None and len(data) != total:
                    raise http.client.IncompleteRead(b"", total - len(data))
                return bytes(data)
        except (http.client.IncompleteRead, http.client.RemoteDisconnected, TimeoutError, urllib.error.HTTPError) as error:
            if isinstance(error, urllib.error.HTTPError) and error.code not in (502, 503, 504):
                raise
            attempt += 1
            if attempt == 3:
                raise RuntimeError(f"Source transfer failed after bounded attempts: {url}") from error
            time.sleep(2)


# The dependency image is built from the pinned Oracle Linux BaseOS/MySQL base;
# bind the new patch SRPMs to actual installed packages before accepting evidence.
ORACLE_MYSQL_PATCHES = (
    ("glibc", "2.34-290.0.1.el9_9.3", ("glibc", "glibc-common", "glibc-minimal-langpack"),
     "1cb2b9b12797c50453e181556d7aad216f94f1aefcd1ba203e64ec10131aae6f", "ELSA-2026-115930"),
    ("libxml2", "2.9.13-18.el9_9.2", ("libxml2",),
     "1b958b251c6b690dae46f5018565469fde6a667642cfa74f11c0b8f793e55c8e", "ELSA-2026-117416"),
    ("gnutls", "3.8.10-10.el9_9", ("gnutls",),
     "5f530aa150e9f4f22b526e5f26f27b42c72794015a5456507e37a2b0fe56b856", "ELSA-2026-119875"),
    ("sqlite", "3.34.1-13.el9_9", ("sqlite-libs",),
     "b2b16bf46d56ea1f747c0aa3dab2d5731a2554660f25379c1f5c6b4a97904f74", "ELSA-2026-120656"),
    ("shadow-utils", "4.9-17.el9_9.1", ("shadow-utils",),
     "a7ba34cb6cd517aacc27bb04f0dbf2d510fd0f8c87d8e3ae0ed8d4d2d656cbad", "ELSA-2026-121299"),
)
ORACLE_SOURCE_BASE = "https://yum.oracle.com/repo/OracleLinux/OL9/baseos/latest/x86_64/getPackageSource/"


DOCKERFILE_PATHS = {
    "server": "campuseats-server/Dockerfile",
    "web": "deploy/docker/web.Dockerfile",
    "mysql": "deploy/docker/mysql.Dockerfile",
    "redis": "deploy/docker/redis.Dockerfile",
}


def dockerfile_evidence(service):
    relative = DOCKERFILE_PATHS[service]
    content = (Path(__file__).resolve().parents[1] / relative).read_bytes()
    return {"path": relative, "sha256": hashlib.sha256(content).hexdigest()}

def verify_mysql_patch_sources(image, output):
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
        raise ValueError("Expected the tested MySQL image ID")
    output = output.resolve()
    output.mkdir(parents=True)
    inventory = []
    command = ["docker", "run", "--rm", "--pull", "never", "--network", "none",
               "--mount", f"type=bind,source={output},target=/sources,readonly",
               "--entrypoint", "rpm", image]
    for name, version, packages, checksum, advisory in ORACLE_MYSQL_PATCHES:
        filename = f"{name}-{version}.src.rpm"
        expected = {f"{package}|{version}|{filename}" for package in packages}
        installed = subprocess.check_output(command + [
            "-q", "--qf", "%{NAME}|%{VERSION}-%{RELEASE}|%{SOURCERPM}\\n", *packages,
        ]).decode().splitlines()
        if len(installed) != len(expected) or set(installed) != expected:
            raise ValueError(f"MySQL installed RPM source identity differs: {name}")
        url = ORACLE_SOURCE_BASE + filename
        source = download(url)
        if hashlib.sha256(source).hexdigest() != checksum:
            raise ValueError(f"MySQL source SHA-256 mismatch: {filename}")
        (output / filename).write_bytes(source)
        path = "/sources/" + filename
        signature = subprocess.check_output(command + ["--checksig", "--verbose", path]).decode()
        if not re.search(r"(?im)^\s*[^:\r\n]*signature[^:\r\n]*:\s*OK\s*$", signature):
            raise ValueError(f"MySQL source RPM does not have a verified signature: {filename}")
        header = subprocess.check_output(command + [
            "-qp", "--qf", "%{NAME}|%{VERSION}-%{RELEASE}|%{SOURCEPACKAGE}", path,
        ]).decode().strip()
        if header != f"{name}|{version}|1":
            raise ValueError(f"MySQL source RPM header differs: {filename}")
        inventory.append({"source": filename, "url": url, "sha256": checksum, "advisory": advisory,
                          "installed": sorted(installed), "signatureVerified": True})
    (output / "inventory.json").write_text(json.dumps({"mysqlImageId": image, "dockerfile": dockerfile_evidence("mysql"), "sources": inventory}, indent=2) + "\n", encoding="utf-8")


def run(image, *command):
    return subprocess.check_output([
        "docker", "run", "--rm", "--network", "none", "--entrypoint", command[0],
        image, *command[1:],
    ])


def apk_records(data):
    records = []
    for block in data.decode().split("\n\n"):
        # File inventory fields may repeat; package metadata comes before F:.
        fields = dict(line.split(":", 1) for line in block.split("\nF:", 1)[0].splitlines() if ":" in line)
        if "P" in fields:
            records.append(fields)
    return records


# Keep the exact, original corresponding source available independently of
# cache availability; it remains separately licensed. The immutable recipe
# and all other source/patch files still use the original collection path.
APK_TOOLS_3015_SOURCE_SHA512 = (
    "e9e386d41107cd06a4e43e5c5506f4b481a13a6fafbd41156c76e642a010bd8ebb"
    "50bfe2968261f9daf5dfd9bde9d2805382e422f48e759cbc1cf581b832b429"
)
APK_TOOLS_3015_MATERIAL = (Path(__file__).resolve().parents[1] / "deploy" / "source-materials"
                           / "alpine" / "apk-tools-3.0.15" / "apk-tools-v3.0.15.tar.gz")


def download_aport_source(origin, commit, branch, name, expected, apkbuild):
    if (origin, commit, branch, name) != (
        "apk-tools", "5c47f49251ba1169ace7b87cb772edd667668e90", "v3.24", "apk-tools-v3.0.15.tar.gz",
    ):
        return download(f"https://distfiles.alpinelinux.org/distfiles/{branch}/{name}?download=1")
    if (expected != APK_TOOLS_3015_SOURCE_SHA512
            or re.findall(r"(?m)^pkgver=(.*)$", apkbuild) != ["3.0.15"]
            or re.findall(r"(?m)^pkgrel=(.*)$", apkbuild) != ["0"]
            or 'source="https://gitlab.alpinelinux.org/alpine/apk-tools/-/archive/v$pkgver/apk-tools-v$pkgver.tar.gz'
            not in apkbuild.splitlines()):
        raise ValueError("Exact apk-tools source recipe identity differs")
    if not APK_TOOLS_3015_MATERIAL.is_file() or APK_TOOLS_3015_MATERIAL.is_symlink():
        raise ValueError("Exact apk-tools source material missing or not a regular file")
    source = APK_TOOLS_3015_MATERIAL.read_bytes()
    if hashlib.sha512(source).hexdigest() != expected:
        raise ValueError("Exact apk-tools source material checksum mismatch")
    # The caller independently checks the same original SHA-512 after writing.
    return source


def collect_aport(item, output, branch):
    origin, commit = item
    if not re.fullmatch(r"[a-z0-9+_.-]+", origin) or not re.fullmatch(r"[a-f0-9]{40}", commit):
        raise ValueError("Missing or invalid installed APK source identity")
    url = f"https://api.github.com/repos/alpinelinux/aports/contents/main/{origin}?ref={commit}"
    recipe = output / "alpine" / f"{origin}-{commit}"
    recipe.mkdir(parents=True)
    try:
        members = json.loads(download(url))
    except urllib.error.HTTPError as error:
        if error.code != 404:
            raise
        url = url.replace("/contents/main/", "/contents/community/")
        members = json.loads(download(url))
    def copy_directory(entries, directory):
        for member in entries:
            name = member["name"]
            if Path(name).name != name or name in (".", ".."):
                raise ValueError("Unsafe source recipe member")
            target = directory / name
            if member["type"] == "dir":
                target.mkdir()
                copy_directory(json.loads(download(member["url"])), target)
            elif member["type"] == "file":
                target.write_bytes(download(member["download_url"]))
            else:
                raise ValueError("Unsupported aports recipe member")
    copy_directory(members, recipe)
    apkbuild = (recipe / "APKBUILD").read_text()
    checksum_block = re.search(r'(?ms)^sha512sums="(.*?)"', apkbuild)
    if checksum_block is None and re.search(r'(?m)^source=', apkbuild):
        raise ValueError(f"Unsupported aports checksum declaration: {origin}")
    checksums = re.findall(r"(?m)^([a-f0-9]{128})\s+([^\s]+)$", checksum_block.group(1).strip()) if checksum_block else []
    for expected, name in checksums:
        if Path(name).name != name:
            raise ValueError("Unexpected source filename")
        target = recipe / name
        if not target.exists():
            target.write_bytes(download_aport_source(origin, commit, branch, name, expected, apkbuild))
        if hashlib.sha512(target.read_bytes()).hexdigest() != expected:
            raise ValueError(f"Source checksum mismatch: {origin}/{name}")
    # Source-less metadata packages still have their complete recipe/install files.
    print(f"Collected {origin} at {commit}: {len(checksums)} source files", flush=True)
    return {"origin": origin, "commit": commit, "recipeUrl": url, "sourceFiles": len(checksums)}



# License names may have a component prefix, for example FastDoubleParser-LICENSE
# and swagger-ui-bundle.js.LICENSE.txt. A similarly named program is not a notice.
LEGAL_NAME = re.compile(r"(?:^|[._-])(?:license|licence|notice|copying|copyright)(?:$|[._-])", re.I)
PROGRAM_SUFFIXES = {".class", ".java", ".xsb", ".js", ".ts", ".kt", ".scala", ".groovy", ".py", ".jar", ".zip"}


def collect_java_notices(library, directory):
    destinations = {}
    files = set()
    root = directory.resolve()
    for member in library.infolist():
        path = PurePosixPath(member.filename)
        if member.is_dir() or not LEGAL_NAME.search(path.name) or path.suffix.lower() in PROGRAM_SUFFIXES:
            continue
        parts = member.filename.split("/")
        if any(not part or part in (".", "..") or part.endswith((".", " "))
               or any(char in '<>:"\\|?*' or unicodedata.category(char) == "Cc" for char in part)
               or re.fullmatch(r"CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[1-9¹²³]", part.split(".")[0].rstrip().upper())
               for part in parts):
            raise ValueError("Unsafe Java notice path")
        raw = library.read(member)
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if not text.strip() or any(unicodedata.category(char) == "Cc" and char not in "\r\n\t\f" for char in text):
            continue
        normalized = tuple(unicodedata.normalize("NFC", part).casefold() for part in parts)
        for depth in range(1, len(parts) + 1):
            key = normalized[:depth]
            spelling = tuple(parts[:depth])
            if key in destinations and destinations[key] != spelling:
                raise ValueError("Conflicting Java notice path")
            destinations[key] = spelling
        if normalized in files:
            raise ValueError("Duplicate Java notice path")
        files.add(normalized)
        target = root.joinpath(*parts)
        if target.resolve() != target:
            raise ValueError("Unexpected Java notice destination")
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as output:
            output.write(raw)



# COS 5.6.283 packages no standalone legal text in its Maven binary/source JARs.
# The exact official release has a root MIT LICENSE, while specific Java files
# retain Apache-2.0 notices. Ship both original texts without re-licensing files.
COS_SDK_VERSION = "5.6.283"
COS_SDK_COMMIT = "e79235712564681d117d1790323a8a152d08ae21"
COS_SDK_POM_SHA256 = "e5a7aa2f845a74208369db118a58218b493b8549212d05de5d47a036c555f7b2"
COS_SDK_SOURCES_SHA256 = "6e0cd72986eafc24125ab3b4265c79e0f62f46f71e21a52ae76b769657f2cd6a"
COS_SDK_SOURCE_MEMBERS = {
    "com/qcloud/cos/COSClient.java": "14d2dc2d37b7aa9e709ebfd19e043ebefbbf5501b5719e1ee4897fce908e9057",
    "com/qcloud/cos/model/ciModel/job/v2/LicenseRecognitionResult.java": "1570b682d5719b1adb1bb87cacf3bcacfef3255627505c0e27490c6cc74ea6f4",
}
COS_SDK_LEGAL = (
    ("LICENSE.cos-sdk", f"https://raw.githubusercontent.com/tencentyun/cos-java-sdk-v5/{COS_SDK_COMMIT}/LICENSE",
     "33992d01958ef4f7cc2fc12fa06c5c74d8950f43de9dd68aa69d4137c4c96ae8"),
    ("LICENSE-Apache-2.0.txt", "https://www.apache.org/licenses/LICENSE-2.0.txt",
     "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"),
)


def collect_cos_sdk_legal(version, pom, sources, directory):
    if (version != COS_SDK_VERSION or hashlib.sha256(pom).hexdigest() != COS_SDK_POM_SHA256
            or hashlib.sha256(sources).hexdigest() != COS_SDK_SOURCES_SHA256):
        raise ValueError("COS SDK version or corresponding source changed; review official legal materials")
    with zipfile.ZipFile(io.BytesIO(sources)) as archive:
        if archive.testzip() is not None:
            raise ValueError("COS SDK source archive CRC mismatch")
        for name, checksum in COS_SDK_SOURCE_MEMBERS.items():
            if hashlib.sha256(archive.read(name)).hexdigest() != checksum:
                raise ValueError("COS SDK source member mismatch")
    directory.mkdir(parents=True, exist_ok=False)
    records = []
    for name, url, checksum in COS_SDK_LEGAL:
        raw = download(url)
        if hashlib.sha256(raw).hexdigest() != checksum:
            raise ValueError("COS SDK legal text checksum mismatch")
        (directory / name).write_bytes(raw)
        records.append({"name": name, "url": url, "sha256": checksum, "bytes": len(raw)})
    (directory / "source-verification.json").write_text(json.dumps({
        "coordinate": f"com.qcloud:cos_api:{version}",
        "upstreamTag": "v" + version, "upstreamCommit": COS_SDK_COMMIT,
        "pomSHA256": COS_SDK_POM_SHA256, "sourceArchiveSHA256": COS_SDK_SOURCES_SHA256,
        "verifiedUpstreamSourceMembers": COS_SDK_SOURCE_MEMBERS,
        "materials": records,
        "scope": "Original MIT root license and Apache-2.0 text for files with explicit upstream notices; preserve the source JAR and each original notice.",
    }, indent=2), encoding="utf-8")


def collect(server, web, output):
    output.mkdir(parents=True, exist_ok=False)
    inventory = {}
    origins = set()
    for service, image in (("server", server), ("web", web)):
        packages = apk_records(run(image, "cat", "/lib/apk/db/installed"))
        branch = "v" + ".".join(run(image, "cat", "/etc/alpine-release").decode().strip().split(".")[:2])
        inventory[service] = {"image": image, "alpineBranch": branch, "packages": packages}
        if any("c" not in p and p["P"] != "nginx" for p in packages):
            raise ValueError("An installed runtime package has no source recipe identity")
        origins.update((p["o"], p["c"], branch) for p in packages if "c" in p)
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda item: collect_aport(item[:2], output, item[2]), sorted(origins)))
    # Nginx's official package is not built by Alpine and has no aports commit.
    nginx = [p for p in inventory["web"]["packages"] if p["P"] == "nginx"]
    if len(nginx) != 1:
        raise ValueError("Expected one Nginx runtime package")
    version = nginx[0]["V"].split("-r", 1)[0]
    (output / f"nginx-{version}.tar.gz").write_bytes(download(f"https://nginx.org/download/nginx-{version}.tar.gz"))
    release = run(server, "cat", "/opt/java/openjdk/release").decode()
    java_version = re.search(r'^JAVA_RUNTIME_VERSION="([^"]+)"', release, re.M).group(1)
    java_tag = "jdk-" + java_version.removesuffix("-LTS")
    api = "https://api.github.com/repos/adoptium/temurin21-binaries/releases/tags/" + urllib.parse.quote(java_tag, safe="")
    metadata = json.loads(download(api))
    assets = [a for a in metadata["assets"] if re.fullmatch(r"OpenJDK21U-jdk-sources_.*\.tar\.gz", a["name"])]
    if len(assets) != 1:
        raise ValueError("Exact Temurin sources asset is unavailable")
    asset = assets[0]
    source = download(asset["browser_download_url"] + "?download=1")
    expected = download(asset["browser_download_url"] + ".sha256.txt?download=1").decode().split()[0]
    if hashlib.sha256(source).hexdigest() != expected:
        raise ValueError("Temurin source checksum mismatch")
    (output / asset["name"]).write_bytes(source)
    build_commit = re.search(r'^BUILD_SOURCE="git:([a-f0-9]{40})"', release, re.M).group(1)
    (output / "temurin-build.tar.gz").write_bytes(download(f"https://codeload.github.com/adoptium/temurin-build/tar.gz/{build_commit}"))
    # Keep the original JRE legal notices together with the exact source archive.
    (output / "temurin-legal.tar").write_bytes(run(server, "tar", "-c", "-C", "/opt/java/openjdk", "legal", "NOTICE", "release"))
    sbom = json.loads(run(server, "cat", "/app/sbom.cdx.json"))
    (output / "java-sbom.json").write_text(json.dumps(sbom, indent=2))
    with zipfile.ZipFile(io.BytesIO(run(server, "cat", "/app/app.jar"))) as app:
        for member in app.namelist():
            if not member.startswith("BOOT-INF/lib/") or not member.endswith(".jar"):
                continue
            directory = output / "java-notices" / Path(member).name
            with zipfile.ZipFile(io.BytesIO(app.read(member))) as library:
                collect_java_notices(library, directory)
    # Include all upstream runtime source jars, POMs and their packaged license/NOTICE files.
    java_output = output / "java"
    java_output.mkdir()
    def java_component(component):
        if component.get("group") == "com.campuseats":
            return
        group, name, version = component["group"], component["name"], component["version"]
        base = f"https://repo.maven.apache.org/maven2/{group.replace('.', '/')}/{name}/{version}/{name}-{version}"
        directory = java_output / group / name / version
        directory.mkdir(parents=True, exist_ok=True)
        pom = download(base + ".pom")
        (directory / f"{name}-{version}.pom").write_bytes(pom)
        # A few metadata-only components have no runtime code/source archive.
        if component.get("type") != "library":
            return
        try:
            sources = download(base + "-sources.jar")
        except urllib.error.HTTPError as error:
            if error.code != 404:
                raise
            licenses = json.dumps(component.get("licenses", []))
            if ((group, name) == ("com.qcloud", "cos_api") or not licenses
                    or any(x in licenses for x in ("GPL", "MPL", "EPL", "CDDL", "General Public License"))):
                raise ValueError(f"Required source archive unavailable: {name}") from error
            return
        with zipfile.ZipFile(io.BytesIO(sources)) as archive:
            if not archive.namelist():
                raise ValueError("Empty Java source archive")
        (directory / f"{name}-{version}-sources.jar").write_bytes(sources)
        if (group, name) == ("com.qcloud", "cos_api"):
            collect_cos_sdk_legal(version, pom, sources,
                                  output / "java-notices" / f"{name}-{version}.jar" / "upstream")
    components = {(c.get("group"), c["name"], c["version"]): c for c in sbom["components"]}
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(java_component, components.values()))
    (output / "inventory.json").write_text(json.dumps({"images": inventory, "buildRecipes": {service: dockerfile_evidence(service) for service in DOCKERFILE_PATHS}, "aports": results, "temurinAsset": asset["browser_download_url"]}, indent=2))
    (output / "README.txt").write_text(
        "Corresponding runtime sources and build recipes for the exact images in inventory.json.\n"
        "The CI dependency patch sources and verified MySQL image identity are in mysql-baseos-patches/inventory.json.\n"
        "Alpine recipes, patches and checksum-verified distfiles are grouped by installed aports commit.\n"
        "Use Alpine abuild with the recorded architecture and recipe. Temurin sources include upstream legal notices;\n"
        "see the source tree's build instructions. Java sources/POMs retain upstream licenses.\n"
        "CampusEats image build recipes and application sources are at the matching release tag.\n"
        "Components are unmodified except for the explicit image build recipes in that tag.\n"
        "Replacing LGPL libraries in the image is permitted; they are dynamically linked.\n"
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server")
    parser.add_argument("--web")
    parser.add_argument("--mysql-patch-image")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    if args.mysql_patch_image:
        if args.server or args.web:
            parser.error("Choose either --mysql-patch-image or both application images")
        verify_mysql_patch_sources(args.mysql_patch_image, args.output)
    elif args.server and args.web:
        collect(args.server, args.web, args.output)
    else:
        parser.error("Specify --mysql-patch-image or both --server and --web")
    print(f"Matching runtime sources collected: {args.output}")
