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
import shlex
import stat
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
    ("glib2", "2.68.4-29.el9_9.2", ("glib2",),
     "97625b6538ab37d9a9b826b9325f9f53313f755ba032fa8ee13b804667bfdc4d", "ELSA-2026-109517"),
    ("gnupg2", "2.3.3-6.el9_9", ("gnupg2",),
     "e61c4f175088afe8884e59925872aa32947b3723e762bfd17507a28968e550ec", "ELSA-2026-113965"),
    ("zstd", "1.5.5-1.el9_9.1", ("zstd", "libzstd"),
     "c44934931ffb8dea68babb8293db4d277c95719326cf139d24657b93bda4bf2c", "ELSA-2026-109348"),
    ("openssl", "3.5.10-1.0.1.el9_9", ("openssl", "openssl-libs"),
     "fceca4feea5b7a3c8ebeaa270d303069f9c95fe4defae65a91aa07177684d2ce", "ELSA-2026-111466"),
    ("rpm", "4.16.1.3-45.el9_9", ("rpm", "rpm-libs"),
     "c253bd101420f6df29763caf282248e38cd36f4b633b3d31ad69d45cda8e365a", "ELSA-2026-111400"),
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
MYSQL_SHELL_INPUTS = {
    "mysql-shell-vendor/mysql-shell-26.10.0.1-1.el9.x86_64.rpm": ("https://repo.mysql.com/yum/mysql-tools-innovation-community/el/9/x86_64/mysql-shell-26.10.0.1-1.el9.x86_64.rpm", "cd0f77e9ea68de3055ae9a3fe0ec4d6c1ab1fc2305a7543f446c02165062ea45", 133975967),
    "mysql-shell-vendor/mysql-shell-signing-key.asc": ("https://repo.mysql.com/RPM-GPG-KEY-mysql-2025", "a4bcd9f16a53cc763f87b9955dbcdced33c7aa90296b157eb6ceef0f156f4327", 3175),
}
MYSQL_SHELL_SOURCE = ("mysql-shell-26.10.0.1-1.el9.src.rpm", "https://repo.mysql.com/yum/mysql-tools-innovation-community/el/9/SRPMS/mysql-shell-26.10.0.1-1.el9.src.rpm",
                      "087c1e146d795190273f0c22a1281018775bd9ac91b7d9fe0d32f4177ab6ca2a", 174792831)
MYSQL_SHELL_KEY_FINGERPRINT = "BCA43417C3B485DD128EC6D4B7B3B788A8D3785C"
MYSQL_SHELL_INSTALLED = "mysql-shell|26.10.0.1-1.el9|x86_64|mysql-shell-26.10.0.1-1.el9.src.rpm"
MYSQL_GOSU_INPUTS = {
    "gosu-1.20-amd64": ("https://github.com/tianon/gosu/releases/download/1.20/gosu-amd64",
        "b1892636c281590f34bc63c1118f058cd9de66c4ea463772e3909672d8b302ac"),
    "gosu-1.20-amd64.asc": ("https://github.com/tianon/gosu/releases/download/1.20/gosu-amd64.asc",
        "cc08c8b99953396c88ea15955b489d378ad28da511c69ec0deccf137679ef827"),
    "gosu-1.20-signing-key.asc": ("https://keys.openpgp.org/vks/v1/by-fingerprint/B42F6819007F00F88E364FD4036A9C25BF357DD4",
        "1c4c20f7b2a036e7d1bd9a153342662896041d71b5c89e66fa47cef15e196a6b"),
    "gosu-1.20-source.tar.gz": ("https://codeload.github.com/tianon/gosu/tar.gz/29b939aa5bd4dc588af765b8248f6e39150d2565",
        "2b70da8a5480fafedc16bb1fc91b572f064d03df736cbd91a616af2f1b66ab51"),
    "gosu-1.20-LICENSE": ("https://raw.githubusercontent.com/tianon/gosu/29b939aa5bd4dc588af765b8248f6e39150d2565/LICENSE",
        "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"),
    "gosu-moby-sys-user-0.4.1-source.zip": ("https://proxy.golang.org/github.com/moby/sys/user/@v/v0.4.1.zip",
        "acfdb68bda18ee112adacf55e0b20752a1f5633c55fb020f2a10a9b2eeaec46a"),
    "gosu-golang-x-sys-0.1.0-source.zip": ("https://proxy.golang.org/golang.org/x/sys/@v/v0.1.0.zip",
        "e7cbe58ed3745ba63d482fe82603119bd635f9a5dd914ed95a4c1826fdcf54a7"),
    "gosu-go-1.24.6-LICENSE": ("https://raw.githubusercontent.com/golang/go/refs/tags/go1.24.6/LICENSE",
        "911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad"),
    "gosu-go-1.24.6-PATENTS": ("https://raw.githubusercontent.com/golang/go/refs/tags/go1.24.6/PATENTS",
        "96f408bfae65bf137fc2525d3ecb030271c50c1e90799f87abf8846d8dd505cc"),
    "gosu-golang-x-sys-0.1.0-LICENSE": ("https://raw.githubusercontent.com/golang/sys/refs/tags/v0.1.0/LICENSE",
        "2d36597f7117c38b006835ae7f537487207d8ec407aa9d9980794b2030cbc067"),
    "gosu-golang-x-sys-0.1.0-PATENTS": ("https://raw.githubusercontent.com/golang/sys/refs/tags/v0.1.0/PATENTS",
        "96f408bfae65bf137fc2525d3ecb030271c50c1e90799f87abf8846d8dd505cc"),
}


ROOT = Path(__file__).resolve().parents[1]
SERVICES = {"mysql", "redis", "server", "web"}


def build_recipes():
    config = subprocess.run(
        ["docker", "compose", "--env-file", ".env.example", "-f", "compose.yaml", "config", "--format", "json"],
        cwd=ROOT, check=True, stdout=subprocess.PIPE,
    )
    services = json.loads(config.stdout)["services"]
    if set(services) != SERVICES:
        raise ValueError("Expected the four release services")
    recipes = {}
    for service, settings in services.items():
        build = settings["build"]
        context = Path(build["context"]).resolve()
        recipe = (context / build.get("dockerfile", "Dockerfile")).resolve()
        if context != ROOT or not recipe.is_relative_to(ROOT) or not recipe.is_file():
            raise ValueError(f"Invalid build context or recipe for {service}")
        recipes[service] = {"path": recipe.relative_to(ROOT).as_posix(),
                            "sha256": hashlib.sha256(recipe.read_bytes()).hexdigest()}
    return recipes


def tested_images(revision):
    # Bind running Compose services to the exact local images, even if tags moved.
    ids = {}
    for service in sorted(SERVICES):
        container = subprocess.check_output(["docker", "compose", "-f", "compose.yaml", "ps", "-q", service], cwd=ROOT).decode().strip()
        image = subprocess.check_output(["docker", "inspect", "--format", "{{.Image}}", container]).decode().strip()
        info, = json.loads(subprocess.check_output(["docker", "image", "inspect", f"campuseats-{service}:v1"]))
        labels = info["Config"]["Labels"]
        if (not re.fullmatch(r"sha256:[0-9a-f]{64}", image) or info["Id"] != image
                or labels.get("org.opencontainers.image.revision") != revision
                or labels.get("org.opencontainers.image.source") != "https://github.com/WangJinyangX/CampusEats"
                or labels.get("org.opencontainers.image.title") != f"campuseats-{service}"
                or (info["Os"], info["Architecture"]) != ("linux", "amd64")):
            raise ValueError(f"Runtime image identity differs for {service}")
        ids[service] = image
    return ids


def verify_mysql_downloads(recipe):
    # The supplier and checksum pin are part of the audited distribution contract.
    # Compare ADD arguments, independent of whitespace and instruction ordering.
    base = ORACLE_SOURCE_BASE.replace("/getPackageSource/", "/getPackage/")
    expected = {f"{package}-{version}.x86_64.rpm"
                for _, version, packages, _, _ in ORACLE_MYSQL_PATCHES for package in packages}
    downloads = {}
    gosu_downloads = {}
    shell_downloads = {}
    for instruction in recipe.replace("\\\n", " ").splitlines():
        if not re.match(r"(?i)^\s*ADD\s", instruction):
            continue
        args = shlex.split(instruction)
        if len(args) != 4 or not re.fullmatch(r"--checksum=sha256:[0-9a-f]{64}", args[1]):
            raise ValueError("Expected checksum-pinned MySQL package")
        filename = PurePosixPath(args[3]).name
        relative = args[3][len("/runtime-rpms/"):] if args[3].startswith("/runtime-rpms/") else ""
        if relative in MYSQL_SHELL_INPUTS:
            url, checksum, _ = MYSQL_SHELL_INPUTS[relative]
            if args[2] != url or args[1] != "--checksum=sha256:" + checksum or relative in shell_downloads:
                raise ValueError("Unexpected vendor Shell material origin, destination or checksum")
            shell_downloads[relative] = checksum
            continue
        if filename in MYSQL_GOSU_INPUTS:
            url, checksum = MYSQL_GOSU_INPUTS[filename]
            if (args[2] != url or args[3] != "/runtime-rpms/" + filename
                    or args[1] != "--checksum=sha256:" + checksum or filename in gosu_downloads):
                raise ValueError("Unexpected Gosu material origin, destination or checksum")
            gosu_downloads[filename] = checksum
            continue
        if (args[2] != base + filename or args[3] != "/runtime-rpms/" + filename
                or filename in downloads):
            raise ValueError("Unexpected MySQL package origin or destination")
        downloads[filename] = args[1].split(":", 1)[1]
    if expected != set(downloads):
        raise ValueError("MySQL binary package set differs from source inventory")
    if gosu_downloads != {name: checksum for name, (_, checksum) in MYSQL_GOSU_INPUTS.items()}:
        raise ValueError("MySQL signed Gosu input set differs from corresponding source inventory")
    if shell_downloads != {name: checksum for name, (_, checksum, _) in MYSQL_SHELL_INPUTS.items()}:
        raise ValueError("MySQL signed vendor Shell input set differs from corresponding source inventory")
    return downloads


def verify_mysql_patch_sources(image, output):
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
        raise ValueError("Expected the tested MySQL image ID")
    recipe = build_recipes()["mysql"]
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
    (output / "inventory.json").write_text(json.dumps({"mysqlImageId": image, "dockerfile": recipe, "sources": inventory}, indent=2) + "\n", encoding="utf-8")



def verify_mysql_gosu_sources(image, output):
    """Bind the already exported, checksum-verified public materials to the tested binary."""
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
        raise ValueError("Expected the tested MySQL image ID")
    source_dir = ROOT / ".local/build-inputs/scratch-rpms"
    target = output.resolve() / "gosu-1.20"
    target.mkdir(exist_ok=False)
    notices = {
            "gosu-1.20-LICENSE": "gosu-1.20-LICENSE",
            "gosu-go-1.24.6-LICENSE": "gosu-go-1.24.6-LICENSE",
            "gosu-go-1.24.6-PATENTS": "gosu-go-1.24.6-PATENTS",
            "gosu-golang-x-sys-0.1.0-LICENSE": "gosu-golang-x-sys-0.1.0-LICENSE",
            "gosu-golang-x-sys-0.1.0-PATENTS": "gosu-golang-x-sys-0.1.0-PATENTS",
            "moby-sys-user-0.4.1-LICENSE": "gosu-1.20-LICENSE"
    }
    records = []
    for name, (url, checksum) in MYSQL_GOSU_INPUTS.items():
        path = source_dir / name
        # The stage verifier created the exact named files; don't follow a final symlink.
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
        with os.fdopen(fd, "rb") as f:
            info = os.fstat(f.fileno())
            if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= 4 * 1024 * 1024:
                raise ValueError("Invalid staged Gosu material shape")
            material = f.read(4 * 1024 * 1024 + 1)
        if len(material) != info.st_size or hashlib.sha256(material).hexdigest() != checksum:
            raise ValueError("Staged Gosu material bytes differ from the locked source")
        # Don't distribute a second copy of the executable in the source bundle.
        if name != "gosu-1.20-amd64":
            (target / name).write_bytes(material)
        records.append({"name": name, "url": url, "sha256": checksum, "bytes": len(material),
                        "includedInSourceBundle": name != "gosu-1.20-amd64"})
    paths = {"/usr/local/bin/gosu": MYSQL_GOSU_INPUTS["gosu-1.20-amd64"][1]}
    paths.update({"/usr/local/share/licenses/gosu/" + name: MYSQL_GOSU_INPUTS[source][1]
                  for name, source in notices.items()})
    observed = run(image, "sha256sum", *paths).decode().splitlines()
    if len(observed) != len(paths) or set(observed) != {f"{checksum}  {name}" for name, checksum in paths.items()}:
        raise ValueError("Tested MySQL Gosu executable or linked licenses differ from the verified input")
    version = run(image, "gosu", "--version").decode().strip()
    if version != "1.20 (go1.24.6 on linux/amd64; gc)":
        raise ValueError("Tested MySQL Gosu version differs from the official release")
    run(image, "gosu", "nobody", "true")
    # The installed notice for moby/sys/user is the exact same Apache-2.0 text
    # as the Gosu LICENSE: the matching module archive retains its own LICENSE.
    receipt = {
        "mysqlImageId": image, "version": version, "sourceCommit": "29b939aa5bd4dc588af765b8248f6e39150d2565",
        "officialRelease": "https://github.com/tianon/gosu/releases/tag/1.20",
        "buildRecipeRequiredSignerFingerprint": "B42F6819007F00F88E364FD4036A9C25BF357DD4",
        "installedSha256": paths, "materials": records, "originalPrivilegeDropCheckPassed": True,
        "linkedModuleSourceLocks": {"github.com/moby/sys/user": {"version": "v0.4.1", "h1": "h1:RgjRlaDKi/Xmyrz4t8lyzXT6v2ooFeO/7xtchmhVWE0="},
                                    "golang.org/x/sys": {"version": "v0.1.0", "h1": "h1:kunALQeHf1/185U1i0GOB/fy1IPRDDpuoOOqRReG57U="}},
        "goCompilerSourceReference": "https://github.com/golang/go/tree/go1.24.6",
        "goCompilerSourceArchiveIncluded": False,
        "officialBinaryNotCustomRecompiled": True
    }
    (target / "inventory.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")


def verify_mysql_shell_sources(image, output):
    # Exact installed vendor package provenance + separately licensed, signed SRPM.
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
        raise ValueError("Expected the tested MySQL image ID")
    target = output.resolve() / "mysql-shell-26.10.0.1"
    target.mkdir(exist_ok=False)
    staged = ROOT / ".local/build-inputs/scratch-rpms"
    inputs = []
    for relative, (url, expected_hash, expected_bytes) in MYSQL_SHELL_INPUTS.items():
        path = staged / relative
        info = path.lstat()
        if path.is_symlink() or not stat.S_ISREG(info.st_mode) or info.st_size != expected_bytes:
            raise ValueError("Invalid staged vendor Shell material")
        with path.open("rb") as stream:
            before = os.fstat(stream.fileno())
            observed = hashlib.file_digest(stream, "sha256").hexdigest()
            after = os.fstat(stream.fileno())
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns) or observed != expected_hash:
            raise ValueError("Vendor Shell staged bytes differ")
        if path.suffix == ".asc":
            key = path.read_bytes()
            if len(key) != expected_bytes or hashlib.sha256(key).hexdigest() != expected_hash:
                raise ValueError("Exact official signing key differs")
            (target / "mysql-shell-signing-key.asc").write_bytes(key)
        inputs.append({"name": relative, "url": url, "sha256": expected_hash, "bytes": expected_bytes})
    installed = run(image, "rpm", "-q", "--qf", "%{NAME}|%{VERSION}-%{RELEASE}|%{ARCH}|%{SOURCERPM}", "mysql-shell").decode().strip()
    if installed != MYSQL_SHELL_INSTALLED:
        raise ValueError("Tested MySQL Shell source RPM identity differs")
    version_probe = subprocess.run(["docker", "run", "--rm", "--pull", "never", "--network", "none",
                                    "--entrypoint", "mysqlsh", image, "--version-with-update"],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=90, check=False)
    if version_probe.returncode != 0 or not 0 < len(version_probe.stdout) <= 512 or len(version_probe.stderr) > 512:
        raise ValueError("Tested official Shell version-with-update command failed")
    version = version_probe.stdout.decode("utf-8").strip()
    warning = version_probe.stderr.decode("utf-8").strip()
    if warning not in ("", "Cannot set LC_ALL to locale en_US.UTF-8: No such file or directory"):
        raise ValueError("Unexpected official Shell version-with-update stderr")
    if not re.fullmatch(r"(?:mysqlsh|/usr/bin/mysqlsh)\s+Ver 26\.10\.0\.1 for Linux on x86_64 - for MySQL [^\r\n]+ \([^\r\n]+\)", version):
        raise ValueError("Tested official Shell version-with-update output differs")
    distributions = ["certifi-2026.10.23", "cryptography-46.0.7", "paramiko-5.0.0", "pip-26.2.2", "pyopenssl-26.2.0", "urllib3-2.8.0"]
    metadata_paths = [f"/usr/lib/mysqlsh/lib/python3.13/site-packages/{name}.dist-info/METADATA" for name in distributions]
    # One ordinary isolated metadata command, never start the MySQL server.
    run(image, "sh", "-c", 'set -eu; for path do test -f "$path"; '
        'test "$(rpm -qf --qf \'%{NAME}|%{VERSION}-%{RELEASE}\' "$path")" = '
        '\'mysql-shell|26.10.0.1-1.el9\'; done', "sh", *metadata_paths)
    filename, url, expected_hash, expected_bytes = MYSQL_SHELL_SOURCE
    source = download(url)
    if len(source) != expected_bytes or hashlib.sha256(source).hexdigest() != expected_hash:
        raise ValueError("Official MySQL Shell source RPM checksum/size differs")
    (target / filename).write_bytes(source)
    # Only the pinned official MySQL public key is imported into this temporary RPM DB.
    script = """set -eu
db="$(mktemp -d)"
trap 'rm -rf "$db"' EXIT
rpm --dbpath "$db" --initdb
rpm --dbpath "$db" --import /sources/mysql-shell-signing-key.asc
rpm --dbpath "$db" --checksig --verbose /sources/mysql-shell-26.10.0.1-1.el9.src.rpm"""
    command = ["docker", "run", "--rm", "--pull", "never", "--network", "none",
               "--mount", f"type=bind,source={target},target=/sources,readonly",
               "--entrypoint", "/bin/sh", image, "-c", script]
    signature = subprocess.check_output(command).decode()
    if not re.search(r"(?im)^\s*[^:\r\n]*signature[^:\r\n]*key ID a8d3785c:\s*OK\s*$", signature):
        raise ValueError("Official Shell SRPM does not have the expected verified signature")
    rpm_command = ["docker", "run", "--rm", "--pull", "never", "--network", "none",
                   "--mount", f"type=bind,source={target},target=/sources,readonly",
                   "--entrypoint", "rpm", image]
    header = subprocess.check_output(rpm_command + ["-qp", "--qf", "%{NAME}|%{VERSION}-%{RELEASE}|%{SOURCEPACKAGE}", "/sources/" + filename]).decode().strip()
    if header != "mysql-shell|26.10.0.1-1.el9|1":
        raise ValueError("Official vendor Shell source package header differs")
    paths = set(run(image, "rpm", "-q", "--licensefiles", "mysql-shell").decode().splitlines())
    docs = run(image, "rpm", "-q", "--docfiles", "mysql-shell").decode().splitlines()
    paths.update(p for p in docs if re.fullmatch(r"(?i)(?:LICENSE|COPYING|NOTICE|COPYRIGHT)(?:[_.-][A-Za-z0-9_.-]+)?", PurePosixPath(p).name))
    paths = sorted(p for p in paths if p)
    if not 1 <= len(paths) <= 128:
        raise ValueError("Actual official Shell legal notices unavailable or unbounded")
    notices = []
    for index, path in enumerate(paths):
        name = PurePosixPath(path)
        if (not name.is_absolute() or ".." in name.parts or not path.startswith(("/usr/share/", "/usr/lib/mysqlsh/"))
                or not re.fullmatch(r"[A-Za-z0-9_.+-]{1,128}", name.name)):
            raise ValueError("Unexpected package-owned Shell legal path")
        owner = run(image, "rpm", "-qf", "--qf", "%{NAME}|%{VERSION}-%{RELEASE}", path).decode().strip()
        if owner != "mysql-shell|26.10.0.1-1.el9":
            raise ValueError("Shell notice package owner differs")
        size = int(run(image, "sh", "-c", 'test -f "$1" && test ! -L "$1" && wc -c < "$1"', "sh", path))
        if not 0 < size <= 16 * 1024 * 1024:
            raise ValueError("Actual Shell notice size outside bound")
        notice = run(image, "cat", path)
        if len(notice) != size:
            raise ValueError("Actual Shell notice size differs")
        output_name = f"notice-{index:03d}-{name.name}"
        (target / output_name).write_bytes(notice)
        notices.append({"installedPath": path, "name": output_name, "sha256": hashlib.sha256(notice).hexdigest(), "bytes": len(notice)})
    record = {"mysqlImageId": image, "installedRpm": installed, "version": version, "versionFlag": "--version-with-update",
              "versionProbeExit": version_probe.returncode, "knownNonfatalLocaleWarning": warning or None, "bundledPython": distributions,
              "source": {"name": filename, "url": url, "sha256": expected_hash, "bytes": expected_bytes, "signatureVerified": True,
                         "signerFingerprint": MYSQL_SHELL_KEY_FINGERPRINT, "license": "GPLv2"},
              "stagedInputs": inputs, "notices": notices,
              "officialLicenseIndex": "https://docs.oracle.com/cd/E17952_01/mysql-shell-26.10-license-gpl-en/"}
    (target / "inventory.json").write_text(json.dumps(record, sort_keys=True, indent=2) + "\n", encoding="utf-8")


def run(image, *command):
    return subprocess.check_output([
        "docker", "run", "--rm", "--pull", "never", "--network", "none", "--entrypoint", command[0],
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
    (output / "inventory.json").write_text(json.dumps({"images": inventory, "buildRecipes": build_recipes(), "aports": results, "temurinAsset": asset["browser_download_url"]}, indent=2))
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
    parser.add_argument("--tested-revision", required=True)
    parser.add_argument("--mysql-patches", action="store_true")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    recipe = build_recipes()["mysql"]
    verify_mysql_downloads((ROOT / recipe["path"]).read_text(encoding="utf-8"))
    images = tested_images(args.tested_revision)
    if args.mysql_patches:
        verify_mysql_patch_sources(images["mysql"], args.output)
        verify_mysql_gosu_sources(images["mysql"], args.output)
        verify_mysql_shell_sources(images["mysql"], args.output)
    else:
        collect(images["server"], images["web"], args.output)
