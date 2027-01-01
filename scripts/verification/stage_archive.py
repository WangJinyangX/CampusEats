"""Verify an emitted Docker archive and, for the scratch RPM stage, its exact inputs.

No archive-controlled path is extracted. Emit only RPM and exact Gosu material bytes named and hashed by
the trusted recipe and record their actual digests. A later advisory scan still
has to query those RPMs; hashes alone are not vulnerability findings.
"""
import argparse
import hashlib
import gzip
import json
from pathlib import Path, PurePosixPath
import re
import tarfile


RPM = re.compile(r"ADD --checksum=sha256:([0-9a-f]{64}) https://[^ ]+ /runtime-rpms/([a-zA-Z0-9_.+~-]+\.rpm)")
MYSQL_SHELL_INPUTS = {
    "mysql-shell-vendor/mysql-shell-26.10.0.1-1.el9.x86_64.rpm": ("https://repo.mysql.com/yum/mysql-tools-innovation-community/el/9/x86_64/mysql-shell-26.10.0.1-1.el9.x86_64.rpm", "cd0f77e9ea68de3055ae9a3fe0ec4d6c1ab1fc2305a7543f446c02165062ea45", 133975967),
    "mysql-shell-vendor/mysql-shell-signing-key.asc": ("https://repo.mysql.com/RPM-GPG-KEY-mysql-2025", "a4bcd9f16a53cc763f87b9955dbcdced33c7aa90296b157eb6ceef0f156f4327", 3175),
}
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


def read_member(archive, name, limit=4 * 1024 * 1024):
    item = archive.getmember(name)
    if not item.isfile() or item.size > limit:
        raise ValueError("Invalid or unexpectedly large metadata member")
    with archive.extractfile(item) as data:
        return data.read()


def export(archive_path, config, recipe=None, destination=None):
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", config):
        raise ValueError("Unbound image config")
    expected = {}
    gosu_expected = {}
    shell_expected = {}
    if recipe is not None:
        lines = recipe.read_text("utf-8").splitlines()
        for line in (s for s in lines if s.lstrip().upper().startswith("ADD ")):
            match = RPM.fullmatch(line.strip())
            if match:
                if match[2] in expected:
                    raise ValueError("New or duplicate RPM input must be reviewed")
                expected[match[2]] = match[1]
                continue
            shell_matches = [(name, checksum) for name, (url, checksum, _) in MYSQL_SHELL_INPUTS.items()
                             if line.strip() == f"ADD --checksum=sha256:{checksum} {url} /runtime-rpms/{name}"]
            if shell_matches:
                if len(shell_matches) != 1 or shell_matches[0][0] in shell_expected:
                    raise ValueError("New or duplicate vendor Shell input")
                shell_expected[shell_matches[0][0]] = shell_matches[0][1]
                continue
            matches = [(name, checksum) for name, (url, checksum) in MYSQL_GOSU_INPUTS.items()
                       if line.strip() == f"ADD --checksum=sha256:{checksum} {url} /runtime-rpms/{name}"]
            if len(matches) != 1 or matches[0][0] in gosu_expected:
                raise ValueError("New or duplicate scratch input must be reviewed")
            gosu_expected[matches[0][0]] = matches[0][1]
        if gosu_expected and gosu_expected != {name: checksum for name, (_, checksum) in MYSQL_GOSU_INPUTS.items()}:
            raise ValueError("Incomplete exact Gosu source/material set")
        if shell_expected and shell_expected != {name: checksum for name, (_, checksum, _) in MYSQL_SHELL_INPUTS.items()}:
            raise ValueError("Incomplete exact signed vendor Shell input set")
        if not expected or destination is None:
            raise ValueError("No RPMs or output path")
        destination.mkdir(exist_ok=False)
        if shell_expected:
            (destination / "mysql-shell-vendor").mkdir()
    copied = {}
    all_expected = {**expected, **gosu_expected, **shell_expected}
    with tarfile.open(archive_path, "r:*") as archive:
        manifests = json.loads(read_member(archive, "manifest.json"))
        if not isinstance(manifests, list) or len(manifests) != 1:
            raise ValueError("Expected one exported target")
        m = manifests[0]
        raw = read_member(archive, m["Config"])
        conf = json.loads(raw)
        if hashlib.sha256(raw).hexdigest() != config[7:] or (conf.get("os"), conf.get("architecture")) != ("linux", "amd64"):
            raise ValueError("Stage config or platform differs from the actual Bake result")
        diff_ids = conf["rootfs"]["diff_ids"]
        if len(diff_ids) != len(m["Layers"]) or not all(re.fullmatch(r"sha256:[0-9a-f]{64}", x) for x in diff_ids):
            raise ValueError("Stage rootfs is not bound to the exported layer list")
        # Docker exporters use uncompressed or gzip-compressed layer tars.
        # The archive hash alone cannot prove that its layer bytes match the config.
        for layer_path, expected_diff in zip(m["Layers"], diff_ids):
            member = archive.getmember(layer_path)
            if not member.isfile():
                raise ValueError("Layer must be a regular member")
            with archive.extractfile(member) as blob:
                header = blob.read(4)
                blob.seek(0)
                if header == bytes.fromhex("28b52ffd"):
                    raise ValueError("Unsupported zstd layer; use the candidate's Docker/gzip exporter")
                with gzip.GzipFile(fileobj=blob) if header[:2] == b"\x1f\x8b" else blob as data:
                    observed = hashlib.file_digest(data, "sha256").hexdigest()
                if "sha256:" + observed != expected_diff:
                    raise ValueError("Exported layer does not match the image config")
        if expected:
            for layer_path in m["Layers"]:
                with archive.extractfile(archive.getmember(layer_path)) as layer_stream, tarfile.open(fileobj=layer_stream, mode="r|*") as layer:
                    for item in layer:
                        if item.isdir():
                            continue
                        name = PurePosixPath(item.name)
                        relative = "/".join(name.parts[1:]) if name.parts and name.parts[0] == "runtime-rpms" else ""
                        if (not item.isfile() or relative not in all_expected or relative in copied
                                or (relative in shell_expected and (len(name.parts) != 3 or name.parts[1] != "mysql-shell-vendor"))
                                or (relative not in shell_expected and len(name.parts) != 2)):
                            raise ValueError("Unexpected file/change in the scratch RPM stage")
                        if relative in shell_expected and item.size != MYSQL_SHELL_INPUTS[relative][2]:
                            raise ValueError("Vendor Shell exact material length differs")
                        target = destination / relative
                        with layer.extractfile(item) as src, target.open("xb") as dst:
                            checksum = hashlib.sha256()
                            while chunk := src.read(1024 * 1024):
                                checksum.update(chunk)
                                dst.write(chunk)
                        copied[relative] = checksum.hexdigest()
                        if copied[relative] != all_expected[relative]:
                            kind = "RPM" if relative in expected else "Shell" if relative in shell_expected else "Gosu"
                            raise ValueError(f"{kind} bytes do not match the locked source: {relative}")
            if copied != all_expected:
                raise ValueError("The scratch stage did not contain all locked inputs")
    record = {"config": config, "platform": "linux/amd64", "layers": diff_ids,
              "rpm_inputs": {name: copied[name] for name in expected}}
    if gosu_expected:
        record["gosu_inputs"] = {name: copied[name] for name in gosu_expected}
    if shell_expected:
        record["mysql_shell_inputs"] = {name: copied[name] for name in shell_expected}
    return record


def main():
    a = argparse.ArgumentParser()
    a.add_argument("archive", type=Path)
    a.add_argument("config")
    a.add_argument("--rpm-recipe", type=Path)
    a.add_argument("--rpm-dir", type=Path)
    a.add_argument("--output", type=Path, required=True)
    args = a.parse_args()
    record = export(args.archive, args.config, args.rpm_recipe, args.rpm_dir)
    with args.output.open("x", encoding="utf-8") as f:
        json.dump(record, f, sort_keys=True)
        f.write("\n")


if __name__ == "__main__":
    main()
