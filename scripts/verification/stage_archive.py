"""Verify an emitted Docker archive and, for the scratch RPM stage, its exact inputs.

No archive-controlled path is extracted. Emit only RPM bytes named and hashed by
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
    if recipe is not None:
        lines = recipe.read_text("utf-8").splitlines()
        for line in (s for s in lines if s.lstrip().upper().startswith("ADD ")):
            match = RPM.fullmatch(line.strip())
            if not match or match[2] in expected:
                raise ValueError("New or duplicate RPM input must be reviewed")
            expected[match[2]] = match[1]
        if not expected or destination is None:
            raise ValueError("No RPMs or output path")
        destination.mkdir(exist_ok=False)
    copied = {}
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
                        if len(name.parts) != 2 or name.parts[0] != "runtime-rpms" or not item.isfile() or name.name not in expected or name.name in copied:
                            raise ValueError("Unexpected file/change in the scratch RPM stage")
                        target = destination / name.name
                        with layer.extractfile(item) as src, target.open("xb") as dst:
                            checksum = hashlib.sha256()
                            while chunk := src.read(1024 * 1024):
                                checksum.update(chunk)
                                dst.write(chunk)
                        copied[name.name] = checksum.hexdigest()
                        if copied[name.name] != expected[name.name]:
                            raise ValueError(f"RPM bytes do not match the locked source: {name.name}")
            if copied != expected:
                raise ValueError("The scratch stage did not contain all locked RPMs")
    return {"config": config, "platform": "linux/amd64", "layers": diff_ids, "rpm_inputs": copied}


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
