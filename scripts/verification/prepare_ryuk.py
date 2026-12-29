"""Prepare, but never execute, the maintained Ryuk test fixture from its public source."""
import argparse
import base64
import io
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import zipfile
from pathlib import Path, PurePosixPath

BUNDLE = Path(__file__).resolve().parents[1] / "test-fixtures" / "ryuk"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def go_h1(files):
    # Go's public dirhash.Hash1 format uses sorted *full* module ZIP paths.
    entries = "".join(f"{digest(files[name])}  {name}\n" for name in sorted(files))
    return "h1:" + base64.b64encode(hashlib.sha256(entries.encode()).digest()).decode()


def checked_name(name):
    path = PurePosixPath(name)
    if (not name or path.as_posix() != name or path.is_absolute()
            or any(p in ("", ".", "..") or p.casefold() == ".git" for p in name.split("/"))
            or any(ord(c) < 32 or c in '\\:\x7f' for c in name)):
        raise ValueError("Unexpected module member name")
    return path


def exact_tree(content, expected):
    if {k: digest(v) for k, v in content.items()} != expected:
        raise ValueError("Missing, altered or additional module source")


def upstream(archive, info, spec):
    if len(archive) != spec["sourceBytes"] or digest(archive) != spec["sourceSha256"]:
        raise ValueError("Not the pinned official module archive")
    if info.get("Origin") != spec["origin"] or info.get("Version") != spec["version"]:
        raise ValueError("Official module origin does not match tag revision")
    prefix = spec["module"] + "@" + spec["version"] + "/"
    files = {}
    with zipfile.ZipFile(io.BytesIO(archive)) as z:
        for m in z.infolist():
            if not m.filename.startswith(prefix) or m.is_dir() or m.flag_bits & 1:
                raise ValueError("Unexpected Go module ZIP entry")
            name = str(checked_name(m.filename[len(prefix):]))
            kind = stat.S_IFMT(m.external_attr >> 16)
            if kind not in (0, stat.S_IFREG) or name in files:
                raise ValueError("Non-regular or duplicate module entry")
            files[name] = z.read(m)
    if (go_h1({prefix + k: v for k, v in files.items()}) != spec["sourceSum"]
            or go_h1({"go.mod": files["go.mod"]}) != spec["goModSum"]):
        raise ValueError("Go module content sum differs")
    exact_tree(files, spec["upstream"])
    if digest(files["LICENSE"]) != spec["licenseSha256"]:
        raise ValueError("Upstream notice differs")
    return files


def tests_in(files):
    bodies = [body.decode() for name, body in files.items() if name.endswith("_test.go")]
    return (sorted(n for s in bodies for n in re.findall(r"(?m)^func\s+(Test\w+)\(", s)),
            sorted(n for s in bodies for n in re.findall(r'\bt\.Run\(\s*"([^"]+)"', s)))


def reparse(path):
    return bool(getattr(path.lstat(), "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0))


def tree_files(dst):
    files = {}
    for member in dst.rglob("*"):
        mode = member.lstat().st_mode
        if stat.S_ISDIR(mode) and not reparse(member):
            continue
        if not stat.S_ISREG(mode) or member.is_symlink() or reparse(member):
            raise ValueError("Non-regular prepared source member")
        files[member.relative_to(dst).as_posix()] = member.read_bytes()
    return files


def prepare(archive, info, output, bundle=BUNDLE):
    spec = json.loads((bundle / "source-lock.json").read_bytes())
    original = upstream(archive.read_bytes(), json.loads(info.read_bytes()), spec)
    registration = (spec["originalTopLevelTests"], spec["originalLiteralSubtests"])
    if tests_in(original) != registration:
        raise ValueError("Original test registrations differ")
    patch = bundle / "sdk-port.diff"
    if digest(patch.read_bytes()) != spec["sdkPatchSha256"]:
        raise ValueError("Unexpected SDK source patch")
    overlays = {"go.mod": (bundle / "maintained.mod").read_bytes(),
                "go.sum": (bundle / "maintained.sum").read_bytes()}
    if any(digest(b) != spec["prepared"][k] for k, b in overlays.items()):
        raise ValueError("Maintained module inputs differ")
    if (bundle / "LICENSE.upstream").read_bytes() != original["LICENSE"]:
        raise ValueError("Redistribution notice missing or different")
    output = output.absolute()
    if output.parent.resolve(strict=True) != output.parent or output.name in ("", ".", ".."):
        raise ValueError("A fresh directory under a canonical existing parent is required")
    # This is not another repository checkout; never apply patches in an existing work tree.
    output.mkdir(exist_ok=False)
    for k, b in original.items():
        p = output / k
        p.parent.mkdir(exist_ok=True, parents=True)
        with p.open("xb") as f:
            f.write(b)
    git = shutil.which("git")
    if not git:
        raise ValueError("Git is required for the checked source patch")
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_CEILING_DIRECTORIES=str(output.parent))
    for flag in (["--check"], []):
        # Zero-context packaging is safe only because *both* complete byte trees are mandatory.
        cmd = [git, "-c", "core.autocrlf=false", "-c", "core.eol=lf", "apply", "-p1",
               "--unidiff-zero", "--whitespace=error", *flag, str(patch.resolve())]
        result = subprocess.run(cmd, cwd=output, env=env, check=False, capture_output=True)
        if result.returncode:
            raise ValueError("Exact upstream SDK patch did not apply")
    for k, b in overlays.items():
        (output / k).write_bytes(b)  # Only the two fresh, already bound upstream files.
    prepared = tree_files(output)
    exact_tree(prepared, spec["prepared"])
    if tests_in(prepared) != registration or prepared["LICENSE"] != original["LICENSE"]:
        raise ValueError("Prepared source loses original test registrations or license")
    return {"upstreamFiles": len(original), "preparedFiles": len(prepared),
            "upstreamSha256": spec["sourceSha256"], "sdkPatchSha256": spec["sdkPatchSha256"],
            "topLevelTestsDeclared": len(registration[0]),
            "literalSubtestsDeclared": len(registration[1]), "testsExecuted": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("archive", "info", "output"):
        parser.add_argument("--" + key, type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(prepare(args.archive, args.info, args.output), sort_keys=True))
