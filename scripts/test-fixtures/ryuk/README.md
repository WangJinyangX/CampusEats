# Maintained Ryuk test fixture sources

This directory describes a CampusEats test-only derivative of [Testcontainers Ryuk 0.14.0](https://github.com/testcontainers/moby-ryuk/releases/tag/0.14.0). It is not an upstream Ryuk release, a daily service, or a new default image. The original cleanup protocol, labels, resource filters, and test registrations are retained. The SDK adapter migrates the engine client from the deprecated monolithic Docker module to the maintained Moby client/API modules. The test build and pull helpers also use the maintained SDK, retain error/auxiliary image-ID handling, and still request an uncompressed build context.

## Reproduce the prepared source, without running Ryuk

Use the official Go module ZIP and its accompanying `.info` for the pseudo-version in `source-lock.json`. From the project root, prepare a **new** directory outside any checkout:

```sh
python scripts/verification/prepare_ryuk.py \
  --archive /path/to/verified-module.zip --info /path/to/verified-module.info \
  --output /path/to/new-ryuk-source
```

The preparer checks the upstream commit, archive length/SHA-256, both Go content sums, all 29 source files, the exact SDK patch, the complete 30-file resulting source tree, and the original MIT notice. The original Go manifest/checksums remain recoverable from the pinned upstream source. `maintained.mod` and `maintained.sum` are the reviewed derivative's inputs, not upstream's. `source-lock.json` binds 58 authenticated broad-download records, including the 47 originally selected sources and 11 additional modules actually retrieved by Go. A download is not proof that a module was linked into a particular binary or that an advisory is applicable or inapplicable.

A successful `go test -c` produces a test executable; it does **not** execute any of the original tests or prove resource cleanup. Any real upstream tests require a dedicated ephemeral Linux Docker daemon, not a workstation's shared Docker service. Separate the actual normal build, race tests, linked runtime inputs and historical metadata when evaluating the candidate. Neither these files nor the source-only preparation constitute a verified image, a completed security assessment, or release approval.

Upstream Ryuk code and patch context: MIT, copyright (c) 2017–2018 Sergei Egorov. See `LICENSE.upstream`. External modules retain their own terms and notices. The upstream source and corresponding CampusEats changes must remain identifiable in any later distribution.

The separate hosted upstream job runs the nine original top-level tests, including all 32 actual subtests (eight invalid-setting variants). Its foreign-session sentinels cover containers, networks, volumes, and images. The actual test container uses a pinned official Alpine image; the two test ImageBuild contexts use the original `testdata/Dockerfile` (`FROM scratch`). The separate `testresources/Dockerfile` is not that build input. Job output is restricted to counts and phases; it is not a full production-image or deployment receipt.

The isolated upstream preflight has its own public-input evidence profile. Only bounded, verified OSV Go request/response pairs for that run's actual public modules are sealed to the existing repository recipient for seven days. Missing or unknown input, provider error text, opaque cursor, or extra fields cannot be forwarded. Its separate receipt is not a complete build-stage or release record. Test output, daemon inventory, scan/SBOM files, resolver records and diagnostic logs stay on that ephemeral runner in this profile.

One separately authorized CampusEats PR update may retain five bounded originals (Go test JSONL, Alpine Trivy JSON and CycloneDX, and two actual resolver records). They are checked in the dedicated VM and sent only as ciphertext for the existing recipient for seven days. This is not enabled for later pushes or retries. Original bytes that contain unrecognized fields, free-form diagnostics, secret matches, or values outside the approved public fixture cannot be sent. Even on failure there is no fallback to uploading a directory or plaintext. Counts and a private receipt are not proof that an unretained original passed. Neither BuildKit provenance nor real deployment data is in scope.

The [Moby classic exporter](https://github.com/moby/moby/blob/v28.0.4/builder/builder-next/exporter/mobyexporter/export.go) can return the image **configuration** digest as its build result. On the dedicated runner only, the verifier distinguishes this from the independently selected platform manifest in [Docker's saved archive](https://github.com/moby/moby/blob/v28.0.4/image/tarexport/save.go). It checks the active local builder/daemon, physical config bytes, linux/amd64 manifest and ordered filesystem layers; it does not treat a config digest as a pullable manifest. Unknown shapes fail closed. Only a fixed failure category is printed. No BuildKit metadata, private diagnostics or new artifact payload is published by this check.
