# Reproduce the maintained Prometheus 3.13.7 role (source-only recipe draft)

This describes the actual successful narrow continuation and its input identities. It is not a request to rebuild current retained outputs, a Dockerfile or an approved deployment command. The original app Verify and Publish roles remain unchanged. See source-build-inputs.json for full SHA-256 identifiers, and the separate source-materials draft for the exact maintained locks, official patch, upstream LICENSE and NOTICE.

## 1. Reconstruct the source and the real UI inputs

Use the exact maintained canonical source transport (29,992,960 B SHA256 90ce5576e4a82d055143182d5d0c39db295138a66abaceea2e00a02ecac0b125, tree 85783007f324708ae7f9a472df3149642a1d36c1). It includes the 14 previously reviewed UI source changes; do not replace it with an unmodified upstream v3.13.7 tarball. Retain the official upstream tag/commit and the entire modified corresponding source plus the exact original lock/patch provenance. The public availability of that complete maintained source package still needs a real release binding.

The actual source-only UI replay has these inputs: the two frozen pnpm lock files at web/ui/pnpm-lock.yaml and web/ui/react-app/pnpm-lock.yaml (and their exact workspace/package manifests), Node 22.24.0 ABI 127 and pnpm 11.29.2. The original 12-phase receipt proves two locked/frozen offline installations and unchanged lifecycle controls, then original UI build, tests, legacy tests, lint, legacy lint and export. Keep the actual source preparation and UI source build driver with the source, both locks and their required verified public module/source material. Do not substitute a package-manager re-resolution or hand-edited static output. The actual source archive contains the source, not just the UI binaries.

The original Go role accepted the actual prebuilt static archive, 12,380,160 B SHA256 3c8b5fab1b351070d10eeeb8db95764975c7e01e5f5b754a481a66285bc7f4d0. For this replay verify it against its 18-file/7-directory native roster, 2,271 B SHA256 7b54b3c7f1a806f4919304d76d434d6bf7c3a6901ef2465372e1736556b6e511. This prebuilt artifact is not a replacement for shipping the true UI corresponding source/lock/required notices.

Stage in a **fresh owned Linux/amd64 role**, not the existing actual candidate. Original extraction used tar --extract --same-permissions --no-same-owner into fresh directories; verify the source SHA, original executable modes and 1,644 files/263 directory roster first. Select the one actual canonical root with exact VERSION, original go.mod and scripts/compress_assets.sh; validate the 197,154-byte native roster, then use the fixed source path /work/formal-prometheus-product-r1/source. Do not carry a .git directory, .prebuilt-ui, .build, generated web/ui/static or generated web/ui/embed.go from another build.

- Confirm the original go.mod/go.sum identities before replacing them with the retained native tidy output (maintained.go.mod and maintained.go.sum, 841 checksum rows). Do not run dependency updates or tidy again merely to rebuild.
- Check tracing/tracing.go SHA256 d75f17a5d41c3a63fc7072a9badd1f8cdd10061d9b4c8fe91be949baba581de3. Apply the single official semconv import patch and require the resulting 7,230-byte file SHA256 cfe53d311109c9ac6b7aeb61d6fc6fbdf96c5b13e5ea8a6a8567da45fb049219 (identical to the upstream official file at commit 1b65056982c6b4b580395b9cd9ec66510dfd12b9). Original tracing tests remain unchanged.
- Extract the exact prebuilt archive in a fresh directory, select the unique root containing mantine-ui, verify exact native UI roster, and move that root to .prebuilt-ui/static. Run original compression once. The original compression check verified all 18 gzip files decompress to the input hashes, all seven directory paths and the generated embed.go list. Preserve this check and the actual output evidence.
- Materialize the original verified public Go module proxy file layout and signed SumDB cache (413 effective selected module coordinates were previously checked). The 841-line go.sum and retained public ZIP/mod/info/H1 identities bind the inputs. No new module resolver, fallback, disabled checksum database or unsigned alternate material. The verified source material and signed-record inventory must accompany the corresponding-source delivery. A new public material acquisition, if needed, still follows the standard official Go module/checksum path and is separately verified.

## 2. Original build command recipe

Run only after native source/UI preparation and owner/tool/lock inputs are actually verified. These paths are Linux build-role paths, not the developer workstation; the exact prior Go tool was go1.27.5. Use the same absolute root, build environment and original flags. This record does not guarantee byte-identical reproduction with a different root path, toolchain, embed environment or unverified cache.

```bash
ROOT=/work/formal-prometheus-product-r1
OLD=/work/formal-go-mvs-diagnostic-r1
SRC="$ROOT/source"
OUT="$ROOT/tracing-semconv-fix-r1/bin"
GO=/usr/local/go/bin/go
MODULE=github.com/prometheus/prometheus
VERSION=3.13.7
SOURCE_DATE_EPOCH=1798793186
BUILD_DATE="$(date -u -d "@$SOURCE_DATE_EPOCH" +%Y%m%d-%H:%M:%S)"
# BUILD_DATE = 20270101-08:46:26
BASE_ENV=(
 PATH=/usr/local/go/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
 HOME="$OLD/home" TMPDIR="$OLD/tmp" GOTMPDIR="$ROOT/go-tmp"
 GOPATH="$OLD/go-path" GOMODCACHE="$OLD/go-mod-cache"
 GOENV=off GOWORK=off GOTOOLCHAIN=local GOOS=linux GOARCH=amd64 GOAMD64=v1
 GOFLAGS=-mod=readonly
 GOPROXY=file:///selectedzip,file:///resume/go-file-proxy-extra,file:///input/go-file-proxy
 'GOSUMDB=sum.golang.org file:///resume/go-sumdb'
 GOPRIVATE= GONOPROXY= GONOSUMDB= GOINSECURE= GOAUTH=off 'GOVCS=*:off'
 CC=gcc CXX=g++ TZ=UTC LANG=C.UTF-8 GOMAXPROCS=2
)
BUILD_ENV=( "${BASE_ENV[@]}" CGO_ENABLED=0 GOCACHE="$ROOT/go-build-cache"
            SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH" )
RACE_ENV=( "${BASE_ENV[@]}" CGO_ENABLED=1 GOCACHE="$ROOT/fresh-race-cache" )
LDFLAGS="-X github.com/prometheus/common/version.Version=$VERSION -X github.com/prometheus/common/version.Revision=non-git -X github.com/prometheus/common/version.Branch=non-git -X github.com/prometheus/common/version.BuildUser=reproducible@reproducible -X github.com/prometheus/common/version.BuildDate=$BUILD_DATE -extldflags '-static'"
cd "$SRC"
env -i "${BUILD_ENV[@]}" PREBUILT_ASSETS_STATIC_DIR=.prebuilt-ui/static bash scripts/compress_assets.sh
# Verify original gzip and generated embed closure before compiling.
env -i "${BUILD_ENV[@]}" "$GO" list -deps -json -tags netgo,builtinassets "$MODULE/cmd/prometheus" "$MODULE/cmd/promtool"
# OUT is an empty, newly owned output directory.
for binary in prometheus promtool; do
    env -i "${BUILD_ENV[@]}" "$GO" build -o "$OUT/$binary" -ldflags "$LDFLAGS" -tags netgo,builtinassets "$MODULE/cmd/$binary"
    env -i "${BUILD_ENV[@]}" "$GO" version -m "$OUT/$binary"
    env -i "${BUILD_ENV[@]}" readelf -h -l -d "$OUT/$binary"
done
```

Keep all original build flags: no new -trimpath, stripping or extra build tags. Reconfirm exact source/lock/patch and output identities afterward. The already completed actual repair built the two new output identities with Go 1.27.5 and 841 locked checksum rows, with effective linked sets matching prior measured coordinates and zero H1 mismatch:
- prometheus: 138,729,892 B SHA256 52824584f785ac35a0a28bd351e0e01c316659be67051d984f02d233f13f6e90 (238 linked rows)
- promtool: 116,139,350 B SHA256 b6e571031ac5ea188512e773845d7730b58d42973b048afc03709500775b0528 (196 linked rows); same binary bytes as previous actual compilation, not a substitute for its actual rebuild proof.

The affected six tests were re-run in the unchanged original tracing package, using CGO1:
```bash
env -i "${RACE_ENV[@]}" "$GO" test -race -json ./tracing
```
Actual 48542/43558 passed all six, and original unsuccessful full-suite evidence stays preserved; this does not declare a new full-suite run. Apply the original coverage/affected-role review. The original project rules/behavior check is scripts/tests/test-prometheus-rules.ps1 (alerts.yml and alerts.test.yml); use the actual independently verified monitoring candidate reference instead of guessing or changing the original profile silently.

## 3. Source delivery and legal boundary

Keep the upstream LICENSE/NOTICE, supplemental maintenance notice, actual maintained source and UI lock material, Go locks and the exact patch together. Bind the new actual ELF linked and embedded UI inventory to component original licenses/notices and applicable corresponding-source/build materials. Exact H1/linkage alone is not legal closure. The separate production monitoring role's final recipe/image/current scan and appropriate real public immutable source/ref verification remain separate. Do not publish a new monitoring package or set a new production default on the basis of this source recipe; the original app release has four tested images and only two packages publicly promoted (server and web).
