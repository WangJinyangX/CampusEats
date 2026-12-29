# Isolated integration-test installer

CampusEats still supports its documented frontend developer commands. For the Linux integration-test fixture, the release build uses the exact registry bytes from its committed lock with Node **24.24.0**. This helper is not a general package manager and does not rewrite or update a dependency.

1. `bootstrap.py` reads this directory's fixed v3 lock and hydrates the upstream npm CLI modules into a new runner-private location. Every URL, SHA-512, archive member, manifest dependency, hook, file mode and installed file digest is checked before use. Published license/notice files stay with their packages. No initializer is executed during bootstrap.
2. `tool_inventory.py` rereads the physical tool tree. CI retains its CycloneDX inventory and unmodified advisory responses. An unknown package or finding stops this step.
3. The maintained `@npmcli/arborist` validates the fixture's locked dependency edges, including optional peers and the actual platform. `fixture_install.py` then hydrates the fixture in a **fresh** directory. In this exact lock all supported Linux x64 paths are present; any change needs a new review.
4. The upstream `Arborist.rebuild` creates command links and executes the original, individually verified install hooks. The original hooks for `cpu-features`, `protobufjs` and `ssh2` are not skipped; native compilation uses the running Node distribution's headers. A vendor-supported optional fallback is recorded as such. Application tests still run against the real MySQL, Redis and Toxiproxy fixture.

The helper uses [npm Arborist](https://github.com/npm/cli/tree/latest/workspaces/arborist) and [npm run-script](https://github.com/npm/run-script) through their documented interfaces. It does **not** call unsupported `pacote` extraction code with a forced newer tar API. The original registry contents and third-party notices are not rewritten. A successful fixture install does not clear advisories from another installer or image, constitute frontend acceptance, or authorize a public release.


## Read-only audit and inventory parity

The CI comparison still runs the original npm CLI. Its new comparison retains both full
reports and command diagnostics in a runner-private temporary directory only. They are
not uploaded or printed. Only fixed-schema counts and exit statuses leave the runner. It is not a replacement security gate. Both advisory readers
query the official registry with fresh caches against the same physical checkout and
lock, without fixing anything. Their complete report and exit status must agree;
a finding from either side still fails validation.

For the CycloneDX comparison we reuse [npm's unmodified 11.21.3 renderer](https://github.com/npm/cli/blob/29d36eeb0dea9b9ad59a246115045effd4872ca0/lib/utils/sbom-cyclonedx.js)
together with the [complete upstream Artistic-2.0 license](https://github.com/npm/cli/blob/29d36eeb0dea9b9ad59a246115045effd4872ca0/LICENSE).
Both are verified byte-for-byte and retained locally together. The four renderer
dependencies resolve only inside the verified helper lock. The maintained Arborist
enumerates physical nodes, including optional and development inputs, and rejects
an extraneous installed package or a required missing/invalid edge. Two resulting
documents must agree in every field except the creation time, random document ID and
the correctly named generator. Physical-path coverage is checked separately, so a
coordinate repeated at two paths is not treated as two different public dependencies.

The frontend install helpers are limited to this repository's exact lock identities,
not a general package manager. The original project commands and release checks
remain in place during the comparison.
