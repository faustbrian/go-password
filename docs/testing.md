# Testing and release gates

[Documentation index](README.md)

The root and optional packages maintain meaningful 100% production statement
coverage. Coverage is a floor; vectors, boundary assertions, fuzzing, race
tests, mutation checks, and integration fixtures prove behavior.

## Ordinary local commands

Use the declared Go 1.27.2 producer with the unchanged Go 1.27.0 module minimum.
No services or test/build tags are declared. Test the standalone module
without sibling checkouts:

```sh
GOWORK=off go test ./...
scripts/check.sh
make boundaries
make conformance-local
```

Ordinary tests run deterministic fuzz seeds and saved corpus regressions, not
active exploration. `scripts/check.sh` runs `go vet`, race-enabled tests,
glippy, govulncheck and gosec, as CI does. `make boundaries` and
`make conformance-local` run the source dependency/unsafe/cgo/assembly/
entropy-API refusals and the manifest/header/seven-decision guard. The race
tests include
`^Test(SharedPolicyAndAdmissionAreRaceSafe|AdmissionShutdownWakesQueueAndDrainsWithinContext)$`,
which assert 32 successful shared-policy hash/verify workers plus queued
rejection, closed intake and eventual drain.

Short active exploration selects one target:

```sh
GOMAXPROCS=2 GOWORK=off go test -run '^$' -fuzz '^FuzzParseEncodedHash$' -fuzztime=2s -parallel=1 -timeout=2m .
```

CI runs a ten-second fuzz smoke for both root fuzz targets, each with a
two-minute timeout. Seed corpora include valid PHP hashes, truncation,
duplicate fields, overflow, invalid base64, unsupported versions, and parameter
bombs.

Race tests share immutable policies, production entropy, admission, hashing,
verification, queue wakeup, and shutdown across goroutines.

## Conformance, interoperability and resource commands

```sh
verification/check-conformance.sh
verification/check-interoperability.sh
go run ./verification/check-api-docs.go
verification/check-portability.sh
go test -race -tags=resource -run '^TestDefaultPolicyResourceAdmissionStress$' ./
verification/check-kubernetes-benchmarks.sh
```

CI runs every command above except the Kubernetes benchmark: full Go/PHP
conformance and interoperability, API documentation, source boundaries,
Linux/386 compilation and resource-tagged stress. Live bidirectional
interoperability requires PHP and does not become an ordinary contribution
prerequisite. Local checks are not public-release evidence.

`verification/check-kubernetes-benchmarks.sh` requires Docker and verifies
its 2-CPU/512 MiB cgroup before measuring all approved policies in pinned Go
Linux. The build-tagged resource stress test
runs approved 64 MiB Argon2id work under the race detector and asserts the
configured active-memory ceiling. Go runtime
out-of-memory termination cannot be injected or recovered as an ordinary
allocation error; policy/encoding boundary tests and pre-primitive rejection
are the executable allocation-failure boundary.

Mutation scope targets match/mismatch, canonical parser boundaries, parameter
ceilings, admission decisions, and rehash downgrade prevention. Timeouts are
bounded and reported; survivors require review, not automatic acceptance.
Mutation testing is optional and local, not a submission gate.

`passwordtest` credentials are synthetic. Never add real hashes, usernames,
tokens, database dumps, or incident artifacts to fixtures.
See [vector and fixture provenance](vector-provenance.md) for exact independent
producers and maintenance requirements.
