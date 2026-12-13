# tools/claims/go — Go leg of the claim validation (TESS-00091)

Tests every claim in [../claims.json](../claims.json) whose `languages` list contains `go`, against
the repository's Go ports (`ostrakon-id/go`, `ostrakon-hash/go`, `ostrakon-seal/go`,
`ostrakon-mark/go`), and writes one verdict per claim to
[../results/go.json](../results/go.json). The tests try to refute each claim: a claim is
`confirmed` only when the measurement supports it as worded. `partial` means part of the claim
holds and part fails or cannot be measured in Go (the notes say which, with a truthful rewrite);
`untestable-here` means the Go leg cannot measure the claim at all.

From the repository root:

```bash
go run ./tools/claims/go -out tools/claims/results/go.json   # regenerate the results
go run ./tools/claims/go -check                              # exit 1 if any verdict differs from the file
go run ./tools/claims/go -only C-ID-007,C-SEAL-005           # run some claims (prints to stderr)
```

A run takes about two minutes of wall time on a loaded 16-core host. The program needs the
OstrakonID test clock, so a build without `-tags ostrakon_testhooks` re-runs itself with the tag
(`reexec.go`). `-check` compares verdicts only; performance numbers vary between runs.

Rules it follows (CLAUDE.md invariant 7): no module beyond what the ports already pin (the Go
standard library and `golang.org/x/crypto`), no cgo. Comparators (UUIDv4/v7, KSUID, NanoID,
TSID lengths) are implemented from their specifications, and the Go 1.27 standard-library `uuid` package (`NewV4`, `NewV7`) is measured beside them; independent re-derivations of the formats
(OstrakonSeal v1 envelopes, OstrakonMark KMAC256, Feistel and binding tag) use standard-library
primitives and share no code with the ports. Performance is CPU time (`getrusage`) measured as
ratios between interleaved alternatives; exact arithmetic uses `math/big`.

| File | Claims |
|---|---|
| `c_id.go` | OstrakonID code claims |
| `c_hash.go` | OstrakonHash code claims |
| `c_seal.go` | OstrakonSeal v1 claims (independent opener/sealer from the whitepaper) |
| `hybrid.go` | the suite `0x06` re-derivation (the only file naming the classical half) |
| `c_mark.go` | OstrakonMark code and exact-bound claims |
| `c_math.go` | exact recomputations (collision, storage and size arithmetic) |
| `c_umb.go` | umbrella (cross-project) claims |
