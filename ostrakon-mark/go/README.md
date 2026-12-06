# ostrakon-mark/go

> [!CAUTION]
> **Experimental, pre-1.0, unpublished. A decoded or scored mark MUST NOT be used as the basis of an
> accusation, as evidence, or to trigger any action against a person or account.** This package
> implements the OstrakonMark spec v0.2 draft ([../SPEC.md](../SPEC.md)), which is not yet externally
> reviewed; SPEC §5.5 (accusation policy) is suspended, and a `Score` with `Accusable == true` is not
> an accusation. The wire, vectors and API may still change. Unpublished means: no
> `ostrakon-mark/go/vX.Y.Z` tag and no release listing; the module is still fetchable by commit
> pseudo-version from the public repository, like a git dependency on the Rust crate. That holds
> until the Phase 4 exit criteria in
> [docs/decisions/2026-12-04-tesseramark-admission.md](../../docs/decisions/2026-12-04-tesseramark-admission.md)
> are met.

Go port of OstrakonMark spec v0.2 (variant byte `0x05`), Tier 1 (owner decision D12; TMARK-00017,
remediation task T4.10). Package `ostrakonmark`, module `github.com/barum/ostrakon/ostrakon-mark/go`.

## Status

- Implements the whole v0.2 surface of the Python reference
  ([../python/ostrakon_mark.py](../python/ostrakon_mark.py)): profile MS40 (`0x06`), PRP MODE `0x01`
  (12-round KMAC256 Feistel) and `0x02` (FF1-AES-256 radix 2 with the SP 800-38G limits of SPEC §4.2),
  the per-session KMAC256 pattern, §5.1 observation sets, scoring with the exact §5.3 bound, the
  binding tag, the 16-byte record (every variant byte but `0x05` is `UNKNOWN_VARIANT`), the §6 record
  strings, the §7 text form, and the 13 SPEC §10 error codes.
- Replays every file in [../conformance/vectors/](../conformance/vectors/) (`vectors_test.go`) and runs
  in the conformance harness through `tools/conformance/go/ostrakon_mark_runner`.

## Dependencies

Go standard library only (no `require` in `go.mod`, no `go.sum`): KMAC256 on `crypto/sha3`
`NewCSHAKE256`, SHAKE256 from `crypto/sha3`, FF1 on `crypto/aes`, the binding-tag comparison with
`crypto/subtle.ConstantTimeCompare`, the exact §5.3 bound and FF1 numerals with `math/big`. No cgo, no
`unsafe`, no test hooks.

## Build / test

```bash
cd ostrakon-mark/go
go vet ./... && go test -race -count=1 ./...
go test -run '^$' -fuzz='^FuzzDecodeRecord$'  -fuzztime=30s .
go test -run '^$' -fuzz='^FuzzRecordStrings$' -fuzztime=30s .
go test -run '^$' -fuzz='^FuzzFromText$'      -fuzztime=30s .
```

Tests read `../conformance/vectors/*.json` at runtime; run them from `ostrakon-mark/go/`. The
`verdict` gate runs the suite as `unit:go:ostrakon-mark` (`bash tools/check/all.sh --langs go unit`).

| Test file | What it checks |
|---|---|
| `vectors_test.go` | every v0.2 vector file, record by record, including every `invalid.json` record (the two `2^64` segment records are unrepresentable in `uint64` and listed by name) |
| `hardening_test.go` | NIST SP 800-185 KMAC256 Samples #4–#6, range checks, both PRP modes, binding-tag verification, all 256 variant/profile/mode bytes, record strings, the text grammar, error codes (after `rust/tests/hardening.rs`) |
| `flaws_test.go` | the three properties of [../python/test_v0_flaws.py](../python/test_v0_flaws.py) (one-cycle re-stamp, repeated cycles, two colluders) with the same parameters |
| `fuzz_test.go` | `DecodeRecord`, the record strings and `FromText` never panic and fail only with a SPEC §10 error |

## Security notes

The binding tag, the only keyed tag of v0.2, is verified only through `(*Mark).VerifyBinding`,
which compares in constant time (`crypto/subtle.ConstantTimeCompare`; umbrella invariant 2). Never
compare binding tags with `==` or `bytes.Equal`. The FF1 numeral arithmetic (`math/big`) is not
constant-time, as in every port. Go cannot reliably wipe memory, so this package makes no
zeroisation claim. The customization strings `"TesseraMark v1 …"` are frozen wire labels.
