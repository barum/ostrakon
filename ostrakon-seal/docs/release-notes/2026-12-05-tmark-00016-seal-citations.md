# TMARK-00016 — OstrakonSeal whitepaper citations (docs)

## Summary

Remediation task T3.15 (citations) for the OstrakonSeal whitepaper, shipped in the OstrakonMark PR
TMARK-00016 because both bibliographies were checked in one pass (OstrakonMark release note:
[ostrakon-mark/docs/release-notes/2026-12-05-tmark-00016-drift-and-citations.md](../../../ostrakon-mark/docs/release-notes/2026-12-05-tmark-00016-drift-and-citations.md)).
Closes `pq-claims-12` for this paper and the critic gap "five of nine citations wrong, three dead
URLs". Every entry was checked against the RFC Editor, Crossref (DOI), IACR ePrint, NIST and the
IETF Datatracker on 2026-12-05.

Wrong or dead citations fixed:

- **`rfc9678` was not AEGIS.** RFC 9678 is an EAP-AKA' extension. AEGIS is RFC 10032 (Denis and
  Lucas, September 2026), not "finalized September 2025"; §4 and `docs/xwing-divergence.md` now say
  so (it was still a draft at the v1.2 evaluation).
- **Two wrong CVE numbers in §10 (and §5).** CVE-2024-39427 is an Android Trusty bug; the liboqs
  Kyber timing leak is CVE-2024-36405 (Clang 15–18 control-flow leak, fixed in liboqs 0.10.1).
  CVE-2025-1432 is an AutoCAD bug; the Bouncy Castle ML-KEM issue is CVE-2024-14041 (KyberSlash-class
  divisions in 1.73 to before 1.78, fixed in 1.78), not "rejection-sampling bias, fixed in 1.79+".
- **`guo2024spa` named the wrong authors and result.** ePrint 2024/2051 is Berzati, Calle Viera,
  Chartouny and Vigilant, "Simple Power Analysis Assisted Chosen Cipher-Text Attack on ML-KEM"
  (LNCS, doi:10.1007/978-3-032-01405-4_1): key recovery on a Cortex-M4 in about 30 s for the
  KyberSlash-patched reference code and about 3 h for a shuffled one. The "single-trace" and "masked
  implementations unaffected" claims are gone. Key renamed `berzati2025spa`.
- **`pqshield2024` is withdrawn.** Its URL returns 404 and no primary source for "SPA on Cortex-M4
  in under 1000 traces" was found; the item is removed from §2, §10, the acknowledgments and
  `docs/side-channel-disclaimer.md` (whose "mlkem-native masking branch" example, also unsourced,
  is removed). The disclaimer is not relaxed: v1 still makes no claim against power analysis.
- **`kyberslash`** now cites the TCHES 2025 paper (doi:10.46586/tches.v2025.i2.209-234) with all ten
  authors; §10 says KyberSlash1 is in `poly_tomsg` (decryption) and KyberSlash2 in `poly_compress`
  (re-encryption), and gives the patch dates from the KyberSlash tracker (pq-crystals 1 and
  30 December 2023; liboqs 15 December 2023 and 8 January 2024) instead of "liboqs 0.10 in January
  2024".
- **`bose2018muser`** pointed at ePrint 2017/702 (Gueron–Lindell); it is ePrint 2018/136,
  EUROCRYPT 2018, doi:10.1007/978-3-319-78381-9_18.
- **`cryspen2025mlkem`**: `mlkem-native` is a PQ Code Package project, not Cryspen's; key renamed
  `mlkemnative`, acknowledgment corrected.
- **`gofetch`** lists all seven authors; `xwing-draft` is draft-11 (2026); `bernstein2009collisions`
  links the paper PDF; `cnsa2` names the NSA advisory and is now cited where §5 says no suite is
  CNSA 2.0-compliant.
- **UtC attributions.** §2 and §4 cited Bellare–Hoang for this project's commitment tag ("a settled
  commitment construction in UtC"); the tag is an encrypt-then-HMAC commitment that their theorems do
  not cover (§6, TSEAL-00071), so those two citations are removed.
- **Go 1.24.** The acknowledgments said `crypto/mlkem` landed in the Go 1.26 standard library; it
  landed in Go 1.24.
- **Keccak reuse (`seed_hash-3`, claim half, seal paper).** §4 said HKDF-SHA3 reuses the vendored
  `common/c/keccak.c`; the C code takes SHAKE-256 from OpenSSL, and HMAC/HKDF-SHA3-256 from
  `common/c/hkdf_sha3.c`, whose Keccak-f[1600] permutation is the shared `common/c/keccak_f1600.h`
  (also used by `keccak.c`, THASH-00017) with its own SHA3-suffix sponge. The sentence now says so.

Normative references added (`pq-claims-12`): HKDF (RFC 5869) and HMAC (RFC 2104, FIPS 198-1) in §7,
GCM (SP 800-38D) in §6 and §7, ChaCha20-Poly1305 (RFC 8439) in §1 and §6, HPKE (RFC 9180) in §1 and
§15, MLS (RFC 9420) and draft-ietf-hpke-pq in §1, BCP 14 (RFC 2119, RFC 8174) in the conventions.
Thirteen entries that the paper never cited were removed (`age-releases`, `tink-releases`, `mls-pq`,
`signal-pqxdh`, `apple-pq3`, `aws-kms-pq`, `gcp-kms-pq` (404), `cloudflare-radar`,
`mlkem-native-bench`, `hqc-perf` (404), `mceliece`, `gri2024`, `gidney2025`), three formerly uncited
entries are now cited where the text names them (`rfc9420`, `hpke-pq`, `cnsa2`), and `pqshield2024`,
`guo2024spa`, `rfc9678` and `cryspen2025mlkem` were withdrawn or replaced as above; every
remaining entry is cited and every `\cite` resolves (`validator:latex-refs`). Every URL answers 200
except two that refuse automated clients with 403 (the Intel DOIT page and the NSA CNSA 2.0 PDF),
confirmed through the Internet Archive.

## Wire/API changes

None. LaTeX, bibliography and two operator docs (`docs/side-channel-disclaimer.md` references,
`docs/xwing-divergence.md` AEGIS link).

## Migration guidance

None.

## Test plan

- `python3 -B tools/scripts/check-latex-refs.py ostrakon-seal/latex`: 0 problems.
- `bash tools/check/all.sh lint validators`; `bash tools/scripts/check-md-links.sh`.
- PDF rebuild pending (no TeX toolchain on the authoring machine).

## Rollback

Revert the commit.

## Security considerations

No behaviour changes. The side-channel section now cites the attacks that exist with their real
scope; the normative side-channel disclaimer keeps every non-claim (power, EM, DVFS, prefetcher) and
loses only references that could not be verified.
