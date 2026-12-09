# GitHub issue drafts (optional path)

TESS-00086. These are drafts for the owner. Open them only after the list message has been sent
and has appeared in the archive (GUIDE.md step 17), and only if the list discussion does not
already cover them. Nothing here has been sent.

Both repositories take issues (checked 2026-12-09, `has_issues: true`). Each repository's
`CONTRIBUTING.md` says that **any issue or comment is a Contribution to the IETF Standards Process**
under BCP 78, BCP 79 and the IETF Trust Legal Provisions. Read the Note Well (GUIDE.md step 4)
before you open either issue.

| Issue | Repository | Why there |
|-------|------------|-----------|
| A | [cfrg/draft-irtf-cfrg-concrete-hybrid-kems](https://github.com/cfrg/draft-irtf-cfrg-concrete-hybrid-kems) | `RandomScalar` and the P-384 `Nseed` are defined in this CFRG draft, not in draft-ietf-hpke-pq |
| B | [hpkewg/hpke-pq](https://github.com/hpkewg/hpke-pq) | Test vectors for KEM `0x0051` live here (`test-vectors.json`, reference implementation) |

Replace `<ARCHIVE-URL>` with the list message's archive URL before you open an issue.

## Issue A: concrete-hybrid-kems

**Title:**

```text
P-384 RandomScalar: one candidate (Nseed = Nscalar = 48), so a seed can have no key; Go keeps sampling
```

**Body:**

```markdown
Section 3.1.1 sets `Nseed = Nscalar = 48` for P-384. Section 3.3.1 sets the SHAKE256 PRG output
to `Group_T.Nseed + KEM_PQ.Nseed`, which is 112 bytes for MLKEM1024-P384. So `RandomScalar` gets
exactly one 48-byte window and raises "Rejection sampling failed" if that window is 0 or ≥ n.
The 32-byte decapsulation-key seed for that case has no key pair. (P-256 gets four windows from
`Nseed = 128`.)

Go 1.27.4's `crypto/hpke` (`hybridKEM.NewPrivateKey`, src/crypto/hpke/pq.go L254–L281) reads 64
bytes for ML-KEM. It then reads 48-byte P-384 candidates from the same SHAKE256 stream until one
is valid. Every 32-byte seed therefore has a key pair in Go. The two rules agree except for seeds
whose first candidate is rejected: (2^384 − n + 1) / 2^384 ≈ 2^-194.2, inside the draft's own
"< 2^-192". So no test vector can separate them.

We implemented MLKEM1024-P384 in seven ports and followed Go, so that all our ports derive the
same key from every seed. `@noble/post-quantum` 0.7.1 follows the draft text (one window, then
throw). The details are in our report to the HPKE list: <ARCHIVE-URL>

Questions:

1. Is the single P-384 window intended, so that some seeds are invalid by design? Or should the
   PRG be read as a stream (or `Nseed` for P-384 be larger, as for P-256)?
2. If it is intended, should the text say that `expandDecapsKey`, and so HPKE
   `DeriveKeyPair` and the first use of a deserialized private key, can fail for MLKEM1024-P384?
   draft-ietf-hpke-pq-05 §4 describes `DeserializePrivateKey` as the identity and does not
   mention failure.

The same applies to the ephemeral scalar in `prepareEncapsG` (`RandomScalar(random(Nseed))`).
Possibly related: #64 (`Nreject` is never defined).
```

## Issue B: hpke-pq negative test vectors

**Title:**

```text
Negative test vectors for KEMs 0x0050/0x0051: non-uncompressed and invalid P-256/P-384 elements
```

**Body:**

```markdown
`test-vectors.json` covers valid inputs only. Implementations that compose MLKEM768-P256 or
MLKEM1024-P384 over a general EC library can accept encodings that the draft does not allow.

For example, OpenSSL 4.1.0 (`EVP_PKEY_fromdata` with `OSSL_PKEY_PARAM_PUB_KEY`, and
`EC_POINT_oct2point`) accepts a 97-byte X9.62 *hybrid*-form P-384 point (prefix 0x06/0x07, the
same length as the 0x04 form). ECDH against it gives the same secret as the 0x04 form. The
combiner hashes `ct_T` / `ek_T` as bytes, so such an implementation fails late (at the AEAD)
instead of rejecting. Go `crypto/ecdh`, pyca/cryptography 51, `@noble/curves` 2.4 and JDK SunEC
refuse the hybrid form. Report and test program: <ARCHIVE-URL>

Would you take a small set of negative cases for 0x0050 and 0x0051? Each would be an `enc` or a
`pkR` whose EC half has one of these defects:

- prefix 0x00, 0x02, 0x03, 0x06 or 0x07 at the full uncompressed length;
- a point off the curve;
- a coordinate ≥ p (for example a valid point with X written as X + p);
- the wrong length.

The expected result is "Decap / DeserializePublicKey fails". We test these cases in our ports
already and can open a PR with them in whatever format the repository prefers.
```
