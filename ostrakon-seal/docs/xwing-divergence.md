# Why suite `0x06` is not X-Wing

**Date:** 2026-06-10 · **Status:** decision record, **non-normative**. **Tickets:** TP-145 / TESS-00018.

X-Wing (draft-connolly-cfrg-xwing-kem, <https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/>; design
paper <https://eprint.iacr.org/2024/039>) is the ecosystem's de-facto hybrid KEM: X25519 + **ML-KEM-768** with a
SHA3-256 combiner. OstrakonSeal's hybrid suite `0x06` is X-Wing-*style* but deliberately not X-Wing. This page records
the divergence so it stops being re-litigated in every review.

## The four differences

1. **ML-KEM-1024, not 768.** Every OstrakonSeal suite (`0x01`, `0x02`, `0x06`) uses the single ML-KEM-1024 parameter
   set — the CNSA 2.0 parameter (see [policy-profiles.md](policy-profiles.md)). One parameter set means one pinned,
   verified ML-KEM source per language and no parameter negotiation surface. X-Wing fixes ML-KEM-768, where the
   deployed hybrid ecosystem converged (TLS `X25519MLKEM768`, Signal's post-quantum ratchet, age's PQ recipients).
   Choosing 1024 costs interop with all of them and buys CNSA parameter alignment plus a wider Module-LWE margin.
2. **The combiner hashes both ciphertext halves.** X-Wing's combiner omits the ML-KEM ciphertext from the hash,
   relying on ML-KEM's ciphertext binding (an explicit, proven optimization in the X-Wing paper). OstrakonSeal's
   combiner hashes both shared secrets *and* both ciphertext halves:
   `K_session = SHAKE-256("pqcrypt v1 hybrid combiner" ‖ ss_mlkem ‖ x_ss ‖ ml_kem_ct ‖ x_eph_pk, 32)` — paying
   ~1.6 KB of extra hashing per envelope to avoid leaning on that proof. An earlier revision called this shape
   "more conservative" than X-Wing; with difference 4 below it is not, it is different, and no proof of this
   combiner is given.
3. **The label is a frozen wire tag.** X-Wing domain-separates with its 6-byte `\.//^\` label. OstrakonSeal's label
   is the literal byte string `"pqcrypt v1 hybrid combiner"` — a **frozen v1 wire tag, not a rebrandable name**. It
   predates both project renames (PQCrypt → TesseraSeal → OstrakonSeal) and is hashed into every hybrid envelope and every hybrid KAT vector;
   it must be preserved verbatim forever (see [../CLAUDE.md](../CLAUDE.md)).
4. **The recipient X25519 public key is not hashed.** X-Wing's combiner is
   `SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ label)`: it binds the recipient's X25519 public key `pk_X`. OstrakonSeal's
   combiner does not take `pk_X` as an input. Single-recipient confidentiality while either component holds is not
   affected. If ML-KEM-1024 is broken, though, `K_session` no longer binds the recipient's X25519 key, so the
   multi-user bound for the classical half is looser than X-Wing's, and two public-key encodings that X25519 treats
   alike (bit 255 is ignored, RFC 7748 §5) give the same `K_session`: an envelope sealed to the altered encoding
   opens with the original private key. This difference was not deliberate and earlier revisions of this page did
   not list it (finding `seed_seal-7`). The combiner is frozen for suite `0x06` and will not be fixed inside v1:
   `0x06` is **frozen legacy**, and its successor is OstrakonSeal v2 profile `0x02` (MLKEM1024-P384, HPKE KEM
   `0x0051`, used verbatim), reached by re-sealing (TSEAL-00086, remediation T9.9;
   [decision record](../../docs/decisions/2026-12-05-seal-hybrid-0x06-frozen-legacy.md)).

## Standards status (the timing argument)

As of 2026-03, X-Wing remains a **non-RFC individual draft** (rev -10). Adopting it wholesale would have meant
tracking a moving target inside a frozen wire format — OstrakonSeal's suite bytes are append-only allocations that
cannot be revised in place. Pinning an X-Wing-style construction with our own frozen label and parameter set was the
only way to ship a hybrid in v1.2 without betting the wire format on a draft's stability.

## Revisit trigger

Reopen this decision — as a **new OstrakonSeal v2 profile**, never a modification of `0x06` and never a new v1
suite byte (v1 takes no new suites, SPEC-v2 §21; TSEAL-00086) — when **both** hold:

1. X-Wing is published as an RFC (its combiner, label, and encodings frozen by the IETF), and
2. regulator preference shifts toward the 768-parameter hybrid (e.g. CNSA accepts ML-KEM-768, or BSI/ANSSI guidance
   names X-Wing specifically — see [policy-profiles.md](policy-profiles.md) for the current positions).

Until then, adopters who need X-Wing interop should use an HPKE stack
(see [hpke-pq-comparison.md](hpke-pq-comparison.md)); adopters who need hybrid OstrakonSeal semantics
(key commitment, fixed wire, single-oracle errors) use suite `0x06` where it is implemented (Python, Go, Rust, C, C++,
TypeScript and the CPython extension; Java is conformance-only and will not get it).

## Related deferral: AEGIS

The other recurring "why not X?" — AEGIS-128L as a faster AEAD suite — is already recorded **in the whitepaper**, not
here: it was evaluated for v1.2 at a hypothetical suite `0x03` (PQCK-00020) and deferred because verified AEGIS
implementations were not polyglot-ready; the byte stays reserved-future. See the suites rationale in
[../latex/sec04_suites.tex](../latex/sec04_suites.tex) and the suite-allocation appendix in
[../latex/sec14_appendices.tex](../latex/sec14_appendices.tex) (AEGIS is RFC 10032, published September 2026: <https://www.rfc-editor.org/rfc/rfc10032>).
This document deliberately does not duplicate that record.
