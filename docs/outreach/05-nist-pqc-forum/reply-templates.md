# pqc-forum reply templates

TESS-00086. Prepared answers for the questions most likely to follow the
[announcement](announcement-post.md). Each has a paste-ready text block and the repository files it
rests on. **Re-read the grounding files at the pinned commit before you send a reply**: a template
is a starting point, not an answer. Replace `<COMMIT>` with the commit the post cites and
`<your name>` with your name. Never add an email address. The playbook (response times, logging,
recording reviewers) is in [GUIDE.md](GUIDE.md) section 4.

In the text blocks, replace `<prefix>` with `https://github.com/barum/ostrakon/blob/<COMMIT>/`.

## 1. Why is the core not hybrid by default?

```text
v1's core suites (0x01, 0x02) are pure ML-KEM-1024 by design: one KEM, no
negotiation, no classical fallback. Regulators split on this. NSA's CNSA 2.0
FAQ does not require hybridisation, while BSI TR-02102-1 and ANSSI recommend
or require it during the transition, so v1 offers both as separate suite
bytes rather than one compromise.

The v1 hybrid suite (0x06, X25519 + ML-KEM-1024) exists, but it is frozen
legacy: its SHAKE-256 combiner does not take the recipient's X25519 public
key, so it is not X-Wing and matches no registered hybrid. We documented the
consequences and will not change it in place. Its successor is v2 profile
0x02, which uses the HPKE KEM 0x0051 (MLKEM1024-P384) from
draft-ietf-hpke-pq instead of a combiner of our own.

Policy profiles: <prefix>ostrakon-seal/docs/policy-profiles.md
Why 0x06 is not X-Wing: <prefix>ostrakon-seal/docs/xwing-divergence.md
```

Grounded in: [policy-profiles.md](../../../ostrakon-seal/docs/policy-profiles.md),
[frozen-legacy decision](../../decisions/2026-12-05-seal-hybrid-0x06-frozen-legacy.md),
[xwing-divergence.md](../../../ostrakon-seal/docs/xwing-divergence.md),
[CLAUDE.md](../../../CLAUDE.md) invariant 8.

## 2. Why SHA3 (HKDF-SHA3-256, HMAC-SHA3-256) in v1?

```text
Every port already needed Keccak: SHAKE-256 for the salt and, in the hybrid
suite, the combiner; and FIPS 203 itself is built on Keccak. Using SHA3 for
HKDF and the commitment tag kept v1 to one hash family to review. The cost is
real: CNSA 2.0 names SHA-384/512, so no v1 suite is CNSA 2.0-compliant, and
the 32-byte commitment tag gives only 128-bit collision resistance (NIST
category 2), below ML-KEM-1024's category 5. v2 moved to the SHA-2 family
(HKDF-SHA-384, a 64-byte HMAC-SHA-512 header MAC).

Rationale: whitepaper section 4 ("Why HKDF-SHA3-256?"),
<prefix>ostrakon-seal/latex/sec04_suites.tex
```

Grounded in: [sec04_suites.tex](../../../ostrakon-seal/latex/sec04_suites.tex),
[SECURITY.md](../../../SECURITY.md) post-quantum statement (commitment row),
[ostrakon-seal/README.md](../../../ostrakon-seal/README.md).

## 3. Is it CNSA 2.0 compliant?

```text
No. No v1 suite is CNSA 2.0-compliant: suite 0x01 uses ML-KEM-1024 and
AES-256, but its KDF and commitment use SHA3-256, and suite 0x02 uses
ChaCha20-Poly1305. Where CNSA 2.0 is required, use CMS with ML-KEM
(RFC 9936) from a FIPS 140-3 validated module.

v2 profile 0x01 uses only the CNSA 2.0 primitive set (ML-KEM-1024,
HKDF-SHA-384, AES-256-GCM, SHA-384/512, ML-DSA-87). That is a statement about
algorithms, not a compliance claim: v2 is a draft, and no OstrakonSeal code
is a FIPS-validated module.

<prefix>ostrakon-seal/docs/policy-profiles.md
<prefix>ostrakon-seal/docs/fips-deployment.md
```

Grounded in: [policy-profiles.md](../../../ostrakon-seal/docs/policy-profiles.md),
[fips-deployment.md](../../../ostrakon-seal/docs/fips-deployment.md),
[ostrakon-seal/README.md](../../../ostrakon-seal/README.md) "Use v2 when".

## 4. What constant-time evidence is there?

```text
Only the C family has evidence that can fail. tools/ct/memcheck.sh runs
Valgrind Memcheck with the decapsulated secrets marked undefined over the
v1 decrypt path (and the C v2 open and random-access paths); it must report
zero findings and must catch two planted leaks, and callgrind instruction
counts across the v1 failure classes must agree within 0.5%. It runs in a
manually dispatched CI job, not on every merge. OpenSSL internals are out of
scope.

Rust and Go follow the same rule (one bitwise verdict, secret comparisons in
constant time) but are not measured. Python, TypeScript and Java are not
verified constant-time; @noble/post-quantum itself states its ML-KEM and
ML-DSA are not constant time. Nothing beyond software timing (power, EM,
DVFS, prefetchers) is in scope.

<prefix>ostrakon-seal/docs/side-channel-disclaimer.md
```

Grounded in: [side-channel-disclaimer.md](../../../ostrakon-seal/docs/side-channel-disclaimer.md),
[tools/ct/memcheck.sh](../../../tools/ct/memcheck.sh), [CLAUDE.md](../../../CLAUDE.md) invariant 8
("Constant-time decrypt rule").

## 5. Why so many languages? One maintainer cannot keep eight ports safe

```text
Agreed that this is the risk, which is why ports are tiered. Tier 1 ports
receive new behaviour and full security support: for OstrakonSeal v1 these
are Python, Go and Rust. Every other port is conformance-only: it gains
nothing new, must keep passing the frozen vectors, and is fixed or removed
by a recorded decision if it stops. The vectors are the contract: one
frozen, append-only set that every port must reproduce byte for byte, so a
divergence anywhere shows up as a failing record. We also keep a list of
things we will not build, with reopen conditions.

Support table: <prefix>SECURITY.md#support-table
Not doing:     <prefix>docs/NOT-DOING.md
```

Grounded in: [SECURITY.md](../../../SECURITY.md) support table,
[docs/NOT-DOING.md](../../NOT-DOING.md), [CLAUDE.md](../../../CLAUDE.md) "Polyglot discipline".
Do not quote conformance totals; if asked, link
[tools/conformance/expected.json](../../../tools/conformance/expected.json).

## 6. What is the licence?

```text
Apache-2.0 throughout: LICENSE and NOTICE at the root and in every built
artefact, and an SPDX-License-Identifier: Apache-2.0 header in every tracked
source file (checked in CI). No MIT-licensed code remains in the source
tree: the one permutation once treated as derived from tiny_sha3 (MIT) was
removed on 2026-12-05, so common/c/hkdf_sha3.c is Apache-2.0 too. NOTICE
lists the provenance of every Keccak-f[1600] permutation in the tree.
```

Grounded in: [LICENSE](../../../LICENSE), [NOTICE](../../../NOTICE),
[distribution posture](../../decisions/2026-06-10-distribution-posture.md) "Licensing".

## 7. How do I report a vulnerability?

```text
Please do not post it here or in a public issue. Use GitHub private
vulnerability reporting: the "Report a vulnerability" button in the
repository's Security tab (https://github.com/barum/ostrakon/security/advisories).
SECURITY.md has the fallback channel, what we count as a vulnerability
(wire ambiguity and oracle splits count, not only memory bugs), and the
targets: acknowledgement within 72 hours, triage within 14 days, coordinated
disclosure at 90 days by default. There is no bounty; reporters are credited.

<prefix>SECURITY.md
```

Grounded in: [SECURITY.md](../../../SECURITY.md) "Reporting a vulnerability", "Disclosure SLA".
Do not paste the fallback email address into a list reply; point to SECURITY.md.

## 8. Why should anyone use this instead of age, HPKE or CMS?

```text
Mostly they should not, today. The README opens with a "Use this instead"
table: age (with its post-quantum recipients) for file encryption, CMS with
ML-KEM from a FIPS 140-3 module where CNSA 2.0 or a PKI applies. OstrakonSeal
is only worth a look if you need its specific properties (key commitment on
a fixed-layout envelope with a polyglot KAT contract, a decapsulator contract
for KMS/HSM custody) and accept that it is unreviewed. The post is a request
for review, not a recommendation to deploy.

<prefix>README.md
<prefix>ostrakon-seal/docs/hpke-pq-comparison.md
```

Grounded in: [README.md](../../../README.md) "Use this instead",
[hpke-pq-comparison.md](../../../ostrakon-seal/docs/hpke-pq-comparison.md).

## 9. No forward secrecy? No sender authentication?

```text
Correct for v1, and stated as non-properties: one compromised recipient key
opens everything ever sealed to it, and anyone with the public key can seal.
Harvest-now, decrypt-later resistance therefore holds only while ML-KEM-1024
is unbroken and the recipient key stays secret. The v2 draft adds an
ML-DSA-87 signer trailer inside the encrypted payload, and forward secrecy in
a deletion model through signed, expiring epoch keys; both are draft and
unreviewed.

<prefix>ostrakon-seal/docs/forward-secrecy.md
```

Grounded in: [forward-secrecy.md](../../../ostrakon-seal/docs/forward-secrecy.md),
[CLAUDE.md](../../../CLAUDE.md) invariant 8 ("Stated non-properties"),
[SPEC-v2.md](../../../ostrakon-seal/SPEC-v2.md).

## 10. Has anyone reviewed it? Who wrote it?

```text
No external review of any kind. The OstrakonSeal v1 Go and Rust ports had a
line-by-line review at one commit, but it was done by an AI agent session
separate from the code's authors, not by a human or an auditor, and the code
has changed since. The v2 draft had an internal AI adversarial review whose
fixes are recorded in the spec's change log. The maintainer's own
threat-model walk-through is in the repository. None of these is an
independent review, which is why I am asking here. For v2 there is a review
packet that scopes the novel glue and the composition argument.

<prefix>SECURITY.md#support-table
<prefix>docs/reviews/2026-12-05-ostrakon-seal-v2-v2.12-packet.md
```

Grounded in: [SECURITY.md](../../../SECURITY.md) support table ("Last line-by-line review"),
[internal AI review](../../reviews/2026-12-05-v2-internal-ai-review.md),
[V2.12 review packet](../../reviews/2026-12-05-ostrakon-seal-v2-v2.12-packet.md).

## 11. Why ML-KEM-1024 and not ML-KEM-768?

```text
The format targets NIST category 5 throughout: ML-KEM-1024, 256-bit
symmetric keys, ML-DSA-87. One parameter set means no negotiation. The
weakest links are stated per feature in SECURITY.md, for example the v1
commitment tag (category 2) and the SHA-256 digests in the release manifest.

<prefix>SECURITY.md (post-quantum statement per feature)
```

Grounded in: [SECURITY.md](../../../SECURITY.md) post-quantum statement,
[CLAUDE.md](../../../CLAUDE.md) invariant 9.

## 12. Where can I download a release / is the ML-DSA-87 signature real?

```text
Nothing is released or published yet: there is no tag and no registry
package, only source at the public repository. The release workflow signs
each release's SHA256SUMS with pure ML-DSA-87 (context string
"ostrakon release SHA256SUMS v1") and re-verifies with OpenSSL; the public
key and key id are in the repository. An unpublished draft 0.9.0 release
carries the signature; nothing is published, tagged or on a registry.
Verification steps:

<prefix>docs/release-signing.md
```

Grounded in: [docs/release-signing.md](../../release-signing.md),
[distribution posture](../../decisions/2026-06-10-distribution-posture.md),
[SECURITY.md](../../../SECURITY.md) "Release provenance" row.

## 13. I would like to review something

Reply off-list (to author), not on the thread:

```text
Thank you, that would help a great deal. Could you tell me which part you
would like to look at (a spec section, a port, the composition argument) and
how you would like to be credited (name, handle, or not at all)? Findings
can go into GitHub issues, or through private vulnerability reporting if
they are security-relevant. For the v2 draft, the review packet lists the
documents and the open questions in order:
<prefix>docs/reviews/2026-12-05-ostrakon-seal-v2-v2.12-packet.md
(It lists Q1-Q18; SPEC-v2 section 22 has since added Q19, on random access
and the signer trailer.)

<your name>
```

Then follow [GUIDE.md](GUIDE.md) section 4, "Recording a volunteer reviewer". Never record someone
as a reviewer for publication gate condition 3 before they have delivered a written review of a
named scope and agreed to be named.
