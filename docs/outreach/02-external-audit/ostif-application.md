# Sponsor-programme drafts: OSTIF and others

> Draft answers prepared 2026-12-09 (TESS-00086). **Nothing has been submitted.** The owner copies
> these into each programme's own form. Every programme fact below was checked on 2026-12-09 at the
> URL given. Facts that could not be checked are marked **VERIFY:**.

## 1. OSTIF (Open Source Technology Improvement Fund)

### 1.1 What OSTIF says about its process

Source: [ostif.org/get-an-audit](https://ostif.org/get-an-audit/), checked 2026-12-09.

1. Do "preliminary checks" yourself first, using OSTIF's
   [best-practices guide](https://github.com/ostif-org/best-practices-guide).
2. Submit the intake form (the "CLICK HERE" link on that page, a ClickUp form).
3. Brief introductory meeting.
4. Fill in a "simple questionnaire" with OSTIF for scoping.
5. OSTIF drafts an RfP, and the project reviews and approves it.
6. OSTIF puts the RfP to its network of reviewers and selects a proposal.
7. Kickoff. Findings are reported as they are found, and fixes happen during the audit.

What the project must provide, per that page: project information (repository and documentation
links), "any and all documentation on the project, practices, and processes", the questionnaire,
time for meetings and prompt answers, and resolution of security-impacting findings.

The page also says to be ready to discuss:

- non-open-source components;
- fuzzing, dynamic analysis and CI/CD;
- the encryption libraries used.

**Funding.** The page does not say that OSTIF pays. It says "initial audits could range anywhere from
$30k to $200k" and that OSTIF has helped projects "raise funds and source sponsors to cover the
entire costs or to split them". Disclosure: "90 days (+30 days if needed and requested in advance)".

**VERIFY:** the intake form's actual fields. The form is rendered by JavaScript and could not be read
without a browser. The answers below cover the topics OSTIF names. Map them onto the real fields when
you open the form.

### 1.2 Draft answers

**Project name.** Ostrakon (OstrakonSeal is the main subject of the audit).

**Repository.** `https://github.com/barum/ostrakon` (public, Apache-2.0).

**Contact.** `<your name>`, maintainer. Use the form's own contact field.

**One-paragraph description.**
Ostrakon is a specification-first family of post-quantum-era wire formats, each with a normative
specification and reference implementations in several languages, checked for byte-for-byte
agreement by a cross-language conformance harness. The audit subject is OstrakonSeal. Its v1 is a
frozen ML-KEM-1024 + AES-256-GCM/ChaCha20-Poly1305 envelope with a key-commitment tag. Its v2 is a
draft multi-recipient, post-quantum file-encryption format built from standard parts: HPKE with
ML-KEM-1024 or MLKEM1024-P384, c2sp.org/chunked-encryption, ML-DSA-87 sender signatures inside the
ciphertext, and expiring epoch keys for forward secrecy. The project has written a composition
argument for v2 and needs an outside cryptographer to check it before the v2 format can freeze.

**What we want audited (scope).**
Phase A1, required: the OstrakonSeal v2 specification and composition argument, about 2 100 lines
(claims, 19 open questions). Phase A2, preferred: the OstrakonSeal v1 and v2 implementations in
Python, Go, Rust and C, about 12 500 production lines. Optional, separate: the OstrakonMark
accusation mathematics, about 1 450 lines. The detailed scope, line counts and deliverables are in
[rfp.md](rfp.md).

**Why now.** Three gates depend on an external review: the project's own publication gate (no
registry release until someone outside the maintainer has reviewed it), the freeze of the v2 format,
and the exit of the experimental OstrakonMark format from its pre-1.0 phase.

**Users and adoption (be honest).** No release has been published to any registry, and no external
users are known. The code is public and can be built from source. This is a pre-release audit,
requested so that the first release is reviewed before anyone depends on it.

**Maintainers.** One maintainer (`<your name>`). Much of the code was written with AI coding agents
under the maintainer's direction, and every change goes through the project's merge gate.
VERIFY: decide how you want to describe this. Reviewers will want to know.

**Non-open-source components.** None. All code is Apache-2.0, including `common/c/hkdf_sha3.c`:
since THASH-00017 (2026-12-05) it no longer carries the permutation once treated as derived from
tiny_sha3 (MIT), and NOTICE states that no MIT-licensed code remains in the source tree. Dependencies are open source; the Java port uses the JDK's own
providers (SunJCE, SUN, SunEC), which are part of OpenJDK.

**Encryption libraries used.**

| Language | Sources |
|----------|---------|
| C, and C++ and the CPython extension over it | OpenSSL 3.5 or later (`EVP_PKEY` ML-KEM-1024, ML-DSA-87, X25519, EC P-384; HKDF, HMAC, AES-GCM; `RAND_priv_bytes`) |
| Python | `cryptography` 51 or later; stdlib `hashlib` |
| Go | Standard library only (`crypto/mlkem`, `crypto/hpke`, `crypto/mldsa`, `crypto/ecdh`, …), plus `golang.org/x/crypto/sha3` for OstrakonID and OstrakonHash |
| Rust | Pinned RustCrypto crates (`ml-kem`, `ml-dsa`, `p384`, `aes-gcm`, `chacha20poly1305`, `hkdf`, `hmac`, `sha2`, `sha3`), `x25519-dalek`, `getrandom`, `subtle`, `zeroize` |
| TypeScript | `@noble/post-quantum`, `@noble/curves`, `@noble/hashes`, `@noble/ciphers`; `node:crypto` |
| Java | JDK SunJCE / SUN / SunEC; a project Keccak in `common/java` |

The full, authoritative list is security invariant 7 in `CLAUDE.md`, and the policy is
[docs/supply-chain.md](../../supply-chain.md).

**Fuzzing and dynamic analysis.**
Fuzz targets exist for OstrakonSeal decryption (`ostrakon-seal/rust/fuzz/` for cargo-fuzz,
`ostrakon-seal/c/fuzz_decrypt.c`, Go native fuzz tests), but no workflow runs them: in CI the Go fuzz
tests only replay their seed corpus inside `go test`. The manual per-language workflows run fuzz
smoke runs over OstrakonID decoding only (Go native fuzzing for 20 s per target; random-input loops,
not coverage-guided, in C, C++, Rust, Python and TypeScript). The merge gate runs a seeded
cross-language differential fuzzer (`harness:differential-fuzz`, `tools/scripts/differential-fuzz.sh`)
that includes OstrakonSeal v1 decryption in Python, Go and Rust. OSS-Fuzz enrolment is proposed but
not done
([decision memo](../../decisions/2026-06-10-ossfuzz-enrollment.md)). Valgrind evidence for the
constant-time rule exists for the C family ([tools/ct/memcheck.sh](../../../tools/ct/memcheck.sh)).
105 "canary" mutants each break one security invariant and must be caught by a test or vector.

**CI/CD.** GitHub Actions, **manual dispatch only** (owner rule). One required merge check,
`verdict`, runs lint and validators, every port's unit suite, the eight-language conformance
harness, the canaries, dependency-advisory scans of every lockfile, a v2 cross-port matrix and
packaging checks. Every action is pinned by commit SHA. Releases are draft-only, and the release
digest manifest is signed with ML-DSA-87.

**Existing reviews.** No external review. Internal AI-agent reviews exist (v1 Go and Rust
line-by-line, a v2 adversarial review). They are listed for context in the
[briefing pack](reviewer-briefing-pack.md) and do not count as an audit.

**Funding.** `<"We can fund up to <amount>" / "We ask OSTIF's help in finding a sponsor" / both>`.

**Timeline.** `<earliest start, latest final report>`.

**Disclosure.** We accept OSTIF's 90 (+30) day policy. Reports go through the repository's private
vulnerability-reporting route ([SECURITY.md](../../../SECURITY.md#reporting-a-vulnerability)).

**Publication.** We want to publish the final report in the repository under `docs/reviews/`.

## 2. Sovereign Tech Agency: Sovereign Tech Resilience (audits as a service)

Sources, checked 2026-12-09:
[programme page](https://www.sovereign.tech/programs/resilience),
[criteria](https://www.sovereign.tech/programs/bug-resilience/criteria),
[sample application form (PDF)](https://www.sovereign.tech/public/files/Sovereign-Tech-Resilience-Sample-Application-EN.pdf).

- **What it offers:** services rather than a grant, including "performing code security audits to
  reduce high-risk vulnerabilities".
- **How to enter:** apply through the application platform (account required), be invited after
  another STA programme, or be recommended by a service provider. Applications must be in German or
  English, through the portal only.
- **Criteria:** the technology must be "under-supplied or threatened". It is weighed by
  **relevance**, **prevalence** (how widely used and how deeply embedded) and **vulnerability**
  (maintenance and resourcing against responsibility).

**Assessment.** Ostrakon is unpublished and has no known dependants, so it fails "prevalence" today.
**Do not apply now.** Revisit after a release has users. If you do apply later, reuse the §1.2
description and add evidence of use. VERIFY: the sample form's fields (the PDF was not read).

## 3. Sovereign Tech Fund (investment)

Source: [sovereign.tech/programs/fund](https://www.sovereign.tech/programs/fund), checked
2026-12-09. The expression of interest goes through the application platform. Work must cost more
than **€50 000**. Development is the focus, and "security audits … may also be included". The
contract is a service agreement under German law, and the applicant must be able to sign for the
project.

**Assessment.** The same relevance and use questions apply. Not a fit for an audit-only request.
**Do not apply now.**

## 4. Open Technology Fund: Security Lab

Source: [opentech.fund/labs/security-lab](https://www.opentech.fund/labs/security-lab/), checked
2026-12-09. It funds short-term security support for **internet-freedom** projects, including
"software security audits" and "security architecture and design reviews". Apply through
[apply.opentech.fund/security-lab](https://apply.opentech.fund/security-lab/). No deadline is listed.

**Assessment.** Eligibility depends on the project supporting internet freedom. OstrakonSeal is a
general file-encryption format and library with no internet-freedom deployment today. Apply only if
the owner can name a real internet-freedom use. Do not stretch the claim. If you apply, this text can
serve as a starting point:

> OstrakonSeal is an open-source, post-quantum file-encryption format and library (Python, Go, Rust,
> C) that lets `<named internet-freedom use, if one exists>` protect stored or transmitted files
> against harvest-now, decrypt-later attacks. We ask for a design review of the v2 format's
> composition argument and an audit of the Tier 1 implementations before the first release.

## 5. NLnet (grant for development; support services may include audits)

Source: [nlnet.nl/funding](https://nlnet.nl/funding/), checked 2026-12-09. Open calls: **Restack**
and CodeSupply. Next deadline **2027-01-03** (deadlines fall on the 3rd of every odd month). Grants
typically range from €5 000 to €50 000. Support services "can include security and accessibility
audits" ([support services](https://nlnet.nl/NGI0/services/)). The NGI Zero Commons Fund is closed.

**Assessment.** NLnet funds work, not stand-alone audits. A possible proposal is the remaining
OstrakonSeal v2 freeze work (closing review findings, the profile `0x01` freeze, packaging), with an
audit requested as a support service. **VERIFY** before writing: whether Restack offers audits,
whether this project fits its scope ("full-stack security" is listed), and any applicant
requirements on the [proposal page](https://nlnet.nl/propose/) (it loads; its contents were not
read).

## 6. Alpha-Omega (OpenSSF)

Sources: [alpha-omega.dev](https://alpha-omega.dev/), [github.com/ossf/alpha-omega](https://github.com/ossf/alpha-omega),
checked 2026-12-09. No public application route for projects was found. The site offers a
membership-inquiry form, and the README describes funding security staff at organisations such as
the Rust Foundation and the Eclipse Foundation.

**Assessment.** Not a route for this project. No draft.
