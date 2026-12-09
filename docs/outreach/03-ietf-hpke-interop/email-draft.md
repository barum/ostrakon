# Email draft: message to the HPKE working group list

TESS-00086. This is a draft for the owner to send by following [GUIDE.md](GUIDE.md). Nothing has
been sent.

- **To:** the HPKE working group list (the address is in GUIDE.md, section 2).
- **Format:** plain text. No HTML and no attachments.
- **Before sending:**
  - Replace `<your name>`.
  - Decide whether to add an affiliation line (GUIDE.md step 13).
  - Check that the report link opens. It works only after this folder is merged to `main`.
- Do not add an email address, phone number or postal address to the body.

## Subject

```text
Implementation report: KEM 0x0051 (MLKEM1024-P384) of draft-ietf-hpke-pq-05 in seven ports
```

## Body

```text
Hello HPKE WG,

We implemented KEM 0x0051 (MLKEM1024-P384, with HKDF-SHA384 and
AES-256-GCM) from draft-ietf-hpke-pq-05 in seven ports of an open-source
(Apache-2.0) file-encryption format: Python, Go, Rust, C, C++ (over C),
TypeScript and Java. Go and Python take the KEM from a library (Go's
crypto/hpke; pyca/cryptography's HPKE, with our own seed expansion). C,
Rust, TypeScript and Java compose it from ML-KEM-1024, P-384, SHA3-256
and SHAKE-256 primitives: OpenSSL 4.1 and JDK 27 HPKE have no ML-KEM KEM
ids; Rust is a project choice (no third-party HPKE crate); TypeScript
avoids @noble/post-quantum's literal single-candidate rule (point 1
below). C++ wraps C.

Python, Go and Rust reproduce the whole draft-05 KEM 0x0051 vector (key
pair, derandomised encapsulation, combiner, key schedule, ten
sequential records). All seven reproduce its seed-to-public-key step.
Python, Go, Rust and C open each other's output; TypeScript and Java
interoperate with the Python reference.

Two observations that may be useful to the WG:

1. Seed expansion. Via concrete-hybrid-kems, the draft gives the P-384
   scalar one 48-byte candidate (Nseed = Nscalar = 48), and RandomScalar
   fails if that candidate is rejected. Go's crypto/hpke keeps reading
   SHAKE256 output until a valid scalar appears, and so do our ports.
   The two rules give different results for about 2^-194 of seeds, so
   no test vector can tell them apart. Still, under the draft a 32-byte
   skR can be invalid, and under Go's rule it cannot.

2. Point encodings. OpenSSL 4.1.0 accepts a 97-byte X9.62 hybrid-form
   P-384 point (prefix 0x06/0x07) as a public key, and ECDH against it
   gives the same secret as the 0x04 form. Go crypto/ecdh,
   pyca/cryptography 51, @noble/curves 2.4 and JDK SunEC refuse it. The
   length is the same, so a KEM 0x0051 implementation composed over
   OpenSSL has to check the 0x04 prefix itself. Otherwise ct_T or ek_T
   in another form fails later, at the AEAD, instead of being rejected.

The report has the details, exact references, a small OpenSSL test
program, and four questions for the WG: whether the single-candidate
rule is intended, an explicit "uncompressed only" rule, negative test
vectors for 0x0050/0x0051 (we can contribute cases), and a note on
validating ct_T before any private-key operation when the keys are held
in a KMS or HSM:

https://github.com/barum/ostrakon/blob/main/docs/outreach/03-ietf-hpke-interop/interop-report.md

What we do not claim: our format's v2 (which uses this KEM) is a draft
and has had no external review; no code is a FIPS-validated module; and
the Python, TypeScript and Java ports are not verified constant-time.
Neither observation is claimed to be an attack on the KEM.

If the seed-expansion question belongs on the CFRG list instead, I am
happy to take it there.

Thanks for the draft and the vectors,
<your name>
```
