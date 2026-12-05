# KMS and HSM decapsulators (TSEAL-00059, TSEAL-00081)

OstrakonSeal's key custody contract is one function: **KEM ciphertext in,
32-byte shared secret out** (whitepaper §11). The Tier 1 ports open suite
`0x01`/`0x02` envelopes through it:

| Port | Entry point | Custody failure |
|------|-------------|-----------------|
| Python | `decrypt_with_decapsulator(envelope, decapsulate, suite, *, expected_ad)`; `decapsulate` is any callable `kem_ct -> bytes` | `CustodyError` |
| Go | `DecryptWith(env, crypto.Decapsulator, suite, expectedAD)` | `ErrCustody` (wraps the custodian's error) |
| Rust | `decrypt_with(env, &impl Decapsulator, suite, ad)`; closures qualify | `Error::CustodyFailed` |

v2 (draft, SPEC-v2 §14, TSEAL-00081) uses the same contract through
decapsulator *identities*; see [v2 decapsulator identities](#v2-decapsulator-identities-tseal-00081).

KMS and HSM back ends are not part of the library. This page shows one in
about 30 lines of Go, for a custodian that answers `POST <url>` (body: the
1568-byte KEM ciphertext) with the 32-byte ML-KEM-1024 shared secret. The URL,
endpoint shape and trust roots are placeholders for your own service.

## Custody caps harvest resistance at the channel

With a remote custodian, the 32-byte shared secret, and with it the
envelope's session key, crosses the network. If someone records that TLS
session and later breaks its key exchange, they can open every envelope that
was opened over it. An envelope opened this way resists harvest-now,
decrypt-later only as well as the **weaker** of ML-KEM-1024 and the custody
channel. If the KMS session uses classical-only TLS, the envelope loses its
post-quantum protection.

The back end therefore **fails closed**: the TLS handshake is aborted (in
`VerifyConnection`, before any request or secret is sent) unless it
negotiated a post-quantum group, and the abort surfaces as a custody failure.
Pinning `CurvePreferences` alone is not enough: some TLS stacks and proxies
fall back to a classical group, so the example also checks the group that
the handshake actually negotiated. The custodian itself also sees every shared
secret, so it sits inside the recipient's trust boundary.

## Example (Go 1.27)

```go
package kmsdecap

import (
	"bytes"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
)

// pqGroups are the TLS 1.3 key exchanges that carry ML-KEM.
var pqGroups = map[tls.CurveID]bool{tls.SecP384r1MLKEM1024: true,
	tls.X25519MLKEM768: true, tls.SecP256r1MLKEM768: true, tls.MLKEM1024: true}

// KMS is a crypto.Decapsulator: it POSTs the KEM ciphertext to URL and the
// custodian answers with the 32-byte ML-KEM-1024 shared secret.
type KMS struct {
	URL    string
	Pub    crypto.Encapsulator
	client *http.Client
}

func New(url string, roots *x509.CertPool, pub crypto.Encapsulator) *KMS {
	cfg := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519MLKEM768},
		// Runs inside the handshake: no request is sent, and no secret comes
		// back, over a session without a post-quantum key exchange.
		VerifyConnection: func(cs tls.ConnectionState) error {
			if !pqGroups[cs.CurveID] {
				return fmt.Errorf("kms: refusing non-post-quantum TLS group %v", cs.CurveID)
			}
			return nil
		}}
	return &KMS{URL: url, Pub: pub, client: &http.Client{
		Transport: &http.Transport{TLSClientConfig: cfg, ForceAttemptHTTP2: true}}}
}

func (k *KMS) Encapsulator() crypto.Encapsulator { return k.Pub }

func (k *KMS) Decapsulate(kemCT []byte) ([]byte, error) {
	resp, err := k.client.Post(k.URL, "application/octet-stream", bytes.NewReader(kemCT))
	if err != nil {
		return nil, err // includes the handshake refusal: DecryptWith -> ErrCustody
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("kms: status %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 33)) // DecryptWith rejects != 32 bytes
}
```

Use:

```go
kms := kmsdecap.New("https://kms.example.internal/v1/keys/recipient-1/decapsulate", roots, pub)
pt, err := ostrakonseal.DecryptWith(envelope, kms, ostrakonseal.SuiteMLKEM1024AESGCM, expectedAD)
switch {
case errors.Is(err, ostrakonseal.ErrCustody):
	// KMS down, access denied, or no post-quantum TLS: safe to retry later.
case err != nil:
	// ErrDecrypt (never retry), ErrBadKey, or a structural error.
}
```

When this example was written it was tested against an `httptest` TLS server:
a server that offers only `X25519`/`P-256` is refused during the handshake and
its handler is never called; the default Go 1.27 server negotiates a
post-quantum group and the round trip succeeds.

## Requirements on any custodian

- **Implicit rejection.** Run FIPS 203 `Decaps` with implicit rejection: a
  1568-byte ciphertext always yields 32 bytes, never an error. A custodian that
  reports an error for some well-formed ciphertexts turns the custody failure
  class into a plaintext-checking oracle, so it is non-conforming.
- **Failure means custody.** Signal failure only for transport, authorization
  or channel reasons. The library maps every custodian error, and every reply
  that is not 32 bytes, to the custody class. Callers may retry it. They must
  never retry `DecryptionError`.
- **Rate.** The library performs every structural check before it calls the
  custodian, so it makes at most one custodian call per well-formed envelope.
  Rate-limit at the custodian.
- **Rate.** See also [rate limits](#rate-limits) for v2, where one envelope
  can cost more than one call.
- **Hybrid `0x06`** has no decapsulator form in v1. Its X25519 half would
  need custody too.
- **Storage guidance.** Keep the seed (64 bytes) in a KMS, an HSM or a secret
  manager, and give applications only a decapsulator. OstrakonSeal defines no
  key-on-disk format: the plugin, the `.tseal-key-v1.1` keyfile and the CLI
  were deleted by TSEAL-00062 (owner decision D5).

## v2 decapsulator identities (TSEAL-00081)

SPEC-v2 §14 lets a v2 opener use an identity whose private key stays with a
custodian. HPKE `OpenBase` calls the custodian once per candidate stanza for
the KEM step and runs the key schedule and the AEAD open locally.

| Port | Profile `0x01` (ML-KEM-1024) | Profile `0x02` (MLKEM1024-P384) |
|------|------------------------------|---------------------------------|
| Python (`ostrakon_seal_v2`) | `Identity.from_decapsulator(public_key, decapsulate)` | `Identity.from_decapsulator(public_key, decapsulate, exchange)` |
| Go (`sealv2`) | `NewDecapsulatorIdentity(crypto.Decapsulator)` | `NewHybridDecapsulatorIdentity(crypto.Decapsulator, ecdh.KeyExchanger)` |
| Rust (`ostrakon_seal::v2`) | `Identity::from_decapsulator(&pk, Box<dyn Decapsulator>, None)` (TSEAL-00097) | `Identity::from_decapsulator(&pk, Box<dyn Decapsulator>, Some(Box<dyn P384KeyExchange>))` (TSEAL-00097) |

- **Profile `0x01`: a v1 custodian serves it unchanged.** draft-ietf-hpke-pq
  uses the ML-KEM-1024 shared secret as the HPKE KEM shared secret, so the
  same `kem_ct -> 32 bytes` callable (or the Go `KMS` type above) opens v1
  suite `0x01`/`0x02` envelopes and v2 profile `0x01` envelopes.
- **Profile `0x02` splits custody in two:** an ML-KEM-1024 decapsulator and a
  P-384 key agreement (`exchange(point) -> 48-byte x-coordinate` in Python,
  `ecdh.KeyExchanger` in Go). The opener checks the P-384 point from public
  bytes before calling either custodian (issue I2), so an attacker-chosen
  invalid point is an ordinary failed candidate and never a retryable
  `CustodyError`. The library computes the draft-ietf-hpke-pq combiner
  (SHA3-256 over both secrets, the P-384 ciphertext and key, and the label
  `MLKEM1024-P384`) itself.
- **Errors.** Any custodian exception or error, or a reply that is not bytes of
  the right length (32 for ML-KEM, 48 for P-384), is `CustodyError` /
  `ErrCustody`: opening stops there (precedence: `InvalidFormat` → `BadKey` →
  `NoMatchingRecipient` → `CustodyError` → `DecryptionError`). It is
  retryable; `DecryptionError` is not.
- **How Python does it.** `cryptography`'s single-shot HPKE takes only a
  private-key object, so for decapsulator identities the Python reference runs
  the RFC 9180 base-mode key schedule itself (HKDF-SHA384, AES-256-GCM, from
  `cryptography`), checked against the library's own HPKE and the Wycheproof
  `hpke_mlkem1024` decrypt records
  (`python/test_ostrakon_seal_v2_decapsulator.py`). Local identities still
  use the library's HPKE.

### Rate limits

- **Tagged envelopes (the default):** the opener matches the 4-byte stanza tag
  from public data first. An honest envelope costs one call. Tags are public,
  though: anyone holding the public key can make every stanza match it. So the
  opener tries at most `MAX_TAGGED_CANDIDATES = 4` tag-matching stanzas per
  identity (SPEC-v2 §6.5, TSEAL-00102, every port); the rest are never sent to
  the custodian. An envelope with no matching tag makes no call
  (`NoMatchingRecipient`).
- **Anonymous envelopes:** every stanza is a candidate, so one envelope can
  cost up to `NRECIP` calls per identity (at most 1 024). Openers that use a
  remote custodian should lower `max_anonymous_stanzas` (Python
  `open_stream`/`open_envelope`, Go `OpenOptions.MaxAnonymousStanzas` as an
  `*int`, C a `const size_t *`), or set it to 0 to refuse anonymous envelopes:
  absent means 1 024 and 0 refuses in every port (TSEAL-00102).
- **Replies:** 32 bytes from ML-KEM-1024 `Decaps`, 48 bytes (the
  x-coordinate) from the profile-`0x02` P-384 exchange; any other length is
  the custody class. The public key you configure is trusted input: run a
  one-time self-test (seal to it, open through the custodian) when you set an
  identity up.
- **Rewrap** costs the same as opening.
- **At the custodian:** rate-limit per caller, alert on bursts, and remember
  that a flood of well-formed ciphertexts is cheap for an attacker to make
  (anyone with the public key can seal). The custodian must still answer each
  well-formed ciphertext with implicit rejection, never an error.

## Example back ends (Python, TSEAL-00081)

[../examples/kms/](../examples/kms/) holds short Python back ends. They are
**examples, not part of the library**, and they are tested only against a
local fake (`test_kms_examples.py`: a TLS server on 127.0.0.1 with a
throwaway ML-DSA-65 certificate); no required CI check talks to a cloud
service (the dispatch-only probe job below only completes TLS handshakes).

| File | Custodian | What it provides |
|------|-----------|------------------|
| `pq_channel.py` | — | `pq_client_context()` (TLS 1.3, offers only ML-KEM groups) and `post()`: after the handshake, before any request byte, it reads the negotiated group and raises `CustodyError` unless it is in `PQ_GROUPS`; every transport failure is `CustodyError` |
| `gcp_kms.py` | Google Cloud KMS `cryptoKeyVersions.decapsulate` on an ML-KEM-1024 key | `kem_ct -> 32 bytes` for v1 and v2 profile `0x01`, and the ML-KEM half of profile `0x02` |
| `aws_kms.py` | AWS KMS `DeriveSharedSecret` on an `ECC_NIST_P384` key | the P-384 half of a v2 profile `0x02` identity; the ML-KEM half comes from an ML-KEM custodian |
| `pkcs11_hsm.py` | a PKCS#11 3.2 HSM (`CKM_ML_KEM`, `C_DecapsulateKey`) through your binding | wraps your binding's call; fails closed unless the vendor channel reports a post-quantum group, or the HSM is attached locally (`LOCAL`) |
| `probe_endpoint.py` | — | opt-in: handshakes with the hosts you name and prints the negotiated group; sends nothing else |
| `endpoints.txt` | — | the documented endpoints the opt-in `kms-endpoint-probe` job probes ([below](#opt-in-endpoint-probe-tseal-00090)) |

The cloud API names and fields in the examples are taken from the providers'
public API shapes and checked only against the fake: verify them against the
current API reference before use. Credentials (OAuth token, SigV4 signing)
come from your own code as callables.

```python
import ostrakon_seal_v2 as v2
from gcp_kms import GoogleCloudKMSDecapsulator

dec = GoogleCloudKMSDecapsulator(
    "projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1", get_token)
ident = v2.Identity.from_decapsulator(recipient_public_key, dec)
try:
    message, info = v2.open_envelope(envelope, [ident], expected_ad)
except v2.CustodyError:
    ...   # KMS down, access denied, or no post-quantum TLS: retry later
```

## Post-quantum channel: minimum client stacks (TPQ.3)

The check that matters is the one after the handshake: the group the session
actually negotiated. Offering only post-quantum groups is the first line, but
a library default, a proxy or an old peer can still land on a classical group,
and the examples then refuse before sending anything. Accepted groups:
`SecP384r1MLKEM1024`, `X25519MLKEM768`, `SecP256r1MLKEM768`, `MLKEM1024`,
`MLKEM768` (not `MLKEM512`).

| Client stack | Post-quantum groups | Can the back end read the negotiated group? |
|--------------|--------------------|-----------------------------------------------|
| Go | `X25519MLKEM768` on by default since Go 1.24 (`GODEBUG=tlsmlkem=0` turns it off); the Go example above also names `SecP384r1MLKEM1024`, so it needs the repo's Go 1.27 | yes: `tls.ConnectionState.CurveID` in `VerifyConnection` |
| OpenSSL | 3.5 or later (ML-KEM groups in the default list) | yes: `SSL_get_negotiated_group` |
| Python `ssl` | needs OpenSSL 3.5 or later underneath | only from Python 3.15 (`SSLSocket.group()`, `SSLContext.set_groups()`); on older Pythons `pq_channel.py` fails closed |
| Cloud SDKs (boto3, google-cloud-kms, gRPC) | depends on the TLS library they bundle | usually not exposed: that is why the examples use their own HTTPS transport |

The server side matters too: the session is post-quantum only if the KMS
endpoint (or the proxy in front of it) also supports one of these groups.
Run `python3 examples/kms/probe_endpoint.py <host>` from the machine that will
call the custodian, and again after any client or proxy change.

Certificates on today's KMS endpoints are classical. That leaves an active
attacker with a future quantum computer able to impersonate the endpoint
*then*, but it does not expose sessions recorded *now*: harvest resistance
depends on the key exchange, which is what the check enforces.

### Opt-in endpoint probe (TSEAL-00090)

The documented endpoints are listed in
[../examples/kms/endpoints.txt](../examples/kms/endpoints.txt): the Google
Cloud KMS global endpoint (`cloudkms.googleapis.com`, the `gcp_kms.py`
default) and a set of AWS KMS regional and FIPS endpoints
(`kms.<region>.amazonaws.com`, `kms-fips.<region>.amazonaws.com`, the shape
`aws_kms.py` builds). Add the endpoint you deploy against to that file.

The `kms-endpoint-probe` job in
[`.github/workflows/ostrakon-seal.yml`](../../.github/workflows/ostrakon-seal.yml)
runs `probe_endpoint.py` against every listed endpoint. It is opt-in: it runs
only when the workflow is dispatched by hand with **`kms_probe` = true**
(Actions → OstrakonSeal → Run workflow), on GitHub's Ubuntu runner, with a
CPython 3.15 it builds against the same OpenSSL 4.1.1 the C jobs use. The job
uses no credentials and no secrets, sends no request (only a TLS handshake),
and is not part of `verdict`.

How to read the result:

- The job summary has one row per endpoint: the negotiated TLS group and
  `post-quantum`, `NOT post-quantum: back ends would refuse`, or `FAIL` with
  the connection error. The same lines are in the `kms-endpoint-probe`
  artifact (`kms-probe.txt`).
- **Green** means every endpoint negotiated a group in
  `pq_channel.PQ_GROUPS`, so the example back ends would send their request.
- **Red with a classical group** (for example `x25519`) means the endpoint, or
  something in the path, no longer offers ML-KEM to an OpenSSL 3.5+ client;
  the back ends would refuse with `CustodyError`. Recheck from your own
  network before relying on that endpoint.
- **Red with `FAIL`** is a connection problem (DNS, timeout, certificate), not
  a statement about post-quantum support; rerun before drawing conclusions.
- The result describes the path from a GitHub-hosted runner. Your own
  network may have a TLS-intercepting proxy in between, so run
  `probe_endpoint.py` from the machine that will call the custodian as well.

When the job was written (2026-12-05) a local run of the same probe saw
`X25519MLKEM768` on the Google Cloud KMS endpoint and on the AWS regional
endpoints, and `SecP384r1MLKEM1024` on the AWS FIPS endpoints. The probe
checks the key exchange only. Calling the KMS APIs with real credentials is
not part of the job.

Measured 2026-12-05 (TSEAL-00100, OpenSSL 4.1.0 client, rerun of the same probe): Google Cloud KMS
and all eight AWS regional endpoints negotiate `X25519MLKEM768` (hybrid, NIST category 3); the AWS FIPS
endpoints `kms-fips.us-east-1` and `kms-fips.us-west-2` negotiate `SecP384r1MLKEM1024` (hybrid,
category 5, the category this format targets). **Recommendation:** on AWS, point the custodian at a
`kms-fips.*` endpoint so the custody hop matches the format's category; elsewhere the category-3
hybrid is the best available today and is accepted (decision TSEAL-00093 (d)).
