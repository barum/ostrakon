# KMS decapsulator example (TSEAL-00059)

OstrakonSeal's key custody contract is one function: **KEM ciphertext in,
32-byte shared secret out** (whitepaper §11). The Tier 1 ports open suite
`0x01`/`0x02` envelopes through it:

| Port | Entry point | Custody failure |
|------|-------------|-----------------|
| Python | `decrypt_with_decapsulator(envelope, decapsulate, suite, *, expected_ad)`; `decapsulate` is any callable `kem_ct -> bytes` | `CustodyError` |
| Go | `DecryptWith(env, crypto.Decapsulator, suite, expectedAD)` | `ErrCustody` (wraps the custodian's error) |
| Rust | `decrypt_with(env, &impl Decapsulator, suite, ad)`; closures qualify | `Error::CustodyFailed` |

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
- **Hybrid `0x06`** has no decapsulator form in v1. Its X25519 half would
  need custody too.
- **Storage guidance.** Keep the seed (64 bytes) in a KMS, an HSM or a secret
  manager, and give applications only a decapsulator. The plugin, keyfile and
  CLI under `ostrakon-seal/plugin/` and `ostrakon-seal/python/` are
  non-normative tooling and are scheduled for removal (remediation T6.6).
