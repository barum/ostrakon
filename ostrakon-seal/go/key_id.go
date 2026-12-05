// SPDX-License-Identifier: Apache-2.0

// Key identifier helper (TSEAL-00058, remediation T6.4). Whitepaper §8
// "Routing by key identifier"; mirrors python/ostrakon_seal.py key_id().
// Not a wire change: v1 envelopes carry no recipient field.

package ostrakonseal

import (
	"crypto/sha512"
	"fmt"
)

const (
	// KeyIDBytes is the length of a key identifier (SHA-384 output).
	KeyIDBytes = 48
	// KeyIDHintBytes is the length of the routing hint: the first 8 bytes
	// of the key identifier, placed at the start of the associated data.
	KeyIDHintBytes = 8
)

// keyIDLabel is the key identifier's domain-separation label. Pinned by
// conformance/vectors/key_id.json; frozen from TSEAL-00058 on.
var keyIDLabel = []byte("ostrakon key id v1")

// KeyID returns the 48-byte key identifier of a recipient public key:
//
//	KeyID = SHA-384("ostrakon key id v1" || suite (1 byte) || public key)
//
// The public key is the full encoding (1568 B for suites 0x01/0x02, 1600 B
// for hybrid 0x06), so the same ML-KEM-1024 key under two suites has two
// identifiers. The key id is public data.
//
// Routing recipe: the sender puts KeyID(pub)[:KeyIDHintBytes] at the start
// of the associated data; the recipient reads it back with PeekAD, selects
// the private key without trial decryption, then calls Decrypt with the full
// AD. The hint is unauthenticated until Decrypt succeeds, and a static hint
// links every envelope sealed to that key to one recipient: do not use it
// where recipient unlinkability matters.
func KeyID(pub *PublicKey) ([]byte, error) {
	if pub == nil || !pub.valid {
		return nil, fmt.Errorf("%w: nil or zero-value public key", ErrBadKey)
	}
	if !suiteAllowed(pub.Suite) {
		return nil, fmt.Errorf("%w: 0x%02x", ErrUnknownSuite, pub.Suite)
	}
	h := sha512.New384()
	h.Write(keyIDLabel)
	h.Write([]byte{pub.Suite})
	h.Write(pub.PublicBytes())
	return h.Sum(nil), nil
}
