// SPDX-License-Identifier: Apache-2.0

// Invariant tests named as killers in tools/invariants/canaries.toml
// (TESS-00052 / T7.6). Each pins one security invariant precisely enough that
// the matching canary mutant fails it.
package ostrakonseal

import (
	"errors"
	"testing"
)

// TestEncryptRejectsMismatchedPubSuite: Encrypt refuses a recipient key whose
// suite differs from the requested suite, as ErrBadKey (structural, never
// ErrDecrypt).
func TestEncryptRejectsMismatchedPubSuite(t *testing.T) {
	_, pub, err := GenerateKeypair(SuiteMLKEM1024AESGCM)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Encrypt([]byte("x"), pub, SuiteMLKEM1024ChaCha, nil, 0, 0)
	if !errors.Is(err, ErrBadKey) {
		t.Fatalf("0x01 key sealed under 0x02: got %v, want ErrBadKey", err)
	}
	_, hpub, err := GenerateKeypair(SuiteHybridX25519MLKEM1024AESGCM)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Encrypt([]byte("x"), hpub, SuiteMLKEM1024AESGCM, nil, 0, 0)
	if !errors.Is(err, ErrBadKey) {
		t.Fatalf("0x06 key sealed under 0x01: got %v, want ErrBadKey", err)
	}
}

// TestCommitFlipIsErrDecrypt: flipping the last commit-tag byte fails with
// exactly ErrDecrypt on every suite, pure and hybrid (commitment checked on
// each decrypt path; single error class for authentication failures).
func TestCommitFlipIsErrDecrypt(t *testing.T) {
	for _, suite := range []uint8{SuiteMLKEM1024AESGCM, SuiteMLKEM1024ChaCha, SuiteHybridX25519MLKEM1024AESGCM} {
		priv, pub, err := GenerateKeypair(suite)
		if err != nil {
			t.Fatal(err)
		}
		env, err := Encrypt([]byte("commit"), pub, suite, []byte("ad"), 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		env[len(env)-1] ^= 0x01
		pt, err := Decrypt(env, priv, []byte("ad"))
		if err != ErrDecrypt { // the exact sentinel, unwrapped, is the contract
			t.Fatalf("suite 0x%02x commit flip: got (%q, %v), want ErrDecrypt", suite, pt, err)
		}
	}
}
