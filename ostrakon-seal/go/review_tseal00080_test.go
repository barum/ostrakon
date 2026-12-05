// SPDX-License-Identifier: Apache-2.0

package ostrakonseal

import (
	"crypto/mlkem"
	"errors"
	"testing"
)

// sealWithZeroX25519 seals pt to pub (suite 0x06) with eph as the X25519
// ephemeral public value and the all-zero X25519 secret in the combiner, so
// the nonce, commitment and AEAD tag are all consistent with that secret
// (TSEAL-00080). The frozen vectors only swap the ephemeral of an honest
// envelope, where the combiner diverges anyway.
func sealWithZeroX25519(t *testing.T, pub *PublicKey, eph []byte, pt []byte) []byte {
	t.Helper()
	ssMLKEM, mlKemCT, err := osRandomness().mlkemEncaps(mustEK(t, pub))
	if err != nil {
		t.Fatal(err)
	}
	ssSession := hybridCombine(ssMLKEM, make([]byte, 32), mlKemCT, eph)
	kemCT := append(append([]byte{}, mlKemCT...), eph...)
	header := make([]byte, HeaderBytes)
	packHeader(header, 1_700_000_000_000, VariantOstrakonSeal, SuiteHybridX25519MLKEM1024AESGCM, 0, uint16(len(kemCT)), 0)
	sk, err := deriveSessionKeys(header, ssSession)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := newAEAD(SuiteHybridX25519MLKEM1024AESGCM, sk.kAEAD)
	if err != nil {
		t.Fatal(err)
	}
	aad := append(append([]byte{}, header...), kemCT...)
	sealed := aead.Seal(nil, sk.nonce, pt, aad)
	commit := utcCommit(sk.kCommit, header, kemCT, nil, sealed[:len(pt)])
	env := append(append([]byte{}, header...), kemCT...)
	env = append(env, sk.nonce...)
	env = append(env, sealed...)
	return append(env, commit...)
}

func mustEK(t *testing.T, pub *PublicKey) *mlkem.EncapsulationKey1024 {
	t.Helper()
	ek, err := mlkem.NewEncapsulationKey1024(pub.pk[:])
	if err != nil {
		t.Fatal(err)
	}
	return ek
}

// TestZeroValuePublicKeyIsBadKey: a PublicKey composite literal holds the
// all-zero ML-KEM-1024 key, whose shared secret anyone can compute; Encrypt
// and KeyID must refuse it (TSEAL-00080, review finding GO-2).
func TestZeroValuePublicKeyIsBadKey(t *testing.T) {
	for _, suite := range []uint8{SuiteMLKEM1024AESGCM, SuiteMLKEM1024ChaCha, SuiteHybridX25519MLKEM1024AESGCM} {
		pub := &PublicKey{suite: suite}
		if _, err := Encrypt([]byte("x"), pub, suite, nil, 1, 0); !errors.Is(err, ErrBadKey) {
			t.Fatalf("suite 0x%02x: Encrypt with zero-value key: got %v, want ErrBadKey", suite, err)
		}
		if _, err := KeyID(pub); !errors.Is(err, ErrBadKey) {
			t.Fatalf("suite 0x%02x: KeyID of zero-value key: got %v, want ErrBadKey", suite, err)
		}
	}
}

// TestCraftedLowOrderEphemeralIsErrDecrypt pins the cross-port rule that a
// low-order X25519 ephemeral is an authentication failure even when the
// sender built the envelope over the resulting all-zero secret (review
// finding RS-1; Go gets it from crypto/ecdh refusing the all-zero output).
func TestCraftedLowOrderEphemeralIsErrDecrypt(t *testing.T) {
	priv, pub, err := GenerateKeypair(SuiteHybridX25519MLKEM1024AESGCM)
	if err != nil {
		t.Fatal(err)
	}
	one := make([]byte, 32)
	one[0] = 1
	for _, eph := range [][]byte{make([]byte, 32), one} {
		env := sealWithZeroX25519(t, pub, eph, []byte("hi"))
		if _, err := Decrypt(env, priv, nil); !errors.Is(err, ErrDecrypt) {
			t.Fatalf("low-order ephemeral %x: got %v, want ErrDecrypt", eph[:2], err)
		}
	}
}
