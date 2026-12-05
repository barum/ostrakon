// SPDX-License-Identifier: Apache-2.0

package ostrakonseal

// Cross-port API and error consistency (TSEAL-00092, remediation T9.7).
// Mirrors python/test_ostrakon_seal.py::TestCrossPortConsistency and
// rust/tests/consistency.rs.

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/big"
	"testing"
)

// lowOrderX25519 returns the low-order X25519 encodings of the C reference's
// list (little-endian u), plus non-canonical forms and forms with the
// ignored top bit set.
func lowOrderX25519(t *testing.T) [][]byte {
	t.Helper()
	le := func(v *big.Int) []byte {
		b := make([]byte, 32)
		v.FillBytes(b)
		for i, j := 0, 31; i < j; i, j = i+1, j-1 {
			b[i], b[j] = b[j], b[i]
		}
		return b
	}
	p := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	top := new(big.Int).Lsh(big.NewInt(1), 255)
	out := [][]byte{
		make([]byte, 32),
		le(big.NewInt(1)),
		le(new(big.Int).Sub(p, big.NewInt(1))),
		le(p),
		le(new(big.Int).Add(p, big.NewInt(1))),
		le(top),
		le(new(big.Int).Add(top, big.NewInt(1))),
	}
	for _, h := range []string{
		"e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
		"5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
	} {
		b, err := hex.DecodeString(h)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, b)
	}
	return out
}

func TestMalformedPublicKeysAreBadKeyAtImport(t *testing.T) {
	for _, suite := range []uint8{SuiteMLKEM1024AESGCM, SuiteMLKEM1024ChaCha, SuiteHybridX25519MLKEM1024AESGCM} {
		_, pub, err := GenerateKeypair(suite)
		if err != nil {
			t.Fatal(err)
		}
		pk := pub.PublicBytes()
		if _, err := PublicKeyFromBytes(pk, suite); err != nil {
			t.Fatalf("suite 0x%02x: valid key refused: %v", suite, err)
		}
		bad := [][]byte{pk[:len(pk)-1], append(append([]byte(nil), pk...), 0), bytes.Repeat([]byte{0xff}, len(pk))}
		if isHybrid(suite) {
			for _, u := range lowOrderX25519(t) {
				bad = append(bad, append(append([]byte(nil), pk[:MLKem1024PKBytes]...), u...))
			}
		}
		for i, b := range bad {
			if _, err := PublicKeyFromBytes(b, suite); !errors.Is(err, ErrBadKey) {
				t.Fatalf("suite 0x%02x case %d: got %v, want ErrBadKey", suite, i, err)
			}
		}
	}
}

func TestKeySuiteIsAccessorOnly(t *testing.T) {
	priv, pub, err := GenerateKeypair(SuiteHybridX25519MLKEM1024AESGCM)
	if err != nil {
		t.Fatal(err)
	}
	if pub.Suite() != SuiteHybridX25519MLKEM1024AESGCM || priv.Suite() != SuiteHybridX25519MLKEM1024AESGCM {
		t.Fatalf("Suite(): pub 0x%02x priv 0x%02x", pub.Suite(), priv.Suite())
	}
}

// GO-4: a key that does not fit its own suite is ErrBadKey before any KEM
// work, never folded into ErrDecrypt. Only reachable from inside the package.
func TestHybridPrivateKeyWithoutX25519IsBadKey(t *testing.T) {
	priv, pub, err := GenerateKeypair(SuiteHybridX25519MLKEM1024AESGCM)
	if err != nil {
		t.Fatal(err)
	}
	env, err := Encrypt([]byte("x"), pub, SuiteHybridX25519MLKEM1024AESGCM, nil, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	broken := &PrivateKey{seed: priv.seed, dk: priv.dk, suite: SuiteHybridX25519MLKEM1024AESGCM}
	if _, err := Decrypt(env, broken, nil); !errors.Is(err, ErrBadKey) {
		t.Fatalf("got %v, want ErrBadKey", err)
	}
}

// seal-interop-matrix-11: the private-key suite check precedes the
// envelope-length check (whitepaper §9 steps 5 and 6).
func TestDoubleFaultTruncatedAndKeySuiteMismatchIsBadKey(t *testing.T) {
	_, pub, err := GenerateKeypair(SuiteMLKEM1024ChaCha)
	if err != nil {
		t.Fatal(err)
	}
	privAES, _, err := GenerateKeypair(SuiteMLKEM1024AESGCM)
	if err != nil {
		t.Fatal(err)
	}
	env, err := Encrypt([]byte("x"), pub, SuiteMLKEM1024ChaCha, nil, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, cut := range []int{900, len(env) - 1} {
		if _, err := Decrypt(env[:cut], privAES, nil); !errors.Is(err, ErrBadKey) {
			t.Fatalf("cut %d: got %v, want ErrBadKey", cut, err)
		}
	}
}

// GO-9: the decode-side plaintext cap. A real 4 GiB envelope is too large
// for a unit test; checkAEADCTLen is the check openEnvelope runs.
func TestDecodeSidePlaintextCap(t *testing.T) {
	if err := checkAEADCTLen(MaxPlaintext); err != nil {
		t.Fatalf("at the cap: %v", err)
	}
	if err := checkAEADCTLen(MaxPlaintext + 1); !errors.Is(err, ErrInvalidLength) {
		t.Fatalf("above the cap: got %v, want ErrInvalidLength", err)
	}
}

// GO-8: TS = 0 is written as given; TimestampNow reads the clock.
func TestTimestampSentinel(t *testing.T) {
	_, pub, err := GenerateKeypair(SuiteMLKEM1024AESGCM)
	if err != nil {
		t.Fatal(err)
	}
	env, err := Encrypt([]byte("x"), pub, SuiteMLKEM1024AESGCM, nil, 0, 3)
	if err != nil {
		t.Fatal(err)
	}
	if h, _ := PeekHeader(env); h.TimestampMs != 0 || h.Counter != 3 {
		t.Fatalf("explicit 0: got ts %d ctr %d", h.TimestampMs, h.Counter)
	}
	setNowMsForTesting(1_700_000_000_123)
	defer setNowMsForTesting(0)
	env, err = Encrypt([]byte("x"), pub, SuiteMLKEM1024AESGCM, nil, TimestampNow, 0)
	if err != nil {
		t.Fatal(err)
	}
	if h, _ := PeekHeader(env); h.TimestampMs != 1_700_000_000_123 {
		t.Fatalf("TimestampNow: got ts %d", h.TimestampMs)
	}
	for _, ts := range []uint64{MaxTimestampMS + 1, TimestampNow - 1} {
		if _, err := Encrypt([]byte("x"), pub, SuiteMLKEM1024AESGCM, nil, ts, 0); !errors.Is(err, ErrInvalidLength) {
			t.Fatalf("ts %d: got %v, want ErrInvalidLength", ts, err)
		}
	}
}

// packaging-api-8: the default path never repeats (TS, CTR).
func TestEncryptDefaultAdvancesTheSender(t *testing.T) {
	_, pub, err := GenerateKeypair(SuiteMLKEM1024ChaCha)
	if err != nil {
		t.Fatal(err)
	}
	setNowMsForTesting(1_700_000_000_000)
	defer setNowMsForTesting(0)
	seen := map[[8]byte]bool{}
	for i := 0; i < 4; i++ {
		env, err := EncryptDefault([]byte("x"), pub, SuiteMLKEM1024ChaCha, nil)
		if err != nil {
			t.Fatal(err)
		}
		var k [8]byte
		copy(k[:6], env[:6])
		binary.BigEndian.PutUint16(k[6:], binary.BigEndian.Uint16(env[8:10]))
		if seen[k] {
			t.Fatalf("envelope %d repeats (TS, CTR)", i)
		}
		seen[k] = true
		if env[7] != SuiteMLKEM1024ChaCha {
			t.Fatalf("suite byte 0x%02x", env[7])
		}
	}
	if _, err := EncryptDefault([]byte("x"), pub, SuiteMLKEM1024AESGCM, nil); !errors.Is(err, ErrBadKey) {
		t.Fatalf("suite mismatch: got %v, want ErrBadKey", err)
	}
}
