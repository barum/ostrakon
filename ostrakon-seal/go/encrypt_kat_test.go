// SPDX-License-Identifier: Apache-2.0

package ostrakonseal

// Byte-exact encrypt KATs (TSEAL-00063, remediation T7.3).
//
// ../conformance/vectors/unit/encrypt_kat.json fixes every encrypt input,
// including the ML-KEM-1024 encapsulation randomness m and, for suite 0x06,
// the X25519 ephemeral scalar, and pins the whole envelope produced by the
// Python reference. This test replays it through the unexported encrypt()
// seam with crypto/mlkem/mlkemtest (derandomised FIPS 203
// ML-KEM.Encaps_internal). Neither the seam nor mlkemtest is reachable from
// the exported API or from the conformance runner.

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

type encryptKAT struct {
	Name           string `json:"name"`
	Op             string `json:"op"`
	Suite          uint8  `json:"suite"`
	PublicKeyHex   string `json:"public_key_hex"`
	PlaintextHex   string `json:"plaintext_hex"`
	ADHex          string `json:"ad_hex"`
	TimestampMs    uint64 `json:"timestamp_ms"`
	Counter        uint16 `json:"counter"`
	MlkemMHex      string `json:"mlkem_m_hex"`
	X25519EphSkHex string `json:"x25519_eph_sk_hex"`
	ExpectedEnvHex string `json:"expected_envelope_hex"`
}

func katBytes(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex: %v", err)
	}
	return b
}

func TestEncryptKATByteExact(t *testing.T) {
	path := filepath.Join(katDir, "unit", "encrypt_kat.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var recs []encryptKAT
	if err := json.Unmarshal(raw, &recs); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	if len(recs) < 6 {
		t.Fatalf("only %d encrypt KAT records", len(recs))
	}
	hybrid := 0
	for _, r := range recs {
		t.Run(r.Name, func(t *testing.T) {
			if r.Op != "encrypt_kat" {
				t.Fatalf("op %q", r.Op)
			}
			pub, err := PublicKeyFromBytes(katBytes(t, r.PublicKeyHex), r.Suite)
			if err != nil {
				t.Fatalf("public key: %v", err)
			}
			m := katBytes(t, r.MlkemMHex)
			rnd := encapsRandomness{
				mlkemEncaps: func(ek *mlkem.EncapsulationKey1024) ([]byte, []byte, error) {
					return mlkemtest.Encapsulate1024(ek, m)
				},
				x25519Ephemeral: func() (*ecdh.PrivateKey, error) {
					t.Fatal("X25519 ephemeral drawn for a non-hybrid suite")
					return nil, nil
				},
			}
			if r.Suite == SuiteHybridX25519MLKEM1024AESGCM {
				hybrid++
				eph := katBytes(t, r.X25519EphSkHex)
				rnd.x25519Ephemeral = func() (*ecdh.PrivateKey, error) {
					return ecdh.X25519().NewPrivateKey(eph)
				}
			}
			env, err := encrypt(katBytes(t, r.PlaintextHex), pub, r.Suite, katBytes(t, r.ADHex),
				r.TimestampMs, r.Counter, rnd)
			if err != nil {
				t.Fatalf("encrypt: %v", err)
			}
			if want := katBytes(t, r.ExpectedEnvHex); !bytes.Equal(env, want) {
				t.Fatalf("envelope differs from the Python reference (%d vs %d bytes)", len(env), len(want))
			}
		})
	}
	if hybrid == 0 {
		t.Fatal("no hybrid 0x06 encrypt KAT record")
	}
}

// The public Encrypt draws fresh randomness: two envelopes of the same
// inputs never share a KEM ciphertext.
func TestEncryptFreshKEMRandomness(t *testing.T) {
	for _, suite := range []uint8{SuiteMLKEM1024AESGCM, SuiteHybridX25519MLKEM1024AESGCM} {
		_, pub, err := GenerateKeypair(suite)
		if err != nil {
			t.Fatal(err)
		}
		a, err := Encrypt([]byte("same"), pub, suite, nil, 1, 0)
		if err != nil {
			t.Fatal(err)
		}
		b, err := Encrypt([]byte("same"), pub, suite, nil, 1, 0)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(a[HeaderBytes:HeaderBytes+MLKem1024CTBytes], b[HeaderBytes:HeaderBytes+MLKem1024CTBytes]) {
			t.Fatalf("suite 0x%02x: ML-KEM ciphertext repeated", suite)
		}
	}
}

// A hybrid recipient key whose X25519 half is a low-order point is BadKey.
func TestEncryptHybridLowOrderX25519IsBadKey(t *testing.T) {
	_, pub, err := GenerateKeypair(SuiteHybridX25519MLKEM1024AESGCM)
	if err != nil {
		t.Fatal(err)
	}
	pk := pub.PublicBytes()
	for _, x := range [][]byte{make([]byte, 32), append([]byte{1}, make([]byte, 31)...)} {
		bad := append(append([]byte(nil), pk[:MLKem1024PKBytes]...), x...)
		bp, err := PublicKeyFromBytes(bad, SuiteHybridX25519MLKEM1024AESGCM)
		if err == nil {
			_, err = Encrypt([]byte("x"), bp, SuiteHybridX25519MLKEM1024AESGCM, nil, 1, 0)
		}
		if !errors.Is(err, ErrBadKey) {
			t.Fatalf("x25519 %x: got %v, want BadKey", x, err)
		}
	}
}
