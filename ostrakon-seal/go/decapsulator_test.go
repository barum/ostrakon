// SPDX-License-Identifier: Apache-2.0

// Tests for DecryptWith, the decapsulator interface (TSEAL-00059, remediation
// T6.5). The shim test runs every frozen decrypt-class KAT record through a
// decapsulate-only key.
package ostrakonseal

import (
	"crypto"
	"crypto/mlkem"
	"errors"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// shimDecapsulator exposes an ML-KEM-1024 key only through
// crypto.Decapsulator and counts the calls that reach it.
type shimDecapsulator struct {
	dk    *mlkem.DecapsulationKey1024
	calls int
	err   error
	ss    []byte // when non-nil, returned instead of decapsulating
}

func (s *shimDecapsulator) Encapsulator() crypto.Encapsulator { return s.dk.EncapsulationKey() }

func (s *shimDecapsulator) Decapsulate(ct []byte) ([]byte, error) {
	s.calls++
	if s.err != nil {
		return nil, s.err
	}
	if s.ss != nil {
		return s.ss, nil
	}
	return s.dk.Decapsulate(ct)
}

func newShim(t *testing.T, seed []byte) *shimDecapsulator {
	t.Helper()
	dk, err := mlkem.NewDecapsulationKey1024(seed[:MLKem1024SeedBytes])
	if err != nil {
		t.Fatalf("seed: %v", err)
	}
	return &shimDecapsulator{dk: dk}
}

var errorKinds = map[string]error{
	"DECRYPT_FAILED":  ErrDecrypt,
	"INVALID_LEN":     ErrInvalidLength,
	"UNKNOWN_VARIANT": ErrUnknownVariant,
	"UNKNOWN_SUITE":   ErrUnknownSuite,
	"BAD_KEY":         ErrBadKey,
}

func TestDecryptWithEveryFrozenDecryptVector(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(katDir, "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no vectors under %s: %v", katDir, err)
	}
	sort.Strings(files)
	n := 0
	for _, f := range files {
		for _, r := range loadVectors(t, filepath.Base(f)) {
			if r.Op != "decrypt" && r.Op != "decrypt_should_fail" {
				continue
			}
			n++
			label := strings.TrimSuffix(filepath.Base(f), ".json") + ":" + r.Name
			suite := uint8(SuiteMLKEM1024AESGCM)
			if r.Suite != 0 {
				suite = uint8(r.Suite)
			}
			env := mustHex(t, r.EnvelopeHex)
			ad := mustHex(t, r.ExpectedADHex)
			var shim *shimDecapsulator
			if r.PrivateKeySeed != "" {
				shim = newShim(t, mustHex(t, r.PrivateKeySeed))
			} else {
				shim = &shimDecapsulator{err: errors.New("keyless record reached the decapsulator")}
			}
			pt, err := DecryptWith(env, shim, suite, ad)
			switch {
			case isHybrid(suite):
				if !errors.Is(err, ErrBadKey) || shim.calls != 0 {
					t.Errorf("%s: hybrid want ErrBadKey with no calls, got %v (%d calls)", label, err, shim.calls)
				}
			case r.Op == "decrypt":
				if err != nil {
					t.Errorf("%s: %v", label, err)
				} else if string(pt) != string(mustHex(t, r.ExpectedPTHex)) {
					t.Errorf("%s: plaintext mismatch", label)
				}
				if shim.calls != 1 {
					t.Errorf("%s: %d decapsulate calls, want 1", label, shim.calls)
				}
			default:
				kind := r.ErrorKind
				if kind == "" {
					kind = "DECRYPT_FAILED"
				}
				want := errorKinds[kind]
				if !errors.Is(err, want) {
					t.Errorf("%s: want %v, got %v", label, want, err)
				}
				if errors.Is(err, ErrCustody) {
					t.Errorf("%s: custody error on a frozen record: %v", label, err)
				}
				if want != ErrDecrypt && shim.calls != 0 {
					t.Errorf("%s: structural reject reached the decapsulator", label)
				}
			}
		}
	}
	if n < 39 { // frozen decrypt-class records at TSEAL-00059 (append-only)
		t.Fatalf("only %d decrypt-class records", n)
	}
}

func TestDecryptWithRoundtrip(t *testing.T) {
	for _, suite := range []uint8{SuiteMLKEM1024AESGCM, SuiteMLKEM1024ChaCha} {
		priv, pub, err := GenerateKeypair(suite)
		if err != nil {
			t.Fatal(err)
		}
		ad := []byte("ostrakon-id-like-ad-0123456789abcdefghijk")
		env, err := Encrypt([]byte("custody"), pub, suite, ad, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		shim := newShim(t, priv.Seed())
		pt, err := DecryptWith(env, shim, suite, ad)
		if err != nil || string(pt) != "custody" {
			t.Fatalf("suite 0x%02x: %q %v", suite, pt, err)
		}
		// A *mlkem.DecapsulationKey1024 is itself a crypto.Decapsulator.
		if _, err := DecryptWith(env, shim.dk, suite, ad); err != nil {
			t.Fatalf("mlkem key as decapsulator: %v", err)
		}
		if _, err := DecryptWith(env, shim, suite, []byte("other")); !errors.Is(err, ErrDecrypt) {
			t.Fatalf("wrong AD: %v", err)
		}
	}
}

func TestDecryptWithCustodyFailure(t *testing.T) {
	priv, pub, _ := GenerateKeypair(SuiteMLKEM1024AESGCM)
	env, _ := Encrypt([]byte("x"), pub, SuiteMLKEM1024AESGCM, nil, 0, 0)
	kmsDown := errors.New("kms unreachable")
	shim := newShim(t, priv.Seed())
	shim.err = kmsDown
	_, err := DecryptWith(env, shim, SuiteMLKEM1024AESGCM, nil)
	if !errors.Is(err, ErrCustody) || !errors.Is(err, kmsDown) {
		t.Fatalf("want ErrCustody wrapping the custodian error, got %v", err)
	}
	if errors.Is(err, ErrDecrypt) || errors.Is(err, ErrBadKey) {
		t.Fatalf("custody error must be its own class: %v", err)
	}
	for _, n := range []int{0, 31, 33} {
		shim := newShim(t, priv.Seed())
		shim.ss = make([]byte, n)
		if _, err := DecryptWith(env, shim, SuiteMLKEM1024AESGCM, nil); !errors.Is(err, ErrCustody) {
			t.Fatalf("%d-byte secret: want ErrCustody, got %v", n, err)
		}
	}
}

func TestDecryptWithWrongKeyIsAuthClass(t *testing.T) {
	_, pub, _ := GenerateKeypair(SuiteMLKEM1024AESGCM)
	other, _, _ := GenerateKeypair(SuiteMLKEM1024AESGCM)
	env, _ := Encrypt([]byte("x"), pub, SuiteMLKEM1024AESGCM, nil, 0, 0)
	if _, err := DecryptWith(env, newShim(t, other.Seed()), SuiteMLKEM1024AESGCM, nil); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("want ErrDecrypt, got %v", err)
	}
}

func TestDecryptWithSuiteChecks(t *testing.T) {
	priv, pub, _ := GenerateKeypair(SuiteMLKEM1024AESGCM)
	env, _ := Encrypt([]byte("x"), pub, SuiteMLKEM1024AESGCM, nil, 0, 0)
	shim := newShim(t, priv.Seed())
	if _, err := DecryptWith(env, shim, SuiteMLKEM1024ChaCha, nil); !errors.Is(err, ErrBadKey) {
		t.Fatalf("suite mismatch: %v", err)
	}
	if _, err := DecryptWith(env, shim, SuiteHybridX25519MLKEM1024AESGCM, nil); !errors.Is(err, ErrBadKey) {
		t.Fatalf("hybrid: %v", err)
	}
	if _, err := DecryptWith(env, shim, 0x03, nil); !errors.Is(err, ErrUnknownSuite) {
		t.Fatalf("unallocated: %v", err)
	}
	if _, err := DecryptWith(env, nil, SuiteMLKEM1024AESGCM, nil); !errors.Is(err, ErrBadKey) {
		t.Fatalf("nil decapsulator: %v", err)
	}
	if shim.calls != 0 {
		t.Fatalf("decapsulator reached on a rejected call")
	}
}
