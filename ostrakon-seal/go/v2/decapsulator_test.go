// SPDX-License-Identifier: Apache-2.0

package sealv2

// Decapsulator identities (SPEC-v2.md 14): a custodian holds the private key,
// HPKE calls it once per candidate stanza, and only a custodian failure is
// ErrCustody.

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"errors"
	"testing"
)

// countingDecap is a custodian shim around an in-memory ML-KEM-1024 key.
type countingDecap struct {
	dk    *mlkem.DecapsulationKey1024
	calls int
	fail  error
	reply func([]byte) []byte // rewrites the shared secret
}

func (d *countingDecap) Encapsulator() crypto.Encapsulator { return d.dk.EncapsulationKey() }

func (d *countingDecap) Decapsulate(ct []byte) ([]byte, error) {
	d.calls++
	if d.fail != nil {
		return nil, d.fail
	}
	ss, err := d.dk.Decapsulate(ct)
	if err == nil && d.reply != nil {
		ss = d.reply(ss)
	}
	return ss, err
}

// countingECDH is a custodian shim around an in-memory P-384 key.
type countingECDH struct {
	k     *ecdh.PrivateKey
	calls int
	fail  error
}

func (e *countingECDH) Curve() ecdh.Curve          { return e.k.Curve() }
func (e *countingECDH) PublicKey() *ecdh.PublicKey { return e.k.PublicKey() }
func (e *countingECDH) ECDH(p *ecdh.PublicKey) ([]byte, error) {
	e.calls++
	if e.fail != nil {
		return nil, e.fail
	}
	return e.k.ECDH(p)
}

func newCustodian(t *testing.T) (*countingDecap, *Identity) {
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		t.Fatal(err)
	}
	d := &countingDecap{dk: dk}
	id, err := NewDecapsulatorIdentity(d)
	if err != nil {
		t.Fatal(err)
	}
	return d, id
}

func newHybridCustodian(t *testing.T) (*countingDecap, *countingECDH, *Identity) {
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		t.Fatal(err)
	}
	k, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	d, e := &countingDecap{dk: dk}, &countingECDH{k: k}
	id, err := NewHybridDecapsulatorIdentity(d, e)
	if err != nil {
		t.Fatal(err)
	}
	return d, e, id
}

func TestDecapsulatorProfile01(t *testing.T) {
	f := ids(t)
	d, id := newCustodian(t)
	if !id.IsDecapsulator() || id.Seed() != nil {
		t.Fatal("identity kind")
	}
	m := rnd(2*chunk + 1)
	env, err := Seal(m, ProfileMLKEM1024, pks(f.A, id, f.B), testAD, nil)
	if err != nil {
		t.Fatal(err)
	}
	pt, r, err := Open(env, []*Identity{id}, testAD, nil)
	if err != nil || !bytes.Equal(pt, m) || !bytes.Equal(r.RecipientKID, id.PublicKey().KeyID()) {
		t.Fatal(err)
	}
	if d.calls != 1 {
		t.Fatalf("tagged envelope: %d custodian calls, want 1", d.calls)
	}
	// Anonymous: one call per stanza until one opens, at most NRECIP.
	d.calls = 0
	env, _ = Seal(m, ProfileMLKEM1024, pks(f.A, id, f.B), testAD, &SealOptions{Anonymous: true})
	if _, _, err := Open(env, []*Identity{id}, testAD, nil); err != nil {
		t.Fatal(err)
	}
	if d.calls < 1 || d.calls > 3 {
		t.Fatalf("anonymous: %d calls", d.calls)
	}
	// The same seed held locally and by a custodian open the same envelopes.
	local, err := NewIdentityFromSeed(ProfileMLKEM1024, d.dk.Bytes())
	if err != nil || !local.PublicKey().Equal(id.PublicKey()) {
		t.Fatal("seed/custodian key mismatch")
	}
	if _, _, err := Open(env, []*Identity{local}, testAD, nil); err != nil {
		t.Fatal(err)
	}
	// Rewrap through a custodian.
	env2, err := Rewrap(env, []*Identity{id}, pks(f.C))
	if err != nil {
		t.Fatal(err)
	}
	if pt, _, err := Open(env2, []*Identity{f.C}, testAD, nil); err != nil || !bytes.Equal(pt, m) {
		t.Fatal(err)
	}
}

func TestDecapsulatorCustodyErrors(t *testing.T) {
	f := ids(t)
	d, id := newCustodian(t)
	env, _ := Seal([]byte("m"), ProfileMLKEM1024, pks(f.A, id), testAD, nil)

	d.fail = errors.New("kms: access denied")
	_, _, err := Open(env, []*Identity{id}, testAD, nil)
	if !errors.Is(err, ErrCustody) || errors.Is(err, ErrDecrypt) || errors.Is(err, ErrBadKey) {
		t.Fatalf("custodian error: %v", err)
	}
	if _, err := Rewrap(env, []*Identity{id}, pks(f.B)); !errors.Is(err, ErrCustody) {
		t.Fatalf("rewrap: %v", err)
	}
	d.fail = nil

	for name, reply := range map[string]func([]byte) []byte{
		"short": func(ss []byte) []byte { return ss[:31] },
		"long":  func(ss []byte) []byte { return append(ss, 0) },
		"empty": func([]byte) []byte { return nil },
	} {
		d.reply = reply
		if _, _, err := Open(env, []*Identity{id}, testAD, nil); !errors.Is(err, ErrCustody) {
			t.Errorf("%s reply: %v", name, err)
		}
	}
	// A 32-byte but wrong secret is an authentication failure, not custody.
	d.reply = func(ss []byte) []byte { ss = bytes.Clone(ss); ss[0] ^= 1; return ss }
	if _, _, err := Open(env, []*Identity{id}, testAD, nil); err != ErrDecrypt {
		t.Errorf("wrong secret: %v", err)
	}
	d.reply = nil
	// Precedence: NoMatchingRecipient is decided before any custodian call.
	d.calls = 0
	envOther, _ := Seal([]byte("m"), ProfileMLKEM1024, pks(f.A), testAD, nil)
	if _, _, err := Open(envOther, []*Identity{id}, testAD, nil); !errors.Is(err, ErrNoMatchingRecipient) || d.calls != 0 {
		t.Errorf("no match: %v, %d calls", err, d.calls)
	}
}

func TestDecapsulatorConstruction(t *testing.T) {
	if _, err := NewDecapsulatorIdentity(nil); !errors.Is(err, ErrBadKey) {
		t.Error(err)
	}
	dk768, _ := mlkem.GenerateKey768()
	if _, err := NewDecapsulatorIdentity(dk768); !errors.Is(err, ErrBadKey) {
		t.Error("ML-KEM-768 accepted:", err)
	}
	if _, err := NewHybridDecapsulatorIdentity(dk768, nil); !errors.Is(err, ErrBadKey) {
		t.Error("nil key exchanger accepted:", err)
	}
	// (A key exchanger on another curve is refused by the t.Curve() check;
	// not exercised here so this file names no curve but P-384, per the
	// pq-invariant allow-list scope.)
}

func TestDecapsulatorProfile02(t *testing.T) {
	f := ids(t)
	d, e, id := newHybridCustodian(t)
	m := rnd(chunk + 5)
	env, err := Seal(m, ProfileMLKEM1024P384, pks(f.H, id), testAD, nil)
	if err != nil {
		t.Fatal(err)
	}
	if pt, _, err := Open(env, []*Identity{id}, testAD, nil); err != nil || !bytes.Equal(pt, m) {
		t.Fatal(err)
	}
	if d.calls != 1 || e.calls != 1 {
		t.Fatalf("calls: pq %d, t %d", d.calls, e.calls)
	}
	e.fail = errors.New("hsm: session closed")
	if _, _, err := Open(env, []*Identity{id}, testAD, nil); !errors.Is(err, ErrCustody) {
		t.Fatalf("ECDH custodian error: %v", err)
	}
	e.fail = nil
}

// TestDecapsulatorInvalidPointIsNotCustody covers security-argument issue I2:
// a profile 0x02 stanza whose P-384 point is invalid is a failed candidate
// (ErrDecrypt) decided before any custodian call, the same verdict a local
// identity gets, never the retryable ErrCustody.
func TestDecapsulatorInvalidPointIsNotCustody(t *testing.T) {
	d, e, id := newHybridCustodian(t)
	local := ids(t).H
	for _, who := range []*Identity{id, local} {
		env, _ := Seal([]byte("m"), ProfileMLKEM1024P384, pks(who), testAD, nil)
		const encOff = FixedLen + TagLen
		bad := bytes.Clone(env)
		bad[encOff+mlkemCiphertext+60] ^= 1 // P-384 Y coordinate: off the curve
		enc := bad[encOff : encOff+mlkemCiphertext+p384PointLen]
		if validHybridPoint(enc) {
			t.Fatal("test premise: point still valid")
		}
		copy(bad[FixedLen:], stanzaTag(who.PublicKey().Bytes(), enc)) // tag matches again
		d.calls, e.calls = 0, 0
		if _, _, err := Open(bad, []*Identity{who}, testAD, nil); err != ErrDecrypt {
			t.Fatalf("invalid point: %v", err)
		}
		if d.calls != 0 || e.calls != 0 {
			t.Fatalf("custodian called %d/%d times for an invalid point", d.calls, e.calls)
		}
	}
}
