// SPDX-License-Identifier: Apache-2.0

package sealv2

// Decapsulator identities (SPEC-v2.md 14, remediation V2.9 shape).
//
// crypto/hpke accepts a crypto.Decapsulator (and, for the hybrid KEM, an
// ecdh.KeyExchanger) as the private key, so HPKE OpenBase calls the custodian
// once per candidate stanza for the KEM step and runs the key schedule and the
// AEAD open locally. hpke.Open returns one error for every failure, so the
// custodian halves are wrapped per attempt to record whether the custodian
// itself failed: that, and only that, is ErrCustody.

import (
	"crypto"
	"crypto/ecdh"
	"crypto/hpke"
	"errors"
	"fmt"
)

// custodyState records a custodian failure during one HPKE open.
type custodyState struct{ err error }

type custodyDecapsulator struct {
	inner crypto.Decapsulator
	st    *custodyState
}

func (d custodyDecapsulator) Encapsulator() crypto.Encapsulator { return d.inner.Encapsulator() }

func (d custodyDecapsulator) Decapsulate(ct []byte) ([]byte, error) {
	ss, err := d.inner.Decapsulate(ct)
	if err != nil {
		d.st.err = err
		return nil, err
	}
	if len(ss) != sharedSecretLen {
		d.st.err = fmt.Errorf("custodian returned a %d-byte ML-KEM shared secret", len(ss))
		return nil, d.st.err
	}
	return ss, nil
}

type custodyKeyExchanger struct {
	inner ecdh.KeyExchanger
	st    *custodyState
}

func (k custodyKeyExchanger) Curve() ecdh.Curve          { return k.inner.Curve() }
func (k custodyKeyExchanger) PublicKey() *ecdh.PublicKey { return k.inner.PublicKey() }

func (k custodyKeyExchanger) ECDH(peer *ecdh.PublicKey) ([]byte, error) {
	ss, err := k.inner.ECDH(peer)
	if err != nil {
		k.st.err = err
		return nil, err
	}
	if len(ss) != p384SharedLen {
		k.st.err = fmt.Errorf("custodian returned a %d-byte P-384 shared secret", len(ss))
		return nil, k.st.err
	}
	return ss, nil
}

// hpkeKey returns the HPKE private key for one open attempt and, for a
// decapsulator identity, the state that records a custodian failure.
func (id *Identity) hpkeKey() (hpke.PrivateKey, *custodyState, error) {
	if id.custPQ == nil {
		return id.local, nil, nil
	}
	st := &custodyState{}
	pq := custodyDecapsulator{id.custPQ, st}
	var (
		k   hpke.PrivateKey
		err error
	)
	if id.profile == ProfileMLKEM1024 {
		k, err = hpke.NewMLKEMPrivateKey(pq)
	} else {
		k, err = hpke.NewHybridPrivateKey(pq, custodyKeyExchanger{id.custT, st})
	}
	if err != nil {
		return nil, nil, errf(ErrBadKey, "decapsulator identity: %v", err)
	}
	return k, st, nil
}

// validHybridPoint reports whether the P-384 half of a profile 0x02 HPKE_ENC
// is a valid uncompressed point. Checked before any custodian is called, so
// an invalid point is a failed candidate, never a custody failure
// (security-argument issue I2).
func validHybridPoint(enc []byte) bool {
	if len(enc) != mlkemCiphertext+p384PointLen {
		return false
	}
	_, err := ecdh.P384().NewPublicKey(enc[mlkemCiphertext:])
	return err == nil
}

var errCustodyNil = errors.New("custodian failed")

func custodyErr(st *custodyState) error {
	err := st.err
	if err == nil {
		err = errCustodyNil
	}
	return fmt.Errorf("%w: %v", ErrCustody, err)
}
