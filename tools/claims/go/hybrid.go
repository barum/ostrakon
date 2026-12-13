// SPDX-License-Identifier: Apache-2.0

//go:build ostrakon_testhooks

// The only file of the Go claims leg that names the classical half of OstrakonSeal hybrid suite
// 0x06 (X25519 beside ML-KEM-1024, from the pinned Go source crypto/ecdh). It re-derives suite 0x06
// envelopes independently of the port; it is test code for a frozen-legacy suite, not a new use.
package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/sha3"
	"fmt"
)

func hybridCombine(ssM, xSS, mlCT, ephPK, recipient []byte) []byte {
	msg := append([]byte("pqcrypt v1 hybrid combiner"), ssM...) // frozen v1 wire tag
	msg = append(append(append(msg, xSS...), mlCT...), ephPK...)
	msg = append(msg, recipient...) // empty for the real combiner
	return sha3.SumSHAKE256(msg, 32)
}

// hybridSession recomputes K_session of a suite 0x06 envelope from the 96-byte seed. With
// withRecipient the recipient X25519 public key is appended (an X-Wing-style variant).
func hybridSession(seed, kemCT []byte, withRecipient bool) []byte {
	dk, err := mlkem.NewDecapsulationKey1024(seed[:64])
	if err != nil {
		panic(err)
	}
	mlCT, ephPK := kemCT[:1568], kemCT[1568:]
	ssM, err := dk.Decapsulate(mlCT)
	if err != nil {
		panic(err)
	}
	x25519Priv, err := ecdh.X25519().NewPrivateKey(seed[64:96])
	if err != nil {
		panic(err)
	}
	eph, err := ecdh.X25519().NewPublicKey(ephPK)
	if err != nil {
		panic(err)
	}
	xSS, err := x25519Priv.ECDH(eph)
	if err != nil {
		panic(err)
	}
	var recipient []byte
	if withRecipient {
		recipient = x25519Priv.PublicKey().Bytes()
	}
	return hybridCombine(ssM, xSS, mlCT, ephPK, recipient)
}

// hybridEncapsKAT completes a derandomised suite 0x06 encapsulation from the recorded ephemeral.
func hybridEncapsKAT(seed, ssM, mlCT []byte, r rec) ([]byte, []byte) {
	recipient, err := ecdh.X25519().NewPrivateKey(seed[64:96])
	if err != nil {
		panic(err)
	}
	eph, err := ecdh.X25519().NewPrivateKey(r.hex("x25519_eph_sk_hex"))
	if err != nil {
		panic(err)
	}
	xSS, err := eph.ECDH(recipient.PublicKey())
	if err != nil {
		panic(err)
	}
	ephPK := eph.PublicKey().Bytes()
	return hybridCombine(ssM, xSS, mlCT, ephPK, nil), append(append([]byte(nil), mlCT...), ephPK...)
}

func init() {
	register("C-SEAL-009", func() Result {
		var f failures
		recs := decryptRecords("hybrid_decrypt.json", "hybrid_ad_binding.json")
		xwingOpened := 0
		for _, r := range recs {
			env := r.hex("envelope_hex")
			seed := r.hex("private_key_seed_hex")
			o := indepOpen(env, hybridSession(seed, splitEnv(env).kemCT, false))
			f.check(o.aead && o.commitOK && bytes.Equal(o.pt, r.hex("expected_plaintext_hex")), "%v not reproduced", r["name"])
			if x := indepOpen(env, hybridSession(seed, splitEnv(env).kemCT, true)); x.aead || x.commitOK {
				xwingOpened++
			}
		}
		f.check(len(recs) > 0, "no hybrid records")
		f.check(xwingOpened == 0, "%d envelopes also open with the recipient key hashed", xwingOpened)
		return res(verdictIf(f.ok()), fmt.Sprintf("%d suite 0x06 vector envelopes: K_session = SHAKE-256('pqcrypt v1 hybrid combiner' || ss_mlkem || x_ss || ml_kem_ct || x_eph_pk, 32) recomputed with stdlib crypto/mlkem, crypto/ecdh and crypto/sha3 opens every one byte-identically; hashing the recipient X25519 key as well (X-Wing style) opens %d of them. %s", len(recs), xwingOpened, f),
			"hybrid.go C-SEAL-009", "Confirms the own combiner (not X-Wing: the recipient X25519 public key is not an input, TSEAL-00086).")
	})
}
