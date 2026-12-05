// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/mldsa"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// testSeedHex is a TEST-ONLY seed. It is not, and must never become, a release key.
const testSeedHex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

const manifest = "0123abcd  ostrakon_id-0.9.0.tar.gz\n4567ef01  ostrakon-vectors-kit-1.tar.gz\n"

func testKey(t *testing.T) *mldsa.PrivateKey {
	t.Helper()
	sk, err := ParseSeed(testSeedHex)
	if err != nil {
		t.Fatal(err)
	}
	return sk
}

func TestSignVerifyRoundTrip(t *testing.T) {
	sk := testKey(t)
	sig, err := Sign(sk, sk.PublicKey(), []byte(manifest))
	if err != nil {
		t.Fatal(err)
	}
	if len(sig) != mldsa.MLDSA87SignatureSize {
		t.Fatalf("signature is %d bytes", len(sig))
	}
	if err := Verify(sk.PublicKey(), []byte(manifest), sig); err != nil {
		t.Fatal(err)
	}
	// Any change to the manifest fails.
	if Verify(sk.PublicKey(), []byte(strings.Replace(manifest, "0123", "0124", 1)), sig) == nil {
		t.Fatal("tampered manifest verified")
	}
	// Any change to the signature fails.
	bad := bytes.Clone(sig)
	bad[100] ^= 1
	if Verify(sk.PublicKey(), []byte(manifest), bad) == nil {
		t.Fatal("tampered signature verified")
	}
	if Verify(sk.PublicKey(), []byte(manifest), sig[:len(sig)-1]) == nil {
		t.Fatal("truncated signature verified")
	}
	// The context string is bound: a signature without it (or with another) does not verify.
	plain, err := sk.Sign(nil, []byte(manifest), nil)
	if err != nil {
		t.Fatal(err)
	}
	if Verify(sk.PublicKey(), []byte(manifest), plain) == nil {
		t.Fatal("context-free signature verified")
	}
	if err := mldsa.Verify(sk.PublicKey(), []byte(manifest), sig, nil); err == nil {
		t.Fatal("release signature verified without the context string")
	}
}

func TestSignRefusesForeignKey(t *testing.T) {
	sk := testKey(t)
	other, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Sign(sk, other.PublicKey(), []byte(manifest)); err == nil ||
		!strings.Contains(err.Error(), "does not match the published public key") {
		t.Fatalf("Sign with a seed that does not match -pub: err = %v", err)
	}
}

func TestParseSeed(t *testing.T) {
	for _, s := range []string{"", "   ", "zz", testSeedHex[:62], testSeedHex + "00"} {
		if _, err := ParseSeed(s); err == nil {
			t.Errorf("ParseSeed(%q) accepted", s)
		}
	}
	if _, err := ParseSeed("  " + testSeedHex + "\n"); err != nil {
		t.Errorf("whitespace around the seed: %v", err)
	}
}

func TestPublicKeyPEM(t *testing.T) {
	sk := testKey(t)
	p, err := MarshalPublicKeyPEM(sk.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	pk, err := ParsePublicKeyPEM(p)
	if err != nil {
		t.Fatal(err)
	}
	if !pk.Equal(sk.PublicKey()) {
		t.Fatal("PEM round trip changed the key")
	}
	if len(Fingerprint(pk)) != 64 {
		t.Fatal("fingerprint is not 32 bytes of hex")
	}

	// A different algorithm OID (id-ml-dsa-65) is refused.
	der, _ := asn1.Marshal(subjectPublicKeyInfo{
		Algorithm: algorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}},
		PublicKey: asn1.BitString{Bytes: sk.PublicKey().Bytes(), BitLength: 8 * mldsa.MLDSA87PublicKeySize},
	})
	if _, err := ParsePublicKeyPEM(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})); err == nil {
		t.Error("ML-DSA-65 OID accepted")
	}
	// Trailing data, a second block or the wrong block type are refused.
	for name, data := range map[string][]byte{
		"two blocks":   append(bytes.Clone(p), p...),
		"wrong type":   bytes.Replace(p, []byte("PUBLIC KEY"), []byte("PRIVATE KEY"), 2),
		"not PEM":      []byte("hello"),
		"short key":    pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: mustSPKI(t, sk.PublicKey().Bytes()[:100])}),
		"trailing DER": pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: append(mustSPKI(t, sk.PublicKey().Bytes()), 0)}),
	} {
		if _, err := ParsePublicKeyPEM(data); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func mustSPKI(t *testing.T, raw []byte) []byte {
	t.Helper()
	der, err := asn1.Marshal(subjectPublicKeyInfo{
		Algorithm: algorithmIdentifier{Algorithm: oidMLDSA87},
		PublicKey: asn1.BitString{Bytes: raw, BitLength: 8 * len(raw)},
	})
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// TestCLI drives keygen, pubkey, fingerprint, sign and verify end to end through run().
func TestCLI(t *testing.T) {
	dir := t.TempDir()
	pub := filepath.Join(dir, "release-mldsa87.pub.pem")
	in := filepath.Join(dir, "SHA256SUMS")
	sig := filepath.Join(dir, "SHA256SUMS.mldsa87.sig")
	if err := os.WriteFile(in, []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}

	var out, errb bytes.Buffer
	if err := run([]string{"keygen", "-pub", pub}, &out, &errb); err != nil {
		t.Fatal(err)
	}
	seed := strings.TrimSpace(out.String())
	if b, err := hex.DecodeString(seed); err != nil || len(b) != 32 {
		t.Fatalf("keygen stdout is not a hex seed: %q", seed)
	}
	if strings.Contains(errb.String(), seed) {
		t.Fatal("keygen leaked the seed to stderr")
	}
	t.Setenv("PQSIGN_TEST_SEED", seed)

	out.Reset()
	if err := run([]string{"pubkey", "-seed-env", "PQSIGN_TEST_SEED"}, &out, &errb); err != nil {
		t.Fatal(err)
	}
	if want, _ := os.ReadFile(pub); !bytes.Equal(out.Bytes(), want) {
		t.Fatal("pubkey does not reproduce the keygen public key")
	}

	if err := run([]string{"sign", "-seed-env", "PQSIGN_TEST_SEED", "-pub", pub, "-in", in, "-out", sig}, &out, &errb); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"verify", "-pub", pub, "-in", in, "-sig", sig}, &out, &errb); err != nil {
		t.Fatal(err)
	}

	// Signing with a seed that is not the published key fails and writes nothing.
	t.Setenv("PQSIGN_OTHER_SEED", testSeedHex)
	sig2 := filepath.Join(dir, "other.sig")
	if err := run([]string{"sign", "-seed-env", "PQSIGN_OTHER_SEED", "-pub", pub, "-in", in, "-out", sig2}, &out, &errb); err == nil {
		t.Fatal("sign with a foreign seed succeeded")
	}
	if _, err := os.Stat(sig2); err == nil {
		t.Fatal("a signature file was written for a foreign seed")
	}

	// Unset or empty seed variable fails clearly.
	t.Setenv("PQSIGN_EMPTY_SEED", "")
	if err := run([]string{"sign", "-seed-env", "PQSIGN_EMPTY_SEED", "-pub", pub, "-in", in, "-out", sig2}, &out, &errb); err == nil ||
		!strings.Contains(err.Error(), "unset or empty") {
		t.Fatalf("empty seed: err = %v", err)
	}

	// A modified manifest fails verification.
	if err := os.WriteFile(in, []byte(manifest+"deadbeef  extra\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"verify", "-pub", pub, "-in", in, "-sig", sig}, &out, &errb); err == nil {
		t.Fatal("verify accepted a modified manifest")
	}

	for _, args := range [][]string{{}, {"nope"}, {"verify", "extra"}, {"sign", "-in", in}} {
		if err := run(args, &out, &errb); err == nil {
			t.Errorf("run(%q) succeeded", args)
		}
	}
}

// TestOpenSSLInterop proves the documented OpenSSL 3.5+ verification command accepts pqsign
// signatures, and that pqsign accepts an OpenSSL ML-DSA-87 key and signature with the same
// context. Skipped when no OpenSSL with ML-DSA is on PATH unless OSTRAKON_PQSIGN_OPENSSL=require.
func TestOpenSSLInterop(t *testing.T) {
	openssl, err := exec.LookPath("openssl")
	if err == nil {
		if out, e := exec.Command(openssl, "list", "-signature-algorithms").CombinedOutput(); e != nil ||
			!strings.Contains(strings.ToUpper(string(out)), "ML-DSA-87") {
			err = os.ErrNotExist
		}
	}
	if err != nil {
		if os.Getenv("OSTRAKON_PQSIGN_OPENSSL") == "require" {
			t.Fatal("OpenSSL with ML-DSA-87 required but not found")
		}
		t.Skip("no OpenSSL with ML-DSA-87 on PATH")
	}
	dir := t.TempDir()
	in := filepath.Join(dir, "SHA256SUMS")
	if err := os.WriteFile(in, []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx := "context-string:" + SigningContext
	sh := func(args ...string) {
		t.Helper()
		if out, err := exec.Command(openssl, args...).CombinedOutput(); err != nil {
			t.Fatalf("openssl %v: %v\n%s", args, err, out)
		}
	}

	// pqsign signs, OpenSSL verifies (the command in README and SECURITY docs).
	sk := testKey(t)
	pubPEM, _ := MarshalPublicKeyPEM(sk.PublicKey())
	pub := filepath.Join(dir, "pub.pem")
	sig := filepath.Join(dir, "SHA256SUMS.mldsa87.sig")
	_ = os.WriteFile(pub, pubPEM, 0o644)
	s, err := Sign(sk, sk.PublicKey(), []byte(manifest))
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(sig, s, 0o644)
	sh("pkeyutl", "-verify", "-pubin", "-inkey", pub, "-rawin", "-in", in, "-sigfile", sig, "-pkeyopt", ctx)
	// ... and OpenSSL rejects it under another context.
	if exec.Command(openssl, "pkeyutl", "-verify", "-pubin", "-inkey", pub, "-rawin", "-in", in,
		"-sigfile", sig, "-pkeyopt", "context-string:other").Run() == nil {
		t.Fatal("OpenSSL accepted the signature under a different context")
	}

	// OpenSSL generates and signs, pqsign parses the key and verifies.
	key := filepath.Join(dir, "k.pem")
	opub := filepath.Join(dir, "opub.pem")
	osig := filepath.Join(dir, "o.sig")
	sh("genpkey", "-algorithm", "ML-DSA-87", "-out", key)
	sh("pkey", "-in", key, "-pubout", "-out", opub)
	sh("pkeyutl", "-sign", "-inkey", key, "-rawin", "-in", in, "-out", osig, "-pkeyopt", ctx)
	pemBytes, _ := os.ReadFile(opub)
	opk, err := ParsePublicKeyPEM(pemBytes)
	if err != nil {
		t.Fatalf("OpenSSL public key: %v", err)
	}
	ourPEM, _ := MarshalPublicKeyPEM(opk)
	if !bytes.Equal(ourPEM, pemBytes) {
		t.Fatal("pqsign's PEM encoding differs from OpenSSL's for the same key")
	}
	osigBytes, _ := os.ReadFile(osig)
	if err := Verify(opk, []byte(manifest), osigBytes); err != nil {
		t.Fatalf("OpenSSL signature: %v", err)
	}
}
