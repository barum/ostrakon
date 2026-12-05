// SPDX-License-Identifier: Apache-2.0

// Command pqsign signs and verifies Ostrakon release digest manifests (SHA256SUMS) with
// ML-DSA-87 (FIPS 204), next to the classical GitHub build-provenance attestations
// (TESS-00072, remediation task TPQ.4).
//
// It uses only the Go standard library (crypto/mldsa); no third-party dependency.
//
//	pqsign keygen  -pub FILE                    new key: public key PEM to FILE, seed (hex) to stdout
//	pqsign pubkey  -seed-env NAME               public key PEM derived from the seed in $NAME
//	pqsign sign    -seed-env NAME -pub FILE -in MANIFEST -out SIG
//	pqsign verify  -pub FILE -in MANIFEST -sig SIG
//	pqsign fingerprint -pub FILE                SHA-256 of the raw public key (key id)
//
// Signatures are pure ML-DSA-87 (no pre-hash) over the manifest bytes with the FIPS 204 context
// string SigningContext, so a release key signature cannot be replayed as a signature for
// another purpose. The signature file is the raw 4627-byte signature; the public key is a PEM
// SubjectPublicKeyInfo (RFC 9881, OID id-ml-dsa-87), so OpenSSL 3.5+ verifies it as well:
//
//	openssl pkeyutl -verify -pubin -inkey release-mldsa87.pub.pem -rawin -in SHA256SUMS \
//	  -sigfile SHA256SUMS.mldsa87.sig -pkeyopt "context-string:ostrakon release SHA256SUMS v1"
//
// The private key is the 32-byte FIPS 204 seed, hex-encoded, read only from an environment
// variable (never from argv or a file), so CI can hold it as a repository secret.
package main

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
)

// SigningContext is the FIPS 204 context string bound into every release signature. Changing it
// invalidates every published signature; a new purpose gets a new string.
const SigningContext = "ostrakon release SHA256SUMS v1"

// oidMLDSA87 is id-ml-dsa-87 (2.16.840.1.101.3.4.3.19), RFC 9881.
var oidMLDSA87 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}

type algorithmIdentifier struct {
	Algorithm asn1.ObjectIdentifier
}

type subjectPublicKeyInfo struct {
	Algorithm algorithmIdentifier
	PublicKey asn1.BitString
}

// MarshalPublicKeyPEM encodes pk as a PEM "PUBLIC KEY" (SubjectPublicKeyInfo, parameters absent).
func MarshalPublicKeyPEM(pk *mldsa.PublicKey) ([]byte, error) {
	if pk.Parameters() != mldsa.MLDSA87() {
		return nil, fmt.Errorf("public key is %s, want ML-DSA-87", pk.Parameters())
	}
	raw := pk.Bytes()
	der, err := asn1.Marshal(subjectPublicKeyInfo{
		Algorithm: algorithmIdentifier{Algorithm: oidMLDSA87},
		PublicKey: asn1.BitString{Bytes: raw, BitLength: 8 * len(raw)},
	})
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

// ParsePublicKeyPEM decodes exactly one PEM "PUBLIC KEY" holding an ML-DSA-87 key.
func ParsePublicKeyPEM(data []byte) (*mldsa.PublicKey, error) {
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, errors.New("no PEM PUBLIC KEY block")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("trailing data after the PEM block")
	}
	var spki subjectPublicKeyInfo
	tail, err := asn1.Unmarshal(block.Bytes, &spki)
	if err != nil {
		return nil, fmt.Errorf("SubjectPublicKeyInfo: %w", err)
	}
	if len(tail) != 0 {
		return nil, errors.New("trailing data after SubjectPublicKeyInfo")
	}
	if !spki.Algorithm.Algorithm.Equal(oidMLDSA87) {
		return nil, fmt.Errorf("algorithm %v is not id-ml-dsa-87", spki.Algorithm.Algorithm)
	}
	if spki.PublicKey.BitLength != 8*len(spki.PublicKey.Bytes) {
		return nil, errors.New("public key BIT STRING has unused bits")
	}
	return mldsa.NewPublicKey(mldsa.MLDSA87(), spki.PublicKey.Bytes)
}

// Fingerprint is the key id: lowercase hex SHA-256 of the raw public key encoding.
func Fingerprint(pk *mldsa.PublicKey) string {
	sum := sha256.Sum256(pk.Bytes())
	return hex.EncodeToString(sum[:])
}

// ParseSeed decodes a hex-encoded 32-byte FIPS 204 seed (surrounding whitespace ignored).
func ParseSeed(s string) (*mldsa.PrivateKey, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("seed is empty")
	}
	seed, err := hex.DecodeString(s)
	if err != nil {
		return nil, errors.New("seed is not hex")
	}
	defer clear(seed)
	if len(seed) != mldsa.PrivateKeySize {
		return nil, fmt.Errorf("seed is %d bytes, want %d", len(seed), mldsa.PrivateKeySize)
	}
	return mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
}

// Sign signs manifest with sk after checking that sk belongs to the published key pub, and
// verifies the result before returning it.
func Sign(sk *mldsa.PrivateKey, pub *mldsa.PublicKey, manifest []byte) ([]byte, error) {
	if !sk.PublicKey().Equal(pub) {
		return nil, fmt.Errorf("signing seed does not match the published public key %s (derived key %s)",
			Fingerprint(pub), Fingerprint(sk.PublicKey()))
	}
	sig, err := sk.Sign(nil, manifest, &mldsa.Options{Context: SigningContext})
	if err != nil {
		return nil, err
	}
	if err := Verify(pub, manifest, sig); err != nil {
		return nil, fmt.Errorf("fresh signature does not verify: %w", err)
	}
	return sig, nil
}

// Verify checks sig over manifest under pub and SigningContext.
func Verify(pub *mldsa.PublicKey, manifest, sig []byte) error {
	if len(sig) != mldsa.MLDSA87SignatureSize {
		return fmt.Errorf("signature is %d bytes, want %d", len(sig), mldsa.MLDSA87SignatureSize)
	}
	return mldsa.Verify(pub, manifest, sig, &mldsa.Options{Context: SigningContext})
}

func seedFromEnv(name string) (*mldsa.PrivateKey, error) {
	if name == "" {
		return nil, errors.New("-seed-env is required")
	}
	v, ok := os.LookupEnv(name)
	if !ok || strings.TrimSpace(v) == "" {
		return nil, fmt.Errorf("environment variable %s is unset or empty", name)
	}
	sk, err := ParseSeed(v)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return sk, nil
}

func readPub(path string) (*mldsa.PublicKey, error) {
	if path == "" {
		return nil, errors.New("-pub is required")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pk, err := ParsePublicKeyPEM(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return pk, nil
}

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: pqsign keygen|pubkey|sign|verify|fingerprint [flags]")
	}
	fs := flag.NewFlagSet("pqsign "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	pubPath := fs.String("pub", "", "ML-DSA-87 public key, PEM SubjectPublicKeyInfo")
	seedEnv := fs.String("seed-env", "", "environment variable holding the hex 32-byte seed")
	in := fs.String("in", "", "manifest to sign or verify (SHA256SUMS)")
	out := fs.String("out", "", "signature output file")
	sigPath := fs.String("sig", "", "signature file to verify")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %v", fs.Args())
	}

	switch args[0] {
	case "keygen":
		if *pubPath == "" {
			return errors.New("-pub is required")
		}
		sk, err := mldsa.GenerateKey(mldsa.MLDSA87())
		if err != nil {
			return err
		}
		p, err := MarshalPublicKeyPEM(sk.PublicKey())
		if err != nil {
			return err
		}
		if err := os.WriteFile(*pubPath, p, 0o644); err != nil {
			return err
		}
		seed := sk.Bytes()
		defer clear(seed)
		fmt.Fprintf(stderr, "pqsign: wrote %s (key id %s); the seed follows on stdout: store it as the repository secret and nowhere else\n",
			*pubPath, Fingerprint(sk.PublicKey()))
		_, err = fmt.Fprintln(stdout, hex.EncodeToString(seed))
		return err
	case "pubkey":
		sk, err := seedFromEnv(*seedEnv)
		if err != nil {
			return err
		}
		p, err := MarshalPublicKeyPEM(sk.PublicKey())
		if err != nil {
			return err
		}
		_, err = stdout.Write(p)
		return err
	case "fingerprint":
		pk, err := readPub(*pubPath)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(stdout, Fingerprint(pk))
		return err
	case "sign":
		if *in == "" || *out == "" {
			return errors.New("-in and -out are required")
		}
		pk, err := readPub(*pubPath)
		if err != nil {
			return err
		}
		sk, err := seedFromEnv(*seedEnv)
		if err != nil {
			return err
		}
		manifest, err := os.ReadFile(*in)
		if err != nil {
			return err
		}
		sig, err := Sign(sk, pk, manifest)
		if err != nil {
			return err
		}
		if err := os.WriteFile(*out, sig, 0o644); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "signed %s with ML-DSA-87 key %s -> %s\n", *in, Fingerprint(pk), *out)
		return nil
	case "verify":
		if *in == "" || *sigPath == "" {
			return errors.New("-in and -sig are required")
		}
		pk, err := readPub(*pubPath)
		if err != nil {
			return err
		}
		manifest, err := os.ReadFile(*in)
		if err != nil {
			return err
		}
		sig, err := os.ReadFile(*sigPath)
		if err != nil {
			return err
		}
		if err := Verify(pk, manifest, sig); err != nil {
			return fmt.Errorf("BAD signature on %s: %w", *in, err)
		}
		fmt.Fprintf(stdout, "OK: %s is signed by ML-DSA-87 key %s\n", *in, Fingerprint(pk))
		return nil
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "pqsign:", err)
		os.Exit(1)
	}
}
