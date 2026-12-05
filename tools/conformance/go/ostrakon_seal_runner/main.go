// SPDX-License-Identifier: Apache-2.0

// ostrakon_seal_runner — Go conformance runner for OstrakonSeal KAT vectors.
//
// Reads a vectors.json with OstrakonSeal op records and emits PASS/FAIL/SKIP
// lines the harness aggregates. Mirrors tools/conformance/c/ostrakon_seal_runner.c.
//
// Usage: ostrakon_seal_runner <vectors.json>
//
//	ostrakon_seal_runner --v2-seal <cases.json>   (cross-port matrix, see v2.go)
package main

import (
	"bytes"
	"crypto/hmac"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"os"

	ostrakonseal "github.com/barum/ostrakon/ostrakon-seal/go"
	"golang.org/x/crypto/sha3"
)

type Record struct {
	Name                 string `json:"name"`
	Op                   string `json:"op"`
	Suite                *byte  `json:"suite,omitempty"`
	PrivateKeySeedHex    string `json:"private_key_seed_hex,omitempty"`
	PrivateKeyHex        string `json:"private_key_hex,omitempty"`
	PublicKeyHex         string `json:"public_key_hex,omitempty"`
	ExpectedPublicKeyHex string `json:"expected_public_key_hex,omitempty"`
	ExpectedKeyIDHex     string `json:"expected_key_id_hex,omitempty"`
	KeyIDHintHex         string `json:"key_id_hint_hex,omitempty"`
	Pkcs8PrefixHex       string `json:"pkcs8_prefix_hex,omitempty"`
	Pkcs8Hex             string `json:"pkcs8_hex,omitempty"`
	EnvelopeHex          string `json:"envelope_hex,omitempty"`
	HeaderHex            string `json:"header_hex,omitempty"`
	ExpectedADHex        string `json:"expected_ad_hex,omitempty"`
	ExpectedPlaintextHex string `json:"expected_plaintext_hex,omitempty"`
	ExpectedCommitHex    string `json:"expected_commit_hex,omitempty"`
	KCommitHex           string `json:"k_commit_hex,omitempty"`
	KemCtHex             string `json:"kem_ct_hex,omitempty"`
	ADHex                string `json:"ad_hex,omitempty"`
	AeadCtHex            string `json:"aead_ct_hex,omitempty"`
	MinMs                uint64 `json:"min_ms,omitempty"`
	PlaintextHex         string `json:"plaintext_hex,omitempty"`
	TimestampMs          uint64 `json:"timestamp_ms,omitempty"`
	Counter              uint16 `json:"counter,omitempty"`
	PublicKeySuite       *byte  `json:"public_key_suite,omitempty"`
	ErrorKind            string `json:"error_kind,omitempty"`
	Expected             any    `json:"expected,omitempty"`
}

// dispatch outcome statuses.
const (
	statusPass = "PASS"
	statusFail = "FAIL"
	statusSkip = "SKIP"
)

func unhex(s string) []byte {
	if s == "" {
		return nil
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil
	}
	return b
}

func suiteOf(r Record) byte {
	if r.Suite != nil {
		return *r.Suite
	}
	return ostrakonseal.SuiteMLKEM1024AESGCM
}

// errorKind maps the Go error taxonomy to the vector schema's error_kind enum
// (TESS-00007 / TP-022). The harness asserts this per should-fail record so the
// normative BAD_KEY-vs-auth-class distinction is mechanically enforced.
func errorKind(err error) string {
	switch {
	case errors.Is(err, ostrakonseal.ErrUnknownVariant):
		return "UNKNOWN_VARIANT"
	case errors.Is(err, ostrakonseal.ErrUnknownSuite):
		return "UNKNOWN_SUITE"
	case errors.Is(err, ostrakonseal.ErrInvalidLength):
		return "INVALID_LEN"
	case errors.Is(err, ostrakonseal.ErrBadKey):
		return "BAD_KEY"
	case errors.Is(err, ostrakonseal.ErrDecrypt):
		return "DECRYPT_FAILED"
	default:
		return "<unmapped>"
	}
}

// checkErrorKind asserts the record's error_kind against the observed error
// (no-op when the vector carries no error_kind).
func checkErrorKind(r Record, err error) (string, string) {
	if r.ErrorKind == "" {
		return statusPass, ""
	}
	if got := errorKind(err); got != r.ErrorKind {
		return statusFail, fmt.Sprintf("error_kind got=%s want=%s", got, r.ErrorKind)
	}
	return statusPass, ""
}

func runDecrypt(r Record, shouldFail bool) (string, string) {
	seed := unhex(r.PrivateKeySeedHex)
	// 64 bytes = ML-KEM-1024 (suites 0x01/0x02); 96 bytes = hybrid (suite 0x06).
	if len(seed) != 64 && len(seed) != 96 {
		return statusFail, "bad private_key_seed_hex length"
	}
	priv, _, err := ostrakonseal.GenerateKeypairFromSeed(seed, suiteOf(r))
	if err != nil {
		return statusFail, "keygen from seed failed"
	}
	env := unhex(r.EnvelopeHex)
	ad := unhex(r.ExpectedADHex)
	pt, err := ostrakonseal.Decrypt(env, priv, ad)
	if shouldFail {
		if err == nil {
			return statusFail, "expected failure, got success"
		}
		return checkErrorKind(r, err)
	}
	if err != nil {
		return statusFail, "decrypt error: " + err.Error()
	}
	expected := unhex(r.ExpectedPlaintextHex)
	if len(pt) != len(expected) {
		return statusFail, "plaintext length mismatch"
	}
	for i := range pt {
		if pt[i] != expected[i] {
			return statusFail, "plaintext mismatch"
		}
	}
	return statusPass, ""
}

func runPeekHeader(r Record) (string, string) {
	hdr := unhex(r.HeaderHex)
	if len(hdr) < 16 {
		return statusFail, "bad header_hex"
	}
	// Pad with zeros so the structural checks have something to read.
	padded := make([]byte, 16+1700)
	copy(padded, hdr[:16])
	h, err := ostrakonseal.PeekHeader(padded)
	if err != nil {
		return statusFail, "peek_header error: " + err.Error()
	}
	expMap, ok := r.Expected.(map[string]any)
	if !ok {
		return statusFail, "no expected object"
	}
	check := func(k string, got int64) bool {
		v, ok := expMap[k]
		if !ok {
			return false
		}
		want, ok := v.(float64)
		return ok && int64(want) == got
	}
	if check("timestamp_ms", int64(h.TimestampMs)) &&
		check("variant", int64(h.Variant)) &&
		check("suite", int64(h.Suite)) &&
		check("counter", int64(h.Counter)) &&
		check("kem_ct_len", int64(h.KEMCTLen)) &&
		check("ad_len", int64(h.ADLen)) {
		return statusPass, ""
	}
	return statusFail, "header field mismatch"
}

func runPeekHeaderShouldFail(r Record) (string, string) {
	env := unhex(r.EnvelopeHex)
	_, err := ostrakonseal.PeekHeader(env)
	if err == nil {
		return statusFail, "peek succeeded, expected failure"
	}
	return checkErrorKind(r, err)
}

func runUtcCommit(r Record) (string, string) {
	k := unhex(r.KCommitHex)
	hdr := unhex(r.HeaderHex)
	kemCt := unhex(r.KemCtHex)
	ad := unhex(r.ADHex)
	aeadCt := unhex(r.AeadCtHex)
	want := unhex(r.ExpectedCommitHex)
	if k == nil || want == nil {
		return statusFail, "missing k_commit_hex/expected_commit_hex"
	}
	got := ostrakonsealUtcCommit(k, hdr, kemCt, ad, aeadCt)
	if len(got) != len(want) {
		return statusFail, "commit length mismatch"
	}
	for i := range got {
		if got[i] != want[i] {
			return statusFail, "commit mismatch"
		}
	}
	return statusPass, ""
}

// ostrakonsealUtcCommit re-implements the commit inline for the runner; the
// public API in `ostrakonseal` does not export it.
func ostrakonsealUtcCommit(k, header, kemCt, ad, aeadCt []byte) []byte {
	newSHA3 := func() hash.Hash { return sha3.New256() }
	mac := hmac.New(newSHA3, k)
	mac.Write(header)
	mac.Write(kemCt)
	mac.Write(ad)
	mac.Write(aeadCt)
	return mac.Sum(nil)
}

func runValidateMinTimestamp(r Record) (string, string) {
	env := unhex(r.EnvelopeHex)
	got := ostrakonseal.ValidateMinTimestamp(env, r.MinMs)
	want, _ := r.Expected.(bool)
	if got != want {
		return statusFail, fmt.Sprintf("got=%v want=%v", got, want)
	}
	return statusPass, ""
}

// --- Key interchange ops (TSEAL-00056) -------------------------------------
//
// The seed (64 B, or 96 B hybrid) is the only private-key interchange form.
// GenerateKeypairFromSeed is this port's private-key import entry.

func runKeypairFromSeed(r Record) (string, string) {
	_, pub, err := ostrakonseal.GenerateKeypairFromSeed(unhex(r.PrivateKeySeedHex), suiteOf(r))
	if err != nil {
		return statusFail, "keypair from seed: " + err.Error()
	}
	if !bytes.Equal(pub.PublicBytes(), unhex(r.ExpectedPublicKeyHex)) {
		return statusFail, "public key mismatch"
	}
	return statusPass, ""
}

// An expanded-only private key handed to the import entry must be BadKey.
func runPrivateKeyImportShouldFail(r Record) (string, string) {
	key := unhex(r.PrivateKeyHex)
	if key == nil {
		return statusFail, "missing private_key_hex"
	}
	_, _, err := ostrakonseal.GenerateKeypairFromSeed(key, suiteOf(r))
	if err == nil {
		return statusFail, "expanded key accepted by the seed entry"
	}
	return checkErrorKind(r, err)
}

// A seed presented with a public key that is not its own must be refused.
func runKeypairImportShouldFail(r Record) (string, string) {
	_, pub, err := ostrakonseal.GenerateKeypairFromSeed(unhex(r.PrivateKeySeedHex), suiteOf(r))
	if err == nil {
		if bytes.Equal(pub.PublicBytes(), unhex(r.PublicKeyHex)) {
			return statusFail, "mismatched public key accepted"
		}
		err = fmt.Errorf("%w: public key does not belong to the seed", ostrakonseal.ErrBadKey)
	}
	return checkErrorKind(r, err)
}

// Seed-only PKCS#8 = 22-byte DER prefix || 64-byte seed (documentation
// vector; no PKCS#8 API).
func runPkcs8SeedOnly(r Record) (string, string) {
	seed := unhex(r.PrivateKeySeedHex)
	prefix := unhex(r.Pkcs8PrefixHex)
	der := unhex(r.Pkcs8Hex)
	if len(prefix) != 22 || len(der) != 86 || !bytes.Equal(der, append(append([]byte(nil), prefix...), seed...)) {
		return statusFail, "pkcs8 != 22-byte prefix || seed"
	}
	_, pub, err := ostrakonseal.GenerateKeypairFromSeed(der[len(prefix):], suiteOf(r))
	if err != nil {
		return statusFail, "keypair from pkcs8 seed: " + err.Error()
	}
	if !bytes.Equal(pub.PublicBytes(), unhex(r.ExpectedPublicKeyHex)) {
		return statusFail, "public key mismatch"
	}
	return statusPass, ""
}

// --- Key identifier ops (TSEAL-00058) ---------------------------------------

func keyIDOf(r Record) ([]byte, error) {
	pub, err := ostrakonseal.PublicKeyFromBytes(unhex(r.PublicKeyHex), suiteOf(r))
	if err != nil {
		return nil, err
	}
	return ostrakonseal.KeyID(pub)
}

func runKeyID(r Record) (string, string) {
	kid, err := keyIDOf(r)
	if err != nil {
		return statusFail, "key id: " + err.Error()
	}
	if !bytes.Equal(kid, unhex(r.ExpectedKeyIDHex)) {
		return statusFail, "key id mismatch"
	}
	return statusPass, ""
}

func runKeyIDShouldFail(r Record) (string, string) {
	if _, err := keyIDOf(r); err != nil {
		return checkErrorKind(r, err)
	}
	return statusFail, "expected failure, got a key id"
}

// The routing recipe end to end: key id, hint = key id[:8], PeekAD starts
// with the hint, then decrypt with the seed.
func runKeyIDRoute(r Record) (string, string) {
	kid, err := keyIDOf(r)
	if err != nil {
		return statusFail, "key id: " + err.Error()
	}
	if !bytes.Equal(kid, unhex(r.ExpectedKeyIDHex)) {
		return statusFail, "key id mismatch"
	}
	hint := unhex(r.KeyIDHintHex)
	if len(hint) != ostrakonseal.KeyIDHintBytes || !bytes.Equal(kid[:len(hint)], hint) {
		return statusFail, "hint != key_id[:8]"
	}
	ad, err := ostrakonseal.PeekAD(unhex(r.EnvelopeHex))
	if err != nil {
		return statusFail, "peek ad: " + err.Error()
	}
	if !bytes.Equal(ad, unhex(r.ExpectedADHex)) || !bytes.Equal(ad[:len(hint)], hint) {
		return statusFail, "peek_ad does not start with the hint"
	}
	return runDecrypt(r, false)
}

// --- Encrypt direction (TSEAL-00063) ---------------------------------------
//
// For an `encrypt` record the runner encrypts the inputs twice through the
// public Encrypt (fresh OS randomness each time) and only REPORTS both
// envelopes; tools/conformance/seal_encrypt_judge.py decides with the Python
// reference. statusEnc prints `ENC <name> <env1> <env2>`.

const statusEnc = "ENC"

func runEncrypt(r Record) (string, string) {
	suite := suiteOf(r)
	pub, err := ostrakonseal.PublicKeyFromBytes(unhex(r.PublicKeyHex), suite)
	if err != nil {
		return statusFail, "public key: " + err.Error()
	}
	var envs [2]string
	for i := range envs {
		env, err := ostrakonseal.Encrypt(unhex(r.PlaintextHex), pub, suite, unhex(r.ADHex), r.TimestampMs, r.Counter)
		if err != nil {
			return statusFail, "encrypt: " + err.Error()
		}
		envs[i] = hex.EncodeToString(env)
	}
	return statusEnc, envs[0] + " " + envs[1]
}

// The public key is imported under public_key_suite, then sealed under suite.
func runEncryptShouldFail(r Record) (string, string) {
	keySuite := suiteOf(r)
	if r.PublicKeySuite != nil {
		keySuite = *r.PublicKeySuite
	}
	pub, err := ostrakonseal.PublicKeyFromBytes(unhex(r.PublicKeyHex), keySuite)
	if err == nil {
		_, err = ostrakonseal.Encrypt(unhex(r.PlaintextHex), pub, suiteOf(r), unhex(r.ADHex), r.TimestampMs, r.Counter)
	}
	if err == nil {
		return statusFail, "expected failure, got an envelope"
	}
	return checkErrorKind(r, err)
}

func dispatch(r Record) (string, string) {
	switch r.Op {
	case "decrypt":
		return runDecrypt(r, false)
	case "decrypt_should_fail":
		// For records with no key (truncation cases), fall back to peek.
		if r.PrivateKeySeedHex == "" {
			env := unhex(r.EnvelopeHex)
			_, err := ostrakonseal.PeekHeader(env)
			if err == nil {
				return statusFail, "peek succeeded, expected failure"
			}
			return checkErrorKind(r, err)
		}
		return runDecrypt(r, true)
	case "peek_header":
		return runPeekHeader(r)
	case "peek_header_should_fail":
		return runPeekHeaderShouldFail(r)
	case "utc_commit":
		return runUtcCommit(r)
	case "validate_min_timestamp":
		// OstrakonID has a same-named op with a different shape; we only handle
		// the OstrakonSeal shape (envelope_hex + expected:bool).
		if r.EnvelopeHex == "" {
			return statusSkip, "OstrakonID-shape validate_min_timestamp"
		}
		return runValidateMinTimestamp(r)
	case "keypair_from_seed":
		return runKeypairFromSeed(r)
	case "private_key_import_should_fail":
		return runPrivateKeyImportShouldFail(r)
	case "keypair_import_should_fail":
		return runKeypairImportShouldFail(r)
	case "pkcs8_seed_only":
		return runPkcs8SeedOnly(r)
	case "key_id":
		return runKeyID(r)
	case "key_id_should_fail":
		return runKeyIDShouldFail(r)
	case "key_id_route":
		return runKeyIDRoute(r)
	case "encrypt":
		return runEncrypt(r)
	case "encrypt_should_fail":
		return runEncryptShouldFail(r)
	default:
		return statusSkip, "unsupported op " + r.Op
	}
}

func main() {
	if len(os.Args) == 3 && os.Args[1] == "--v2-seal" {
		raw, err := os.ReadFile(os.Args[2])
		if err != nil {
			fmt.Fprintln(os.Stderr, "read:", err)
			os.Exit(2)
		}
		os.Exit(runV2SealMatrix(raw))
	}
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: ostrakon_seal_runner <vectors.json> | --v2-seal <cases.json>")
		os.Exit(2)
	}
	raw, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, "read:", err)
		os.Exit(2)
	}
	// OstrakonSeal v2 DRAFT files (vectors-v2-draft/, TSEAL-00073).
	if isV2File(raw) {
		os.Exit(runV2File(raw))
	}
	var recs []Record
	if err := json.Unmarshal(raw, &recs); err != nil {
		fmt.Fprintln(os.Stderr, "parse:", err)
		os.Exit(2)
	}
	fails := 0
	for _, r := range recs {
		// 'doc' pseudo-records are documentation, not executable tests. Emit an
		// explicit SKIP line so the harness can reconcile record counts (TP-021).
		if r.Name == "doc" {
			fmt.Printf("SKIP %s (doc pseudo-record)\n", r.Name)
			continue
		}
		status, detail := dispatch(r)
		switch status {
		case statusPass:
			fmt.Printf("PASS %s\n", r.Name)
		case statusSkip:
			fmt.Printf("SKIP %s (%s)\n", r.Name, detail)
		case statusEnc:
			fmt.Printf("ENC %s %s\n", r.Name, detail)
		default:
			if detail != "" {
				fmt.Printf("FAIL %s %s\n", r.Name, detail)
			} else {
				fmt.Printf("FAIL %s\n", r.Name)
			}
			fails++
		}
	}
	if fails > 0 {
		os.Exit(1)
	}
}
