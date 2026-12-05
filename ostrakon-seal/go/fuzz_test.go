// SPDX-License-Identifier: Apache-2.0

package ostrakonseal

// Structured fuzzing for the parser-heavy decode surfaces (TESS-00016 / TP-096).
//
// OstrakonSeal is the one Ostrakon format with a variable-length,
// attacker-controlled layout: KEM_CT_LEN and AD_LEN drive all offset
// arithmetic past the 16-byte header. These harnesses assert the decoder
// contract under arbitrary input:
//
//   - never panic (Go fuzzing fails the run on any runtime panic);
//   - every error is from the package's documented error family;
//   - structural postconditions hold on every accept (variant 0x04,
//     allocated suite, length caps, plaintext shorter than envelope).
//
// FuzzDecryptKnownKey (TSEAL-00060) takes the key seed and the expected-AD
// mode as fuzz arguments and is seeded with every frozen conformance record
// under its own key, so the corpus starts on successful decrypts for suites
// 0x01, 0x02 and 0x06 and mutation reaches the AD comparison, the commit and
// AEAD checks, and the hybrid combiner, not only the structural rejects.
// Plain `go test` replays the seeds, and TestFuzzSeedsReachSuccess asserts
// that the seeds decrypt.
//
// Run (-fuzzminimizetime caps input minimisation, which otherwise re-runs
// ML-KEM KeyGen and decapsulation for up to 60 s per new input and stalls
// the decrypt targets):
//
//	cd ostrakon-seal/go && go test -run '^$' -fuzz='^FuzzDecrypt$'      -fuzztime=60s -fuzzminimizetime=100x
//	cd ostrakon-seal/go && go test -run '^$' -fuzz=FuzzDecryptKnownKey -fuzztime=60s -fuzzminimizetime=100x
//	cd ostrakon-seal/go && go test -run '^$' -fuzz=FuzzPeekHeader      -fuzztime=30s
import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"sync"
	"testing"
)

// fuzzKey returns a deterministic suite-0x01 keypair for the decrypt fuzz
// target. The seed is fixed so corpus entries stay meaningful across runs.
func fuzzKey(tb testing.TB) (*PrivateKey, *PublicKey) {
	tb.Helper()
	seed := make([]byte, MLKem1024SeedBytes)
	for i := range seed {
		seed[i] = byte(i)
	}
	priv, pub, err := GenerateKeypairFromSeed(seed, SuiteMLKEM1024AESGCM)
	if err != nil {
		tb.Fatalf("GenerateKeypairFromSeed: %v", err)
	}
	return priv, pub
}

// fuzzSeedEnvelopes loads real KAT envelopes from the frozen conformance
// vectors so the corpus starts from byte-exact wire artifacts (full header +
// KEM CT + AD + nonce + AEAD CT + tag + commit) rather than noise.
func fuzzSeedEnvelopes(tb testing.TB) [][]byte {
	tb.Helper()
	raw, err := os.ReadFile("../conformance/vectors/decrypt.json")
	if err != nil {
		tb.Fatalf("read KAT vectors: %v", err)
	}
	var recs []struct {
		EnvelopeHex string `json:"envelope_hex"`
	}
	if err := json.Unmarshal(raw, &recs); err != nil {
		tb.Fatalf("parse KAT vectors: %v", err)
	}
	var out [][]byte
	for _, r := range recs {
		if r.EnvelopeHex == "" {
			continue // 'doc' pseudo-records
		}
		env, err := hex.DecodeString(r.EnvelopeHex)
		if err != nil {
			tb.Fatalf("bad envelope_hex in KAT vectors: %v", err)
		}
		out = append(out, env)
	}
	if len(out) == 0 {
		tb.Fatal("no envelopes found in decrypt.json")
	}
	return out
}

// errFamilyOK reports whether err belongs to the package's documented error
// family. Any other error class from the decode path is a contract break.
func errFamilyOK(err error) bool {
	return errors.Is(err, ErrInvalidLength) ||
		errors.Is(err, ErrUnknownVariant) ||
		errors.Is(err, ErrUnknownSuite) ||
		errors.Is(err, ErrDecrypt) ||
		errors.Is(err, ErrBadKey)
}

// FuzzDecrypt feeds arbitrary bytes to Decrypt with a fixed test key. The
// decoder must never panic and must only return errors from the documented
// family. A second pass pins the variant/suite bytes to valid values so the
// fuzzer spends its budget past the cheap structural checks, inside the
// length arithmetic and the authentication checks that feed the single
// decrypt verdict (whitepaper §9, TSEAL-00064).
func FuzzDecrypt(f *testing.F) {
	for _, env := range fuzzSeedEnvelopes(f) {
		f.Add(env)
	}
	f.Add([]byte{})
	f.Add(make([]byte, HeaderBytes))

	priv, pub := fuzzKey(f)
	// One envelope that genuinely decrypts under the fuzz key, so the
	// success path is in the corpus too. Its AD is empty because this target
	// decrypts with a nil expected AD (TSEAL-00060: it used to bind "ad", so
	// it never decrypted); FuzzDecryptKnownKey covers non-empty AD.
	if env, err := Encrypt([]byte("fuzz corpus seed"), pub, SuiteMLKEM1024AESGCM,
		nil, 1_700_000_000_000, 1); err == nil {
		f.Add(env)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		pt, err := Decrypt(data, priv, nil)
		if err != nil {
			if !errFamilyOK(err) {
				t.Fatalf("Decrypt returned out-of-family error %T: %v", err, err)
			}
		} else if len(pt) >= len(data) {
			t.Fatalf("Decrypt accepted with plaintext (%d B) not shorter than envelope (%d B)", len(pt), len(data))
		}

		if len(data) >= HeaderBytes {
			mut := append([]byte(nil), data...)
			mut[variantOffset] = VariantOstrakonSeal
			mut[suiteOffset] = SuiteMLKEM1024AESGCM
			pt2, err2 := Decrypt(mut, priv, nil)
			if err2 != nil {
				if !errFamilyOK(err2) {
					t.Fatalf("Decrypt(mut) returned out-of-family error %T: %v", err2, err2)
				}
			} else if len(pt2) >= len(mut) {
				t.Fatalf("Decrypt(mut) accepted with plaintext (%d B) not shorter than envelope (%d B)", len(pt2), len(mut))
			}
		}
	})
}

// FuzzPeekHeader feeds arbitrary bytes to the structural inspectors
// (PeekHeader, PeekAD, Validate). On accept, every documented structural
// postcondition must hold; on reject, the error must be in-family.
func FuzzPeekHeader(f *testing.F) {
	for _, env := range fuzzSeedEnvelopes(f) {
		f.Add(env)
	}
	f.Add([]byte{})
	f.Add(make([]byte, HeaderBytes))
	f.Add(make([]byte, HeaderBytes-1))

	f.Fuzz(func(t *testing.T, data []byte) {
		h, err := PeekHeader(data)
		if err != nil {
			if !errFamilyOK(err) {
				t.Fatalf("PeekHeader returned out-of-family error %T: %v", err, err)
			}
		} else {
			if len(data) < HeaderBytes {
				t.Fatalf("PeekHeader accepted %d B input shorter than the 16 B header", len(data))
			}
			if h.Variant != VariantOstrakonSeal {
				t.Fatalf("PeekHeader accepted variant 0x%02x", h.Variant)
			}
			if !suiteAllowed(h.Suite) {
				t.Fatalf("PeekHeader accepted unallocated suite 0x%02x", h.Suite)
			}
			if h.KEMCTLen > MaxKEMCTLen {
				t.Fatalf("PeekHeader accepted kem_ct_len %d > %d", h.KEMCTLen, MaxKEMCTLen)
			}
			if h.ADLen > MaxADLen {
				t.Fatalf("PeekHeader accepted ad_len %d > %d", h.ADLen, MaxADLen)
			}
		}

		ad, adErr := PeekAD(data)
		if adErr != nil {
			if !errFamilyOK(adErr) {
				t.Fatalf("PeekAD returned out-of-family error %T: %v", adErr, adErr)
			}
		} else {
			if err != nil {
				t.Fatal("PeekAD accepted an input PeekHeader rejected")
			}
			if len(ad) != int(h.ADLen) {
				t.Fatalf("PeekAD returned %d B but header declares ad_len %d", len(ad), h.ADLen)
			}
			if HeaderBytes+int(h.KEMCTLen)+len(ad) > len(data) {
				t.Fatal("PeekAD returned bytes past the envelope end")
			}
		}

		if Validate(data) && err != nil {
			t.Fatal("Validate accepted an input PeekHeader rejected")
		}
	})
}

// knownKeySeed is one seed-corpus entry for FuzzDecryptKnownKey: a frozen
// conformance record's private-key seed and envelope.
type knownKeySeed struct {
	name string
	seed []byte
	env  []byte
}

// knownKeySeeds loads every record that carries both a private-key seed and
// an envelope from the decrypt and AD-binding vector files (0x01/0x02 and
// hybrid 0x06). Envelopes over 8 KiB (the 64 KiB records) are skipped to keep
// fuzz inputs small. The vectors are only read.
func knownKeySeeds(tb testing.TB) []knownKeySeed {
	tb.Helper()
	var out []knownKeySeed
	for _, file := range []string{"decrypt.json", "ad_binding.json",
		"hybrid_decrypt.json", "hybrid_ad_binding.json"} {
		raw, err := os.ReadFile("../conformance/vectors/" + file)
		if err != nil {
			tb.Fatalf("read %s: %v", file, err)
		}
		var recs []struct {
			Name        string `json:"name"`
			SeedHex     string `json:"private_key_seed_hex"`
			EnvelopeHex string `json:"envelope_hex"`
		}
		if err := json.Unmarshal(raw, &recs); err != nil {
			tb.Fatalf("parse %s: %v", file, err)
		}
		for _, r := range recs {
			if r.SeedHex == "" || r.EnvelopeHex == "" {
				continue
			}
			seed, err1 := hex.DecodeString(r.SeedHex)
			env, err2 := hex.DecodeString(r.EnvelopeHex)
			if err1 != nil || err2 != nil {
				tb.Fatalf("%s/%s: bad hex", file, r.Name)
			}
			if len(env) > 8192 {
				continue
			}
			out = append(out, knownKeySeed{file + "/" + r.Name, seed, env})
		}
	}
	if len(out) == 0 {
		tb.Fatal("no known-key seeds found")
	}
	return out
}

// knownKeyCache keeps the last derived key: mutations rarely touch the seed,
// so most inputs skip ML-KEM KeyGen.
var knownKeyCache struct {
	sync.Mutex
	valid bool
	seed  []byte
	suite uint8
	priv  *PrivateKey
	err   error
}

// knownKey derives the private key for seed. A 96-byte seed is a hybrid 0x06
// key; any other length is a 0x01/0x02 key whose suite follows the envelope
// header (the key material is suite-independent), so decrypt gets past the
// suite/key check.
func knownKey(seed, env []byte) (*PrivateKey, error) {
	suite := uint8(SuiteMLKEM1024AESGCM)
	if len(seed) == HybridSeedBytes {
		suite = SuiteHybridX25519MLKEM1024AESGCM
	} else if len(env) > suiteOffset && env[suiteOffset] == SuiteMLKEM1024ChaCha {
		suite = SuiteMLKEM1024ChaCha
	}
	knownKeyCache.Lock()
	defer knownKeyCache.Unlock()
	if knownKeyCache.valid && knownKeyCache.suite == suite && bytes.Equal(knownKeyCache.seed, seed) {
		return knownKeyCache.priv, knownKeyCache.err
	}
	priv, _, err := GenerateKeypairFromSeed(seed, suite)
	knownKeyCache.valid = true
	knownKeyCache.seed = append([]byte(nil), seed...)
	knownKeyCache.suite = suite
	knownKeyCache.priv, knownKeyCache.err = priv, err
	return priv, err
}

// expectedAD builds the expected AD for adMode (low two bits):
// 0 = the envelope's own AD, 1 = empty, 2 = own AD with its first byte
// flipped, 3 = own AD minus its last byte. Modes 2 and 3 always differ from
// the bound AD (an empty own AD becomes a single 0x00 byte).
func expectedAD(own []byte, adMode uint8) []byte {
	switch adMode & 3 {
	case 0:
		return append([]byte(nil), own...)
	case 1:
		return nil
	case 2:
		if len(own) == 0 {
			return []byte{0}
		}
		ad := append([]byte(nil), own...)
		ad[0] ^= 0x01
		return ad
	default:
		if len(own) == 0 {
			return []byte{0}
		}
		return append([]byte(nil), own[:len(own)-1]...)
	}
}

// decryptKnownKey runs one known-key decrypt and checks its postconditions.
// It reports whether the envelope decrypted.
func decryptKnownKey(t *testing.T, seed, env []byte, adMode uint8) bool {
	t.Helper()
	priv, err := knownKey(seed, env)
	if err != nil {
		if !errFamilyOK(err) {
			t.Fatalf("GenerateKeypairFromSeed returned out-of-family error %T: %v", err, err)
		}
		return false
	}
	own, _ := PeekAD(env)
	ad := expectedAD(own, adMode)
	pt, err := Decrypt(env, priv, ad)
	if err != nil {
		if !errFamilyOK(err) {
			t.Fatalf("Decrypt returned out-of-family error %T: %v", err, err)
		}
		return false
	}
	h, herr := PeekHeader(env)
	if herr != nil {
		t.Fatalf("Decrypt accepted an envelope PeekHeader rejects: %v", herr)
	}
	fixed := HeaderBytes + int(h.KEMCTLen) + int(h.ADLen) + AEADNonceBytes + AEADTagBytes + CommitBytes
	if len(pt) != len(env)-fixed {
		t.Fatalf("Decrypt returned %d B plaintext; header implies %d B", len(pt), len(env)-fixed)
	}
	if m := adMode & 3; m >= 2 || (m == 1 && h.ADLen != 0) {
		t.Fatalf("Decrypt accepted expected AD %x that differs from bound AD %x", ad, own)
	}
	pt2, err := Decrypt(env, priv, ad)
	if err != nil || !bytes.Equal(pt, pt2) {
		t.Fatalf("Decrypt is not deterministic: %v", err)
	}
	return true
}

// FuzzDecryptKnownKey fuzzes (key seed, envelope, AD mode). See the file
// comment; the seeds are the frozen records under their own keys.
func FuzzDecryptKnownKey(f *testing.F) {
	for _, s := range knownKeySeeds(f) {
		f.Add(s.seed, s.env, uint8(0))
		f.Add(s.seed, s.env, uint8(2))
	}
	f.Fuzz(func(t *testing.T, seed, env []byte, adMode uint8) {
		decryptKnownKey(t, seed, env, adMode)
	})
}

// TestFuzzSeedsReachSuccess pins that the FuzzDecryptKnownKey seeds start on
// successful decrypts for every suite and that the AD comparison rejects the
// mismatched modes, so the fuzzer explores from accepting inputs.
func TestFuzzSeedsReachSuccess(t *testing.T) {
	ok := map[uint8]int{}
	for _, s := range knownKeySeeds(t) {
		if decryptKnownKey(t, s.seed, s.env, 0) {
			ok[s.env[suiteOffset]]++
		}
		for _, m := range []uint8{2, 3} {
			if decryptKnownKey(t, s.seed, s.env, m) {
				t.Fatalf("%s: AD mode %d decrypted", s.name, m)
			}
		}
	}
	for _, suite := range []uint8{SuiteMLKEM1024AESGCM, SuiteMLKEM1024ChaCha, SuiteHybridX25519MLKEM1024AESGCM} {
		if ok[suite] == 0 {
			t.Errorf("no seed decrypts under suite 0x%02x", suite)
		}
	}
	t.Logf("seeds decrypting per suite: %v", ok)
}

// TestFuzzDecryptSeedDecrypts pins the FuzzDecrypt success seed: an envelope
// with empty AD under the fixed fuzz key decrypts with a nil expected AD.
func TestFuzzDecryptSeedDecrypts(t *testing.T) {
	priv, pub := fuzzKey(t)
	env, err := Encrypt([]byte("fuzz corpus seed"), pub, SuiteMLKEM1024AESGCM,
		nil, 1_700_000_000_000, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decrypt(env, priv, nil); err != nil {
		t.Fatalf("FuzzDecrypt success seed does not decrypt: %v", err)
	}
}
