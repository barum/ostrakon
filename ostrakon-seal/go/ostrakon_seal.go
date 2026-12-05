// SPDX-License-Identifier: Apache-2.0

// Package ostrakonseal is the Go reference implementation of OstrakonSeal v1.
//
// OstrakonSeal is a pure post-quantum encryption envelope: ML-KEM-1024 +
// AES-256-GCM (or ChaCha20-Poly1305) + a 32-byte UtC commitment tag,
// with deterministic AEAD nonce derived via HKDF-SHA3-256.
//
// Authority order: whitepaper (ostrakon-seal/latex/) -> python/ostrakon_seal.py ->
// c/ostrakon_seal.h -> THIS PACKAGE. Public API mirrors the C ABI (see
// c/ostrakon_seal.h) and the Python module (python/ostrakon_seal.py). Cross-language
// KAT vectors live under ../conformance/vectors/.
package ostrakonseal

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha3"
	"crypto/subtle"
	"errors"
	"fmt"
	"hash"
	"math"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

// ---------------------------------------------------------------------------
// Constants — match c/ostrakon_seal.h and python/ostrakon_seal.py byte-for-byte.
// ---------------------------------------------------------------------------

const (
	VariantOstrakonSeal = 0x04

	SuiteMLKEM1024AESGCM             = 0x01
	SuiteMLKEM1024ChaCha             = 0x02
	SuiteHybridX25519MLKEM1024AESGCM = 0x06

	HeaderBytes = 16

	MLKem1024PKBytes   = 1568
	MLKem1024SKBytes   = 3168
	MLKem1024CTBytes   = 1568
	MLKem1024SSBytes   = 32
	MLKem1024SeedBytes = 64 // FIPS 203 (d || z)

	X25519PKBytes = 32
	X25519SKBytes = 32
	X25519SSBytes = 32

	HybridPKBytes   = MLKem1024PKBytes + X25519PKBytes   // 1600
	HybridSKBytes   = MLKem1024SKBytes + X25519SKBytes   // 3200
	HybridCTBytes   = MLKem1024CTBytes + X25519PKBytes   // 1600
	HybridSeedBytes = MLKem1024SeedBytes + X25519SKBytes // 96

	AEADNonceBytes = 12
	AEADTagBytes   = 16
	CommitBytes    = 32

	MaxKEMCTLen  = 4096
	MaxADLen     = 65536
	MaxPlaintext = 4 * 1024 * 1024 * 1024 // 4 GiB
)

// Wire-layout offsets within the 16-byte header.
const (
	tsOffset       = 0
	tsBytes        = 6
	variantOffset  = 6
	suiteOffset    = 7
	ctrOffset      = 8
	ctrBytes       = 2
	kemCTLenOffset = 10
	kemCTLenBytes  = 2
	adLenOffset    = 12
	adLenBytes     = 4
)

// KDF domain separators — must match python/ostrakon_seal.py and c/ostrakon_seal.c.
var (
	saltLabel           = []byte("pqcrypt v1 header")          // frozen v1 wire tag — not a rebrandable name
	infoAEADKey         = []byte("pqcrypt v1 aead k")          // frozen v1 wire tag — not a rebrandable name
	infoAEADNonce       = []byte("pqcrypt v1 aead n")          // frozen v1 wire tag — not a rebrandable name
	infoCommitKey       = []byte("pqcrypt v1 commit")          // frozen v1 wire tag — not a rebrandable name
	infoTimingPad       = []byte("pqcrypt v1 timing pad")      // frozen v1 wire tag — not a rebrandable name
	hybridCombinerLabel = []byte("pqcrypt v1 hybrid combiner") // frozen v1 wire tag — not a rebrandable name
)

func isHybrid(suite uint8) bool { return suite == SuiteHybridX25519MLKEM1024AESGCM }
func suiteAllowed(suite uint8) bool {
	return suite == SuiteMLKEM1024AESGCM || suite == SuiteMLKEM1024ChaCha || isHybrid(suite)
}
func aeadIsAESGCM(suite uint8) bool {
	return suite == SuiteMLKEM1024AESGCM || suite == SuiteHybridX25519MLKEM1024AESGCM
}
func kemCTSizeFor(suite uint8) int {
	if isHybrid(suite) {
		return HybridCTBytes
	}
	return MLKem1024CTBytes
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

var (
	// ErrUnknownVariant indicates the variant byte at offset 6 is not 0x04.
	ErrUnknownVariant = errors.New("ostrakon_seal: unknown variant byte")
	// ErrUnknownSuite indicates the suite byte at offset 7 is not allocated in v1.
	ErrUnknownSuite = errors.New("ostrakon_seal: unknown suite byte")
	// ErrInvalidLength indicates the envelope is truncated or declares impossible lengths.
	ErrInvalidLength = errors.New("ostrakon_seal: invalid envelope length")
	// ErrDecrypt covers EVERY authentication-class failure (bad AEAD tag, bad commit
	// tag, bad KEM ciphertext, AD mismatch, derived-nonce mismatch). The decrypt
	// path follows the whitepaper §9 constant-time rule (every check feeds one
	// bitwise verdict); this port's timing is not measured.
	ErrDecrypt = errors.New("ostrakon_seal: envelope failed authentication")
	// ErrBadKey is the one class for a key that cannot be used
	// (whitepaper §9, TSEAL-00092): a recipient public key of the wrong
	// length, failing the FIPS 203 modulus check or (suite 0x06) with a
	// low-order X25519 half; a private key that is not a valid seed or does
	// not fit its suite; a key whose suite differs from the requested or
	// header suite; a nil or zero-value key.
	ErrBadKey = errors.New("ostrakon_seal: bad key")
	// ErrCustody indicates the caller-supplied crypto.Decapsulator failed
	// (TSEAL-00059): DecryptWith got an error from Decapsulate, or a shared
	// secret that is not 32 bytes. It is a custody failure (KMS/HSM
	// unreachable, access denied, PQ-TLS channel refused), distinct from
	// ErrDecrypt and ErrBadKey; the custodian's error is wrapped. FIPS 203
	// decapsulation of a correct-length ciphertext never fails, and the
	// header pins that length first, so a conforming custodian's failure
	// cannot depend on the secret key. Callers may retry ErrCustody; they
	// must never retry ErrDecrypt.
	ErrCustody = errors.New("ostrakon_seal: decapsulator custody failure")
	// ErrClockRange is returned by SenderContext.Encrypt, EncryptDefault and
	// Encrypt with tsMs == TimestampNow when the clock reading is outside
	// [0, 2^48-1], e.g. a pre-1970 clock, or when the sender counter is
	// exhausted at the maximum timestamp 2^48-1. Returned before any KEM or
	// AEAD work; sender state is left unchanged (TESS-00054, TSEAL-00087;
	// Python ClockRangeError). Never produced by the decrypt path.
	ErrClockRange = errors.New("ostrakon_seal: clock reading outside the 48-bit timestamp range")
)

// MaxTimestampMS is the largest timestamp the 48-bit TS field can carry.
const MaxTimestampMS = uint64(1)<<48 - 1

// TimestampNow, passed as Encrypt's tsMs, asks Encrypt to read the wall
// clock (TSEAL-00092, whitepaper §3 "Timestamp sentinel"). It is 2^64-1,
// outside the 48-bit field, as in the C ABI, so every header value
// 0..2^48-1 — including 0 — can be written on purpose. Before TSEAL-00092
// Go used tsMs == 0 for this (review finding GO-8).
const TimestampNow = uint64(math.MaxUint64)

// ---------------------------------------------------------------------------
// Clock (test override)
// ---------------------------------------------------------------------------

var (
	clockMu       sync.Mutex
	clockOverride int64 // signed so tests can model a pre-1970 clock
	clockSet      bool
)

// setNowMsForTesting overrides the wall-clock source so KAT vectors are
// reproducible. Pass 0 to restore the real clock. Unexported on purpose: it
// is reachable only from this package's own tests, never from callers
// (TESS-00062).
func setNowMsForTesting(ms uint64) {
	clockMu.Lock()
	defer clockMu.Unlock()
	if ms == 0 {
		clockSet = false
		clockOverride = 0
	} else {
		clockSet = true
		clockOverride = int64(ms)
	}
}

// setSignedNowMsForTesting pins the clock to a signed reading (negative =
// before 1970), for the clock-range tests (TSEAL-00087). Unexported.
func setSignedNowMsForTesting(ms int64) {
	clockMu.Lock()
	defer clockMu.Unlock()
	clockSet = true
	clockOverride = ms
}

// nowMs returns the clock reading in signed milliseconds since the Unix
// epoch; a pre-1970 clock is negative rather than wrapping to a huge
// unsigned value (TSEAL-00087).
func nowMs() int64 {
	clockMu.Lock()
	defer clockMu.Unlock()
	if clockSet {
		return clockOverride
	}
	return time.Now().UnixMilli()
}

// clockReading reads the clock once and checks it against the 48-bit range.
func clockReading() (int64, error) {
	now := nowMs()
	if now < 0 || uint64(now) > MaxTimestampMS {
		return now, fmt.Errorf("%w: clock reading %d ms outside [0, %d]",
			ErrClockRange, now, MaxTimestampMS)
	}
	return now, nil
}

// ---------------------------------------------------------------------------
// Key wrappers (opaque-ish)
// ---------------------------------------------------------------------------

// PublicKey wraps an ML-KEM-1024 encapsulation key (1568 bytes), plus an
// optional X25519 public key when the suite is SuiteHybridX25519MLKEM1024AESGCM.
//
// Build one only with GenerateKeypair, GenerateKeypairFromSeed or
// PublicKeyFromBytes. A composite literal such as PublicKey{} holds the
// all-zero ML-KEM-1024 key, which is a valid encoding whose shared secret
// anyone can compute; Encrypt and KeyID refuse it with ErrBadKey
// (TSEAL-00080, review finding GO-2).
//
// The suite is fixed at construction and read with Suite() (TSEAL-00092,
// review finding GO-4): before, an exported mutable field let a key be
// retagged to another suite.
type PublicKey struct {
	pk    [MLKem1024PKBytes]byte
	xPub  []byte // 32 bytes for hybrid; nil otherwise
	valid bool   // set only by the constructors above
	suite uint8
}

// PrivateKey wraps an ML-KEM-1024 decapsulation key (3168 bytes, FIPS 203 form)
// alongside the seed (d || z) — 64 bytes for non-hybrid, 96 bytes for hybrid
// (ML-KEM seed || 32-byte X25519 scalar). Its suite is fixed at construction
// and read with Suite() (TSEAL-00092).
type PrivateKey struct {
	seed  []byte // 64 or 96 bytes
	dk    *mlkem.DecapsulationKey1024
	xPriv *ecdh.PrivateKey // non-nil for hybrid
	suite uint8
}

// Suite returns the suite the key was built for.
func (pk *PublicKey) Suite() uint8 { return pk.suite }

// Suite returns the suite the key was built for.
func (sk *PrivateKey) Suite() uint8 { return sk.suite }

// PublicBytes returns a copy of the ML-KEM-1024 encapsulation key
// (1568 bytes for non-hybrid; 1600 bytes — ML-KEM || X25519 — for hybrid).
func (pk *PublicKey) PublicBytes() []byte {
	if isHybrid(pk.suite) {
		out := make([]byte, HybridPKBytes)
		copy(out, pk.pk[:])
		copy(out[MLKem1024PKBytes:], pk.xPub)
		return out
	}
	out := make([]byte, MLKem1024PKBytes)
	copy(out, pk.pk[:])
	return out
}

// Seed returns a copy of the seed (64 B non-hybrid, 96 B hybrid).
func (sk *PrivateKey) Seed() []byte {
	out := make([]byte, len(sk.seed))
	copy(out, sk.seed)
	return out
}

// GenerateKeypair creates a fresh keypair under `suite`.
func GenerateKeypair(suite uint8) (*PrivateKey, *PublicKey, error) {
	if !suiteAllowed(suite) {
		return nil, nil, fmt.Errorf("%w: 0x%02x", ErrUnknownSuite, suite)
	}
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, nil, fmt.Errorf("ostrakon_seal: mlkem keygen: %w", err)
	}
	mlkemSeed := dk.Bytes()
	if len(mlkemSeed) != MLKem1024SeedBytes {
		return nil, nil, fmt.Errorf("ostrakon_seal: unexpected seed length %d", len(mlkemSeed))
	}
	priv := &PrivateKey{suite: suite, dk: dk}
	pub := &PublicKey{suite: suite, valid: true}
	copy(pub.pk[:], dk.EncapsulationKey().Bytes())

	if isHybrid(suite) {
		xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, fmt.Errorf("ostrakon_seal: x25519 keygen: %w", err)
		}
		priv.xPriv = xPriv
		priv.seed = make([]byte, HybridSeedBytes)
		copy(priv.seed[:MLKem1024SeedBytes], mlkemSeed)
		copy(priv.seed[MLKem1024SeedBytes:], xPriv.Bytes())
		pub.xPub = xPriv.PublicKey().Bytes()
	} else {
		priv.seed = make([]byte, MLKem1024SeedBytes)
		copy(priv.seed, mlkemSeed)
	}
	return priv, pub, nil
}

// GenerateKeypairFromSeed reconstructs the keypair from a seed.
//
// Non-hybrid suites: 64-byte ML-KEM-1024 seed (d || z, FIPS 203).
// Hybrid suite 0x06: 96-byte seed (64-byte ML-KEM seed || 32-byte X25519 scalar).
func GenerateKeypairFromSeed(seed []byte, suite uint8) (*PrivateKey, *PublicKey, error) {
	if !suiteAllowed(suite) {
		return nil, nil, fmt.Errorf("%w: 0x%02x", ErrUnknownSuite, suite)
	}
	if isHybrid(suite) {
		if len(seed) != HybridSeedBytes {
			return nil, nil, fmt.Errorf("%w: hybrid seed must be %d bytes", ErrBadKey, HybridSeedBytes)
		}
		mlkemSeed := seed[:MLKem1024SeedBytes]
		xScalar := seed[MLKem1024SeedBytes:]
		dk, err := mlkem.NewDecapsulationKey1024(mlkemSeed)
		if err != nil {
			return nil, nil, fmt.Errorf("ostrakon_seal: mlkem rebuild: %w", err)
		}
		xPriv, err := ecdh.X25519().NewPrivateKey(xScalar)
		if err != nil {
			return nil, nil, fmt.Errorf("ostrakon_seal: x25519 rebuild: %w", err)
		}
		priv := &PrivateKey{suite: suite, dk: dk, xPriv: xPriv, seed: append([]byte(nil), seed...)}
		pub := &PublicKey{suite: suite, valid: true}
		copy(pub.pk[:], dk.EncapsulationKey().Bytes())
		pub.xPub = xPriv.PublicKey().Bytes()
		return priv, pub, nil
	}
	if len(seed) != MLKem1024SeedBytes {
		return nil, nil, fmt.Errorf("%w: seed must be %d bytes", ErrBadKey, MLKem1024SeedBytes)
	}
	dk, err := mlkem.NewDecapsulationKey1024(seed)
	if err != nil {
		return nil, nil, fmt.Errorf("ostrakon_seal: mlkem rebuild: %w", err)
	}
	priv := &PrivateKey{suite: suite, dk: dk, seed: append([]byte(nil), seed...)}
	pub := &PublicKey{suite: suite, valid: true}
	copy(pub.pk[:], dk.EncapsulationKey().Bytes())
	return priv, pub, nil
}

// PublicKeyFromBytes wraps an existing encapsulation key. For non-hybrid
// suites pk must be 1568 bytes; for hybrid (0x06), pk must be 1600 bytes
// (ML-KEM-1024 pk || X25519 pk).
//
// Import is where a recipient key is judged (TSEAL-00092, whitepaper §9
// "Malformed recipient public keys"; review finding GO-5): a wrong length,
// an ML-KEM-1024 encoding that fails the FIPS 203 modulus check, or a
// low-order X25519 half is ErrBadKey here. Encrypt checks the same
// conditions again.
func PublicKeyFromBytes(pk []byte, suite uint8) (*PublicKey, error) {
	if !suiteAllowed(suite) {
		return nil, fmt.Errorf("%w: 0x%02x", ErrUnknownSuite, suite)
	}
	want := MLKem1024PKBytes
	if isHybrid(suite) {
		want = HybridPKBytes
	}
	if len(pk) != want {
		return nil, fmt.Errorf("%w: suite 0x%02x pk must be %d bytes", ErrBadKey, suite, want)
	}
	if _, err := mlkem.NewEncapsulationKey1024(pk[:MLKem1024PKBytes]); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadKey, err)
	}
	out := &PublicKey{suite: suite, valid: true}
	copy(out.pk[:], pk[:MLKem1024PKBytes])
	if isHybrid(suite) {
		out.xPub = append([]byte(nil), pk[MLKem1024PKBytes:]...)
		if err := checkX25519Recipient(out.xPub); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// x25519Probe is a fixed, public X25519 scalar used only to test a
// recipient key for low order at import. A clamped scalar is a multiple of
// the cofactor 8 below the prime subgroup order, so the product is the
// all-zero point exactly when the peer point has low order — the condition
// Encrypt refuses with a random ephemeral.
var x25519Probe = func() *ecdh.PrivateKey {
	scalar := make([]byte, X25519SKBytes)
	for i := range scalar {
		scalar[i] = 0x40
	}
	k, err := ecdh.X25519().NewPrivateKey(scalar)
	if err != nil {
		panic(err)
	}
	return k
}()

// checkX25519Recipient returns ErrBadKey for an X25519 public key that is a
// low-order point. crypto/ecdh's NewPublicKey checks only the length; its
// ECDH refuses the all-zero result.
func checkX25519Recipient(xPub []byte) error {
	p, err := ecdh.X25519().NewPublicKey(xPub)
	if err != nil {
		return fmt.Errorf("%w: x25519 pub: %v", ErrBadKey, err)
	}
	if _, err := x25519Probe.ECDH(p); err != nil {
		return fmt.Errorf("%w: x25519 recipient is a low-order point", ErrBadKey)
	}
	return nil
}

// ---------------------------------------------------------------------------
// Hybrid KEM helpers (suite 0x06)
// ---------------------------------------------------------------------------

func hybridCombine(ssMLKEM, xSS, mlKemCT, xEphPK []byte) []byte {
	msg := make([]byte, 0, len(hybridCombinerLabel)+len(ssMLKEM)+len(xSS)+len(mlKemCT)+len(xEphPK))
	msg = append(msg, hybridCombinerLabel...)
	msg = append(msg, ssMLKEM...)
	msg = append(msg, xSS...)
	msg = append(msg, mlKemCT...)
	msg = append(msg, xEphPK...)
	return shake256(msg, 32)
}

// encapsRandomness is where one envelope's KEM randomness comes from.
// Production code only ever uses osRandomness(). The type and the encrypt()
// function that takes it are unexported on purpose (TSEAL-00063): the only
// other source is this package's own _test.go files, which derandomise
// encapsulation with crypto/mlkem/mlkemtest to replay the byte-exact KATs in
// ../conformance/vectors/unit/encrypt_kat.json. With fixed KEM randomness,
// timestamp and counter, two plaintexts would share key and nonce, so no
// exported symbol may accept it.
type encapsRandomness struct {
	mlkemEncaps     func(ek *mlkem.EncapsulationKey1024) (ss, ct []byte, err error)
	x25519Ephemeral func() (*ecdh.PrivateKey, error)
}

// osRandomness draws ML-KEM-1024 encapsulation randomness and the X25519
// ephemeral from the OS CSPRNG (crypto/rand).
func osRandomness() encapsRandomness {
	return encapsRandomness{
		mlkemEncaps: func(ek *mlkem.EncapsulationKey1024) ([]byte, []byte, error) {
			ss, ct := ek.Encapsulate()
			return ss, ct, nil
		},
		x25519Ephemeral: func() (*ecdh.PrivateKey, error) {
			return ecdh.X25519().GenerateKey(rand.Reader)
		},
	}
}

// suiteEncaps runs the suite-aware KEM Encaps. Returns (ssSession, kemCT).
// For hybrid 0x06 the kemCT is mlKemCT || x25519EphemeralPK (1600 bytes).
func suiteEncaps(suite uint8, pub *PublicKey, rnd encapsRandomness) ([]byte, []byte, error) {
	ek, err := mlkem.NewEncapsulationKey1024(pub.pk[:])
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrBadKey, err)
	}
	ssMLKEM, mlKemCT, err := rnd.mlkemEncaps(ek)
	if err != nil {
		return nil, nil, fmt.Errorf("ostrakon_seal: ML-KEM encapsulation: %w", err)
	}
	if len(mlKemCT) != MLKem1024CTBytes || len(ssMLKEM) != MLKem1024SSBytes {
		return nil, nil, errors.New("ostrakon_seal: ML-KEM produced unexpected sizes")
	}
	if !isHybrid(suite) {
		return ssMLKEM, mlKemCT, nil
	}
	if pub.xPub == nil {
		return nil, nil, fmt.Errorf("%w: hybrid pub missing X25519 half", ErrBadKey)
	}
	xRecipient, err := ecdh.X25519().NewPublicKey(pub.xPub)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: x25519 recipient: %v", ErrBadKey, err)
	}
	ephPriv, err := rnd.x25519Ephemeral()
	if err != nil {
		return nil, nil, fmt.Errorf("ostrakon_seal: x25519 ephemeral: %w", err)
	}
	// crypto/ecdh refuses an all-zero X25519 result, which is what a
	// low-order recipient point (all-zero, u=1, ...) yields whatever the
	// ephemeral: the X25519 half would contribute nothing. That is a bad
	// recipient key, BadKey like an ML-KEM key failing the FIPS 203 input
	// check (TSEAL-00063, matches the Python reference).
	xSS, err := ephPriv.ECDH(xRecipient)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: x25519 recipient is a low-order point: %v", ErrBadKey, err)
	}
	ephPub := ephPriv.PublicKey().Bytes()
	ssSession := hybridCombine(ssMLKEM, xSS, mlKemCT, ephPub)
	kemCT := make([]byte, 0, HybridCTBytes)
	kemCT = append(kemCT, mlKemCT...)
	kemCT = append(kemCT, ephPub...)
	return ssSession, kemCT, nil
}

// suiteDecaps runs the suite-aware KEM Decaps. Returns ssSession.
func suiteDecaps(suite uint8, priv *PrivateKey, kemCT []byte) ([]byte, error) {
	if !isHybrid(suite) {
		return priv.dk.Decapsulate(kemCT)
	}
	if len(kemCT) != HybridCTBytes {
		return nil, fmt.Errorf("%w: hybrid kem_ct must be %d bytes", ErrInvalidLength, HybridCTBytes)
	}
	mlKemCT := kemCT[:MLKem1024CTBytes]
	xEphPK := kemCT[MLKem1024CTBytes:]
	ssMLKEM, err := priv.dk.Decapsulate(mlKemCT)
	if err != nil {
		return nil, err
	}
	if priv.xPriv == nil {
		return nil, fmt.Errorf("%w: hybrid priv missing X25519 half", ErrBadKey)
	}
	xRemote, err := ecdh.X25519().NewPublicKey(xEphPK)
	if err != nil {
		return nil, fmt.Errorf("%w: x25519 eph: %v", ErrInvalidLength, err)
	}
	xSS, err := priv.xPriv.ECDH(xRemote)
	if err != nil {
		return nil, fmt.Errorf("ostrakon_seal: x25519 key agreement: %w", err)
	}
	return hybridCombine(ssMLKEM, xSS, mlKemCT, xEphPK), nil
}

// ---------------------------------------------------------------------------
// Header pack / unpack
// ---------------------------------------------------------------------------

// DecodedHeader is the result of PeekHeader. Structural fields only; the
// envelope has NOT been authenticated.
type DecodedHeader struct {
	TimestampMs uint64
	Variant     uint8
	Suite       uint8
	Counter     uint16
	KEMCTLen    uint16
	ADLen       uint32
}

func packHeader(out []byte, tsMs uint64, variant, suite uint8, counter uint16, kemCTLen uint16, adLen uint32) {
	out[0] = byte(tsMs >> 40)
	out[1] = byte(tsMs >> 32)
	out[2] = byte(tsMs >> 24)
	out[3] = byte(tsMs >> 16)
	out[4] = byte(tsMs >> 8)
	out[5] = byte(tsMs)
	out[6] = variant
	out[7] = suite
	out[8] = byte(counter >> 8)
	out[9] = byte(counter)
	out[10] = byte(kemCTLen >> 8)
	out[11] = byte(kemCTLen)
	out[12] = byte(adLen >> 24)
	out[13] = byte(adLen >> 16)
	out[14] = byte(adLen >> 8)
	out[15] = byte(adLen)
}

func unpackHeader(in []byte) DecodedHeader {
	return DecodedHeader{
		TimestampMs: uint64(in[0])<<40 | uint64(in[1])<<32 | uint64(in[2])<<24 |
			uint64(in[3])<<16 | uint64(in[4])<<8 | uint64(in[5]),
		Variant:  in[6],
		Suite:    in[7],
		Counter:  uint16(in[8])<<8 | uint16(in[9]),
		KEMCTLen: uint16(in[10])<<8 | uint16(in[11]),
		ADLen:    uint32(in[12])<<24 | uint32(in[13])<<16 | uint32(in[14])<<8 | uint32(in[15]),
	}
}

// PeekHeader returns the structural header fields. Does NOT authenticate.
func PeekHeader(env []byte) (DecodedHeader, error) {
	if len(env) < HeaderBytes {
		return DecodedHeader{}, fmt.Errorf("%w: shorter than header", ErrInvalidLength)
	}
	h := unpackHeader(env[:HeaderBytes])
	if h.Variant != VariantOstrakonSeal {
		return h, fmt.Errorf("%w: 0x%02x", ErrUnknownVariant, h.Variant)
	}
	if !suiteAllowed(h.Suite) {
		return h, fmt.Errorf("%w: 0x%02x", ErrUnknownSuite, h.Suite)
	}
	// Pin KEM_CT_LEN to the suite-required KEM-ciphertext size (1568 for the pure
	// ML-KEM-1024 suites 0x01/0x02; 1600 for hybrid 0x06). Accepting any other
	// value would let a fixed-size KEM read run past the envelope buffer in
	// length-unsafe ports (CWE-125, TSEAL-00049). Subsumes the old > MaxKEMCTLen
	// bound.
	expectedKEMCT := MLKem1024CTBytes
	if isHybrid(h.Suite) {
		expectedKEMCT = HybridCTBytes
	}
	if int(h.KEMCTLen) != expectedKEMCT {
		return h, fmt.Errorf("%w: kem_ct_len %d != %d for suite 0x%02x", ErrInvalidLength, h.KEMCTLen, expectedKEMCT, h.Suite)
	}
	if h.ADLen > MaxADLen {
		return h, fmt.Errorf("%w: ad_len %d", ErrInvalidLength, h.ADLen)
	}
	return h, nil
}

// PeekAD returns a copy of the cleartext-on-wire associated-data bytes
// WITHOUT decrypting — the routing-before-decrypt companion to PeekHeader
// (TSEAL-00047). The canonical use case is the OstrakonID-as-AD pattern:
// route an envelope by the 41-byte OstrakonID it is bound to, then decrypt.
//
// WARNING: the returned bytes are UNAUTHENTICATED until Decrypt succeeds —
// every byte is attacker-controlled. Use them only for routing/lookup;
// never act on them as trusted data.
//
// Rejects exactly what PeekHeader rejects (unknown variant/suite, bad
// declared lengths) plus ErrInvalidLength when the declared AD region
// extends past the envelope (truncated input).
func PeekAD(env []byte) ([]byte, error) {
	h, err := PeekHeader(env)
	if err != nil {
		return nil, err
	}
	start := HeaderBytes + int(h.KEMCTLen)
	end := start + int(h.ADLen)
	if len(env) < end {
		return nil, fmt.Errorf("%w: ad region extends past envelope end", ErrInvalidLength)
	}
	out := make([]byte, h.ADLen)
	copy(out, env[start:end])
	return out, nil
}

// Validate reports whether the envelope is structurally well-formed.
// Does NOT authenticate.
func Validate(env []byte) bool {
	h, err := PeekHeader(env)
	if err != nil {
		return false
	}
	need := HeaderBytes + int(h.KEMCTLen) + int(h.ADLen) +
		AEADNonceBytes + AEADTagBytes + CommitBytes
	return len(env) >= need
}

// ValidateMinTimestamp reports whether the envelope's timestamp is >= minMs.
// Does NOT authenticate.
func ValidateMinTimestamp(env []byte, minMs uint64) bool {
	h, err := PeekHeader(env)
	if err != nil {
		return false
	}
	return h.TimestampMs >= minMs
}

// EnvelopeSize returns the exact number of bytes Encrypt would write for the
// given plaintext and AD lengths under the default (non-hybrid) suite.
// Use EnvelopeSizeForSuite for hybrid envelopes.
func EnvelopeSize(ptLen, adLen int) int {
	return EnvelopeSizeForSuite(SuiteMLKEM1024AESGCM, ptLen, adLen)
}

// EnvelopeSizeForSuite returns the exact envelope length for the given suite.
func EnvelopeSizeForSuite(suite uint8, ptLen, adLen int) int {
	return HeaderBytes + kemCTSizeFor(suite) + adLen +
		AEADNonceBytes + ptLen + AEADTagBytes + CommitBytes
}

// ---------------------------------------------------------------------------
// SHAKE-256, HKDF-SHA3-256, HMAC-SHA3-256
// ---------------------------------------------------------------------------

// SHAKE-256 and SHA3-256 come from the standard library's crypto/sha3
// (TSEAL-00092, review finding GO-13); golang.org/x/crypto is used only for
// ChaCha20-Poly1305.
func shake256(in []byte, n int) []byte {
	return sha3.SumSHAKE256(in, n)
}

func newSHA3() hash.Hash { return sha3.New256() }

func hmacSHA3_256(key, msg []byte) []byte {
	mac := hmac.New(newSHA3, key)
	mac.Write(msg)
	return mac.Sum(nil)
}

// hkdfExtract per RFC 5869 §2.2; HMAC = HMAC-SHA3-256.
func hkdfExtract(salt, ikm []byte) []byte {
	if len(salt) == 0 {
		salt = make([]byte, 32)
	}
	return hmacSHA3_256(salt, ikm)
}

// hkdfExpand per RFC 5869 §2.3.
func hkdfExpand(prk, info []byte, length int) ([]byte, error) {
	n := (length + 31) / 32
	if n > 255 {
		return nil, errors.New("ostrakon_seal: HKDF-Expand output too long")
	}
	out := make([]byte, 0, length)
	var t []byte
	for i := 1; i <= n; i++ {
		mac := hmac.New(newSHA3, prk)
		mac.Write(t)
		mac.Write(info)
		mac.Write([]byte{byte(i)})
		t = mac.Sum(nil)
		out = append(out, t...)
	}
	return out[:length], nil
}

// ---------------------------------------------------------------------------
// Session-key derivation
// ---------------------------------------------------------------------------

type sessionKeys struct {
	kAEAD   []byte // 32 B
	nonce   []byte // 12 B
	kCommit []byte // 32 B
}

func deriveSessionKeys(headerBytes, ssMLKEM []byte) (*sessionKeys, error) {
	salt := shake256(append(append([]byte{}, saltLabel...), headerBytes...), 32)
	prk := hkdfExtract(salt, ssMLKEM)
	kAEAD, err := hkdfExpand(prk, infoAEADKey, 32)
	if err != nil {
		return nil, err
	}
	nonce, err := hkdfExpand(prk, infoAEADNonce, AEADNonceBytes)
	if err != nil {
		return nil, err
	}
	kCommit, err := hkdfExpand(prk, infoCommitKey, 32)
	if err != nil {
		return nil, err
	}
	return &sessionKeys{kAEAD: kAEAD, nonce: nonce, kCommit: kCommit}, nil
}

// deriveSyntheticKeys: the optional "timing pad" key schedule (whitepaper
// §9). Non-normative since TSEAL-00064: the spec no longer requires it, it is
// not a timing defence (it adds work to failures only), and structural
// failures return early without it. Independent of the real ML-KEM secret;
// changes no output.
func deriveSyntheticKeys(headerBytes []byte) *sessionKeys {
	buf := make([]byte, 0, len(saltLabel)+HeaderBytes+len(infoTimingPad))
	buf = append(buf, saltLabel...)
	buf = append(buf, headerBytes...)
	buf = append(buf, infoTimingPad...)
	salt := shake256(buf, 32)
	prk := hkdfExtract(salt, make([]byte, 32))
	kAEAD, _ := hkdfExpand(prk, infoAEADKey, 32)
	nonce, _ := hkdfExpand(prk, infoAEADNonce, AEADNonceBytes)
	kCommit, _ := hkdfExpand(prk, infoCommitKey, 32)
	return &sessionKeys{kAEAD: kAEAD, nonce: nonce, kCommit: kCommit}
}

// ---------------------------------------------------------------------------
// AEAD dispatch
// ---------------------------------------------------------------------------

func newAEAD(suite uint8, key []byte) (cipher.AEAD, error) {
	if aeadIsAESGCM(suite) {
		blk, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		// Standard 12-byte nonce, 16-byte tag (TSEAL-00080, GO-11).
		return cipher.NewGCM(blk)
	}
	if suite == SuiteMLKEM1024ChaCha {
		return chacha20poly1305.New(key)
	}
	return nil, fmt.Errorf("%w: 0x%02x", ErrUnknownSuite, suite)
}

// ---------------------------------------------------------------------------
// UtC commitment
// ---------------------------------------------------------------------------

func utcCommit(kCommit, header, kemCT, ad, aeadCT []byte) []byte {
	mac := hmac.New(newSHA3, kCommit)
	mac.Write(header)
	mac.Write(kemCT)
	mac.Write(ad)
	mac.Write(aeadCT)
	return mac.Sum(nil)
}

// ---------------------------------------------------------------------------
// Encrypt
// ---------------------------------------------------------------------------

// Encrypt produces an OstrakonSeal v1 envelope.
//
//   - pt: plaintext, len <= MaxPlaintext
//   - pub: recipient ML-KEM-1024 public key
//   - suite: 0x01 or 0x02
//   - ad: associated data (canonical pattern: a 41-byte OstrakonID); may be nil
//   - tsMs: timestamp written to the header, 0..2^48-1 (0 included); pass
//     TimestampNow to read the wall clock (a reading outside [0, 2^48-1] is
//     ErrClockRange). Any other value above 2^48-1 is ErrInvalidLength.
//   - counter: sender counter (0..0xFFFF)
//
// Encrypt writes exactly the (tsMs, counter) it is given. Callers that do not
// manage the pair themselves should use EncryptDefault or a SenderContext,
// which never repeat it (TSEAL-00092, packaging-api-8).
func Encrypt(pt []byte, pub *PublicKey, suite uint8, ad []byte, tsMs uint64, counter uint16) ([]byte, error) {
	return encrypt(pt, pub, suite, ad, tsMs, counter, osRandomness())
}

// defaultSender is the process-wide sender context behind EncryptDefault,
// as the module-level sender is in the Python reference. Its Suite field is
// unused: EncryptDefault passes the suite per call.
var defaultSender = &SenderContext{Suite: SuiteMLKEM1024AESGCM}

// EncryptDefault encrypts with (timestamp, counter) drawn from one
// process-wide SenderContext — the default path of the Python reference's
// encrypt() (TSEAL-00092, packaging-api-8). A clock outside the 48-bit
// range is ErrClockRange.
func EncryptDefault(pt []byte, pub *PublicKey, suite uint8, ad []byte) ([]byte, error) {
	if err := checkEncryptInputs(pt, pub, suite, ad); err != nil {
		return nil, err
	}
	ts, ctr, err := defaultSender.nextTsCtr()
	if err != nil {
		return nil, err
	}
	return encrypt(pt, pub, suite, ad, ts, ctr, osRandomness())
}

// checkEncryptInputs runs the structural encrypt checks in the order of
// whitepaper §9: suite (ErrUnknownSuite), recipient key (ErrBadKey), AD and
// plaintext lengths (ErrInvalidLength).
func checkEncryptInputs(pt []byte, pub *PublicKey, suite uint8, ad []byte) error {
	if !suiteAllowed(suite) {
		return fmt.Errorf("%w: 0x%02x", ErrUnknownSuite, suite)
	}
	if pub == nil || !pub.valid {
		return fmt.Errorf("%w: nil or zero-value public key", ErrBadKey)
	}
	if pub.suite != suite {
		return fmt.Errorf("%w: recipient key suite mismatch", ErrBadKey)
	}
	if len(ad) > MaxADLen {
		return fmt.Errorf("%w: ad too large", ErrInvalidLength)
	}
	if uint64(len(pt)) > MaxPlaintext {
		return fmt.Errorf("%w: pt too large", ErrInvalidLength)
	}
	return nil
}

// encrypt is Encrypt with the KEM randomness source made explicit. Unexported:
// see encapsRandomness.
func encrypt(pt []byte, pub *PublicKey, suite uint8, ad []byte, tsMs uint64, counter uint16, rnd encapsRandomness) ([]byte, error) {
	if err := checkEncryptInputs(pt, pub, suite, ad); err != nil {
		return nil, err
	}
	// The clock is read only after the structural checks, as in Python and
	// Rust. SenderContext and EncryptDefault pass a resolved reading.
	if tsMs == TimestampNow {
		now, err := clockReading()
		if err != nil {
			return nil, err
		}
		tsMs = uint64(now)
	}
	if tsMs > MaxTimestampMS {
		return nil, fmt.Errorf("%w: ts overflow", ErrInvalidLength)
	}

	// 1. Suite-aware KEM Encaps.
	ssSession, kemCT, err := suiteEncaps(suite, pub, rnd)
	if err != nil {
		return nil, err
	}

	// 2. Pack header.
	header := make([]byte, HeaderBytes)
	packHeader(header, tsMs, VariantOstrakonSeal, suite, counter, uint16(len(kemCT)), uint32(len(ad)))

	// 3. Derive K_aead, NONCE, K_commit.
	sk, err := deriveSessionKeys(header, ssSession)
	if err != nil {
		return nil, err
	}

	// 4. AEAD AAD = header || kem_ct || ad.
	aad := make([]byte, 0, HeaderBytes+len(kemCT)+len(ad))
	aad = append(aad, header...)
	aad = append(aad, kemCT...)
	aad = append(aad, ad...)

	aead, err := newAEAD(suite, sk.kAEAD)
	if err != nil {
		return nil, err
	}
	// AEAD.Seal returns ct || tag.
	sealed := aead.Seal(nil, sk.nonce, pt, aad)
	if len(sealed) != len(pt)+AEADTagBytes {
		return nil, errors.New("ostrakon_seal: unexpected AEAD output length")
	}
	aeadCT := sealed[:len(pt)]
	aeadTag := sealed[len(pt):]

	// 5. UtC commit.
	commit := utcCommit(sk.kCommit, header, kemCT, ad, aeadCT)

	// 6. Concatenate the wire form.
	envSize := EnvelopeSizeForSuite(suite, len(pt), len(ad))
	out := make([]byte, 0, envSize)
	out = append(out, header...)
	out = append(out, kemCT...)
	out = append(out, ad...)
	out = append(out, sk.nonce...)
	out = append(out, aeadCT...)
	out = append(out, aeadTag...)
	out = append(out, commit...)
	return out, nil
}

// ---------------------------------------------------------------------------
// Decrypt
// ---------------------------------------------------------------------------

// Decrypt verifies and decrypts an OstrakonSeal v1 envelope.
//
//   - env: full envelope bytes
//   - priv: recipient ML-KEM-1024 private key
//   - expectedAD: the AD the envelope MUST be bound to. Any mismatch
//     (including length) yields ErrDecrypt in constant time, indistinguishable
//     from a bad AEAD tag.
//
// Returns the plaintext on success, ErrDecrypt on any auth-class failure,
// or one of ErrUnknownVariant / ErrUnknownSuite / ErrInvalidLength for
// structural failures.
func Decrypt(env []byte, priv *PrivateKey, expectedAD []byte) ([]byte, error) {
	if priv == nil || priv.dk == nil {
		return nil, ErrBadKey
	}
	if len(env) < HeaderBytes {
		return nil, ErrInvalidLength
	}

	h, err := PeekHeader(env)
	if err != nil {
		return nil, err
	}
	if priv.suite != h.Suite {
		return nil, fmt.Errorf("%w: private key suite mismatch", ErrBadKey)
	}
	// A key that does not fit its own suite is ErrBadKey before any KEM
	// work, as in Rust and C (TSEAL-00092, review finding GO-4; it used to
	// reach suiteDecaps and fold into ErrDecrypt). Unreachable through the
	// constructors now that the suite is unexported.
	if isHybrid(h.Suite) && priv.xPriv == nil {
		return nil, fmt.Errorf("%w: hybrid private key is missing its X25519 half", ErrBadKey)
	}
	return openEnvelope(env, h, func(kemCT []byte) ([]byte, error) {
		return suiteDecaps(h.Suite, priv, kemCT)
	}, expectedAD)
}

// boolToInt maps a check result to 1 (pass) or 0 (fail) for the bitwise
// decrypt verdict.
func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// errCustodyAbort marks a decaps-callback failure that must surface as
// ErrCustody instead of taking the uniform ErrDecrypt path.
type errCustodyAbort struct{ err error }

func (e errCustodyAbort) Error() string { return e.err.Error() }

// checkAEADCTLen is the decode-side plaintext cap (TSEAL-00092, review
// finding GO-9, whitepaper §9 step 6): an AEAD ciphertext longer than
// MaxPlaintext cannot come from a conforming Encrypt. Structural, before
// decapsulation; the C reference refuses it too (TSEAL-00051).
func checkAEADCTLen(n uint64) error {
	if n > MaxPlaintext {
		return fmt.Errorf("%w: AEAD ciphertext exceeds the 4 GiB plaintext cap", ErrInvalidLength)
	}
	return nil
}

// openEnvelope is the shared body of Decrypt and DecryptWith, after header
// parsing and the suite/key check. decaps returns the 32-byte session secret;
// an errCustodyAbort error is returned as-is, any other error takes the
// uniform ErrDecrypt path.
func openEnvelope(env []byte, h DecodedHeader, decaps func([]byte) ([]byte, error), expectedAD []byte) ([]byte, error) {
	need := HeaderBytes + int(h.KEMCTLen) + int(h.ADLen) +
		AEADNonceBytes + AEADTagBytes + CommitBytes
	if len(env) < need {
		return nil, ErrInvalidLength
	}
	aeadCTLen := len(env) - need
	if err := checkAEADCTLen(uint64(aeadCTLen)); err != nil {
		return nil, err
	}

	headerBytes := env[:HeaderBytes]
	p := HeaderBytes
	kemCT := env[p : p+int(h.KEMCTLen)]
	p += int(h.KEMCTLen)
	ad := env[p : p+int(h.ADLen)]
	p += int(h.ADLen)
	nonceWire := env[p : p+AEADNonceBytes]
	p += AEADNonceBytes
	aeadCT := env[p : p+aeadCTLen]
	p += aeadCTLen
	aeadTag := env[p : p+AEADTagBytes]
	p += AEADTagBytes
	commitWire := env[p : p+CommitBytes]

	// Suite-aware KEM Decaps. ML-KEM half implicit-rejects on bad ct;
	// hybrid combiner is verified downstream by the AEAD + commit checks.
	ssSession, decapsErr := decaps(kemCT)
	var custody errCustodyAbort
	if errors.As(decapsErr, &custody) {
		return nil, custody.err
	}
	// Every flag below is an int, 1 for pass and 0 for fail, so the verdict
	// is one bitwise AND with no short-circuit (whitepaper §9; TSEAL-00080,
	// review finding GO-1: the old `&&` chain branched once per flag).
	ssOK := boolToInt(decapsErr == nil)
	if decapsErr != nil {
		ssSession = make([]byte, MLKem1024SSBytes)
	}

	sk, kdfErr := deriveSessionKeys(headerBytes, ssSession)
	if kdfErr != nil {
		// HKDF-Expand of 32 or 12 bytes cannot fail; keep going on fixed
		// keys so the shape of the work does not change.
		sk = deriveSyntheticKeys(headerBytes)
	}
	kdfOK := boolToInt(kdfErr == nil)

	nonceMatch := subtle.ConstantTimeCompare(nonceWire, sk.nonce)
	// ConstantTimeCompare returns 0 at once for different lengths; the
	// lengths (h.ADLen, len(expectedAD)) are public.
	adMatch := subtle.ConstantTimeCompare(ad, expectedAD)

	expectedCommit := utcCommit(sk.kCommit, headerBytes, kemCT, ad, aeadCT)
	commitMatch := subtle.ConstantTimeCompare(commitWire, expectedCommit)

	// AEAD verify+decrypt. AEAD AAD = header || kem_ct || ad.
	aad := make([]byte, 0, HeaderBytes+int(h.KEMCTLen)+int(h.ADLen))
	aad = append(aad, headerBytes...)
	aad = append(aad, kemCT...)
	aad = append(aad, ad...)

	aead, aeadErr := newAEAD(h.Suite, sk.kAEAD)
	var pt []byte
	if aeadErr == nil {
		// Concat ct || tag for Open.
		ctTag := make([]byte, len(aeadCT)+AEADTagBytes)
		copy(ctTag, aeadCT)
		copy(ctTag[len(aeadCT):], aeadTag)
		pt, aeadErr = aead.Open(nil, nonceWire, ctTag, aad)
	}
	aeadOK := boolToInt(aeadErr == nil)

	// TSEAL-00064 (whitepaper §9): every flag above is computed before this
	// verdict. The stdlib AEADs verify the tag before decrypting, so a bad
	// AEAD tag skips the keystream pass; that depends only on which bytes the
	// sender changed, never on a secret. Not measured for this port.
	if ssOK&kdfOK&nonceMatch&adMatch&commitMatch&aeadOK == 1 {
		return pt, nil
	}
	// Synthetic-key schedule: non-normative since TSEAL-00064; it changes no
	// output.
	_ = deriveSyntheticKeys(headerBytes)
	return nil, ErrDecrypt
}

// DecryptWith decrypts with a decapsulation oracle instead of a private key
// (TSEAL-00059, whitepaper §11). dk is any crypto.Decapsulator holding the
// recipient's ML-KEM-1024 key — a KMS or HSM client, or
// *mlkem.DecapsulationKey1024. Only dk.Decapsulate is called: it receives the
// 1568-byte KEM ciphertext and must return the 32-byte shared secret (FIPS 203
// Decaps with implicit rejection). The private key never enters this process.
//
// suite is the suite of the custodian's key: 0x01 or 0x02. Hybrid 0x06 (whose
// X25519 half would also need custody) and an envelope whose header suite
// differs from suite return ErrBadKey; an unallocated suite ErrUnknownSuite.
//
// Errors are exactly Decrypt's, plus ErrCustody (wrapping the custodian's
// error) when Decapsulate fails or returns anything but 32 bytes. Structural
// checks run first, so a malformed envelope never reaches the custodian;
// authentication failures take the same uniform path as Decrypt.
func DecryptWith(env []byte, dk crypto.Decapsulator, suite uint8, expectedAD []byte) ([]byte, error) {
	if !suiteAllowed(suite) {
		return nil, fmt.Errorf("%w: 0x%02x", ErrUnknownSuite, suite)
	}
	if isHybrid(suite) {
		return nil, fmt.Errorf("%w: DecryptWith supports suites 0x01/0x02 only", ErrBadKey)
	}
	if dk == nil {
		return nil, fmt.Errorf("%w: nil decapsulator", ErrBadKey)
	}
	h, err := PeekHeader(env)
	if err != nil {
		return nil, err
	}
	if h.Suite != suite {
		return nil, fmt.Errorf("%w: decapsulator suite mismatch", ErrBadKey)
	}
	return openEnvelope(env, h, func(kemCT []byte) ([]byte, error) {
		ct := make([]byte, len(kemCT))
		copy(ct, kemCT)
		ss, err := dk.Decapsulate(ct)
		if err != nil {
			return nil, errCustodyAbort{fmt.Errorf("%w: %w", ErrCustody, err)}
		}
		if len(ss) != MLKem1024SSBytes {
			return nil, errCustodyAbort{fmt.Errorf("%w: shared secret is %d bytes, want %d", ErrCustody, len(ss), MLKem1024SSBytes)}
		}
		return ss, nil
	}, expectedAD)
}

// ---------------------------------------------------------------------------
// Sender context (parallels OstrakonID HLCGenerator)
// ---------------------------------------------------------------------------

// SenderContext is a stateful, internally-locked source of monotonic
// (timestamp_ms, counter) pairs. Use it when issuing many envelopes from
// the same logical sender.
type SenderContext struct {
	Suite   uint8
	mu      sync.Mutex
	lastTs  uint64
	counter uint16
}

// NewSenderContext returns a fresh SenderContext for the given suite.
func NewSenderContext(suite uint8) (*SenderContext, error) {
	if !suiteAllowed(suite) {
		return nil, fmt.Errorf("%w: 0x%02x", ErrUnknownSuite, suite)
	}
	return &SenderContext{Suite: suite}, nil
}

// nextTsCtr never blocks (TESS-00054, whitepaper sec03 "Sender timestamp
// and counter"): the clock is read exactly once; a reading later than lastTs
// becomes the timestamp with counter 0; otherwise the context stays on
// lastTs and advances the counter (a backward clock step never moves TS
// back); on counter exhaustion it borrows lastTs + 1, counter 0, without
// consulting the clock again. A reading outside [0, 2^48-1], or exhaustion
// at 2^48-1, returns ErrClockRange with the state unchanged.
func (s *SenderContext) nextTsCtr() (uint64, uint16, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now, err := clockReading()
	if err != nil {
		return 0, 0, err
	}
	var ts uint64
	var ctr uint16
	if uint64(now) > s.lastTs {
		ts, ctr = uint64(now), 0
	} else if s.counter == 0xFFFF {
		if s.lastTs >= MaxTimestampMS {
			return 0, 0, fmt.Errorf("%w: counter exhausted at the maximum 48-bit timestamp",
				ErrClockRange)
		}
		ts, ctr = s.lastTs+1, 0
	} else {
		ts, ctr = s.lastTs, s.counter+1
	}
	s.lastTs, s.counter = ts, ctr
	return ts, ctr, nil
}

// LeadMS returns the milliseconds by which the last issued timestamp is
// ahead of the clock now: max(0, lastTs - now). It is non-zero after a
// backward clock step or sustained counter exhaustion; callers may alarm on
// it (TESS-00054). A pre-1970 reading counts as its signed value.
func (s *SenderContext) LeadMS() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := nowMs()
	if now < 0 {
		return s.lastTs + uint64(-now)
	}
	if uint64(now) >= s.lastTs {
		return 0
	}
	return s.lastTs - uint64(now)
}

// Encrypt is a convenience wrapper that pulls a monotonic ts/counter pair
// from the context. It returns ErrClockRange, before any KEM or AEAD work,
// when the clock is outside the 48-bit range.
func (s *SenderContext) Encrypt(pt []byte, pub *PublicKey, ad []byte) ([]byte, error) {
	ts, ctr, err := s.nextTsCtr()
	if err != nil {
		return nil, err
	}
	return encrypt(pt, pub, s.Suite, ad, ts, ctr, osRandomness())
}
