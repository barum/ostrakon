// SPDX-License-Identifier: Apache-2.0

// Package sealv2 is the Go port of the OstrakonSeal v2 DRAFT (TSEAL-00068,
// remediation task V2.4).
//
// DRAFT. Do not seal data you need to keep with this package. It implements
// ../../SPEC-v2.md (draft-00 plus the TSEAL-00065 clarifications in its
// section 24). Variant byte 0x06 is *draft* in ../../../REGISTRY.md; every
// OstrakonSeal v1 decoder rejects it, no frozen vector pins it, and the wire
// format may still change until the freeze gates of remediation task V2.12 are
// met. Until then SPEC-v2.md outranks this code; where they disagree, this
// code is the bug. Shipped with the OstrakonSeal Go module as draft and
// unfrozen (TSEAL-00118, owner decision
// docs/decisions/2026-12-12-seal-v2-in-releases.md): this package is not
// covered by the module's semver; any release may change or remove it.
// The Python reference ../../python/ostrakon_seal_v2.py
// (TSEAL-00065) is the other implementation; the two interoperate (see
// interop_test.go).
//
// What this package implements (SPEC-v2.md section in brackets):
//
//   - profiles 0x01 (HPKE KEM 0x0042 ML-KEM-1024) and 0x02 (KEM 0x0051
//     MLKEM1024-P384), both with HKDF-SHA384 and AES-256-GCM, through the
//     standard library's crypto/hpke [3];
//   - recipient private keys imported and exported only as seeds: 64 bytes
//     for profile 0x01, the 32-byte hybrid seed for profile 0x02 [3.2];
//   - the fixed header, stanzas, per-envelope tags and the ANONYMOUS flag
//     [4, 6];
//   - the 64-byte header MAC, verified in constant time before any payload
//     byte [7];
//   - the payload as c2sp.org/chunked-encryption@v1 Cobblestone-256, streamed
//     in constant memory and checked against Wycheproof [8];
//   - Padmé padding [9.2] and the ML-DSA-87 signer trailer (crypto/mldsa)
//     [9.3];
//   - sealing, opening, re-wrapping and inspection [10, 11, 12];
//   - decapsulator identities: a crypto.Decapsulator (profile 0x01) or a
//     crypto.Decapsulator plus an ecdh.KeyExchanger (profile 0x02) held by a
//     KMS or HSM [14];
//   - key identifiers [5]; the error classes and their precedence [15];
//   - epoch recipient keys [13] (TSEAL-00078, remediation V2.8): IssueEpochKey
//     draws a fresh epoch seed from the OS CSPRNG and signs its bundle with a
//     long-term ML-DSA-87 identity key; EpochRecipient verifies a bundle
//     against pinned identity keys before anyone can seal to it;
//     NewEpochIdentityFromSeed binds an epoch seed to its verified bundle so
//     the opener's recipient kid is the bundle's IDENTITY_KID (issue I7).
//
// Random-access opening [11, "Random access"] (TSEAL-00099) is in
// random_access.go: OpenRandomAccess and RandomAccessReader.
//
// TSEAL-00102 (fixes from an internal AI adversarial review of the draft, not
// the external review): the tagged-mode opener bound MaxTaggedCandidates [6.5];
// MaxAnonymousStanzas as *int with one meaning (nil = 1 024, 0 refuses) [6.3];
// recipient binding only for a verified trailer and the supplied-kid rules
// [9.3]; the epoch window re-checked at sealing, the declared-length checks
// and a checked Padme [10]; end of input checked before the final chunk is
// released [11]; EpochPolicy.Previous and NewEpochDecapsulatorIdentity [13].
//
// Every primitive comes from the Go standard library (crypto/hpke,
// crypto/mlkem, crypto/ecdh for the P-384 half of profile 0x02, crypto/mldsa,
// crypto/aes, crypto/cipher, crypto/hkdf, crypto/hmac, crypto/sha512,
// crypto/rand). No third-party module. Secret-derived values are compared with
// crypto/subtle; Go follows the constant-time rule unmeasured
// (../../docs/side-channel-disclaimer.md).
package sealv2

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"time"
)

// Wire constants (SPEC-v2.md sections 3, 4, 16, 17).
const (
	Variant = 0x06

	ProfileMLKEM1024     = 0x01 // KEM 0x0042, KDF 0x0002, AEAD 0x0002
	ProfileMLKEM1024P384 = 0x02 // KEM 0x0051, KDF 0x0002, AEAD 0x0002

	FlagSigned    uint16 = 0x0001
	FlagAnonymous uint16 = 0x0002
	FlagPadded    uint16 = 0x0004
	reservedFlags        = 0xFFFF &^ (FlagSigned | FlagAnonymous | FlagPadded)

	FixedLen     = 16
	PrefixLen    = 14 // FIXED without NRECIP: bound into the payload context
	TagLen       = 4
	HPKECTLen    = 48 // 32-byte file key + 16-byte AEAD tag
	HeaderMACLen = 64
	FileKeyLen   = 32

	MaxADLen      = 65_536
	MaxRecipients = 1_024
	// MaxTaggedCandidates is the tagged-mode opener bound (SPEC-v2.md 6.5,
	// TSEAL-00102): per identity, only the first four tag-matching stanzas
	// (in stanza order) of a tagged envelope are attempted. A constant of
	// the format, not a setting.
	MaxTaggedCandidates = 4
	// DefaultMaxAnonymousStanzas is the anonymous bound used when
	// MaxAnonymousStanzas (OpenOptions, RandomAccessOptions, RewrapStream)
	// is nil (SPEC-v2.md 6.3): the format maximum.
	DefaultMaxAnonymousStanzas = MaxRecipients

	KeyIDLen         = 48
	keyIDAlgMLDSA87  = 0x81
	MLDSA87SeedLen   = mldsa.PrivateKeySize
	MLDSA87PubKeyLen = mldsa.MLDSA87PublicKeySize
	MLDSA87SigLen    = mldsa.MLDSA87SignatureSize
	TrailerFixedLen  = KeyIDLen + 2 + MLDSA87SigLen             // 4 677
	TrailerMinLen    = TrailerFixedLen + KeyIDLen               // 4 725 (N = 1)
	TrailerMaxLen    = TrailerFixedLen + KeyIDLen*MaxRecipients // 53 829
	MLKEM1024PubLen  = mlkem.EncapsulationKeySize1024           // 1 568
	MLKEM1024SeedLen = mlkem.SeedSize                           // 64
	HybridSeedLen    = 32                                       // draft-ietf-hpke-pq MLKEM1024-P384 seed
	p384PointLen     = 97                                       // SEC 1 uncompressed P-384 point
	mlkemCiphertext  = mlkem.CiphertextSize1024                 // 1 568
	sharedSecretLen  = mlkem.SharedKeySize                      // 32
	p384SharedLen    = 48                                       // P-384 ECDH x-coordinate
)

// Labels (SPEC-v2.md section 17). New v2 labels; none is a frozen
// "pqcrypt v1 ..." tag.
const (
	keyIDLabel = "ostrakon key id v1" // shared with v1 (TSEAL-00058)
	wrapInfo   = "ostrakon-seal v2 wrap\x00"
	tagInfo    = "ostrakon-seal v2 tag"
	headerInfo = "ostrakon-seal v2 header"
	ctxLabel   = "ostrakon-seal v2 ctx\x00"
	sigLabel   = "ostrakon-seal v2 sig\x00"
	epochLabel = "ostrakon-seal v2 epoch\x00"
)

// Errors (SPEC-v2.md section 15). Precedence: ErrInvalidFormat -> ErrBadKey ->
// ErrNoMatchingRecipient -> ErrCustody -> ErrDecrypt -> ErrSigner. Every error
// this package returns wraps exactly one of them (or is an I/O error from the
// caller's reader or writer); test with errors.Is.
var (
	// ErrInvalidFormat: header structure or limits; unknown profile;
	// anonymous bound exceeded; invalid sealing or opening arguments.
	ErrInvalidFormat = errors.New("ostrakon_seal v2: invalid format")
	// ErrBadKey: no identity of the envelope's profile; on sealing, a
	// wrong-profile, malformed or duplicate recipient key, or an invalid,
	// expired or unpinned epoch bundle.
	ErrBadKey = errors.New("ostrakon_seal v2: bad key")
	// ErrNoMatchingRecipient: tagged envelope, no stanza tag matches any
	// identity (decided from public data only).
	ErrNoMatchingRecipient = errors.New("ostrakon_seal v2: no matching recipient")
	// ErrCustody: a decapsulator identity's custodian failed or returned a
	// shared secret of the wrong length. Retryable; never an authentication
	// verdict.
	ErrCustody = errors.New("ostrakon_seal v2: decapsulator custody failure")
	// ErrDecrypt: every authentication failure. One value, one message: it
	// never names the failing check and is always returned unwrapped.
	ErrDecrypt = errors.New("ostrakon_seal v2: envelope failed authentication")
	// ErrSigner: signed-envelope failure after the payload authenticated, or
	// RequireSigner unmet.
	ErrSigner = errors.New("ostrakon_seal v2: signer check failed")
)

func errf(class error, format string, args ...any) error {
	return fmt.Errorf("%w: %s", class, fmt.Sprintf(format, args...))
}

type profileInfo struct {
	value byte
	npk   int
	nenc  int
	kem   hpke.KEM
}

func (p *profileInfo) stanzaLen() int { return TagLen + p.nenc + HPKECTLen }

var profiles = map[byte]*profileInfo{
	ProfileMLKEM1024:     {ProfileMLKEM1024, MLKEM1024PubLen, mlkemCiphertext, hpke.MLKEM1024()},
	ProfileMLKEM1024P384: {ProfileMLKEM1024P384, MLKEM1024PubLen + p384PointLen, mlkemCiphertext + p384PointLen, hpke.MLKEM1024P384()},
}

func profileOf(p byte) (*profileInfo, error) {
	if pi, ok := profiles[p]; ok {
		return pi, nil
	}
	return nil, errf(ErrInvalidFormat, "unknown profile 0x%02x", p)
}

// StanzaLen returns the stanza size S of a profile (1 620 or 1 717 bytes).
func StanzaLen(profile byte) (int, error) {
	p, err := profileOf(profile)
	if err != nil {
		return 0, err
	}
	return p.stanzaLen(), nil
}

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

// RecipientPublicKey is a recipient public key of one profile.
//
// Encoding (SPEC-v2.md 3.2): profile 0x01 is the 1 568-byte ML-KEM-1024
// encapsulation key; profile 0x02 is the 1 665-byte MLKEM1024-P384 key, the
// ML-KEM-1024 key followed by the SEC 1 uncompressed P-384 point.
type RecipientPublicKey struct {
	profile byte
	raw     []byte
	pk      hpke.PublicKey
	// epochKID is set only by EpochRecipient: the IDENTITY_KID of the
	// verified bundle, listed for this recipient in a signer trailer (9.3).
	epochKID []byte
	// notBefore and notAfter are the verified bundle's validity window, set
	// only by EpochRecipient; sealing checks it again (SPEC-v2.md 10 step 1,
	// TSEAL-00102). No clock is stored: an EpochPolicy.NowUnix used to
	// verify the bundle is never reused at sealing.
	notBefore, notAfter uint64
}

// epochNowUnix is the clock the seal-time epoch window check reads: always
// the real clock. Unexported and replaced only from _test.go files (a test
// seam, TESS-00062); no API and no runner can reach it.
var epochNowUnix = func() uint64 { return uint64(time.Now().Unix()) }

// checkEpochWindow re-checks an epoch recipient's validity window at sealing
// (or re-wrapping) time against the real clock: NOT_BEFORE <= now <
// NOT_AFTER (SPEC-v2.md 10 step 1). A key that is not an epoch recipient
// passes.
func (k *RecipientPublicKey) checkEpochWindow() error {
	if k.epochKID == nil {
		return nil
	}
	now := epochNowUnix()
	if !(k.notBefore <= now && now < k.notAfter) {
		return errf(ErrBadKey, "epoch recipient is expired or not yet valid at sealing time")
	}
	return nil
}

// ParseRecipientPublicKey parses and validates a recipient public key: wrong
// length, an ML-KEM-1024 key that fails the FIPS 203 encapsulation-key check,
// or a compressed or off-curve P-384 point is ErrBadKey; an unknown profile is
// ErrInvalidFormat.
func ParseRecipientPublicKey(profile byte, data []byte) (*RecipientPublicKey, error) {
	p, err := profileOf(profile)
	if err != nil {
		return nil, err
	}
	if len(data) != p.npk {
		return nil, errf(ErrBadKey, "profile 0x%02x public key must be %d bytes, got %d", profile, p.npk, len(data))
	}
	if profile == ProfileMLKEM1024P384 && data[MLKEM1024PubLen] != 0x04 {
		return nil, errf(ErrBadKey, "profile 0x02 P-384 point must be SEC 1 uncompressed")
	}
	// crypto/hpke runs the FIPS 203 encapsulation-key check (length and
	// coefficients < q) and, for profile 0x02, the P-384 on-curve check.
	pk, err := p.kem.NewPublicKey(data)
	if err != nil {
		return nil, errf(ErrBadKey, "invalid profile 0x%02x public key: %v", profile, err)
	}
	return &RecipientPublicKey{profile: profile, raw: bytes.Clone(data), pk: pk}, nil
}

// Profile returns the key's profile byte.
func (k *RecipientPublicKey) Profile() byte { return k.profile }

// Bytes returns the key's wire encoding (a copy).
func (k *RecipientPublicKey) Bytes() []byte { return bytes.Clone(k.raw) }

// Equal reports whether two keys have the same profile and encoding.
func (k *RecipientPublicKey) Equal(o *RecipientPublicKey) bool {
	return o != nil && k.profile == o.profile && bytes.Equal(k.raw, o.raw)
}

// KeyID returns kid(PROFILE, pk) (SPEC-v2.md 5).
func (k *RecipientPublicKey) KeyID() []byte { return keyID(k.profile, k.raw) }

// EpochIdentityKID returns the IDENTITY_KID of the verified epoch bundle this
// key came from (EpochRecipient), or nil.
func (k *RecipientPublicKey) EpochIdentityKID() []byte { return bytes.Clone(k.epochKID) }

// trailerKID is the kid listed for this recipient in a signer trailer
// (SPEC-v2.md 9.3): the identity kid for an epoch recipient.
func (k *RecipientPublicKey) trailerKID() []byte {
	if k.epochKID != nil {
		return bytes.Clone(k.epochKID)
	}
	return k.KeyID()
}

// Identity is what an opener supplies: a recipient private key held in
// memory, or a decapsulator whose private key a custodian (KMS, HSM) holds.
type Identity struct {
	profile byte
	public  *RecipientPublicKey
	seed    []byte          // in-memory identities only
	local   hpke.PrivateKey // in-memory identities only
	// Decapsulator identities (SPEC-v2.md 14): the custodian halves.
	custPQ crypto.Decapsulator
	custT  ecdh.KeyExchanger // profile 0x02 only
	// epochKID is the IDENTITY_KID of the verified bundle for an epoch
	// identity (SPEC-v2.md 13), nil otherwise.
	epochKID []byte
}

// GenerateIdentity draws a fresh recipient key of the profile from the OS
// CSPRNG.
func GenerateIdentity(profile byte) (*Identity, error) {
	switch profile {
	case ProfileMLKEM1024:
		return NewIdentityFromSeed(profile, randBytes(MLKEM1024SeedLen))
	case ProfileMLKEM1024P384:
		return NewIdentityFromSeed(profile, randBytes(HybridSeedLen))
	}
	return nil, errf(ErrInvalidFormat, "unknown profile 0x%02x", profile)
}

// NewIdentityFromSeed imports a recipient private key from its seed, the only
// interchange form (SPEC-v2.md 3.2): the 64-byte FIPS 203 seed d || z for
// profile 0x01, the 32-byte draft-ietf-hpke-pq seed for profile 0x02. Any
// other length (an expanded key included) is ErrBadKey.
func NewIdentityFromSeed(profile byte, seed []byte) (*Identity, error) {
	p, err := profileOf(profile)
	if err != nil {
		return nil, err
	}
	want := MLKEM1024SeedLen
	if profile == ProfileMLKEM1024P384 {
		want = HybridSeedLen
	}
	if len(seed) != want {
		return nil, errf(ErrBadKey, "profile 0x%02x private key is the %d-byte seed, got %d bytes", profile, want, len(seed))
	}
	sk, err := p.kem.NewPrivateKey(seed)
	if err != nil {
		return nil, errf(ErrBadKey, "invalid profile 0x%02x seed: %v", profile, err)
	}
	pub, err := ParseRecipientPublicKey(profile, sk.PublicKey().Bytes())
	if err != nil {
		return nil, err
	}
	return &Identity{profile: profile, public: pub, seed: bytes.Clone(seed), local: sk}, nil
}

// NewDecapsulatorIdentity returns a profile 0x01 identity whose ML-KEM-1024
// private key is held by a custodian (SPEC-v2.md 14). dec.Encapsulator() must
// be a *mlkem.EncapsulationKey1024 (it gives the public key). An OstrakonSeal
// v1 custodian (TSEAL-00059) serves it unchanged. A custodian error, or a
// shared secret that is not 32 bytes, makes Open return ErrCustody.
//
// The public key is trusted input (SPEC-v2.md 14): the library cannot check
// that the custodian holds the matching private key; a one-time self-test
// (seal a random message to it and open it) is recommended. If the key is an
// epoch key, wrap the identity with NewEpochDecapsulatorIdentity
// (TSEAL-00102); otherwise its recipient kid is the epoch key's own kid, not
// the bundle's IDENTITY_KID. Per open, at most MaxTaggedCandidates calls per
// identity for a tagged envelope and at most the anonymous bound for an
// anonymous one (OpenOptions.MaxAnonymousStanzas).
func NewDecapsulatorIdentity(dec crypto.Decapsulator) (*Identity, error) {
	if dec == nil {
		return nil, errf(ErrBadKey, "nil decapsulator")
	}
	ek, ok := dec.Encapsulator().(*mlkem.EncapsulationKey1024)
	if !ok {
		return nil, errf(ErrBadKey, "profile 0x01 decapsulator must expose an *mlkem.EncapsulationKey1024")
	}
	pub, err := ParseRecipientPublicKey(ProfileMLKEM1024, ek.Bytes())
	if err != nil {
		return nil, err
	}
	return &Identity{profile: ProfileMLKEM1024, public: pub, custPQ: dec}, nil
}

// NewHybridDecapsulatorIdentity returns a profile 0x02 identity whose
// MLKEM1024-P384 private key is held by a custodian: pq decapsulates the
// ML-KEM-1024 half (pq.Encapsulator() must be a *mlkem.EncapsulationKey1024)
// and t performs the P-384 ECDH (t.Curve() must be ecdh.P384()). A raw
// ML-KEM custodian alone is not sufficient for profile 0x02.
//
// The P-384 point in a stanza is validated before either custodian is called,
// so an invalid point is an ordinary failed candidate (ErrDecrypt if nothing
// else opens), never ErrCustody (security-argument issue I2).
func NewHybridDecapsulatorIdentity(pq crypto.Decapsulator, t ecdh.KeyExchanger) (*Identity, error) {
	if pq == nil || t == nil {
		return nil, errf(ErrBadKey, "nil custodian")
	}
	ek, ok := pq.Encapsulator().(*mlkem.EncapsulationKey1024)
	if !ok {
		return nil, errf(ErrBadKey, "profile 0x02 decapsulator must expose an *mlkem.EncapsulationKey1024")
	}
	if t.Curve() != ecdh.P384() {
		return nil, errf(ErrBadKey, "profile 0x02 key exchanger must be on P-384")
	}
	pub, err := ParseRecipientPublicKey(ProfileMLKEM1024P384, append(ek.Bytes(), t.PublicKey().Bytes()...))
	if err != nil {
		return nil, err
	}
	return &Identity{profile: ProfileMLKEM1024P384, public: pub, custPQ: pq, custT: t}, nil
}

// Profile returns the identity's profile byte.
func (id *Identity) Profile() byte { return id.profile }

// PublicKey returns the identity's recipient public key.
func (id *Identity) PublicKey() *RecipientPublicKey { return id.public }

// Seed returns the private-key seed (a copy), or nil for a decapsulator
// identity.
func (id *Identity) Seed() []byte { return bytes.Clone(id.seed) }

// IsDecapsulator reports whether a custodian holds the private key.
func (id *Identity) IsDecapsulator() bool { return id.custPQ != nil }

// EpochIdentityKID returns the IDENTITY_KID of the verified bundle for an
// epoch identity, or nil.
func (id *Identity) EpochIdentityKID() []byte { return bytes.Clone(id.epochKID) }

// RecipientKID is the kid this identity is checked under in a signer
// trailer's recipient list (SPEC-v2.md 9.3 step 3): the bundle's IDENTITY_KID
// for an epoch identity, the kid of its own public key otherwise. A
// recipient that re-wraps an envelope to an archive key records this value
// in its own archive record.
func (id *Identity) RecipientKID() []byte {
	if id.epochKID != nil {
		return bytes.Clone(id.epochKID)
	}
	return id.public.KeyID()
}

// SignerPublicKey is an ML-DSA-87 public key (2 592 bytes).
type SignerPublicKey struct {
	pk *mldsa.PublicKey
}

// ParseSignerPublicKey parses an ML-DSA-87 public key; anything else is
// ErrBadKey.
func ParseSignerPublicKey(data []byte) (*SignerPublicKey, error) {
	if len(data) != MLDSA87PubKeyLen {
		return nil, errf(ErrBadKey, "ML-DSA-87 public key must be %d bytes, got %d", MLDSA87PubKeyLen, len(data))
	}
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA87(), data)
	if err != nil {
		return nil, errf(ErrBadKey, "invalid ML-DSA-87 public key: %v", err)
	}
	return &SignerPublicKey{pk: pk}, nil
}

// Bytes returns the public key encoding.
func (k *SignerPublicKey) Bytes() []byte { return k.pk.Bytes() }

// KeyID returns kid(0x81, pk) (SPEC-v2.md 5).
func (k *SignerPublicKey) KeyID() []byte { return keyID(keyIDAlgMLDSA87, k.pk.Bytes()) }

// SignerKey is an ML-DSA-87 signing key, held as its 32-byte FIPS 204 seed.
type SignerKey struct {
	sk  *mldsa.PrivateKey
	pub *SignerPublicKey
}

// GenerateSignerKey draws a fresh ML-DSA-87 seed from the OS CSPRNG.
func GenerateSignerKey() (*SignerKey, error) {
	return NewSignerKeyFromSeed(randBytes(MLDSA87SeedLen))
}

// NewSignerKeyFromSeed imports an ML-DSA-87 key from its 32-byte seed.
func NewSignerKeyFromSeed(seed []byte) (*SignerKey, error) {
	if len(seed) != MLDSA87SeedLen {
		return nil, errf(ErrBadKey, "ML-DSA-87 seed must be %d bytes, got %d", MLDSA87SeedLen, len(seed))
	}
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
	if err != nil {
		return nil, errf(ErrBadKey, "invalid ML-DSA-87 seed: %v", err)
	}
	return &SignerKey{sk: sk, pub: &SignerPublicKey{pk: sk.PublicKey()}}, nil
}

// PublicKey returns the signer's public key.
func (k *SignerKey) PublicKey() *SignerPublicKey { return k.pub }

// Seed returns the 32-byte seed.
func (k *SignerKey) Seed() []byte { return k.sk.Bytes() }

// sign is pure ML-DSA-87, hedged (crypto/mldsa's Sign draws its randomness
// internally), with the empty FIPS 204 context string.
func (k *SignerKey) sign(msg []byte) ([]byte, error) {
	return k.sk.Sign(nil, msg, nil)
}

func keyID(alg byte, pk []byte) []byte {
	h := sha512.New384()
	h.Write([]byte(keyIDLabel))
	h.Write([]byte{Variant, alg})
	h.Write(pk)
	return h.Sum(nil)
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

// Padme is the Padmé function (Nikitin et al., PETS 2019), SPEC-v2.md 9.2,
// in checked arithmetic (TSEAL-00102): a length whose padded size does not
// fit in 64 bits is ErrInvalidFormat, never a wrapped value.
func Padme(l uint64) (uint64, error) {
	if l <= 2 {
		return l, nil
	}
	e := uint64(bits.Len64(l) - 1) // floor(log2 L)
	s := uint64(bits.Len64(e))     // floor(log2 E) + 1
	z := e - s
	mask := uint64(1)<<z - 1
	sum, carry := bits.Add64(l, mask, 0)
	if carry != 0 {
		return 0, errf(ErrInvalidFormat, "padded length overflows 64 bits")
	}
	return sum &^ mask, nil
}

// EnvelopeSize is SPEC-v2.md 4.6 for a payload plaintext of the given length.
func EnvelopeSize(profile byte, nrecip, adLen int, payloadPlaintextLen uint64) (uint64, error) {
	p, err := profileOf(profile)
	if err != nil {
		return 0, err
	}
	n := payloadPlaintextLen
	return uint64(FixedLen+nrecip*p.stanzaLen()+HeaderMACLen+adLen+SaltLen+CommitmentLen) +
		n + aeadTagLen*(n/ChunkSize+1), nil
}

func fixedHeader(tsMS uint64, profile byte, flags uint16, adLen, nrecip int) []byte {
	f := make([]byte, FixedLen)
	f[0], f[1] = byte(tsMS>>40), byte(tsMS>>32)
	binary.BigEndian.PutUint32(f[2:6], uint32(tsMS))
	f[6], f[7] = Variant, profile
	binary.BigEndian.PutUint16(f[8:10], flags)
	binary.BigEndian.PutUint32(f[10:14], uint32(adLen))
	binary.BigEndian.PutUint16(f[14:16], uint16(nrecip))
	return f
}

// stanzaTag is SPEC-v2.md 6.2: HKDF-SHA-384(salt = SHA-384(pkR),
// ikm = HPKE_ENC, info = "ostrakon-seal v2 tag", L = 4). Public data only.
func stanzaTag(pk, enc []byte) []byte {
	salt := sha512.Sum384(pk)
	t, err := hkdf.Key(sha512.New384, enc, salt[:], tagInfo, TagLen)
	if err != nil { // unreachable: fixed, valid parameters
		panic("ostrakon_seal v2: HKDF-SHA-384: " + err.Error())
	}
	return t
}

// makeStanza is SPEC-v2.md 6.1: HPKE SealBase(pkR, info = label || FIXED,
// aad = "", file_key), preceded by the tag.
func makeStanza(fileKey []byte, r *RecipientPublicKey, fixed []byte, anonymous bool) ([]byte, error) {
	p := profiles[r.profile]
	info := append([]byte(wrapInfo), fixed...)
	out, err := hpke.Seal(r.pk, hpke.HKDFSHA384(), hpke.AES256GCM(), info, fileKey)
	if err != nil {
		return nil, fmt.Errorf("ostrakon_seal v2: HPKE seal: %w", err)
	}
	if len(out) != p.nenc+HPKECTLen {
		return nil, errors.New("ostrakon_seal v2: HPKE returned an unexpected length")
	}
	st := make([]byte, TagLen, p.stanzaLen())
	if !anonymous {
		copy(st, stanzaTag(r.raw, out[:p.nenc]))
	}
	return append(st, out...), nil
}

// headerMAC is SPEC-v2.md 7: K_hdr = HKDF-Expand-SHA-512(file_key, label, 64);
// HEADER_MAC = HMAC-SHA-512(K_hdr, FIXED || stanzas || AD).
func headerMAC(fileKey, fixed []byte, stanzas [][]byte, ad []byte) []byte {
	kHdr, err := hkdf.Expand(sha512.New, fileKey, headerInfo, HeaderMACLen)
	if err != nil { // unreachable: fixed, valid parameters
		panic("ostrakon_seal v2: HKDF-Expand-SHA-512: " + err.Error())
	}
	m := hmac.New(sha512.New, kHdr)
	m.Write(fixed)
	for _, s := range stanzas {
		m.Write(s)
	}
	m.Write(ad)
	clear(kHdr)
	return m.Sum(nil)
}

// randBytes draws n bytes from the OS CSPRNG. crypto/rand.Read never returns
// an error since Go 1.24: a CSPRNG failure crashes the program irrecoverably,
// so no output is ever produced from bad randomness (SPEC-v2.md 1).
func randBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

// randIntn returns a uniform integer in [0, n) from the OS CSPRNG (rejection
// sampling; no userspace PRNG).
func randIntn(n int) int {
	if n <= 1 {
		return 0
	}
	limit := ^uint64(0) - ^uint64(0)%uint64(n)
	var b [8]byte
	for {
		rand.Read(b[:])
		if v := binary.BigEndian.Uint64(b[:]); v < limit {
			return int(v % uint64(n))
		}
	}
}

// payloadContext is SPEC-v2.md 8:
// context = SHA-512("ostrakon-seal v2 ctx\0" || PREFIX || AD).
func payloadContext(prefix, ad []byte) []byte {
	h := sha512.New()
	h.Write([]byte(ctxLabel))
	h.Write(prefix)
	h.Write(ad)
	return h.Sum(nil)
}
