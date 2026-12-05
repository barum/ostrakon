// SPDX-License-Identifier: Apache-2.0

package sealv2

// Epoch recipient keys (SPEC-v2.md 13; TSEAL-00078, remediation V2.8).
//
// An identity key is a long-term ML-DSA-87 key. An epoch bundle publishes a
// short-lived recipient public key signed by it:
//
//	EPOCH_BUNDLE = BVER(1)=0x01 || PROFILE(1) || IDENTITY_KID(48) ||
//	               NOT_BEFORE(8) || NOT_AFTER(8) || SEQ(8) || EPOCH_PK(Npk) ||
//	               BSIG(4 627)
//	BSIG = ML-DSA-87.Sign(sk_identity, "ostrakon-seal v2 epoch\0" ||
//	                      EPOCH_BUNDLE[0 : len - 4 627], ctx = "")

import (
	"bytes"
	"crypto/mldsa"
	"encoding/binary"
	"math"
	"time"
)

// Epoch-bundle constants (SPEC-v2.md 13).
const (
	EpochBundleVersion = 0x01
	// EpochPeriod is how often a new epoch key is issued (7 days).
	EpochPeriod uint64 = 7 * 86_400
	// EpochOverlap is the overlap of one epoch with the next (1 day).
	EpochOverlap uint64 = 86_400
	// DefaultEpochMaxLifetime is the default bound on NOT_AFTER - NOT_BEFORE
	// (8 days: a 7-day epoch plus 1 day of overlap).
	DefaultEpochMaxLifetime = EpochPeriod + EpochOverlap
	// EpochHeadLen is BVER || PROFILE || IDENTITY_KID || NOT_BEFORE ||
	// NOT_AFTER || SEQ.
	EpochHeadLen = 1 + 1 + KeyIDLen + 8 + 8 + 8 // 74
)

// EpochBundle is a parsed epoch bundle. ParseEpochBundle checks structure
// only; seal to an epoch key only through EpochRecipient, which verifies it.
//
// The epoch public key is deliberately not exposed as a *RecipientPublicKey
// (TSEAL-00102, review B5; SPEC-v2.md 13): a parsed but unverified bundle
// must not yield a value the sealing functions accept. EpochPublicKey
// returns its raw bytes only.
type EpochBundle struct {
	Version     byte
	Profile     byte
	IdentityKID []byte
	NotBefore   uint64 // Unix seconds
	NotAfter    uint64 // Unix seconds
	Seq         uint64
	epochKey    *RecipientPublicKey
	Signature   []byte
}

// A bundle obtained from ParseEpochBundle or IssueEpochKey always carries
// its epoch key. A zero-value or struct-literal EpochBundle has none (the
// field is unexported): EpochPublicKey and Bytes then return nil rather than
// panic, and such a value is never accepted anywhere a bundle is verified,
// since every verifying entry point takes the encoding and parses it.

// EpochPublicKey returns EPOCH_PK as raw bytes (a copy), or nil for a bundle
// that was not parsed or issued. It is NOT verified and not sealable: use
// EpochRecipient to seal to an epoch key.
func (b *EpochBundle) EpochPublicKey() []byte {
	if b == nil || b.epochKey == nil {
		return nil
	}
	return bytes.Clone(b.epochKey.raw)
}

// signedPart is the bundle without BSIG; nil without an epoch key.
func (b *EpochBundle) signedPart() []byte {
	if b == nil || b.epochKey == nil {
		return nil
	}
	out := make([]byte, 0, EpochHeadLen+len(b.epochKey.raw))
	out = append(out, b.Version, b.Profile)
	out = append(out, b.IdentityKID...)
	out = binary.BigEndian.AppendUint64(out, b.NotBefore)
	out = binary.BigEndian.AppendUint64(out, b.NotAfter)
	out = binary.BigEndian.AppendUint64(out, b.Seq)
	return append(out, b.epochKey.raw...)
}

func (b *EpochBundle) signedMessage() []byte {
	return append([]byte(epochLabel), b.signedPart()...)
}

// Bytes returns the bundle's encoding, or nil for a bundle that was not
// parsed or issued (no epoch key).
func (b *EpochBundle) Bytes() []byte {
	sp := b.signedPart()
	if sp == nil {
		return nil
	}
	return append(sp, b.Signature...)
}

// ParseEpochBundle parses an epoch bundle. Every failure is ErrBadKey
// (SPEC-v2.md 13: any bundle failure is BadKey), including an EPOCH_PK that
// fails the profile's public-key checks.
func ParseEpochBundle(data []byte) (*EpochBundle, error) {
	if len(data) < EpochHeadLen+MLDSA87SigLen {
		return nil, errf(ErrBadKey, "epoch bundle too short")
	}
	if data[0] != EpochBundleVersion {
		return nil, errf(ErrBadKey, "epoch bundle version 0x%02x is not 0x01", data[0])
	}
	p, ok := profiles[data[1]]
	if !ok {
		return nil, errf(ErrBadKey, "epoch bundle for unknown profile 0x%02x", data[1])
	}
	if len(data) != EpochHeadLen+p.npk+MLDSA87SigLen {
		return nil, errf(ErrBadKey, "epoch bundle has the wrong length for its profile")
	}
	o := 2
	b := &EpochBundle{Version: data[0], Profile: data[1], IdentityKID: bytes.Clone(data[o : o+KeyIDLen])}
	o += KeyIDLen
	b.NotBefore = binary.BigEndian.Uint64(data[o:])
	b.NotAfter = binary.BigEndian.Uint64(data[o+8:])
	b.Seq = binary.BigEndian.Uint64(data[o+16:])
	o += 24
	pk, err := ParseRecipientPublicKey(b.Profile, data[o:o+p.npk])
	if err != nil {
		return nil, errf(ErrBadKey, "epoch bundle public key: %v", err)
	}
	b.epochKey = pk
	b.Signature = bytes.Clone(data[o+p.npk:])
	return b, nil
}

// EpochPolicy is what a sender checks an epoch bundle against.
type EpochPolicy struct {
	// Pinned are the identity public keys the caller trusts; the bundle's
	// IDENTITY_KID must be the kid of one of them and BSIG must verify
	// under it. Required.
	Pinned []*SignerPublicKey
	// NowUnix, if non-nil, is the current time in Unix seconds for this
	// verification only; nil means time.Now(). It is never stored in the
	// returned recipient: sealing re-checks the window against the real
	// clock (TSEAL-00102).
	NowUnix *uint64
	// MaxLifetime bounds NOT_AFTER - NOT_BEFORE in seconds; 0 means
	// DefaultEpochMaxLifetime (8 days).
	MaxLifetime uint64
	// MinSeq refuses a bundle whose SEQ is lower: pass the highest SEQ seen
	// for this (identity, profile) (the SHOULD of SPEC-v2.md 13 against
	// rollback). Remembering it is the caller's job.
	MinSeq uint64
	// Previous, if non-nil, is the encoding of the bundle with the highest
	// SEQ this sender has accepted for the same (identity, profile)
	// (SPEC-v2.md 13 "Rollback", TSEAL-00102). It must parse (else
	// ErrBadKey; its signature is not re-checked: it came from the caller's
	// own records) and carry the new bundle's IDENTITY_KID and PROFILE (else
	// ErrInvalidFormat, a caller error). Then a new SEQ below Previous's is
	// ErrBadKey (rollback); an equal SEQ whose signed part (every byte but
	// the trailing 4 627-byte BSIG) differs is ErrBadKey (equivocation); an
	// equal SEQ with the same signed part (even under a different, hedged
	// BSIG) and a higher SEQ are accepted.
	//
	// SEQ is scoped per (identity, profile). A sender that remembers nothing
	// (no Previous, MinSeq 0) cannot detect rollback: an older captured
	// bundle can be served until its NOT_AFTER, up to the maximum lifetime
	// (8 days by default). Persist the state, or shorten MaxLifetime.
	Previous []byte
}

// verifyBundle runs the section 13 checks. checkWindow false skips the
// validity window, the lifetime bound and the SEQ floor (opening with an
// epoch seed is allowed until the seed is destroyed).
func verifyBundle(data []byte, profile *byte, pinned []*SignerPublicKey, pol *EpochPolicy, checkWindow bool) (*EpochBundle, error) {
	b, err := ParseEpochBundle(data)
	if err != nil {
		return nil, err
	}
	if profile != nil && b.Profile != *profile {
		return nil, errf(ErrBadKey, "epoch bundle of profile 0x%02x under profile 0x%02x", b.Profile, *profile)
	}
	var pk *SignerPublicKey
	for _, k := range pinned {
		if k != nil && bytes.Equal(k.KeyID(), b.IdentityKID) {
			pk = k
			break
		}
	}
	if pk == nil {
		return nil, errf(ErrBadKey, "epoch bundle IDENTITY_KID is not a pinned identity key")
	}
	if err := mldsa.Verify(pk.pk, b.signedMessage(), b.Signature, nil); err != nil {
		return nil, errf(ErrBadKey, "epoch bundle signature does not verify")
	}
	if !checkWindow {
		return b, nil
	}
	now := uint64(time.Now().Unix())
	if pol.NowUnix != nil {
		now = *pol.NowUnix
	}
	if !(b.NotBefore <= now && now < b.NotAfter) {
		return nil, errf(ErrBadKey, "epoch bundle is expired or not yet valid")
	}
	maxLife := pol.MaxLifetime
	if maxLife == 0 {
		maxLife = DefaultEpochMaxLifetime
	}
	if b.NotAfter-b.NotBefore > maxLife { // NotBefore <= now < NotAfter: no underflow
		return nil, errf(ErrBadKey, "epoch bundle lifetime exceeds the configured maximum")
	}
	if b.Seq < pol.MinSeq {
		return nil, errf(ErrBadKey, "epoch bundle SEQ is below the highest seen for this (identity, profile)")
	}
	if pol.Previous != nil {
		if err := checkPrevious(b, pol.Previous); err != nil {
			return nil, err
		}
	}
	return b, nil
}

// checkPrevious applies the SEQ rules of SPEC-v2.md 13 ("Rollback") against
// the previous bundle the sender accepted (TSEAL-00102).
func checkPrevious(b *EpochBundle, previous []byte) error {
	prev, err := ParseEpochBundle(previous)
	if err != nil {
		return errf(ErrBadKey, "previous epoch bundle: %v", err)
	}
	if !bytes.Equal(prev.IdentityKID, b.IdentityKID) || prev.Profile != b.Profile {
		return errf(ErrInvalidFormat, "previous epoch bundle is for another (identity, profile)")
	}
	switch {
	case b.Seq < prev.Seq:
		return errf(ErrBadKey, "epoch bundle SEQ is below the highest seen for this (identity, profile)")
	case b.Seq == prev.Seq && !bytes.Equal(b.signedPart(), prev.signedPart()):
		// Only the signed part is compared: ML-DSA-87 signing is hedged, so
		// an honest re-signature of the same content has a different BSIG.
		return errf(ErrBadKey, "epoch bundle has the same SEQ as the previous bundle for this (identity, profile) but different signed content")
	}
	return nil
}

// VerifyEpochBundle verifies an epoch bundle as a sender must before sealing
// to it (SPEC-v2.md 13): BVER = 0x01; PROFILE = profile; IDENTITY_KID is the
// kid of a key in pol.Pinned and BSIG verifies under it; NOT_BEFORE <= now <
// NOT_AFTER; NOT_AFTER - NOT_BEFORE <= the maximum lifetime; SEQ >= MinSeq.
// Any failure is ErrBadKey; never fall back to another key.
func VerifyEpochBundle(bundle []byte, profile byte, pol *EpochPolicy) (*EpochBundle, error) {
	if pol == nil {
		return nil, errf(ErrBadKey, "epoch bundle needs pinned identity keys")
	}
	return verifyBundle(bundle, &profile, pol.Pinned, pol, true)
}

// EpochRecipient returns the recipient key to seal to from a bundle that
// passes VerifyEpochBundle. The key carries the bundle's IDENTITY_KID, which
// a signed seal lists in the trailer's recipient kids by default (SPEC-v2.md
// 9.3: the identity kid, so the list stays meaningful after the epoch key is
// destroyed). Seal to an epoch key only through this call, so the bundle is
// always verified first.
//
// The returned key carries the bundle's NOT_BEFORE and NOT_AFTER, and
// SealStream (and RewrapStream) check NOT_BEFORE <= now < NOT_AFTER again
// when the key is used, refusing with ErrBadKey before writing anything
// (SPEC-v2.md 10 step 1, TSEAL-00102): a key kept past NOT_AFTER stops
// being sealable. The key stores only NOT_BEFORE and NOT_AFTER: sealing
// always reads the real clock, and a pol.NowUnix given here is used for this
// verification only, never at sealing time.
func EpochRecipient(bundle []byte, profile byte, pol *EpochPolicy) (*RecipientPublicKey, error) {
	b, err := VerifyEpochBundle(bundle, profile, pol)
	if err != nil {
		return nil, err
	}
	r := *b.epochKey
	r.raw = bytes.Clone(b.epochKey.raw)
	r.epochKID = bytes.Clone(b.IdentityKID)
	r.notBefore, r.notAfter = b.NotBefore, b.NotAfter
	return &r, nil
}

// NewEpochIdentityFromSeed returns an epoch identity (SPEC-v2.md 13): the
// epoch private key imported from its seed and bound to the bundle that
// published its public key. The bundle's signature, version and IDENTITY_KID
// are verified against pinned, and the seed must derive the bundle's
// EPOCH_PK; any failure is ErrBadKey. The validity window is not checked: a
// recipient opens envelopes until it destroys the seed at NOT_AFTER plus its
// grace period. The identity's RecipientKID is the bundle's IDENTITY_KID,
// which OpenStream uses for recipient binding (9.3 step 3, issue I7); it is
// derived here, never supplied per envelope.
func NewEpochIdentityFromSeed(seed, bundle []byte, pinned []*SignerPublicKey) (*Identity, error) {
	b, err := verifyBundle(bundle, nil, pinned, nil, false)
	if err != nil {
		return nil, err
	}
	id, err := NewIdentityFromSeed(b.Profile, seed)
	if err != nil {
		return nil, err
	}
	if !id.public.Equal(b.epochKey) {
		return nil, errf(ErrBadKey, "epoch seed does not derive the bundle's epoch public key")
	}
	id.epochKID = bytes.Clone(b.IdentityKID)
	return id, nil
}

// NewEpochDecapsulatorIdentity binds a decapsulator identity whose public key
// is an epoch key to the bundle that published it (SPEC-v2.md 13 opener side
// and 14; TSEAL-00102, review B10). dec comes from NewDecapsulatorIdentity or
// NewHybridDecapsulatorIdentity. The checks are those of
// NewEpochIdentityFromSeed: the bundle's signature, BVER and IDENTITY_KID
// against pinned (the opener's own identity key), the bundle's PROFILE equal
// to dec's profile, and dec's public key equal to EPOCH_PK byte for byte; any
// failure is ErrBadKey. The validity window is not checked. The returned
// identity carries the epoch flag: its RecipientKID is the bundle's
// IDENTITY_KID, and OpenOptions.RecipientKID is refused with it
// (ErrInvalidFormat), exactly as for a seed-based epoch identity.
//
// The library cannot tell that a plain decapsulator identity's key is an
// epoch key: an epoch key held by a custodian MUST be wrapped with this call,
// or signed opens would bind to the epoch key's own kid instead of the
// identity kid the sender listed. dec itself is not modified.
func NewEpochDecapsulatorIdentity(dec *Identity, bundle []byte, pinned []*SignerPublicKey) (*Identity, error) {
	if dec == nil || !dec.IsDecapsulator() {
		return nil, errf(ErrBadKey, "NewEpochDecapsulatorIdentity needs a decapsulator identity")
	}
	profile := dec.profile
	b, err := verifyBundle(bundle, &profile, pinned, nil, false)
	if err != nil {
		return nil, err
	}
	if !dec.public.Equal(b.epochKey) {
		return nil, errf(ErrBadKey, "decapsulator public key is not the bundle's epoch public key")
	}
	id := *dec
	id.epochKID = bytes.Clone(b.IdentityKID)
	return &id, nil
}

func signEpochBundle(identityKey *SignerKey, epochKey *RecipientPublicKey, notBefore, notAfter, seq uint64) (*EpochBundle, error) {
	if notAfter <= notBefore {
		return nil, errf(ErrInvalidFormat, "not_after must be later than not_before")
	}
	b := &EpochBundle{
		Version: EpochBundleVersion, Profile: epochKey.profile, IdentityKID: identityKey.PublicKey().KeyID(),
		NotBefore: notBefore, NotAfter: notAfter, Seq: seq, epochKey: epochKey,
	}
	sig, err := identityKey.sign(b.signedMessage())
	if err != nil {
		return nil, err
	}
	b.Signature = sig
	return b, nil
}

// IssueEpochKey issues a new epoch key (SPEC-v2.md 13) and returns the epoch
// identity and its bundle.
//
// The epoch private key is generated from a FRESH seed drawn from the OS
// CSPRNG, independent of identityKey and of every other secret: it is never
// derived from a long-term secret (issue I1), so destroying the seed leaves
// nothing to recompute it from. seq must increase with every bundle the
// identity issues (the caller keeps the counter). notBeforeUnix is in Unix
// seconds; lifetime 0 means DefaultEpochMaxLifetime (a 7-day epoch plus 1
// day of overlap; issue the next one every EpochPeriod).
//
// The returned identity is already bound to the bundle (its RecipientKID is
// the identity kid). Keep its seed only until NOT_AFTER plus a grace period,
// re-wrap what must stay readable to an archive key first (SPEC-v2.md 12),
// then destroy it.
func IssueEpochKey(identityKey *SignerKey, profile byte, notBeforeUnix, lifetime, seq uint64) (*Identity, *EpochBundle, error) {
	if identityKey == nil {
		return nil, nil, errf(ErrBadKey, "nil identity key")
	}
	if lifetime == 0 {
		lifetime = DefaultEpochMaxLifetime
	}
	if notBeforeUnix > math.MaxUint64-lifetime {
		return nil, nil, errf(ErrInvalidFormat, "not_after outside the 64-bit range")
	}
	epoch, err := GenerateIdentity(profile) // fresh seed from crypto/rand
	if err != nil {
		return nil, nil, err
	}
	b, err := signEpochBundle(identityKey, epoch.public, notBeforeUnix, notBeforeUnix+lifetime, seq)
	if err != nil {
		return nil, nil, err
	}
	epoch.epochKID = bytes.Clone(b.IdentityKID)
	return epoch, b, nil
}
