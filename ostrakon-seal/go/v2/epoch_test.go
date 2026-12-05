// SPDX-License-Identifier: Apache-2.0

package sealv2

// Unit tests for epoch recipient keys (SPEC-v2.md 13; TSEAL-00078,
// remediation V2.8). Mirrors ../../python/test_ostrakon_seal_v2_epoch.py.

import (
	"bytes"
	"errors"
	"testing"
)

const epochNB uint64 = 1_764_892_800

func issue(t *testing.T, id *SignerKey, profile byte, seq uint64) (*Identity, *EpochBundle) {
	t.Helper()
	e, b, err := IssueEpochKey(id, profile, epochNB, 0, seq)
	if err != nil {
		t.Fatal(err)
	}
	return e, b
}

func policy(pinned *SignerKey, now uint64) *EpochPolicy {
	return &EpochPolicy{Pinned: []*SignerPublicKey{pinned.PublicKey()}, NowUnix: u64(now)}
}

// epochClock sets the seal-time epoch clock seam (epochNowUnix) for one test;
// the test bundles' windows lie in the past of the real clock.
func epochClock(t *testing.T, now uint64) {
	t.Helper()
	old := epochNowUnix
	epochNowUnix = func() uint64 { return now }
	t.Cleanup(func() { epochNowUnix = old })
}

func mustSigner(t *testing.T) *SignerKey {
	t.Helper()
	s, err := GenerateSignerKey()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestEpochBundleLayout(t *testing.T) {
	S := mustSigner(t)
	for _, prof := range []byte{ProfileMLKEM1024, ProfileMLKEM1024P384} {
		e, b := issue(t, S, prof, 7)
		p := profiles[prof]
		raw := b.Bytes()
		if len(raw) != EpochHeadLen+p.npk+MLDSA87SigLen {
			t.Fatalf("profile %d: bundle length %d", prof, len(raw))
		}
		if raw[0] != 0x01 || raw[1] != prof || !bytes.Equal(raw[2:50], S.PublicKey().KeyID()) {
			t.Fatal("bundle head")
		}
		if b.NotAfter-b.NotBefore != 8*86_400 || b.Seq != 7 {
			t.Fatal("lifetime or seq")
		}
		if !bytes.Equal(raw[74:74+p.npk], e.PublicKey().Bytes()) {
			t.Fatal("epoch pk")
		}
		b2, err := ParseEpochBundle(raw)
		if err != nil || !bytes.Equal(b2.Bytes(), raw) {
			t.Fatal("round trip", err)
		}
		if !bytes.Equal(e.RecipientKID(), S.PublicKey().KeyID()) {
			t.Fatal("epoch identity recipient kid is not the identity kid")
		}
	}
}

func TestEpochSeedsAreFresh(t *testing.T) {
	// Issue I1: two epochs of one identity, same SEQ and times, never share a key.
	S := mustSigner(t)
	e1, _ := issue(t, S, ProfileMLKEM1024, 1)
	e2, _ := issue(t, S, ProfileMLKEM1024, 1)
	if bytes.Equal(e1.Seed(), e2.Seed()) || bytes.Equal(e1.PublicKey().Bytes(), e2.PublicKey().Bytes()) {
		t.Fatal("epoch seeds repeat")
	}
}

func TestEpochSealOpenRewrap(t *testing.T) {
	f := ids(t)
	epochClock(t, epochNB+3600)
	S := mustSigner(t)
	for _, prof := range []byte{ProfileMLKEM1024, ProfileMLKEM1024P384} {
		e, b := issue(t, S, prof, 1)
		r, err := EpochRecipient(b.Bytes(), prof, policy(S, epochNB+3600))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(r.EpochIdentityKID(), S.PublicKey().KeyID()) || !bytes.Equal(r.KeyID(), e.PublicKey().KeyID()) {
			t.Fatal("epoch recipient kids")
		}
		msg := []byte("epoch message")
		env, err := Seal(msg, prof, []*RecipientPublicKey{r}, testAD, &SealOptions{Signer: f.signer})
		if err != nil {
			t.Fatal(err)
		}
		// Re-imported from the seed and the bundle: same derived kid.
		e2, err := NewEpochIdentityFromSeed(e.Seed(), b.Bytes(), []*SignerPublicKey{S.PublicKey()})
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range []*Identity{e, e2} {
			pt, res, err := Open(env, []*Identity{id}, testAD, &OpenOptions{TrustedSigners: []*SignerPublicKey{f.signer.PublicKey()}})
			if err != nil || !bytes.Equal(pt, msg) || res.Signer != SignerVerified || !bytes.Equal(res.RecipientKID, S.PublicKey().KeyID()) {
				t.Fatalf("open with epoch identity: %v %+v", err, res)
			}
		}
		// A supplied kid is refused on the epoch path.
		_, _, err = Open(env, []*Identity{e2}, testAD, &OpenOptions{RecipientKID: S.PublicKey().KeyID()})
		if !errors.Is(err, ErrInvalidFormat) {
			t.Fatalf("RecipientKID with an epoch identity: %v", err)
		}
		// Re-wrap on receipt to an archive key; the archive record keeps the
		// epoch identity's RecipientKID.
		archive := f.A
		if prof == ProfileMLKEM1024P384 {
			archive = f.H
		}
		arch, err := Rewrap(env, []*Identity{e2}, []*RecipientPublicKey{archive.PublicKey()})
		if err != nil {
			t.Fatal(err)
		}
		record := e2.RecipientKID()
		pt, res, err := Open(arch, []*Identity{archive}, testAD, &OpenOptions{
			TrustedSigners: []*SignerPublicKey{f.signer.PublicKey()}, RecipientKID: record, RequireSigner: true})
		if err != nil || !bytes.Equal(pt, msg) || res.Signer != SignerVerified {
			t.Fatalf("archive open: %v", err)
		}
		// Without the archive record the archive key's own kid is not listed.
		if _, _, err := Open(arch, []*Identity{archive}, testAD, &OpenOptions{TrustedSigners: []*SignerPublicKey{f.signer.PublicKey()}}); !errors.Is(err, ErrSigner) {
			t.Fatalf("archive open without the record: %v", err)
		}
	}
}

func TestEpochSignedForEpochKeyKIDFails(t *testing.T) {
	// The epoch path's kid is the identity kid: a trailer listing only the
	// epoch key's own kid does not bind the epoch identity.
	f := ids(t)
	epochClock(t, epochNB)
	S := mustSigner(t)
	e, b := issue(t, S, ProfileMLKEM1024, 1)
	r, err := EpochRecipient(b.Bytes(), ProfileMLKEM1024, policy(S, epochNB))
	if err != nil {
		t.Fatal(err)
	}
	env, err := Seal([]byte("m"), ProfileMLKEM1024, []*RecipientPublicKey{r}, testAD,
		&SealOptions{Signer: f.signer, SignerRecipientKIDs: [][]byte{e.PublicKey().KeyID()}})
	if err != nil {
		t.Fatal(err)
	}
	trusted := &OpenOptions{TrustedSigners: []*SignerPublicKey{f.signer.PublicKey()}}
	if _, _, err := Open(env, []*Identity{e}, testAD, trusted); !errors.Is(err, ErrSigner) {
		t.Fatalf("got %v", err)
	}
	// Unknown signer: binding is skipped, the open reports unverified
	// (TSEAL-00102).
	if _, r, err := Open(env, []*Identity{e}, testAD, nil); err != nil || r.Signer != SignerUnverified {
		t.Fatalf("unknown signer: %v", err)
	}
}

func TestEpochBundleRejects(t *testing.T) {
	S, S2 := mustSigner(t), mustSigner(t)
	_, b := issue(t, S, ProfileMLKEM1024, 5)
	raw := b.Bytes()
	flip := func(off int) []byte { c := bytes.Clone(raw); c[off] ^= 1; return c }
	long, err := signEpochBundle(S, b.epochKey, epochNB, epochNB+8*86_400+1, 5)
	if err != nil {
		t.Fatal(err)
	}
	claimed := bytes.Clone(raw)
	copy(claimed[2:50], S2.PublicKey().KeyID()) // claims S2, signed by S
	cases := []struct {
		name    string
		bundle  []byte
		profile byte
		pol     *EpochPolicy
	}{
		{"expired_at_not_after", raw, 1, policy(S, b.NotAfter)},
		{"expired_long_ago", raw, 1, policy(S, b.NotAfter+86_400*365)},
		{"not_yet_valid", raw, 1, policy(S, b.NotBefore-1)},
		{"wrong_identity_pinned", raw, 1, policy(S2, epochNB)},
		{"identity_kid_claims_other", claimed, 1, &EpochPolicy{Pinned: []*SignerPublicKey{S.PublicKey(), S2.PublicKey()}, NowUnix: u64(epochNB)}},
		{"no_pins", raw, 1, &EpochPolicy{NowUnix: u64(epochNB)}},
		{"signature_flipped", flip(len(raw) - 1), 1, policy(S, epochNB)},
		{"not_after_extended", flip(2 + 48 + 8 + 7), 1, policy(S, epochNB)},
		{"epoch_pk_flipped", flip(80), 1, policy(S, epochNB)},
		{"version_2", func() []byte { c := bytes.Clone(raw); c[0] = 2; return c }(), 1, policy(S, epochNB)},
		{"profile_mismatch", raw, 2, policy(S, epochNB)},
		{"lifetime_too_long", long.Bytes(), 1, policy(S, epochNB)},
		{"lifetime_policy", raw, 1, &EpochPolicy{Pinned: []*SignerPublicKey{S.PublicKey()}, NowUnix: u64(epochNB), MaxLifetime: 86_400}},
		{"seq_rollback", raw, 1, &EpochPolicy{Pinned: []*SignerPublicKey{S.PublicKey()}, NowUnix: u64(epochNB), MinSeq: 6}},
		{"truncated", raw[:len(raw)-1], 1, policy(S, epochNB)},
		{"empty", nil, 1, policy(S, epochNB)},
	}
	for _, c := range cases {
		if _, err := EpochRecipient(c.bundle, c.profile, c.pol); !errors.Is(err, ErrBadKey) {
			t.Errorf("%s: got %v, want ErrBadKey", c.name, err)
		}
	}
	if _, err := EpochRecipient(raw, 1, nil); !errors.Is(err, ErrBadKey) {
		t.Errorf("nil policy: %v", err)
	}
	// Boundaries that pass.
	for _, now := range []uint64{b.NotBefore, b.NotAfter - 1} {
		if _, err := EpochRecipient(raw, 1, policy(S, now)); err != nil {
			t.Errorf("now=%d: %v", now, err)
		}
	}
	if _, err := EpochRecipient(raw, 1, &EpochPolicy{Pinned: []*SignerPublicKey{S.PublicKey()}, NowUnix: u64(epochNB), MinSeq: 5}); err != nil {
		t.Errorf("seq equal to floor: %v", err)
	}
}

func TestEpochIdentityRejects(t *testing.T) {
	S, S2 := mustSigner(t), mustSigner(t)
	e, b := issue(t, S, ProfileMLKEM1024, 1)
	other, _ := issue(t, S, ProfileMLKEM1024, 2)
	pin := []*SignerPublicKey{S.PublicKey()}
	if _, err := NewEpochIdentityFromSeed(other.Seed(), b.Bytes(), pin); !errors.Is(err, ErrBadKey) {
		t.Errorf("seed of another epoch: %v", err)
	}
	if _, err := NewEpochIdentityFromSeed(e.Seed(), b.Bytes(), []*SignerPublicKey{S2.PublicKey()}); !errors.Is(err, ErrBadKey) {
		t.Errorf("wrong pinned identity: %v", err)
	}
	bad := b.Bytes()
	bad[len(bad)-5] ^= 1
	if _, err := NewEpochIdentityFromSeed(e.Seed(), bad, pin); !errors.Is(err, ErrBadKey) {
		t.Errorf("bad signature: %v", err)
	}
	// An expired bundle still yields an opening identity (window not checked).
	if _, err := NewEpochIdentityFromSeed(e.Seed(), b.Bytes(), pin); err != nil {
		t.Errorf("valid: %v", err)
	}
}
