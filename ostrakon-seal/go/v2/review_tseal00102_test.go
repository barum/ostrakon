// SPDX-License-Identifier: Apache-2.0

package sealv2

// Tests for the TSEAL-00102 fixes, findings of an internal AI adversarial
// review of the v2 draft (not the external review): the tagged-mode opener
// bound (SPEC-v2.md 6.5), one meaning for the anonymous bound (6.3), recipient
// binding only for a verified trailer and the supplied-kid rules (9.3 step 3),
// the seal-time epoch window and declared-length checks (10 step 1), the
// streaming end-of-input order (11 step 8), the file API (11 "Release of
// plaintext"), epoch decapsulator identities and SEQ rules (13).

import (
	"bytes"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// envelopeWithStanzas is rawEnvelope with a hook that rewrites stanza i
// before the header MAC is computed, so the MAC stays valid.
func envelopeWithStanzas(t *testing.T, p []byte, recipients []*RecipientPublicKey, mut func(i int, s []byte) []byte) []byte {
	t.Helper()
	fixed := fixedHeader(0, ProfileMLKEM1024, 0, len(testAD), len(recipients))
	fk := rnd(FileKeyLen)
	var stanzas [][]byte
	for i, r := range recipients {
		s, err := makeStanza(fk, r, fixed, false)
		if err != nil {
			t.Fatal(err)
		}
		stanzas = append(stanzas, mut(i, s))
	}
	var out bytes.Buffer
	if err := writeHeader(&out, fixed, stanzas, headerMAC(fk, fixed, stanzas, testAD), testAD); err != nil {
		t.Fatal(err)
	}
	salt := rnd(SaltLen)
	aead, base, com, err := cobblestoneKeys(fk, salt, payloadContext(fixed[:PrefixLen], testAD))
	if err != nil {
		t.Fatal(err)
	}
	out.Write(salt)
	out.Write(com)
	w := newChunkWriter(&out, aead, base)
	w.Write(p)
	if err := w.Finish(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// corruptFirst corrupts HPKE_CT (tag kept) in the first k stanzas.
func corruptFirst(k int) func(int, []byte) []byte {
	return func(i int, s []byte) []byte {
		if i < k {
			s = bytes.Clone(s)
			s[len(s)-1] ^= 1
		}
		return s
	}
}

func TestTaggedCandidateBound(t *testing.T) {
	f := ids(t)
	for _, tc := range []struct {
		name    string
		bad     int
		outcome string
	}{
		{"fourth_opens", 3, "OK"},
		{"fifth_not_attempted", 4, "DecryptionError"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, id := newCustodian(t)
			rs := []*RecipientPublicKey{id.PublicKey(), id.PublicKey(), id.PublicKey(), id.PublicKey(), id.PublicKey()}
			env := envelopeWithStanzas(t, []byte("m"), rs, corruptFirst(tc.bad))
			ins, err := Inspect(env, id.PublicKey())
			if err != nil || len(ins.MatchingStanzas[0]) != 5 {
				t.Fatalf("inspect: %v %v", err, ins)
			}
			if o, _, _ := tryOpen(env, []*Identity{id}, testAD, nil); o != tc.outcome {
				t.Fatalf("custodian: %s", o)
			}
			if d.calls != 4 {
				t.Fatalf("custodian called %d times, want 4", d.calls)
			}
			// A seed identity and the random-access and re-wrap paths agree.
			keysA := []*RecipientPublicKey{f.A.PublicKey(), f.A.PublicKey(), f.A.PublicKey(), f.A.PublicKey(), f.A.PublicKey()}
			envA := envelopeWithStanzas(t, []byte("m"), keysA, corruptFirst(tc.bad))
			if o, _, _ := tryOpen(envA, []*Identity{f.A}, testAD, nil); o != tc.outcome {
				t.Fatalf("seed identity: %s", o)
			}
			_, err = OpenRandomAccess(bytes.NewReader(envA), int64(len(envA)), []*Identity{f.A}, testAD, nil)
			if outcome(err) != tc.outcome {
				t.Fatalf("random access: %v", err)
			}
			_, err = Rewrap(envA, []*Identity{f.A}, pks(f.B))
			if outcome(err) != tc.outcome {
				t.Fatalf("rewrap: %v", err)
			}
		})
	}
	// The bound counts per index in the identity list: the same identity
	// listed twice gets four attempts per entry (8 custodian calls), and the
	// fifth matching stanza is still never attempted.
	d, id := newCustodian(t)
	five := []*RecipientPublicKey{id.PublicKey(), id.PublicKey(), id.PublicKey(), id.PublicKey(), id.PublicKey()}
	dup := envelopeWithStanzas(t, []byte("m"), five, corruptFirst(4))
	if o, _, _ := tryOpen(dup, []*Identity{id, id}, testAD, nil); o != "DecryptionError" || d.calls != 8 {
		t.Fatalf("listed twice: %s, %d calls", o, d.calls)
	}
	// The bound is per identity: B's stanza after four of A's is still tried.
	rs := []*RecipientPublicKey{f.A.PublicKey(), f.A.PublicKey(), f.A.PublicKey(), f.A.PublicKey(), f.A.PublicKey(), f.B.PublicKey()}
	env := envelopeWithStanzas(t, []byte("m"), rs, corruptFirst(5))
	if o, _, _ := tryOpen(env, []*Identity{f.A, f.B}, testAD, nil); o != "OK" {
		t.Fatalf("per identity: %s", o)
	}
	if MaxTaggedCandidates != 4 {
		t.Fatal("MaxTaggedCandidates")
	}
}

func TestAnonymousBoundMeaning(t *testing.T) {
	f := ids(t)
	env, err := Seal([]byte("m"), 1, pks(f.A, f.B, f.C), testAD, &SealOptions{Anonymous: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name  string
		bound *int
		want  string
	}{
		{"absent", nil, "OK"},
		{"three", intp(3), "OK"},
		{"two", intp(2), "InvalidFormat"},
		{"zero", intp(0), "InvalidFormat"},
		{"negative", intp(-1), "InvalidFormat"},
	} {
		if o, out, _ := tryOpen(env, []*Identity{f.C}, testAD, &OpenOptions{MaxAnonymousStanzas: c.bound}); o != c.want {
			t.Errorf("%s: %s", c.name, o)
		} else if o != "OK" && len(out) != 0 {
			t.Errorf("%s: released bytes", c.name)
		}
		_, err := OpenRandomAccess(bytes.NewReader(env), int64(len(env)), []*Identity{f.C}, testAD,
			&RandomAccessOptions{MaxAnonymousStanzas: c.bound})
		if outcome(err) != c.want {
			t.Errorf("%s random access: %v", c.name, err)
		}
		var w bytes.Buffer
		err = RewrapStream(&w, bytes.NewReader(env), []*Identity{f.C}, pks(f.A), c.bound)
		if outcome(err) != c.want {
			t.Errorf("%s rewrap: %v", c.name, err)
		}
	}
	// 0 refuses before any custodian call; a tagged envelope ignores it.
	d, id := newCustodian(t)
	anon, _ := Seal([]byte("m"), 1, pks(id), testAD, &SealOptions{Anonymous: true})
	if o, _, _ := tryOpen(anon, []*Identity{id}, testAD, &OpenOptions{MaxAnonymousStanzas: intp(0)}); o != "InvalidFormat" || d.calls != 0 {
		t.Fatalf("zero: %s, %d calls", o, d.calls)
	}
	tagged, _ := Seal([]byte("m"), 1, pks(id), testAD, nil)
	if o, _, _ := tryOpen(tagged, []*Identity{id}, testAD, &OpenOptions{MaxAnonymousStanzas: intp(0)}); o != "OK" {
		t.Fatalf("tagged with bound 0: %s", o)
	}
}

func TestSuppliedRecipientKIDRules(t *testing.T) {
	f := ids(t)
	env, _ := Seal([]byte("m"), 1, pks(f.A), testAD, nil)
	kid := f.A.PublicKey().KeyID()
	d, id := newCustodian(t)
	for name, c := range map[string]struct {
		ids []*Identity
		kid []byte
	}{
		"two_identities":  {[]*Identity{id, f.A}, kid},
		"no_identity":     {nil, kid},
		"short_kid":       {[]*Identity{id}, kid[:47]},
		"long_kid":        {[]*Identity{id}, append(bytes.Clone(kid), 0)},
		"empty_kid_slice": {[]*Identity{id}, []byte{}},
	} {
		if o, _, _ := tryOpen(env, c.ids, testAD, &OpenOptions{RecipientKID: c.kid}); o != "InvalidFormat" {
			t.Errorf("%s: %s", name, o)
		}
	}
	if d.calls != 0 {
		t.Fatalf("custodian called %d times before the argument checks", d.calls)
	}
	if _, _, err := Open(env, []*Identity{f.A}, testAD, &OpenOptions{RecipientKID: kid}); err != nil {
		t.Fatal(err)
	}
}

func TestEpochWindowCheckedAtSeal(t *testing.T) {
	f := ids(t)
	S := mustSigner(t)
	e, b := issue(t, S, ProfileMLKEM1024, 1)
	// Verified with a NowUnix inside the window.
	r, err := EpochRecipient(b.Bytes(), ProfileMLKEM1024, policy(S, epochNB))
	if err != nil {
		t.Fatal(err)
	}
	// That NowUnix is not reused (TSEAL-00102 round 2): sealing reads the
	// real clock, which is past this bundle's NOT_AFTER, so the recipient
	// is refused with BadKey and nothing is written.
	refused := func(when string) {
		t.Helper()
		var out bytes.Buffer
		if err := SealStream(&out, bytes.NewReader([]byte("m")), 1, []*RecipientPublicKey{r}, testAD, nil); outcome(err) != "BadKey" || out.Len() != 0 {
			t.Errorf("%s seal: %v, %d bytes", when, err, out.Len())
		}
		out.Reset()
		fresh, _ := Seal([]byte("m"), 1, pks(f.A), testAD, nil)
		if err := RewrapStream(&out, bytes.NewReader(fresh), []*Identity{f.A}, []*RecipientPublicKey{r}, nil); outcome(err) != "BadKey" || out.Len() != 0 {
			t.Errorf("%s rewrap: %v, %d bytes", when, err, out.Len())
		}
	}
	refused("real clock")
	// Through the unexported seam: inside the window it seals; at NOT_AFTER,
	// after it, or before NOT_BEFORE it is refused.
	epochClock(t, epochNB)
	env, err := Seal([]byte("m"), 1, []*RecipientPublicKey{r}, testAD, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := Open(env, []*Identity{e}, testAD, nil); err != nil {
		t.Fatal(err)
	}
	for _, now := range []uint64{b.NotAfter, b.NotAfter + 1, b.NotBefore - 1} {
		epochClock(t, now)
		refused("seam")
	}
}

func TestEpochRecipientRealClock(t *testing.T) {
	f := ids(t)
	S := mustSigner(t)
	// A bundle valid now seals with NowUnix unset and the real clock.
	now := uint64(time.Now().Unix())
	eb, err := signEpochBundle(S, f.B.PublicKey(), now-60, now+3600, 2)
	if err != nil {
		t.Fatal(err)
	}
	live, err := EpochRecipient(eb.Bytes(), 1, &EpochPolicy{Pinned: []*SignerPublicKey{S.PublicKey()}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Seal([]byte("m"), 1, []*RecipientPublicKey{live}, testAD, nil); err != nil {
		t.Fatal(err)
	}
}

func TestDeclaredLengthChecks(t *testing.T) {
	f := ids(t)
	maxMsg := int64((MaxChunks - 1) * ChunkSize)
	trailer := int64(TrailerFixedLen + KeyIDLen)
	for name, c := range map[string]struct {
		length int64
		opts   SealOptions
	}{
		"over_limit":         {maxMsg + 1, SealOptions{}},
		"max_int64":          {math.MaxInt64, SealOptions{}},
		"limit_plus_trailer": {maxMsg - trailer + 1, SealOptions{Signer: f.signer}},
		"padded_at_limit":    {maxMsg - 8, SealOptions{Pad: true}},
		"padded_near_limit":  {maxMsg - 100_000, SealOptions{Pad: true}},
		"padded_over_limit":  {maxMsg + 1, SealOptions{Pad: true}},
	} {
		l := c.length
		o := c.opts
		o.Length = &l
		var out bytes.Buffer
		err := SealStream(&out, bytes.NewReader(nil), 1, pks(f.A), testAD, &o)
		if outcome(err) != "InvalidFormat" || out.Len() != 0 {
			t.Errorf("%s: %v, %d bytes written", name, err, out.Len())
		}
	}
	// At the limit, unpadded and unsigned, the declared-length check passes;
	// the (empty) source is then short: InvalidFormat after the header.
	l := maxMsg
	var out bytes.Buffer
	err := SealStream(&out, bytes.NewReader(nil), 1, pks(f.A), testAD, &SealOptions{Length: &l})
	if outcome(err) != "InvalidFormat" || !strings.Contains(err.Error(), "shorter") {
		t.Fatalf("at limit: %v", err)
	}
	// Padme is checked.
	if _, err := Padme(math.MaxUint64); outcome(err) != "InvalidFormat" {
		t.Fatalf("Padme overflow: %v", err)
	}
	if p, err := Padme(1<<63 + 1); err != nil || p < 1<<63+1 {
		t.Fatalf("Padme(2^63+1) = %d, %v", p, err)
	}
}

func TestPaddingCheckHostileLength(t *testing.T) {
	f := ids(t)
	// LEN = 2^64 - 1: "8 + LEN" would wrap to 7; the opener must refuse.
	p := cat([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, make([]byte, 8))
	env := rawEnvelope(t, p, pks(f.A), testAD, FlagPadded, 1, nil)
	if o, _, _ := tryOpen(env, []*Identity{f.A}, testAD, nil); o != "DecryptionError" {
		t.Fatalf("stream: %s", o)
	}
	if _, err := OpenRandomAccess(bytes.NewReader(env), int64(len(env)), []*Identity{f.A}, testAD, nil); outcome(err) != "DecryptionError" {
		t.Fatalf("random access: %v", err)
	}
}

func TestFinalChunkHeldUntilEndOfInput(t *testing.T) {
	f := ids(t)
	for _, n := range []int{0, 10, chunk + 10, 2*chunk + 1} {
		m := rnd(n)
		env, _ := Seal(m, 1, pks(f.A), testAD, nil)
		o, out, _ := tryOpen(cat(env, []byte{0}), []*Identity{f.A}, testAD, nil)
		if o != "DecryptionError" {
			t.Fatalf("%d: %s", n, o)
		}
		if want := (n / chunk) * chunk; len(out) != want {
			t.Fatalf("%d: released %d bytes, want only the %d of full chunks", n, len(out), want)
		}
	}
}

func TestOpenFileTempFile(t *testing.T) {
	f := ids(t)
	dir := t.TempDir()
	env, _ := Seal(rnd(chunk+3), 1, pks(f.A), testAD, nil)
	src := filepath.Join(dir, "env")
	if err := os.WriteFile(src, env, 0o644); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, "out")
	if _, err := OpenFile(src, dst, []*Identity{f.A}, testAD, nil); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		st, err := os.Stat(dst)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v, want 0600", st.Mode().Perm())
		}
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".partial") {
			t.Fatalf("temporary file left behind: %s", e.Name())
		}
	}
	// A failing open (last tag byte flipped) leaves neither the destination
	// nor a temporary file.
	bad := filepath.Join(dir, "bad")
	os.WriteFile(bad, flip(env, len(env)-1, 1), 0o600)
	if _, err := OpenFile(bad, filepath.Join(dir, "out2"), []*Identity{f.A}, testAD, nil); outcome(err) != "DecryptionError" {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "out2")); !os.IsNotExist(err) {
		t.Fatal("destination written on failure")
	}
}

func TestEpochBundleKeyNotSealable(t *testing.T) {
	S := mustSigner(t)
	e, b := issue(t, S, ProfileMLKEM1024, 1)
	parsed, err := ParseEpochBundle(b.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	// Only raw bytes are exposed; a sealable key needs EpochRecipient.
	if !bytes.Equal(parsed.EpochPublicKey(), e.PublicKey().Bytes()) {
		t.Fatal("EpochPublicKey")
	}
	r, err := EpochRecipient(b.Bytes(), 1, policy(S, epochNB))
	if err != nil || !bytes.Equal(r.Bytes(), parsed.EpochPublicKey()) || r.EpochIdentityKID() == nil {
		t.Fatal("EpochRecipient", err)
	}
}

func TestEpochPreviousBundle(t *testing.T) {
	S, S2 := mustSigner(t), mustSigner(t)
	_, b5 := issue(t, S, ProfileMLKEM1024, 5)
	_, b5b := issue(t, S, ProfileMLKEM1024, 5) // same SEQ, other key
	// Same signed part, fresh (hedged) BSIG: an honest re-signature.
	b5r, err := signEpochBundle(S, b5.epochKey, b5.NotBefore, b5.NotAfter, 5)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(b5r.Signature, b5.Signature) || !bytes.Equal(b5r.signedPart(), b5.signedPart()) {
		t.Fatal("re-signature setup")
	}
	_, b6 := issue(t, S, ProfileMLKEM1024, 6)
	_, b4 := issue(t, S, ProfileMLKEM1024, 4)
	_, other := issue(t, S2, ProfileMLKEM1024, 1)
	_, hybrid := issue(t, S, ProfileMLKEM1024P384, 1)
	pol := func(prev []byte) *EpochPolicy {
		p := policy(S, epochNB)
		p.Pinned = append(p.Pinned, S2.PublicKey())
		p.Previous = prev
		return p
	}
	for name, c := range map[string]struct {
		prev []byte
		want string
	}{
		"same_bytes":                {b5.Bytes(), "OK"},
		"same_signed_part_new_bsig": {b5r.Bytes(), "OK"},
		"lower_previous":            {b4.Bytes(), "OK"},
		"equal_seq_different_bytes": {b5b.Bytes(), "BadKey"},
		"higher_previous":           {b6.Bytes(), "BadKey"},
		"other_identity":            {other.Bytes(), "InvalidFormat"},
		"other_profile":             {hybrid.Bytes(), "InvalidFormat"},
		"malformed_previous":        {b5.Bytes()[:100], "BadKey"},
	} {
		if _, err := EpochRecipient(b5.Bytes(), 1, pol(c.prev)); outcome(err) != c.want {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The re-signed bundle itself, with the original as previous: accepted.
	if _, err := EpochRecipient(b5r.Bytes(), 1, pol(b5.Bytes())); err != nil {
		t.Errorf("re-signed new bundle: %v", err)
	}
	// Error wording names the (identity, profile) scope.
	_, err = EpochRecipient(b5.Bytes(), 1, pol(b6.Bytes()))
	if err == nil || !strings.Contains(err.Error(), "below the highest seen for this (identity, profile)") {
		t.Errorf("rollback wording: %v", err)
	}
	_, err = EpochRecipient(b5.Bytes(), 1, pol(b5b.Bytes()))
	if err == nil || !strings.Contains(err.Error(), "same SEQ as the previous bundle for this (identity, profile) but different signed content") {
		t.Errorf("equal-SEQ wording: %v", err)
	}
	p := policy(S, epochNB)
	p.MinSeq = 6
	if _, err := EpochRecipient(b5.Bytes(), 1, p); err == nil || !strings.Contains(err.Error(), "for this (identity, profile)") {
		t.Errorf("MinSeq wording: %v", err)
	}
}

func TestEpochBundleZeroValue(t *testing.T) {
	var zero EpochBundle
	lit := &EpochBundle{Version: 1, Profile: 1, IdentityKID: make([]byte, KeyIDLen), Seq: 3}
	for _, b := range []*EpochBundle{&zero, lit, nil} {
		if b.EpochPublicKey() != nil || b.Bytes() != nil || b.signedPart() != nil {
			t.Fatalf("%+v: expected nil encodings", b)
		}
	}
	if _, err := EpochRecipient(zero.Bytes(), 1, &EpochPolicy{Pinned: []*SignerPublicKey{mustSigner(t).PublicKey()}}); outcome(err) != "BadKey" {
		t.Fatal(err)
	}
}

func TestEpochDecapsulatorIdentity(t *testing.T) {
	f := ids(t)
	S, S2 := mustSigner(t), mustSigner(t)
	d, cust := newCustodian(t)
	b, err := signEpochBundle(S, cust.PublicKey(), epochNB, epochNB+86_400, 1)
	if err != nil {
		t.Fatal(err)
	}
	pinned := []*SignerPublicKey{S.PublicKey()}
	eid, err := NewEpochDecapsulatorIdentity(cust, b.Bytes(), pinned)
	if err != nil {
		t.Fatal(err)
	}
	if !eid.IsDecapsulator() || !bytes.Equal(eid.RecipientKID(), S.PublicKey().KeyID()) || cust.epochKID != nil {
		t.Fatal("epoch flag")
	}
	r, err := EpochRecipient(b.Bytes(), 1, policy(S, epochNB))
	if err != nil {
		t.Fatal(err)
	}
	epochClock(t, epochNB)
	env, err := Seal([]byte("m"), 1, []*RecipientPublicKey{r}, testAD, &SealOptions{Signer: f.signer})
	if err != nil {
		t.Fatal(err)
	}
	trusted := []*SignerPublicKey{f.signer.PublicKey()}
	_, res, err := Open(env, []*Identity{eid}, testAD, &OpenOptions{TrustedSigners: trusted, RequireSigner: true})
	if err != nil || res.Signer != SignerVerified || !bytes.Equal(res.RecipientKID, S.PublicKey().KeyID()) {
		t.Fatalf("open: %v", err)
	}
	// The plain decapsulator identity binds to the epoch key's own kid,
	// which the trailer does not list: that is why the epoch wrapper exists.
	if _, _, err := Open(env, []*Identity{cust}, testAD, &OpenOptions{TrustedSigners: trusted}); outcome(err) != "SignerError" {
		t.Fatalf("unbound custodian: %v", err)
	}
	calls := d.calls
	if _, _, err := Open(env, []*Identity{eid}, testAD, &OpenOptions{RecipientKID: S.PublicKey().KeyID()}); outcome(err) != "InvalidFormat" || d.calls != calls {
		t.Fatalf("supplied kid: %v", err)
	}
	// Opener-side checks: every failure BadKey.
	other, err := signEpochBundle(S, f.B.PublicKey(), epochNB, epochNB+86_400, 1)
	if err != nil {
		t.Fatal(err)
	}
	_, _, hcust := newHybridCustodian(t)
	sig := bytes.Clone(b.Bytes())
	sig[len(sig)-1] ^= 1
	ver := bytes.Clone(b.Bytes())
	ver[0] = 0x02
	for name, c := range map[string]struct {
		dec    *Identity
		bundle []byte
		pinned []*SignerPublicKey
	}{
		"unpinned":         {cust, b.Bytes(), []*SignerPublicKey{S2.PublicKey()}},
		"other_key":        {cust, other.Bytes(), pinned},
		"bad_signature":    {cust, sig, pinned},
		"bad_version":      {cust, ver, pinned},
		"profile_mismatch": {hcust, b.Bytes(), pinned},
		"not_decapsulator": {f.A, b.Bytes(), pinned},
		"nil":              {nil, b.Bytes(), pinned},
	} {
		if _, err := NewEpochDecapsulatorIdentity(c.dec, c.bundle, c.pinned); outcome(err) != "BadKey" {
			t.Errorf("%s: %v", name, err)
		}
	}
}
