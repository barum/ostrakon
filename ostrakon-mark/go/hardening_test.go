// SPDX-License-Identifier: Apache-2.0

package ostrakonmark

// Property and hardening tests beyond the vectors, mirroring rust/tests/hardening.rs.

import (
	"bytes"
	"encoding/hex"
	"errors"
	"math"
	"math/big"
	"testing"
)

func testKey(t testing.TB) []byte {
	k, err := DeriveAssetKey(make([]byte, 32), []byte("tenant"), []byte("asset"), nil)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func ms40(t testing.TB, mode byte, epoch uint16) *Mark {
	m, err := New(testKey(t), ProfileMS40, mode, epoch)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// NIST SP 800-185 KMAC256 Samples #4–#6 (KMAC_samples.pdf), independent of kmac.json.
func TestKMAC256NISTSamples(t *testing.T) {
	key := mustHex("404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f")
	long := make([]byte, 200)
	for i := range long {
		long[i] = byte(i)
	}
	for _, c := range []struct {
		name   string
		data   []byte
		custom string
		want   string
	}{
		{"sample4", []byte{0, 1, 2, 3}, "My Tagged Application",
			"20c570c31346f703c9ac36c61c03cb64c3970d0cfc787e9b79599d273a68d2f7f69d4cc3de9d104a351689f27cf6f5951f0103f33f4f24871024d9c27773a8dd"},
		{"sample5", long, "",
			"75358cf39e41494e949707927cee0af20a3ff553904c86b08f21cc414bcfd691589d27cf5e15369cbbff8b9a4c2eb17800855d0235ff635da82533ec6b759b69"},
		{"sample6", long, "My Tagged Application",
			"b58618f71f92e1d56c1b8c55ddd7cd188b97b4ca4d99831eb2699a837da2e4d970fbacfde50033aea585f1a2708510c32d07880801bd182898fe476876fc8965"},
	} {
		if got := hex.EncodeToString(KMAC256(key, c.data, 64, []byte(c.custom))); got != c.want {
			t.Errorf("%s: got %s", c.name, got)
		}
	}
}

func TestEncoders(t *testing.T) {
	for _, c := range []struct {
		x           uint64
		left, right string
	}{{0, "0100", "0001"}, {255, "01ff", "ff01"}, {256, "020100", "010002"}, {math.MaxUint64, "08ffffffffffffffff", "ffffffffffffffff08"}} {
		if hex.EncodeToString(LeftEncode(c.x)) != c.left || hex.EncodeToString(RightEncode(c.x)) != c.right {
			t.Errorf("encode %d", c.x)
		}
	}
	if hex.EncodeToString(EncodeString([]byte("ab"))) != "01106162" {
		t.Error("encode_string")
	}
}

func TestOutOfRangeCodesAreRejected(t *testing.T) {
	for _, mode := range []byte{ModeKMAC, ModeFF1} {
		m := ms40(t, mode, 1)
		if _, err := m.Allocate(CodeLimit); err != ErrIndexRange {
			t.Errorf("allocate 2^40: %v", err)
		}
		if _, err := m.Allocate(math.MaxUint64); err != ErrIndexRange {
			t.Errorf("allocate max: %v", err)
		}
		if _, err := m.IndexOf(CodeLimit); err != ErrCodeRange {
			t.Errorf("index_of 2^40: %v", err)
		}
		if _, err := m.PatternBit(CodeLimit, 0); err != ErrCodeRange {
			t.Errorf("pattern_bit: %v", err)
		}
		if _, err := m.Pattern(CodeLimit, 0, 1); err != ErrCodeRange {
			t.Errorf("pattern: %v", err)
		}
		if _, err := m.Binding(CodeLimit, nil); err != ErrCodeRange {
			t.Errorf("binding: %v", err)
		}
		if _, err := m.VerifyBinding(CodeLimit, nil, make([]byte, 32)); err != ErrCodeRange {
			t.Errorf("verify_binding: %v", err)
		}
		if _, err := m.Score(nil, []uint64{CodeLimit}, 1); err != ErrCodeRange {
			t.Errorf("score: %v", err)
		}
		if _, err := m.PatternBlock(0, MaxBlock+1); err != ErrIndexRange {
			t.Errorf("pattern_block: %v", err)
		}
	}
	if _, err := EncodeRecord(nil, ProfileMS40, ModeKMAC, 0, CodeLimit); err != ErrCodeRange {
		t.Errorf("encode_record: %v", err)
	}
	if _, err := ToText(ProfileMS40, ModeKMAC, 0, CodeLimit); err != ErrCodeRange {
		t.Errorf("to_text: %v", err)
	}
}

func TestRoundTripBothModes(t *testing.T) {
	for _, mode := range []byte{ModeKMAC, ModeFF1} {
		m := ms40(t, mode, 7)
		seen := map[uint64]bool{}
		for _, i := range []uint64{0, 1, 2, 1000, 1 << 20, 1<<20 - 1, MaxCode - 1, MaxCode} {
			c, err := m.Allocate(i)
			if err != nil || c > MaxCode || seen[c] {
				t.Fatalf("mode %d allocate %d: %d %v", mode, i, c, err)
			}
			seen[c] = true
			if back, err := m.IndexOf(c); err != nil || back != i {
				t.Errorf("mode %d round trip %d -> %d -> %d", mode, i, c, back)
			}
		}
	}
}

func TestModeAndEpochSeparateEveryOutput(t *testing.T) {
	a, b, c := ms40(t, ModeKMAC, 1), ms40(t, ModeFF1, 1), ms40(t, ModeKMAC, 2)
	ca, _ := a.Allocate(5)
	cb, _ := b.Allocate(5)
	cc, _ := c.Allocate(5)
	if ca == cb || ca == cc {
		t.Error("allocation not separated by mode/epoch")
	}
	pa, _ := a.PatternBlock(ca, 0)
	pc, _ := c.PatternBlock(ca, 0)
	if bytes.Equal(pa, pc) {
		t.Error("pattern not separated by epoch")
	}
	ba, _ := a.Binding(ca, []byte("s"))
	bb, _ := b.Binding(ca, []byte("s"))
	if bytes.Equal(ba, bb) {
		t.Error("binding not separated by mode")
	}
	if a.Ctx() != [4]byte{6, 1, 0, 1} || b.Ctx() != [4]byte{6, 2, 0, 1} {
		t.Error("ctx")
	}
}

func TestVerifyBinding(t *testing.T) {
	m := ms40(t, ModeKMAC, 1)
	code, _ := m.Allocate(3)
	sid := []byte("019a1b2c3d4f01")
	tag, _ := m.Binding(code, sid)
	if len(tag) != BindingLen {
		t.Fatal("binding length")
	}
	for _, c := range []struct {
		name string
		code uint64
		sid  []byte
		tag  []byte
		want bool
	}{
		{"good", code, sid, tag, true},
		{"short", code, sid, tag[:31], false},
		{"long", code, sid, append(append([]byte{}, tag...), 0), false},
		{"empty", code, sid, nil, false},
		{"other session", code, []byte("019a1b2c3d4f02"), tag, false},
		{"other code", code ^ 1, sid, tag, false},
	} {
		got, err := m.VerifyBinding(c.code, c.sid, c.tag)
		if err != nil || got != c.want {
			t.Errorf("%s: %v %v", c.name, got, err)
		}
	}
	for i := range tag {
		bad := append([]byte{}, tag...)
		bad[i] ^= 0x80
		if ok, _ := m.VerifyBinding(code, sid, bad); ok {
			t.Errorf("flipped byte %d accepted", i)
		}
	}
}

func TestPatternNearU64MaxAndBlockLayout(t *testing.T) {
	m := ms40(t, ModeKMAC, 1)
	code, _ := m.Allocate(9)
	if _, err := m.Pattern(code, math.MaxUint64, 1); err != nil {
		t.Errorf("last segment: %v", err)
	}
	if _, err := m.Pattern(code, math.MaxUint64, 2); err != ErrIndexRange {
		t.Errorf("past 2^64: %v", err)
	}
	if _, err := m.Pattern(code, math.MaxUint64-15, 17); err != ErrIndexRange {
		t.Errorf("past 2^64 by one: %v", err)
	}
	if p, err := m.Pattern(code, math.MaxUint64, 0); err != nil || len(p) != 0 {
		t.Errorf("empty range: %v", err)
	}
	blk, _ := m.PatternBlock(code, 1)
	bits, _ := m.Pattern(code, 4096, 4096)
	for s := 0; s < 4096; s++ {
		if int(blk[s/8]>>(7-s%8))&1 != bits[s] {
			t.Fatalf("bit %d not MSB-first", s)
		}
	}
	last, _ := m.PatternBit(code, math.MaxUint64)
	top, _ := m.PatternBlock(code, MaxBlock)
	if last != int(top[511]&1) {
		t.Error("last segment bit")
	}
}

func TestPatternsArePerSessionAndBalanced(t *testing.T) {
	m := ms40(t, ModeKMAC, 1)
	c1, _ := m.Allocate(1)
	c2, _ := m.Allocate(2)
	a, _ := m.Pattern(c1, 0, 4096)
	b, _ := m.Pattern(c2, 0, 4096)
	ones, agree := 0, 0
	for i := range a {
		ones += a[i]
		if a[i] == b[i] {
			agree++
		}
	}
	if ones < 1848 || ones >= 2248 || agree < 1848 || agree >= 2248 {
		t.Errorf("ones %d agree %d", ones, agree)
	}
}

func TestObservationSetRules(t *testing.T) {
	got, err := ObservationSet([]Observation{{5, 1}, {3, 0}, {5, 1}, {4, 1}, {4, 0}, {4, 1}})
	if err != nil || len(got) != 2 || got[0] != (Observation{3, 0}) || got[1] != (Observation{5, 1}) {
		t.Errorf("%v %v", got, err)
	}
	for _, v := range []int{-1, 2} {
		if _, err := ObservationSet([]Observation{{1, v}}); err != ErrBadObservation {
			t.Errorf("variant %d: %v", v, err)
		}
	}
	if got, err := ObservationSet(nil); err != nil || len(got) != 0 {
		t.Error("empty")
	}
	if got, _ := ObservationSet([]Observation{{math.MaxUint64, 1}}); len(got) != 1 {
		t.Error("u64 max segment")
	}
}

// mark-design-0: repeating a cycle adds no evidence; L_cov counts distinct segments.
func TestRepetitionDoesNotAddEvidence(t *testing.T) {
	m := ms40(t, ModeKMAC, 1)
	cands := make([]uint64, 4)
	for i := range cands {
		cands[i], _ = m.Allocate(uint64(i))
	}
	src := cands[2]
	var once, ten []Observation
	for s := uint64(0); s < 40; s++ {
		b, _ := m.PatternBit(src, s)
		once = append(once, Observation{s, b})
	}
	for i := 0; i < 10; i++ {
		ten = append(ten, once...)
	}
	a, _ := m.Score(once, cands, 4)
	b, _ := m.Score(ten, cands, 4)
	for i := range a {
		if a[i].Code != b[i].Code || a[i].Agreements != b[i].Agreements || a[i].Bound != b[i].Bound {
			t.Fatal("repetition changed the score")
		}
	}
	if a[0].Code != src || a[0].Agreements != 40 || a[0].LCov != 40 {
		t.Errorf("%+v", a[0])
	}
}

func TestSourceRanksFirstAndAccusableIsExact(t *testing.T) {
	m := ms40(t, ModeKMAC, 1)
	cands := make([]uint64, 30)
	for i := range cands {
		cands[i], _ = m.Allocate(uint64(i))
	}
	src := cands[11]
	var obs []Observation
	for s := uint64(10_000); s < 10_050; s++ {
		b, _ := m.PatternBit(src, s)
		obs = append(obs, Observation{s, b})
	}
	s50, _ := m.Score(obs, cands, 1_000_000)
	if s50[0].Code != src || s50[0].Agreements != 50 || !s50[0].Accusable {
		t.Errorf("%+v", s50[0])
	}
	for i, s := range s50[1:] {
		if s.Accusable || s.Bound < s50[i].Bound {
			t.Errorf("rank %d: %+v", i+1, s)
		}
	}
	s49, _ := m.Score(obs[:49], cands, 1_000_000)
	if s49[0].Code != src || s49[0].Agreements != 49 || s49[0].Accusable || math.Abs(s49[0].Bound-1.776e-9) > 1e-12 {
		t.Errorf("%+v", s49[0])
	}
	for _, c := range []struct {
		l, j uint64
		ok   bool
	}{{49, 0, false}, {50, 50, true}, {93, 83, true}} {
		j, ok, err := AccusationThreshold(1_000_000, c.l)
		if err != nil || ok != c.ok || j != c.j {
			t.Errorf("threshold L=%d: %d %v %v", c.l, j, ok, err)
		}
	}
	if _, _, err := AccusationThreshold(0, 50); err != ErrBadCount {
		t.Error("threshold N=0")
	}
}

func TestScoreBadCountAndEmptyCapture(t *testing.T) {
	m := ms40(t, ModeKMAC, 1)
	c, _ := m.Allocate(1)
	d, _ := m.Allocate(2)
	obs := []Observation{{0, 0}}
	for _, x := range []struct {
		cands []uint64
		n     uint64
	}{{nil, 1}, {[]uint64{c, c}, 2}, {[]uint64{c, d}, 1}, {[]uint64{c}, 0}} {
		if _, err := m.Score(obs, x.cands, x.n); err != ErrBadCount {
			t.Errorf("%v %d: %v", x.cands, x.n, err)
		}
	}
	if _, err := m.Score([]Observation{{0, 2}}, []uint64{c}, 0); err != ErrBadObservation {
		t.Errorf("observation checked first: %v", err)
	}
	s, err := m.Score(nil, []uint64{c}, 1)
	if err != nil || s[0].Agreements != 0 || s[0].LCov != 0 || s[0].Bound != 1 || s[0].Accusable {
		t.Errorf("%+v %v", s, err)
	}
}

// mark-design-9: impossible counts are BAD_COUNT, never a probability of 0.
func TestFalseMatchKnownValues(t *testing.T) {
	for _, c := range []struct {
		n, l, j uint64
		want    float64
	}{{1, 10, 0, 1}, {1, 10, 10, math.Ldexp(1, -10)}, {3, 2, 1, 1}, {1, 0, 0, 1}, {math.MaxUint64, 10, 10, 1},
		{1, 1074, 1074, math.Float64frombits(1)}, {1, 1076, 1076, 0}} {
		p, err := FalseMatchProbability(c.n, c.l, c.j)
		if err != nil || math.Float64bits(p) != math.Float64bits(c.want) {
			t.Errorf("(%d,%d,%d) = %v %v", c.n, c.l, c.j, p, err)
		}
	}
	f, _ := FalseMatchFraction(1_000_000, 50, 50)
	if f.Num().String() != "15625" || f.Denom().String() != "17592186044416" {
		t.Errorf("fraction %s", f.RatString())
	}
	if f, _ := FalseMatchFraction(1, 1076, 1076); !IsAccusable(f) {
		t.Error("deep tail must stay accusable when its float rounds to 0")
	}
	for _, c := range [][3]uint64{{1, 10, 11}, {0, 10, 5}, {1, 0, 1}} {
		if _, err := FalseMatchProbability(c[0], c[1], c[2]); err != ErrBadCount {
			t.Errorf("%v: %v", c, err)
		}
	}
}

func TestRecordLayoutAndEveryOtherVariantRejected(t *testing.T) {
	raw, err := EncodeRecord([]byte("asset"), ProfileMS40, ModeFF1, 0x1234, 0xAB_CDEF_0123)
	if err != nil {
		t.Fatal(err)
	}
	tag := AssetTag([]byte("asset"))
	if !bytes.Equal(raw[:6], tag[:]) || hex.EncodeToString(raw[6:]) != "0506021234abcdef0123" {
		t.Errorf("layout %x", raw)
	}
	for v := 0; v < 256; v++ {
		r := raw
		r[6] = byte(v)
		_, err := DecodeRecord(r[:])
		if v == Variant {
			if err != nil {
				t.Errorf("variant 0x05 rejected: %v", err)
			}
		} else if err != ErrUnknownVariant {
			t.Errorf("variant 0x%02x: %v", v, err)
		}
	}
	for p := 0; p < 256; p++ {
		r := raw
		r[7] = byte(p)
		if _, err := DecodeRecord(r[:]); (p == int(ProfileMS40)) != (err == nil) || (err != nil && err != ErrUnknownProfile) {
			t.Errorf("profile 0x%02x: %v", p, err)
		}
	}
	for md := 0; md < 256; md++ {
		r := raw
		r[8] = byte(md)
		ok := md == int(ModeKMAC) || md == int(ModeFF1)
		if _, err := DecodeRecord(r[:]); ok != (err == nil) || (err != nil && err != ErrUnknownMode) {
			t.Errorf("mode 0x%02x: %v", md, err)
		}
	}
	for _, n := range []int{0, 15, 17, 41, 73} {
		if _, err := DecodeRecord(make([]byte, n)); err != ErrInvalidLen {
			t.Errorf("len %d: %v", n, err)
		}
	}
	// A v0 record (ATAG ‖ 0x05 ‖ TM32 0x02 ‖ CODE(8)) is never misread.
	v0 := append(append([]byte{}, tag[:]...), 0x05, 0x02, 0, 0, 0, 0, 0, 0, 0, 1)
	if _, err := DecodeRecord(v0); err != ErrUnknownProfile {
		t.Errorf("v0 record: %v", err)
	}
	if _, _, err := MarkForRecord(raw[:], map[uint16][]byte{1: testKey(t)}); err != ErrUnknownEpoch {
		t.Errorf("unknown epoch: %v", err)
	}
}

func TestRecordStrings(t *testing.T) {
	raw, _ := EncodeRecord([]byte("asset"), ProfileMS40, ModeKMAC, 1, 42)
	b64, err := RecordToBase64URL(raw[:])
	if err != nil || len(b64) != RecordB64Len {
		t.Fatal(b64, err)
	}
	b32, err := RecordToCrockford(raw[:])
	if err != nil || len(b32) != RecordB32Len {
		t.Fatal(b32, err)
	}
	bad := raw
	bad[6] = 0x04
	if _, err := RecordToBase64URL(bad[:]); err != ErrUnknownVariant {
		t.Error("to_base64url of a bad record")
	}
	if _, err := RecordToCrockford(bad[:]); err != ErrUnknownVariant {
		t.Error("to_crockford of a bad record")
	}
	for _, c := range []struct {
		s    string
		want error
	}{{b64 + "=", ErrBadText}, {b64[:21] + "+", ErrBadText}, {b64[:21] + "\xff", ErrBadText}} {
		if _, err := RecordFromBase64URL(c.s); err != c.want {
			t.Errorf("%q: %v", c.s, err)
		}
	}
	low := []byte(b32)
	for i := range low {
		if low[i] >= 'A' && low[i] <= 'Z' {
			low[i] += 'a' - 'A'
		}
	}
	if x, err := RecordFromCrockford(string(low)); err != nil || !bytes.Equal(x, raw[:]) {
		t.Errorf("lower case: %v", err)
	}
	if _, err := RecordFromCrockford(b32[:25] + "u"); err != ErrBadText {
		t.Errorf("u: %v", err)
	}
}

func TestTextGrammar(t *testing.T) {
	s, err := ToText(ProfileMS40, ModeKMAC, 1, 78187493530)
	if err != nil || s != "MS40-040024HMASW9M-3" {
		t.Fatalf("SPEC §7 example: %s %v", s, err)
	}
	want := Text{ProfileMS40, ModeKMAC, 1, 78187493530}
	for _, in := range []string{s, " \t" + s + "\r\n", "ms40-040024hmasw9m-3", "MS4O-O4OO24HMASW9M-3"} {
		if got, err := FromText(in); err != nil || got != want {
			t.Errorf("%q: %+v %v", in, got, err)
		}
	}
	for _, c := range []struct {
		in   string
		want error
	}{
		{"", ErrBadText}, {"\v" + s, ErrBadText}, {"MS40-040024HMASW9M-3-3", ErrBadText},
		{"MS40‐040024HMASW9M-3", ErrBadText}, {"MS40-040024HMASW9M-#", ErrBadCheck},
		{"MS40-040024HMASW9N-3", ErrNoncanonical}, {"MS40-040024HMASW9M-4", ErrBadCheck},
		{"TM32-040024HMASW9M-3", ErrBadText}, {"MS40-040024HMASW9*-3", ErrBadText},
	} {
		if _, err := FromText(c.in); err != c.want {
			t.Errorf("%q: %v want %v", c.in, err, c.want)
		}
	}
	// Exhaustive check symbols: every body round-trips; any other check character is BAD_CHECK.
	for code := uint64(0); code < 37; code++ {
		s, _ := ToText(ProfileMS40, ModeFF1, 65535, MaxCode-code)
		for _, ch := range []byte(crockford) {
			in := s[:len(s)-1] + string(ch)
			_, err := FromText(in)
			if (ch == s[len(s)-1]) != (err == nil) {
				t.Fatalf("%q: %v", in, err)
			}
		}
	}
}

func TestShortKeysAndUnknownBytes(t *testing.T) {
	if _, err := DeriveAssetKey(make([]byte, 31), nil, nil, nil); err != ErrShortKey {
		t.Error("short master")
	}
	if _, err := New(make([]byte, 31), 0x02, 0x03, 0); err != ErrShortKey {
		t.Error("short key checked first")
	}
	if _, err := New(make([]byte, 32), 0x02, 0x03, 0); err != ErrUnknownProfile {
		t.Error("profile checked before mode")
	}
	if _, err := New(make([]byte, 64), ProfileMS40, 0x03, 0); err != ErrUnknownMode {
		t.Error("mode")
	}
	if _, err := New(make([]byte, 64), ProfileMS40, ModeKMAC, 0); err != nil {
		t.Error("a 64-byte key is accepted")
	}
	if _, err := NewFF1(make([]byte, 16), 2); !errors.Is(err, ErrFF1KeyLen) || CodeOf(err) != "" {
		t.Error("FF1 16-byte key must be refused without a §10 code")
	}
	for _, r := range []uint32{0, 1, 1<<16 + 1} {
		if _, err := NewFF1(make([]byte, 32), r); err != ErrIndexRange {
			t.Errorf("radix %d", r)
		}
	}
	f, _ := NewFF1(make([]byte, 32), 1<<16)
	if f.MinLen() != 2 {
		t.Errorf("minlen radix 2^16 = %d", f.MinLen())
	}
	f2, _ := NewFF1(make([]byte, 32), 2)
	if f2.MinLen() != 20 || f2.Radix() != 2 {
		t.Error("minlen radix 2")
	}
}

func TestErrorCodesMatchSpec(t *testing.T) {
	want := []string{"SHORT_KEY", "INDEX_RANGE", "CODE_RANGE", "INVALID_LEN", "UNKNOWN_VARIANT",
		"UNKNOWN_PROFILE", "UNKNOWN_MODE", "UNKNOWN_EPOCH", "NONCANONICAL", "BAD_TEXT", "BAD_CHECK",
		"BAD_OBSERVATION", "BAD_COUNT"}
	all := AllErrors()
	if len(all) != len(want) {
		t.Fatalf("%d errors", len(all))
	}
	for i, e := range all {
		if e.Code() != want[i] || e.Error() != want[i] || CodeOf(e) != want[i] {
			t.Errorf("error %d: %s", i, e.Code())
		}
	}
}

// SPEC §5.3 implementation limit L_cov ≤ 2^14: above it BAD_COUNT before anything L_cov-sized is
// allocated (an L_cov of 2^64 − 1 used to wrap the tails slice length and panic); at it every path
// stays fast.
func TestLCovCap(t *testing.T) {
	if MaxLCov != 1<<14 {
		t.Fatalf("MaxLCov = %d", MaxLCov)
	}
	for _, l := range []uint64{MaxLCov + 1, 1 << 20, math.MaxUint64 - 1, math.MaxUint64} {
		for _, j := range []uint64{0, 1, l} {
			if _, err := FalseMatchFraction(1, l, j); err != ErrBadCount {
				t.Errorf("FalseMatchFraction L=%d j=%d: %v", l, j, err)
			}
			if _, err := FalseMatchProbability(1, l, j); err != ErrBadCount {
				t.Errorf("FalseMatchProbability L=%d j=%d: %v", l, j, err)
			}
		}
		if _, _, err := AccusationThreshold(1, l); err != ErrBadCount {
			t.Errorf("AccusationThreshold L=%d: %v", l, err)
		}
	}
	const L = MaxLCov
	if f, err := FalseMatchFraction(1, L, L); err != nil || f.Num().Int64() != 1 || f.Denom().BitLen() != L+1 {
		t.Errorf("at the limit, j = L: %v", err)
	}
	if f, err := FalseMatchFraction(1, L, 0); err != nil || f.Cmp(big.NewRat(1, 1)) != 0 {
		t.Errorf("at the limit, j = 0: %v %v", f, err)
	}
	one := new(big.Int).Lsh(big.NewInt(1), L)
	want := new(big.Rat).SetFrac(new(big.Int).Sub(one, big.NewInt(1)), one)
	if f, err := FalseMatchFraction(1, L, 1); err != nil || f.Cmp(want) != 0 {
		t.Errorf("at the limit, j = 1: %v", err)
	}
	if p, err := FalseMatchProbability(2, L, L/2); err != nil || p != 1 {
		t.Errorf("at the limit, j = L/2: %v %v", p, err)
	}
	jStar, ok, err := AccusationThreshold(1_000_000, L)
	if err != nil || !ok {
		t.Fatalf("threshold at the limit: %v", err)
	}
	a, _ := FalseMatchFraction(1_000_000, L, jStar)
	b, _ := FalseMatchFraction(1_000_000, L, jStar-1)
	if !IsAccusable(a) || IsAccusable(b) {
		t.Errorf("threshold %d is not the smallest accusable j", jStar)
	}
	// Score at, above and straddling the limit with duplicates.
	m := ms40(t, ModeKMAC, 1)
	src, _ := m.Allocate(1)
	other, _ := m.Allocate(2)
	bits, err := m.Pattern(src, 0, L+1)
	if err != nil {
		t.Fatal(err)
	}
	all := make([]Observation, L+1)
	for i, v := range bits {
		all[i] = Observation{uint64(i), v}
	}
	clean := all[:L]
	if _, err := m.Score(all, []uint64{src}, 1); err != ErrBadCount {
		t.Errorf("Score above the limit: %v", err)
	}
	at, err := m.Score(clean, []uint64{src, other}, 1_000_000)
	if err != nil || at[0].Code != src || at[0].Agreements != L || at[0].LCov != L || !at[0].Accusable {
		t.Errorf("Score at the limit: %+v %v", at, err)
	}
	dup := append(append(append([]Observation{}, clean...), clean...), Observation{L, 0}, Observation{L, 1})
	if s, err := m.Score(dup, []uint64{src}, 1); err != nil || s[0].LCov != L {
		t.Errorf("duplicates straddling the limit: %v", err)
	}
	over := append(append(append([]Observation{}, clean...), clean...), Observation{L, 0})
	if _, err := m.Score(over, []uint64{src}, 1); err != ErrBadCount {
		t.Errorf("one more distinct segment: %v", err)
	}
}

// The tails computed in one descending pass agree with the closed forms.
func TestTailsAt(t *testing.T) {
	got := tailsAt(10, []uint64{10, 0, 5, 5})
	if got[10].Int64() != 1 || got[0].Int64() != 1024 || got[5].Int64() != 638 {
		t.Errorf("%v", got)
	}
}

// Pattern never reserves more than 2^20 entries up front: a huge in-range count used to panic in
// make before producing a bit.
func TestPatternPreallocationIsCapped(t *testing.T) {
	for _, c := range []struct {
		count uint64
		want  int
	}{
		{0, 0}, {17, 17}, {1 << 20, 1 << 20}, {1<<20 + 1, 1 << 20}, {1 << 62, 1 << 20}, {math.MaxUint64, 1 << 20},
	} {
		if got := patternPrealloc(c.count); got != c.want {
			t.Errorf("count %d: %d", c.count, got)
		}
	}
	m := ms40(t, ModeKMAC, 1)
	if _, err := m.Pattern(CodeLimit, 0, 1<<62); err != ErrCodeRange {
		t.Errorf("bad code with a huge count: %v", err)
	}
	if _, err := m.Pattern(0, 1<<63, 1<<63+1); err != ErrIndexRange {
		t.Errorf("range past 2^64 with a huge count: %v", err)
	}
	// An in-range huge count no longer panics in make: the first bits are produced (stopped early
	// through a short count here; the full 2^62 run is just slow, not a crash).
	if p, err := m.Pattern(0, 0, 1<<10); err != nil || len(p) != 1<<10 {
		t.Errorf("pattern: %v", err)
	}
}

// Record.Bytes validates instead of truncating the code or emitting unknown bytes.
func TestRecordBytesValidates(t *testing.T) {
	good := Record{Profile: ProfileMS40, Mode: ModeKMAC, Epoch: 1, Code: MaxCode}
	if _, err := good.Bytes(); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		r    Record
		want error
	}{
		{Record{Profile: ProfileMS40, Mode: ModeKMAC, Code: CodeLimit}, ErrCodeRange},
		{Record{Profile: ProfileMS40, Mode: ModeFF1, Code: math.MaxUint64}, ErrCodeRange},
		{Record{Profile: 0x02, Mode: ModeKMAC}, ErrUnknownProfile},
		{Record{Profile: ProfileMS40, Mode: 0x03}, ErrUnknownMode},
	} {
		if _, err := c.r.Bytes(); err != c.want {
			t.Errorf("%+v: %v want %v", c.r, err, c.want)
		}
	}
}

// TMARK-00019: SPEC §5.3 applies the limit after the one validating pass of §5.1 and before
// anything else that depends on L_cov: an over-limit capture is ErrBadCount without the set ever
// being sorted (and so without any grouping, pattern block or tail). Not parallel: it swaps the
// package's sortObservations.
func TestLCovCapBeforeSorting(t *testing.T) {
	m := ms40(t, ModeKMAC, 1)
	src, _ := m.Allocate(1)
	over := make([]Observation, 0, MaxLCov+1)
	for s := uint64(0); s <= MaxLCov; s++ {
		over = append(over, Observation{s * 4096, int(s & 1)})
	}
	orig := sortObservations
	defer func() { sortObservations = orig }()
	sorts := 0
	sortObservations = func(seen map[uint64]int, lCov uint64) []Observation {
		sorts++
		return orig(seen, lCov)
	}
	if _, err := m.Score(over, []uint64{src}, 1); err != ErrBadCount {
		t.Fatalf("over the limit: %v", err)
	}
	if sorts != 0 {
		t.Fatalf("sorted %d time(s) before the §5.3 limit check", sorts)
	}
	at, err := m.Score(over[:MaxLCov], []uint64{src}, 1)
	if err != nil || at[0].LCov != MaxLCov || sorts != 1 {
		t.Fatalf("at the limit: %v, sorts = %d", err, sorts)
	}
}
