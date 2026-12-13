// SPDX-License-Identifier: Apache-2.0

// Package ostrakonmark implements OstrakonMark spec v0.2 (variant byte 0x05), the keyed compact
// forensic mark. Experimental, pre-1.0, unpublished (TMARK-00017, remediation T4.10).
//
// A decoded or scored mark MUST NOT be used as the basis of an accusation: the accusation policy
// (SPEC §5.5) is suspended until the Phase 4 exit (T4.11), and a Score with Accusable == true is
// not an accusation.
//
// v0.2 in one paragraph: each session is allocated a 40-bit code, a keyed permutation of a
// per-asset allocation index (MODE 0x01 KMAC256 Feistel, MODE 0x02 FF1-AES-256). The code seeds a
// per-session KMAC256 pattern (profile MS40, 0x06) that chooses variant A or B of every segment. A
// leaked copy is attributed only by scoring a fixed candidate set against the observed segments,
// with the false-match bound min(1, N · P[Bin(L_cov, 1/2) ≥ j]) over distinct segments (SPEC
// §5.3). There is no keyless direct decode, no channel word, no check tag and no whitening. The
// 16-byte record is ATAG(6) ‖ VARIANT ‖ PROFILE ‖ MODE ‖ EPOCH(2) ‖ CODE(5).
//
// Normative text: ostrakon-mark/SPEC.md (v0.2). The Python reference
// (ostrakon-mark/python/ostrakon_mark.py) generates every conformance vector; this package decodes
// them byte-identically. Names mirror the Python reference and the Rust port in Go idiom.
//
// Dependencies: the Go standard library only — cSHAKE256/SHAKE256 from crypto/sha3, AES-256 from
// crypto/aes, constant-time comparison from crypto/subtle, exact arithmetic from math/big. No cgo,
// no unsafe. The binding tag is compared in constant time (crypto/subtle.ConstantTimeCompare).
// Go cannot guarantee that key material is wiped from memory, so this package makes no
// zeroisation claim.
package ostrakonmark

import (
	"crypto/subtle"
	"encoding/binary"
	"math/big"
	"sort"
)

const (
	// Variant is the shared variant byte of an OstrakonMark record (offset 6).
	Variant = 0x05
	// RecordLen is the length of a record in bytes.
	RecordLen = 16
	// MinKeyLen is the minimum master or asset key length in bytes (SPEC §3).
	MinKeyLen = 32
	// BindingLen is the binding tag length in bytes (SPEC §4.5).
	BindingLen = 32
	// CodeBits is the code width of MS40.
	CodeBits = 40
	// CodeLimit is 2^40: every code and allocation index is below it.
	CodeLimit = uint64(1) << CodeBits
	// MaxCode is the largest code or allocation index (2^40 − 1).
	MaxCode = CodeLimit - 1
	// FeistelRounds is the number of Feistel rounds of PRP MODE 0x01.
	FeistelRounds = 12
	// PatternBlockBits is the number of segments covered by one pattern block (one KMAC call).
	PatternBlockBits = 4096
	// PatternBlockBytes is the length of one pattern block.
	PatternBlockBytes = PatternBlockBits / 8
	// MaxBlock is the largest pattern block index ((2^64 − 1) >> 12).
	MaxBlock = ^uint64(0) >> 12

	// ProfileMS40 is the only v0.2 PROFILE byte. 0x01–0x05 are retired v0 profiles.
	ProfileMS40 byte = 0x06
	// ModeKMAC is PRP MODE 0x01, the 12-round KMAC256 Feistel (default).
	ModeKMAC byte = 0x01
	// ModeFF1 is PRP MODE 0x02, FF1-AES-256 radix 2 (no FIPS claim).
	ModeFF1 byte = 0x02

	feistelHalf      = CodeBits / 2 // h = 20
	feistelHalfBytes = 3            // B = 3
	codeBytes        = 5
	custom           = "TesseraMark v1" // frozen wire label (pre-rename name kept on purpose)
)

// ProfileName returns the SPEC §7 name of an implemented profile ("MS40") and ok = false otherwise.
func ProfileName(profile byte) (string, bool) {
	if profile == ProfileMS40 {
		return "MS40", true
	}
	return "", false
}

func checkProfile(profile byte) error {
	if profile != ProfileMS40 {
		return ErrUnknownProfile
	}
	return nil
}

func checkMode(mode byte) error {
	if mode != ModeKMAC && mode != ModeFF1 {
		return ErrUnknownMode
	}
	return nil
}

func checkCode(code uint64) error {
	if code > MaxCode {
		return ErrCodeRange
	}
	return nil
}

func checkIndex(index uint64) error {
	if index > MaxCode {
		return ErrIndexRange
	}
	return nil
}

// Context returns SPEC §3 ctx = PROFILE ‖ MODE ‖ I2OSP(epoch, 2). ErrUnknownProfile, then
// ErrUnknownMode, for a byte this implementation does not implement.
func Context(profile, mode byte, epoch uint16) ([4]byte, error) {
	if err := checkProfile(profile); err != nil {
		return [4]byte{}, err
	}
	if err := checkMode(mode); err != nil {
		return [4]byte{}, err
	}
	return [4]byte{profile, mode, byte(epoch >> 8), byte(epoch)}, nil
}

// DeriveAssetKey returns K_asset = KMAC256(K_master[e], encode_string(tenant) ‖
// encode_string(asset OstrakonID) ‖ encode_string(asset OstrakonHash or ""), 256,
// "TesseraMark v1 asset key"). ErrShortKey below 32 bytes. The caller picks master for the epoch.
func DeriveAssetKey(master, tenant, assetID, assetHash []byte) ([]byte, error) {
	if len(master) < MinKeyLen {
		return nil, ErrShortKey
	}
	data := EncodeString(tenant)
	data = append(data, EncodeString(assetID)...)
	data = append(data, EncodeString(assetHash)...)
	return KMAC256(master, data, 32, []byte(custom+" asset key")), nil
}

// Subkey returns SPEC §3 K_x = KMAC256(K_asset, x ‖ ctx, 256, "TesseraMark v1 subkey").
func Subkey(assetKey, label []byte, ctx [4]byte) []byte {
	data := append(append([]byte{}, label...), ctx[:]...)
	return KMAC256(assetKey, data, 32, []byte(custom+" subkey"))
}

// AssetTag returns the 6-byte public routing tag of an asset (SPEC §6; not secret).
func AssetTag(assetID []byte) [6]byte {
	msg := append([]byte("TesseraMark v1 asset tag"), EncodeString(assetID)...) // frozen wire label (pre-rename name kept on purpose)
	var out [6]byte
	copy(out[:], SHAKE256(msg, 6))
	return out
}

// Score is one scored candidate (SPEC §11). Bound is the §5.3 value rounded once to a float64;
// Accusable is decided exactly (bound < 10^-9 in rational arithmetic). Being accusable is NOT an
// accusation: SPEC §5.5 is suspended until the Phase 4 exit and needs further conditions.
type Score struct {
	Code       uint64
	Agreements uint64
	LCov       uint64
	Bound      float64
	Accusable  bool
	// Exact is the exact §5.3 bound (reduced fraction).
	Exact *big.Rat
}

// Observation is one reading of a captured copy: the variant (0 = A, 1 = B) of a segment. Variant
// is an int so that a malformed reading (-1, 2) reaches ObservationSet and is refused there.
type Observation struct {
	Segment uint64
	Variant int
}

// ObservationSet implements SPEC §5.1: one observation per distinct segment, sorted by segment.
// Repeated readings with the same variant count once; conflicting readings drop the segment.
// ErrBadObservation for a variant other than 0 or 1 (a segment outside [0, 2^64) cannot be
// represented). The set is a function of the capture alone; nothing here looks at a candidate.
func ObservationSet(observations []Observation) ([]Observation, error) {
	seen, lCov, err := collectObservations(observations)
	if err != nil {
		return nil, err
	}
	return sortObservations(seen, lCov), nil
}

// collectObservations is the one linear pass of SPEC §5.1: every observation validated, one entry
// per distinct segment (-1 marks a conflicting segment, dropped), and L_cov kept as a running count,
// so that Score applies the §5.3 limit before it sorts, groups or scores anything. The raw number of
// readings is not L_cov (repeated and conflicting readings are legal), so nothing here may reject
// on it.
func collectObservations(observations []Observation) (map[uint64]int, uint64, error) {
	seen := map[uint64]int{}
	var lCov uint64
	for _, o := range observations {
		if o.Variant != 0 && o.Variant != 1 {
			return nil, 0, ErrBadObservation
		}
		prev, ok := seen[o.Segment]
		switch {
		case !ok:
			seen[o.Segment] = o.Variant
			lCov++
		case prev >= 0 && prev != o.Variant:
			seen[o.Segment] = -1
			lCov--
		}
	}
	return seen, lCov, nil
}

// sortObservations returns the lCov live entries of seen sorted by segment. It is a variable only so
// that an in-package test can prove Score never reaches it above the §5.3 limit (TMARK-00019).
var sortObservations = func(seen map[uint64]int, lCov uint64) []Observation {
	out := make([]Observation, 0, lCov)
	for s, v := range seen {
		if v >= 0 {
			out = append(out, Observation{s, v})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Segment < out[j].Segment })
	return out
}

// Mark is the codec of one asset key, PROFILE, MODE and epoch, holding the SPEC §3 subkeys.
type Mark struct {
	profile, mode byte
	epoch         uint16
	ctx           [4]byte
	kPRP          []byte
	kPattern      []byte
	kBind         []byte
	ff1           *FF1
}

// New returns the codec for (assetKey, profile, mode, epoch), checked in the order of the Python
// reference: ErrShortKey below 32 bytes, then ErrUnknownProfile, then ErrUnknownMode. The caller
// supplies the asset key of that epoch (mapping an epoch to a key is the key service's job; see
// MarkForRecord).
func New(assetKey []byte, profile, mode byte, epoch uint16) (*Mark, error) {
	if len(assetKey) < MinKeyLen {
		return nil, ErrShortKey
	}
	ctx, err := Context(profile, mode, epoch)
	if err != nil {
		return nil, err
	}
	m := &Mark{
		profile:  profile,
		mode:     mode,
		epoch:    epoch,
		ctx:      ctx,
		kPRP:     Subkey(assetKey, []byte("prp"), ctx),
		kPattern: Subkey(assetKey, []byte("pattern"), ctx),
		kBind:    Subkey(assetKey, []byte("bind"), ctx),
	}
	if mode == ModeFF1 {
		f, err := NewFF1(Subkey(assetKey, []byte("ff1"), ctx), 2)
		if err != nil {
			return nil, err
		}
		m.ff1 = f
	}
	return m, nil
}

// Profile returns the PROFILE byte.
func (m *Mark) Profile() byte { return m.profile }

// Mode returns the PRP MODE byte.
func (m *Mark) Mode() byte { return m.mode }

// Epoch returns the key epoch.
func (m *Mark) Epoch() uint16 { return m.epoch }

// Ctx returns SPEC §3 ctx.
func (m *Mark) Ctx() [4]byte { return m.ctx }

func toBits(v uint64) []uint32 {
	out := make([]uint32, CodeBits)
	for i := range out {
		out[i] = uint32(v>>(CodeBits-1-i)) & 1
	}
	return out
}

func fromBits(bits []uint32) uint64 {
	var v uint64
	for _, b := range bits {
		v = v<<1 | uint64(b)
	}
	return v
}

func (m *Mark) round(r uint64, half uint64) uint64 {
	data := LeftEncode(r)
	data = append(data, byte(half>>16), byte(half>>8), byte(half))
	out := KMAC256(m.kPRP, data, feistelHalfBytes, []byte("prp"))
	return (uint64(out[0])<<16 | uint64(out[1])<<8 | uint64(out[2])) & (1<<feistelHalf - 1)
}

// Allocate returns the code of allocation index (ErrIndexRange outside [0, 2^40)).
func (m *Mark) Allocate(index uint64) (uint64, error) {
	if err := checkIndex(index); err != nil {
		return 0, err
	}
	if m.ff1 != nil {
		out, err := m.ff1.Encrypt(m.ctx[:], toBits(index))
		if err != nil {
			return 0, err
		}
		return fromBits(out), nil
	}
	left, right := index>>feistelHalf, index&(1<<feistelHalf-1)
	for r := uint64(0); r < FeistelRounds; r++ {
		left, right = right, left^m.round(r, right)
	}
	return left<<feistelHalf | right, nil
}

// IndexOf returns the allocation index of code (ErrCodeRange outside [0, 2^40)).
func (m *Mark) IndexOf(code uint64) (uint64, error) {
	if err := checkCode(code); err != nil {
		return 0, err
	}
	if m.ff1 != nil {
		out, err := m.ff1.Decrypt(m.ctx[:], toBits(code))
		if err != nil {
			return 0, err
		}
		return fromBits(out), nil
	}
	left, right := code>>feistelHalf, code&(1<<feistelHalf-1)
	for r := int64(FeistelRounds - 1); r >= 0; r-- {
		left, right = right^m.round(uint64(r), left), left
	}
	return left<<feistelHalf | right, nil
}

// PatternBlock returns X_b(code): 512 bytes holding the variants of segments 4096·b .. 4096·b+4095,
// MSB first. ErrCodeRange for a code outside [0, 2^40); ErrIndexRange for b above MaxBlock.
func (m *Mark) PatternBlock(code, block uint64) ([]byte, error) {
	if err := checkCode(code); err != nil {
		return nil, err
	}
	if block > MaxBlock {
		return nil, ErrIndexRange
	}
	data := make([]byte, codeBytes+8)
	putCode(data[:codeBytes], code)
	binary.BigEndian.PutUint64(data[codeBytes:], block)
	return KMAC256(m.kPattern, data, PatternBlockBytes, []byte("pattern")), nil
}

func blockBit(block []byte, segment uint64) int {
	o := segment & (PatternBlockBits - 1)
	return int(block[o>>3]>>(7-(o&7))) & 1
}

// PatternBit returns the variant (0 = A, 1 = B) of segment for the session holding code.
func (m *Mark) PatternBit(code, segment uint64) (int, error) {
	x, err := m.PatternBlock(code, segment>>12)
	if err != nil {
		return 0, err
	}
	return blockBit(x, segment), nil
}

// Pattern returns the variants of segments start .. start+count−1 (one KMAC call per block
// touched). ErrCodeRange for the code, ErrIndexRange for a range past 2^64 − 1.
func (m *Mark) Pattern(code, start, count uint64) ([]int, error) {
	if err := checkCode(code); err != nil {
		return nil, err
	}
	if count > 0 && start > ^uint64(0)-(count-1) {
		return nil, ErrIndexRange
	}
	out := make([]int, 0, patternPrealloc(count))
	var cur []byte
	blk := uint64(0)
	for i := uint64(0); i < count; i++ {
		s := start + i
		if cur == nil || s>>12 != blk {
			blk = s >> 12
			x, err := m.PatternBlock(code, blk)
			if err != nil {
				return nil, err
			}
			cur = x
		}
		out = append(out, blockBit(cur, s))
	}
	return out, nil
}

// patternPrealloc caps the capacity Pattern reserves up front, so a huge but in-range count cannot
// make the allocation itself panic; the slice still grows to count as bits are produced.
func patternPrealloc(count uint64) int {
	const limit = 1 << 20
	if count > limit {
		return limit
	}
	return int(count)
}

func putCode(dst []byte, code uint64) {
	for i := 0; i < codeBytes; i++ {
		dst[i] = byte(code >> (8 * (codeBytes - 1 - i)))
	}
}

// Binding returns the 32-byte server-side binding tag of code to the full session OstrakonID
// (SPEC §4.5). It is stored server-side and never embedded. ErrCodeRange outside [0, 2^40).
func (m *Mark) Binding(code uint64, sessionID []byte) ([]byte, error) {
	if err := checkCode(code); err != nil {
		return nil, err
	}
	data := make([]byte, 4+codeBytes, 4+codeBytes+len(sessionID)+9)
	copy(data, m.ctx[:])
	putCode(data[4:], code)
	data = append(data, EncodeString(sessionID)...)
	return KMAC256(m.kBind, data, BindingLen, []byte("bind")), nil
}

// VerifyBinding recomputes the binding tag and compares it in constant time
// (crypto/subtle.ConstantTimeCompare; umbrella invariant 2). A tag of the wrong length is false
// (the length is public). Callers MUST NOT compare binding tags themselves.
func (m *Mark) VerifyBinding(code uint64, sessionID, tag []byte) (bool, error) {
	want, err := m.Binding(code, sessionID)
	if err != nil {
		return false, err
	}
	return subtle.ConstantTimeCompare(want, tag) == 1, nil
}

// Score scores every candidate code against the §5.1 observation set (SPEC §5.3).
//
// nTotal is N of §5.2: every hypothesis tested for the incident, fixed before the scores are
// seen. Checks, in the order of the Python reference: ErrBadObservation per ObservationSet, then
// ErrCodeRange for a candidate outside [0, 2^40), then ErrBadCount for an empty or duplicated
// candidate list, N below the number of candidates, or more than MaxLCov distinct observed segments
// (L_cov above the cap of the exact bound). Returns scores sorted by bound (ascending),
// then agreements (descending), then code. Nothing returned is an accusation (§5.5).
func (m *Mark) Score(observations []Observation, candidates []uint64, nTotal uint64) ([]Score, error) {
	seen, lCov, err := collectObservations(observations)
	if err != nil {
		return nil, err
	}
	for _, c := range candidates {
		if err := checkCode(c); err != nil {
			return nil, err
		}
	}
	distinct := make(map[uint64]struct{}, len(candidates))
	for _, c := range candidates {
		distinct[c] = struct{}{}
	}
	// The §5.3 limit is checked right after the one validating pass, before the set is sorted or
	// grouped and before any pattern block or binomial tail is computed.
	if len(candidates) == 0 || len(distinct) != len(candidates) || nTotal < uint64(len(candidates)) ||
		lCov > MaxLCov {
		return nil, ErrBadCount
	}
	obs := sortObservations(seen, lCov)
	type group struct {
		block uint64
		items []Observation
	}
	var groups []group
	index := map[uint64]int{}
	for _, o := range obs {
		b := o.Segment >> 12
		i, ok := index[b]
		if !ok {
			i = len(groups)
			index[b] = i
			groups = append(groups, group{block: b})
		}
		groups[i].items = append(groups[i].items, o)
	}
	agreements := make([]uint64, len(candidates))
	for i, code := range candidates {
		var j uint64
		for _, g := range groups {
			x, err := m.PatternBlock(code, g.block)
			if err != nil {
				return nil, err
			}
			for _, o := range g.items {
				if blockBit(x, o.Segment) == o.Variant {
					j++
				}
			}
		}
		agreements[i] = j
	}
	t := tailsAt(lCov, agreements)
	out := make([]Score, 0, len(candidates))
	for i, code := range candidates {
		j := agreements[i]
		exact := boundFromTail(nTotal, t[j], lCov)
		f, _ := exact.Float64()
		out = append(out, Score{Code: code, Agreements: j, LCov: lCov, Bound: f,
			Accusable: IsAccusable(exact), Exact: exact})
	}
	sort.SliceStable(out, func(a, b int) bool {
		if c := out[a].Exact.Cmp(out[b].Exact); c != 0 {
			return c < 0
		}
		if out[a].Agreements != out[b].Agreements {
			return out[a].Agreements > out[b].Agreements
		}
		return out[a].Code < out[b].Code
	})
	return out, nil
}
