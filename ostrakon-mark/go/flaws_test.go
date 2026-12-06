// SPDX-License-Identifier: Apache-2.0

package ostrakonmark

// The three properties of python/test_v0_flaws.py (FlawContract), run against this port with the
// same parameters: one-cycle re-stamp (mark-design-1), repeated cycles do not inflate evidence
// (mark-design-0) and two-colluder tracing over a full window (SPEC §5.4.1). v0 failed all three;
// every v0.2 port must pass them. "Accusable" is the SPEC §5.3 test only, not an accusation
// (SPEC §5.5 is suspended until the Phase 4 exit).

import (
	"testing"
)

const (
	flawCycle            = 48 // v0 TM32 channel word length; the attacker's period assumption
	flawWindow           = 20 * flawCycle
	flawInnocents        = 150
	flawRestampTrials    = 40
	flawColluderTrials   = 5
	flawCalibrationLevel = 1e-4
)

type flawScheme struct {
	t      *testing.T
	m      *Mark
	blocks map[[2]uint64][]byte
}

func newFlawScheme(t *testing.T) *flawScheme {
	key, err := DeriveAssetKey(func() []byte {
		b := make([]byte, 32)
		for i := range b {
			b[i] = byte(i)
		}
		return b
	}(), []byte("tenant-repro"), []byte("asset-repro"), nil)
	if err != nil {
		t.Fatal(err)
	}
	m, err := New(key, ProfileMS40, ModeKMAC, 1)
	if err != nil {
		t.Fatal(err)
	}
	return &flawScheme{t: t, m: m, blocks: map[[2]uint64][]byte{}}
}

func (s *flawScheme) session(i uint64) uint64 {
	c, err := s.m.Allocate(i)
	if err != nil {
		s.t.Fatal(err)
	}
	return c
}

func (s *flawScheme) bit(code, seg uint64) int {
	k := [2]uint64{code, seg >> 12}
	b, ok := s.blocks[k]
	if !ok {
		var err error
		if b, err = s.m.PatternBlock(code, seg>>12); err != nil {
			s.t.Fatal(err)
		}
		s.blocks[k] = b
	}
	return blockBit(b, seg)
}

func (s *flawScheme) assess(obs []Observation, cands []uint64) []Score {
	out, err := s.m.Score(obs, cands, uint64(len(cands)))
	if err != nil {
		s.t.Fatal(err)
	}
	return out
}

func (s *flawScheme) innocents() []uint64 {
	out := make([]uint64, flawInnocents)
	for i := range out {
		out[i] = s.session(100_000 + uint64(i))
	}
	return out
}

func TestFlawOneCycleRestampDoesNotFrameVictim(t *testing.T) {
	s := newFlawScheme(t)
	inn := s.innocents()
	const cycleStart, targetStart, targetLen = 5_000, 20_011, 3 * flawCycle
	framed := 0
	for tr := uint64(0); tr < flawRestampTrials; tr++ {
		victim, attacker := s.session(1_000+2*tr), s.session(1_001+2*tr)
		var forged []Observation
		for seg := uint64(targetStart); seg < targetStart+targetLen; seg++ {
			ref := cycleStart + (seg-cycleStart)%flawCycle
			p := s.bit(victim, ref) ^ s.bit(attacker, ref) ^ s.bit(attacker, seg)
			forged = append(forged, Observation{seg, p})
		}
		cands := append([]uint64{victim, attacker}, inn[:20]...)
		for _, sc := range s.assess(forged, cands) {
			if sc.Accusable && sc.Code == victim {
				framed++
			}
		}
	}
	if framed != 0 {
		t.Errorf("one-cycle re-stamp framed the victim in %d/%d trials", framed, flawRestampTrials)
	}
}

func TestFlawRepeatedCyclesDoNotInflateEvidence(t *testing.T) {
	s := newFlawScheme(t)
	src := s.session(999_999)
	var obs []Observation
	for seg := uint64(0); seg < flawWindow; seg++ {
		obs = append(obs, Observation{seg, s.bit(src, seg)})
	}
	bad := 0
	for _, sc := range s.assess(obs, s.innocents()) {
		p, err := FalseMatchProbability(1, sc.LCov, sc.Agreements)
		if err != nil {
			t.Fatal(err)
		}
		if p < flawCalibrationLevel {
			bad++
		}
	}
	if bad != 0 {
		t.Errorf("%d/%d innocents below the per-candidate tail %g", bad, flawInnocents, flawCalibrationLevel)
	}
}

func TestFlawTwoColluderMixTracesAColluderAndNoInnocent(t *testing.T) {
	s := newFlawScheme(t)
	inn := s.innocents()
	for tr := uint64(0); tr < flawColluderTrials; tr++ {
		c1, c2 := s.session(3_000+2*tr), s.session(3_001+2*tr)
		var pirate []Observation
		for seg := uint64(0); seg < flawWindow; seg++ {
			b1, b2 := s.bit(c1, seg), s.bit(c2, seg)
			v := b2
			if b1 == b2 || (seg%flawCycle)%2 == 0 {
				v = b1
			}
			pirate = append(pirate, Observation{seg, v})
		}
		cands := append(append([]uint64{}, inn...), c1, c2)
		ranking := s.assess(pirate, cands)
		if top := ranking[0].Code; top != c1 && top != c2 {
			t.Errorf("trial %d: top-ranked %d is not a colluder", tr, top)
		}
		colluder, innocents := false, 0
		for _, sc := range ranking {
			if !sc.Accusable {
				continue
			}
			if sc.Code == c1 || sc.Code == c2 {
				colluder = true
			} else {
				innocents++
			}
		}
		if !colluder || innocents != 0 {
			t.Errorf("trial %d: colluder accusable %v, innocents accusable %d", tr, colluder, innocents)
		}
	}
}
